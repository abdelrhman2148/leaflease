//! PKCS#11 adapter. leaflease does not hold the LMS private key.
//!
//! SoftHSM2 has no LMS mechanism. Without `mechanism=0x...` this crate refuses
//! to call `C_Sign`. A mock URI returns caller-supplied signature bytes so the
//! ledger can be tested without pretending to implement LMS.

#![forbid(unsafe_code)]

use cryptoki::context::{CInitializeArgs, CInitializeFlags, Pkcs11};
use cryptoki::mechanism::vendor_defined::VendorDefinedMechanism;
use cryptoki::mechanism::{Mechanism, MechanismType};
use cryptoki::object::Attribute;
use cryptoki::session::UserType;
use cryptoki::types::AuthPin;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum HsmError {
    #[error("{0}")]
    Message(String),
    #[error(
        "no LMS mechanism; pass mechanism=<ckm hex>. SoftHSM2 cannot sign LMS. Refusing to guess."
    )]
    NoMechanism,
}

impl HsmError {
    pub fn exit_code(&self) -> i32 {
        1
    }
}

#[derive(Clone, Debug)]
pub struct Pkcs11Uri {
    pub token: String,
    pub object: String,
    pub module: String,
    pub pin_env: String,
    pub mechanism: Option<u64>,
    /// When set, `sign` returns these bytes and does not open a module.
    pub mock_signature: Option<Vec<u8>>,
}

pub fn parse_uri(input: &str) -> Result<Pkcs11Uri, HsmError> {
    let rest = input
        .strip_prefix("pkcs11:")
        .ok_or_else(|| HsmError::Message(format!("HSM uri must start with pkcs11: ({input})")))?;
    let mut uri = Pkcs11Uri {
        token: String::new(),
        object: String::new(),
        module: String::new(),
        pin_env: "LEAFLEASE_HSM_PIN".into(),
        mechanism: None,
        mock_signature: None,
    };
    if rest.is_empty() {
        return Err(HsmError::Message(
            "pkcs11 uri needs token, object, and module".into(),
        ));
    }
    for part in rest.split(';') {
        if part.is_empty() {
            continue;
        }
        let (k, v) = part
            .split_once('=')
            .ok_or_else(|| HsmError::Message(format!("pkcs11 field `{part}` needs key=value")))?;
        match k {
            "token" => uri.token = v.to_string(),
            "object" => uri.object = v.to_string(),
            "module" => uri.module = v.to_string(),
            "pin-env" => uri.pin_env = v.to_string(),
            "mechanism" => {
                let hex = v.trim().trim_start_matches("0x").trim_start_matches("0X");
                let mech = u64::from_str_radix(hex, 16)
                    .map_err(|_| HsmError::Message(format!("mechanism `{v}` is not hex")))?;
                uri.mechanism = Some(mech);
            }
            "mock-sig-hex" => {
                uri.mock_signature = Some(
                    hex::decode(v).map_err(|e| HsmError::Message(format!("mock-sig-hex: {e}")))?,
                );
            }
            other => {
                return Err(HsmError::Message(format!("unknown pkcs11 field `{other}`")));
            }
        }
    }
    if uri.mock_signature.is_none() && (uri.token.is_empty() || uri.module.is_empty()) {
        return Err(HsmError::Message(
            "pkcs11 uri needs token= and module= (or mock-sig-hex= for a test double)".into(),
        ));
    }
    Ok(uri)
}

pub fn sign(uri: &Pkcs11Uri, message: &[u8]) -> Result<Vec<u8>, HsmError> {
    if let Some(bytes) = &uri.mock_signature {
        if bytes.len() < 4 {
            return Err(HsmError::Message(
                "mock signature is shorter than an LMS leaf index".into(),
            ));
        }
        return Ok(bytes.clone());
    }
    let pin = std::env::var(&uri.pin_env).map_err(|_| {
        HsmError::Message(format!(
            "set {} to the user PIN; do not pass the PIN on the command line",
            uri.pin_env
        ))
    })?;
    let pkcs11 = Pkcs11::new(&uri.module)
        .map_err(|e| HsmError::Message(format!("loading {}: {e}", uri.module)))?;
    pkcs11
        .initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK))
        .map_err(|e| HsmError::Message(format!("C_Initialize: {e}")))?;
    let slots = pkcs11
        .get_slots_with_token()
        .map_err(|e| HsmError::Message(format!("C_GetSlotList: {e}")))?;
    let mut slot = None;
    for candidate in slots {
        let info = pkcs11
            .get_token_info(candidate)
            .map_err(|e| HsmError::Message(format!("C_GetTokenInfo: {e}")))?;
        if info.label().trim() == uri.token {
            slot = Some(candidate);
            break;
        }
    }
    let slot =
        slot.ok_or_else(|| HsmError::Message(format!("no token labeled `{}`", uri.token)))?;
    let session = pkcs11
        .open_rw_session(slot)
        .map_err(|e| HsmError::Message(format!("C_OpenSession: {e}")))?;
    session
        .login(UserType::User, Some(&AuthPin::new(pin.into())))
        .map_err(|e| HsmError::Message(format!("C_Login: {e}")))?;
    let template = [Attribute::Label(uri.object.as_bytes().to_vec())];
    let objects = session
        .find_objects(&template)
        .map_err(|e| HsmError::Message(format!("C_FindObjects: {e}")))?;
    let Some(mechanism) = uri.mechanism else {
        return Err(HsmError::NoMechanism);
    };
    let handle = objects.first().copied().ok_or_else(|| {
        HsmError::Message(format!(
            "token `{}` has no object labeled `{}`",
            uri.token, uri.object
        ))
    })?;
    let mech_type = MechanismType::new_vendor_defined(mechanism).map_err(|_| {
        HsmError::Message(format!(
            "mechanism 0x{mechanism:x} is below CKM_VENDOR_DEFINED. Pass the vendor LMS mechanism id from the module's manual."
        ))
    })?;
    let mechanism = Mechanism::VendorDefined(VendorDefinedMechanism::new(mech_type, None::<&u8>));
    session
        .sign(&mechanism, handle, message)
        .map_err(|e| HsmError::Message(format!("C_Sign: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;
    use std::process::Command;

    #[test]
    fn parser_accepts_a_mechanism_and_a_mock() {
        let uri =
            parse_uri("pkcs11:token=t;object=k;module=/lib.so;pin-env=PIN;mechanism=0x80000001")
                .unwrap();
        assert_eq!(uri.mechanism, Some(0x8000_0001));
        let mock = parse_uri("pkcs11:mock-sig-hex=00000001abcd").unwrap();
        let sig = sign(&mock, b"msg").unwrap();
        assert_eq!(&sig[..4], &[0, 0, 0, 1]);
    }

    #[test]
    fn softhsm_opens_and_refuses_to_sign_without_an_lms_mechanism() {
        let module = [
            "/usr/lib/softhsm/libsofthsm2.so",
            "/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so",
        ]
        .into_iter()
        .find(|p| Path::new(p).exists());
        let Some(module) = module else {
            eprintln!("softhsm2 library not installed; skipping");
            return;
        };
        let dir = tempfile_dir();
        let conf = dir.join("softhsm2.conf");
        let tokens = dir.join("tokens");
        std::fs::create_dir_all(&tokens).unwrap();
        std::fs::write(
            &conf,
            format!(
                "directories.tokendir = {}\nobjectstore.backend = file\nlog.level = ERROR\n",
                tokens.display()
            ),
        )
        .unwrap();
        let status = Command::new("softhsm2-util")
            .env("SOFTHSM2_CONF", &conf)
            .args([
                "--init-token",
                "--free",
                "--label",
                "leaflease",
                "--pin",
                "1234",
                "--so-pin",
                "123456",
            ])
            .status()
            .expect("softhsm2-util");
        assert!(status.success(), "softhsm2-util failed");
        std::env::set_var("SOFTHSM2_CONF", &conf);
        std::env::set_var("LEAFLEASE_HSM_PIN", "1234");
        let uri = parse_uri(&format!(
            "pkcs11:token=leaflease;object=missing;module={module}"
        ))
        .unwrap();
        let err = sign(&uri, b"firmware").unwrap_err();
        let text = err.to_string();
        assert!(
            text.contains("no LMS mechanism"),
            "expected a fail-closed LMS error, got {text}"
        );
    }

    fn tempfile_dir() -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "leaflease-softhsm-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }
}
