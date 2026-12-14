//! Software LMS adapter.
//!
//! This crate does not implement hash-based signatures. It wraps
//! `lms-signature` 0.1.0-rc.2 and refuses to expose "sign whatever index is next".
//! Every signature goes through [`sign_at`], which writes the reserved index
//! into a copy of the private key, signs once, and checks the signature bytes.
//!
//! Stored private keys have `q = u32::MAX`. Feeding that file to the library's
//! own signer fails closed, because `q` is past the tree.

#![forbid(unsafe_code)]

use getrandom::{rand_core::UnwrapErr, SysRng};
use hybrid_array::Array;
use lms_signature::lms::signature::Signature;
use lms_signature::lms::{SigningKey, VerifyingKey};
use signature::{RandomizedSignerMut, SignatureEncoding, Verifier};
use thiserror::Error;
use zeroize::Zeroize;

const SOFTWARE_WARNING: &str = "\
SOFTWARE SIGNING MODE.
NIST SP 800-208 requires LMS key generation and signing inside a FIPS 140-3 \
Level 3 (or higher) hardware cryptographic module for a validated module. \
This process is not that module. The signature is not a FIPS-validated or \
CNSA 2.0 operation. Regulated workloads must use an HSM; leaflease then \
records allotments and evidence around it.";

pub fn software_warning() -> &'static str {
    SOFTWARE_WARNING
}

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("{0}")]
    Unsupported(&'static str),
    #[error("unknown scheme `{0}`")]
    UnknownScheme(String),
    #[error("index {index} is outside the tree (height {height})")]
    IndexOutOfRange { index: u32, height: u32 },
    #[error("signature index {got} does not match the reserved index {expected}")]
    IndexDrift { expected: u32, got: u32 },
    #[error("LMS library rejected the operation: {0}")]
    Library(String),
    #[error("private key encoding is {len} bytes, need at least 12")]
    TruncatedKey { len: usize },
    #[error("signature verification failed")]
    Verify,
    #[error("signature is shorter than 4 bytes")]
    TruncatedSig,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scheme {
    /// LMS_SHA256_M32_H5 / LMOTS_SHA256_N32_W4. 32 leaves. Dev and CI default.
    LmsSha256M32H5W4,
    /// LMS_SHA256_M32_H5 / LMOTS_SHA256_N32_W8. RFC 8554 Appendix F leaf parameters.
    LmsSha256M32H5W8,
    /// LMS_SHA256_M32_H10 / LMOTS_SHA256_N32_W4. RFC 8554 Appendix F top tree.
    LmsSha256M32H10W4,
}

impl Scheme {
    pub fn parse(name: &str) -> Result<Self, CryptoError> {
        let n = name.trim().to_ascii_lowercase().replace('_', "-");
        if n.contains("m24") || n.contains("n24") || n.contains("sha256-192") {
            return Err(CryptoError::Unsupported(
                "LMS SHA-256/192 (n=24) is the CNSA 2.0 parameter set. \
                 RustCrypto lms-signature 0.1.0-rc.2 does not implement n=24, \
                 and leaflease does not implement LMS math itself. Generate and \
                 sign SHA-256/192 inside an HSM; use leaflease as the ledger.",
            ));
        }
        if n.contains("xmss") {
            return Err(CryptoError::Unsupported(
                "XMSS is not in this build. The ledger is scheme-agnostic; the software signer is LMS-only.",
            ));
        }
        if n.contains("hss") || n.contains("xmssmt") || n.contains("xmss-mt") {
            return Err(CryptoError::Unsupported(
                "CNSA 2.0 disallows HSS and XMSS^MT. This build does not implement multi-tree signatures. \
                 Scale with many single-tree LMS keys and disjoint index ranges.",
            ));
        }
        if n.contains("h15") || n.contains("h20") || n.contains("h25") {
            return Err(CryptoError::Unsupported(
                "Heights 15, 20 and 25 are recognized but not compiled in. \
                 lms-signature rebuilds the full Merkle tree on keygen and whenever a private key is loaded, \
                 which is O(2^h). Sector plans still accept those heights. \
                 Software mode in this build is H5 and H10.",
            ));
        }
        match n.as_str() {
            "lms-sha256-m32-h5-w4" => Ok(Self::LmsSha256M32H5W4),
            "lms-sha256-m32-h5-w8" => Ok(Self::LmsSha256M32H5W8),
            "lms-sha256-m32-h10-w4" => Ok(Self::LmsSha256M32H10W4),
            _ => Err(CryptoError::UnknownScheme(name.to_string())),
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::LmsSha256M32H5W4 => "lms-sha256-m32-h5-w4",
            Self::LmsSha256M32H5W8 => "lms-sha256-m32-h5-w8",
            Self::LmsSha256M32H10W4 => "lms-sha256-m32-h10-w4",
        }
    }

    pub fn height(self) -> u32 {
        match self {
            Self::LmsSha256M32H5W4 | Self::LmsSha256M32H5W8 => 5,
            Self::LmsSha256M32H10W4 => 10,
        }
    }

    pub fn leaves(self) -> u64 {
        1u64 << self.height()
    }
}

#[derive(Clone, Debug)]
pub struct GeneratedKey {
    pub scheme: Scheme,
    pub public_key: Vec<u8>,
    pub private_key: Vec<u8>,
    pub key_id_hex: String,
}

pub fn key_id_hex(public_key: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(public_key))
}

macro_rules! with_mode {
    ($scheme:expr, $body:block) => {{
        match $scheme {
            Scheme::LmsSha256M32H5W4 => {
                type M = lms_signature::lms::LmsSha256M32H5<lms_signature::ots::LmsOtsSha256N32W4>;
                $body
            }
            Scheme::LmsSha256M32H5W8 => {
                type M = lms_signature::lms::LmsSha256M32H5<lms_signature::ots::LmsOtsSha256N32W8>;
                $body
            }
            Scheme::LmsSha256M32H10W4 => {
                type M = lms_signature::lms::LmsSha256M32H10<lms_signature::ots::LmsOtsSha256N32W4>;
                $body
            }
        }
    }};
}

pub fn keygen(scheme: Scheme) -> Result<GeneratedKey, CryptoError> {
    with_mode!(scheme, {
        let mut rng = UnwrapErr(SysRng);
        let sk = SigningKey::<M>::new(&mut rng);
        let pk = sk.public();
        let pk_arr = Array::<u8, _>::from(pk);
        let public_key = pk_arr.as_slice().to_vec();
        let sk_arr = Array::<u8, _>::from(sk);
        let mut private_key = sk_arr.as_slice().to_vec();
        neutralize_q(&mut private_key)?;
        let key_id_hex = key_id_hex(&public_key);
        Ok(GeneratedKey {
            scheme,
            public_key,
            private_key,
            key_id_hex,
        })
    })
}

pub fn sign_at(
    scheme: Scheme,
    private_key: &[u8],
    public_key: &[u8],
    index: u32,
    message: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    if u64::from(index) >= scheme.leaves() {
        return Err(CryptoError::IndexOutOfRange {
            index,
            height: scheme.height(),
        });
    }
    if private_key.len() < 12 {
        return Err(CryptoError::TruncatedKey {
            len: private_key.len(),
        });
    }
    with_mode!(scheme, {
        let mut patched = private_key.to_vec();
        patched[8..12].copy_from_slice(&index.to_be_bytes());
        let mut sk = SigningKey::<M>::try_from(patched.as_slice())
            .map_err(|e| CryptoError::Library(format!("private key rejected: {e:?}")))?;
        patched.zeroize();
        if sk.q() != index {
            return Err(CryptoError::IndexDrift {
                expected: index,
                got: sk.q(),
            });
        }
        let mut rng = UnwrapErr(SysRng);
        let sig = sk
            .try_sign_with_rng(&mut rng, message)
            .map_err(|e| CryptoError::Library(e.to_string()))?;
        let sig_bytes: Vec<u8> = SignatureEncoding::to_bytes(&sig);
        let got = parse_leaf_index(&sig_bytes)?;
        if got != index {
            return Err(CryptoError::IndexDrift {
                expected: index,
                got,
            });
        }
        let vk = VerifyingKey::<M>::try_from(public_key)
            .map_err(|e| CryptoError::Library(format!("public key rejected: {e:?}")))?;
        let parsed = Signature::<M>::try_from(sig_bytes.as_slice())
            .map_err(|e| CryptoError::Library(format!("signature rejected: {e:?}")))?;
        vk.verify(message, &parsed)
            .map_err(|_| CryptoError::Verify)?;
        Ok(sig_bytes)
    })
}

pub fn verify(
    scheme: Scheme,
    public_key: &[u8],
    message: &[u8],
    signature_bytes: &[u8],
) -> Result<(), CryptoError> {
    with_mode!(scheme, {
        let vk = VerifyingKey::<M>::try_from(public_key)
            .map_err(|e| CryptoError::Library(format!("public key rejected: {e:?}")))?;
        let sig = Signature::<M>::try_from(signature_bytes)
            .map_err(|e| CryptoError::Library(format!("signature rejected: {e:?}")))?;
        vk.verify(message, &sig).map_err(|_| CryptoError::Verify)
    })
}

/// LMS signatures (RFC 8554) begin with `u32str(q)`.
pub fn parse_leaf_index(signature_bytes: &[u8]) -> Result<u32, CryptoError> {
    if signature_bytes.len() < 4 {
        return Err(CryptoError::TruncatedSig);
    }
    let mut q = [0u8; 4];
    q.copy_from_slice(&signature_bytes[..4]);
    Ok(u32::from_be_bytes(q))
}

fn neutralize_q(private_key: &mut [u8]) -> Result<(), CryptoError> {
    if private_key.len() < 12 {
        return Err(CryptoError::TruncatedKey {
            len: private_key.len(),
        });
    }
    private_key[8..12].copy_from_slice(&u32::MAX.to_be_bytes());
    Ok(())
}

/// Rebuild a public key from the RFC seed. Used by known-answer tests.
#[cfg(test)]
fn public_from_seed(scheme: Scheme, id: [u8; 16], seed: &[u8]) -> Result<Vec<u8>, CryptoError> {
    with_mode!(scheme, {
        let sk = SigningKey::<M>::new_from_seed(id, seed)
            .map_err(|e| CryptoError::Library(format!("seed rejected: {e}")))?;
        let pk = sk.public();
        let pk_arr = Array::<u8, _>::from(pk);
        Ok(pk_arr.as_slice().to_vec())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use hex_literal::hex;

    #[test]
    fn sign_at_uses_the_requested_index_only() {
        let gen = keygen(Scheme::LmsSha256M32H5W4).unwrap();
        assert_eq!(&gen.private_key[8..12], &u32::MAX.to_be_bytes());
        let sig0 = sign_at(
            Scheme::LmsSha256M32H5W4,
            &gen.private_key,
            &gen.public_key,
            0,
            b"one",
        )
        .unwrap();
        let sig3 = sign_at(
            Scheme::LmsSha256M32H5W4,
            &gen.private_key,
            &gen.public_key,
            3,
            b"three",
        )
        .unwrap();
        assert_eq!(parse_leaf_index(&sig0).unwrap(), 0);
        assert_eq!(parse_leaf_index(&sig3).unwrap(), 3);
        verify(Scheme::LmsSha256M32H5W4, &gen.public_key, b"one", &sig0).unwrap();
        verify(Scheme::LmsSha256M32H5W4, &gen.public_key, b"three", &sig3).unwrap();
        assert!(verify(Scheme::LmsSha256M32H5W4, &gen.public_key, b"nope", &sig0).is_err());
        assert!(sign_at(
            Scheme::LmsSha256M32H5W4,
            &gen.private_key,
            &gen.public_key,
            32,
            b"x",
        )
        .is_err());
        // A neutralized key must not sign through the library's own counter.
        let refused = SigningKey::<
            lms_signature::lms::LmsSha256M32H5<lms_signature::ots::LmsOtsSha256N32W4>,
        >::try_from(gen.private_key.as_slice())
        .unwrap();
        assert!(refused.q() >= 32);
    }

    #[test]
    fn rfc8554_appendix_f_leaf_public_key_and_signature() {
        let seed = hex!("a1c4696e2608035a886100d05cd99945eb3370731884a8235e2fb3d4d71f2547");
        let id = hex!("215f83b7ccb9acbcd08db97b0d04dc2b");
        let expected_k = hex!("a1cd035833e0e90059603f26e07ad2aad152338e7a5e5984bcd5f7bb4eba40b7");
        let pk = public_from_seed(Scheme::LmsSha256M32H5W8, id, &seed).unwrap();
        assert!(pk.ends_with(&expected_k), "public key K mismatch");
        let sig = include_bytes!("../tests/vectors/rfc8554_tc2_leaf.sig");
        assert_eq!(parse_leaf_index(sig).unwrap(), 4);
        let msg = b"The enumeration in the Constitution, of certain rights, shall not be construed to deny or disparage others retained by the people.\n";
        verify(Scheme::LmsSha256M32H5W8, &pk, msg, sig)
            .expect("RFC 8554 test case 2 leaf signature");
    }

    #[test]
    fn rfc8554_appendix_f_top_public_key() {
        let seed = hex!("558b8966c48ae9cb898b423c83443aae014a72f1b1ab5cc85cf1d892903b5439");
        let id = hex!("d08fabd4a2091ff0a8cb4ed834e74534");
        let expected_k = hex!("32a58885cd9ba0431235466bff9651c6c92124404d45fa53cf161c28f1ad5a8e");
        let pk = public_from_seed(Scheme::LmsSha256M32H10W4, id, &seed).unwrap();
        assert!(
            pk.ends_with(&expected_k),
            "RFC 8554 test case 2 top-level K mismatch"
        );
    }

    #[test]
    fn rejects_cnsa_n24_and_hss_without_inventing_math() {
        let err = Scheme::parse("lms-sha256-m24-h20-w4").unwrap_err();
        assert!(matches!(err, CryptoError::Unsupported(_)));
        assert!(Scheme::parse("hss-sha256").is_err());
        assert!(Scheme::parse("lms-sha256-m32-h20-w4").is_err());
    }
}
