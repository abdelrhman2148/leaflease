//! `leaflease` command line.
//!
//! Software mode prints the SP 800-208 warning. The ledger, not the LMS
//! library's internal counter, decides which leaf is used.

#![forbid(unsafe_code)]

mod signing;

use clap::{Parser, Subcommand};
use leaflease_core::{
    default_safety_gap, propose_acquire, propose_close, propose_create_key, propose_hsm_leaf,
    sectorize, status, Acquire, CreateKey, HsmLeaf, KeyId, LeaseId, Sector, SignatureReceipt,
};
use leaflease_crypto::{self, Scheme};
use leaflease_hsm::{parse_uri, sign, HsmError};
use leaflease_store::{
    init_backend, open_backend, restore_backup, scan_evidence, FileBackend, Ledger, StoreError,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use signing::{write_cursor, write_key_file, Cursor, KeyFile};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;

pub use signing::{sign_software, CrashPoint, SignArgs, SignDone};

#[derive(Debug)]
pub struct Fail {
    code: i32,
    message: String,
}

impl Fail {
    pub fn msg(code: i32, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    pub fn io(message: impl Into<String>) -> Self {
        Self::msg(1, message)
    }

    pub fn injected(point: CrashPoint) -> Self {
        Self::msg(1, format!("crash injection {point:?}"))
    }

    pub fn code(&self) -> i32 {
        self.code
    }
}

impl std::fmt::Display for Fail {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for Fail {}

impl From<leaflease_core::Error> for Fail {
    fn from(err: leaflease_core::Error) -> Self {
        Self::msg(err.exit_code(), err.to_string())
    }
}

impl From<StoreError> for Fail {
    fn from(err: StoreError) -> Self {
        Self::msg(err.exit_code(), err.to_string())
    }
}

impl From<leaflease_crypto::CryptoError> for Fail {
    fn from(err: leaflease_crypto::CryptoError) -> Self {
        Self::msg(2, err.to_string())
    }
}

impl From<HsmError> for Fail {
    fn from(err: HsmError) -> Self {
        let code = match &err {
            HsmError::NoMechanism => 1,
            HsmError::Message(_) => 1,
        };
        Self::msg(code, err.to_string())
    }
}

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub fn main_from<I, T>(args: I) -> i32
where
    I: IntoIterator<Item = T>,
    T: Into<std::ffi::OsString> + Clone,
{
    match Cli::try_parse_from(args) {
        Ok(cli) => match dispatch(cli) {
            Ok(()) => 0,
            Err(err) => {
                eprintln!("error: {err}");
                err.code()
            }
        },
        Err(err) => {
            let code = err.exit_code();
            let _ = err.print();
            code
        }
    }
}

#[derive(Parser)]
#[command(
    name = "leaflease",
    version,
    about = "Never reuse a stateful hash-based signature leaf"
)]
struct Cli {
    #[arg(long, global = true)]
    json: bool,
    #[arg(long, global = true, env = "LEAFLEASE_BACKEND")]
    backend: Option<String>,
    #[arg(long, global = true, default_value = "leaflease.toml")]
    config: PathBuf,
    #[arg(long, global = true)]
    allow_volatile: bool,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Create a ledger and write leaflease.toml.
    Init {
        #[arg(long)]
        backend: String,
    },
    /// Generate a software LMS key and register it. Prints the SP 800-208 warning.
    Keygen {
        #[arg(long)]
        scheme: String,
        #[arg(long)]
        out: PathBuf,
        /// name:start..end,name:start..end
        #[arg(long)]
        sectors: Option<String>,
    },
    Lease {
        #[command(subcommand)]
        cmd: LeaseCmd,
    },
    /// Sign. Software mode is write-ahead. `--hsm` asks the module to sign.
    Sign {
        #[arg(long)]
        cursor: Option<PathBuf>,
        #[arg(long)]
        key: Option<String>,
        #[arg(long)]
        input: Option<PathBuf>,
        #[arg(long = "in")]
        inn: Option<PathBuf>,
        #[arg(long)]
        out: PathBuf,
        #[arg(long, default_value = "raw")]
        format: String,
        #[arg(long)]
        hsm: Option<String>,
        #[arg(long, default_value = "hsm")]
        holder: String,
    },
    Verify {
        #[arg(long)]
        pub_key: Option<PathBuf>,
        #[arg(long = "pub")]
        public: Option<PathBuf>,
        #[arg(long)]
        input: Option<PathBuf>,
        #[arg(long = "in")]
        inn: Option<PathBuf>,
        #[arg(long)]
        sig: PathBuf,
    },
    Status {
        #[arg(long)]
        key: String,
    },
    Audit {
        #[command(subcommand)]
        cmd: AuditCmd,
    },
    Backup {
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        key_file: Option<PathBuf>,
    },
    Restore {
        #[arg(long)]
        from: PathBuf,
        #[arg(long)]
        backend: String,
        #[arg(long)]
        evidence: Option<PathBuf>,
        #[arg(long)]
        safety_gap: Option<u64>,
        #[arg(long = "i-accept-burn")]
        accept_burn: Option<u64>,
    },
    Plan {
        #[command(subcommand)]
        cmd: PlanCmd,
    },
}

#[derive(Subcommand)]
enum LeaseCmd {
    Acquire {
        #[arg(long)]
        key: String,
        #[arg(long)]
        count: u64,
        #[arg(long)]
        holder: String,
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        sector: Option<String>,
        #[arg(long)]
        key_file: PathBuf,
        #[arg(long, default_value_t = 86_400)]
        ttl_secs: u64,
    },
    Close {
        #[arg(long)]
        cursor: Option<PathBuf>,
        #[arg(long)]
        lease: Option<String>,
    },
}

#[derive(Subcommand)]
enum AuditCmd {
    Verify,
}

#[derive(Subcommand)]
enum PlanCmd {
    Sectorize {
        #[arg(long)]
        hsms: u32,
        #[arg(long)]
        regions: u32,
        #[arg(long)]
        height: u32,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Config {
    backend: String,
    ledger_public: String,
    #[serde(default)]
    allow_volatile: bool,
}

struct Out {
    json: bool,
    fields: Vec<(String, String)>,
}

impl Out {
    fn add(&mut self, key: &str, value: impl std::fmt::Display) {
        self.fields.push((key.to_string(), value.to_string()));
    }

    fn finish(self) {
        if self.json {
            let map: serde_json::Map<String, serde_json::Value> = self
                .fields
                .into_iter()
                .map(|(k, v)| (k, serde_json::Value::String(v)))
                .collect();
            println!("{}", serde_json::Value::Object(map));
        } else {
            for (k, v) in self.fields {
                println!("{k}={v}");
            }
        }
    }
}

struct Flags {
    backend: Option<String>,
    config: PathBuf,
    allow_volatile: bool,
}

fn dispatch(cli: Cli) -> Result<(), Fail> {
    let mut out = Out {
        json: cli.json,
        fields: Vec::new(),
    };
    let flags = Flags {
        backend: cli.backend.clone(),
        config: cli.config.clone(),
        allow_volatile: cli.allow_volatile,
    };
    match cli.cmd {
        Cmd::Init { backend } => cmd_init(&flags, &backend, &mut out)?,
        Cmd::Keygen {
            scheme,
            out: path,
            sectors,
        } => {
            eprintln!("{}", leaflease_crypto::software_warning());
            cmd_keygen(&flags, &scheme, &path, sectors.as_deref(), &mut out)?;
        }
        Cmd::Lease { cmd } => match cmd {
            LeaseCmd::Acquire {
                key,
                count,
                holder,
                out: path,
                sector,
                key_file,
                ttl_secs,
            } => cmd_acquire(
                &flags,
                &key,
                count,
                &holder,
                &path,
                sector.as_deref(),
                &key_file,
                ttl_secs,
                &mut out,
            )?,
            LeaseCmd::Close { cursor, lease } => {
                cmd_close(&flags, cursor.as_deref(), lease.as_deref(), &mut out)?
            }
        },
        Cmd::Sign {
            cursor,
            key,
            input,
            inn,
            out: path,
            format,
            hsm,
            holder,
        } => {
            let input = input.or(inn).ok_or_else(|| Fail::msg(2, "pass --in"))?;
            if let Some(uri) = hsm {
                let key = key.ok_or_else(|| Fail::msg(2, "sign --hsm needs --key"))?;
                cmd_hsm(
                    &flags, &uri, &key, &input, &path, &holder, &format, &mut out,
                )?;
            } else {
                eprintln!("{}", leaflease_crypto::software_warning());
                let cursor = cursor.ok_or_else(|| Fail::msg(2, "software sign needs --cursor"))?;
                cmd_sign(&flags, &cursor, &input, &path, &format, &mut out)?;
            }
        }
        Cmd::Verify {
            pub_key,
            public,
            input,
            inn,
            sig,
        } => {
            let public = public
                .or(pub_key)
                .ok_or_else(|| Fail::msg(2, "pass --pub"))?;
            let input = input.or(inn).ok_or_else(|| Fail::msg(2, "pass --in"))?;
            cmd_verify(&public, &input, &sig, &mut out)?;
        }
        Cmd::Status { key } => cmd_status(&flags, &key, &mut out)?,
        Cmd::Audit {
            cmd: AuditCmd::Verify,
        } => cmd_audit(&flags, &mut out)?,
        Cmd::Backup {
            out: path,
            key_file,
        } => cmd_backup(&flags, &path, key_file.as_deref(), &mut out)?,
        Cmd::Restore {
            from,
            backend,
            evidence,
            safety_gap,
            accept_burn,
        } => cmd_restore(
            &from,
            &backend,
            evidence.as_deref(),
            safety_gap,
            accept_burn,
            flags.allow_volatile,
            &mut out,
        )?,
        Cmd::Plan {
            cmd:
                PlanCmd::Sectorize {
                    hsms,
                    regions,
                    height,
                },
        } => {
            let plans = sectorize(hsms, regions, height)?;
            let text = leaflease_core::provisioning_checklist(&plans, height);
            print!("{text}");
            out.add("sectors", plans.len());
        }
    }
    out.finish();
    Ok(())
}

fn cmd_init(flags: &Flags, backend: &str, out: &mut Out) -> Result<(), Fail> {
    let (_backend, public) = init_backend(backend, flags.allow_volatile)?;
    let cfg = Config {
        backend: backend.to_string(),
        ledger_public: hex::encode(public),
        allow_volatile: flags.allow_volatile,
    };
    let text = toml::to_string_pretty(&cfg).map_err(|e| Fail::msg(1, e.to_string()))?;
    fs::write(&flags.config, text).map_err(|e| Fail::io(e.to_string()))?;
    out.add("backend", backend);
    out.add("ledger_public", hex::encode(public));
    out.add("config", flags.config.display());
    Ok(())
}

fn cmd_keygen(
    flags: &Flags,
    scheme_name: &str,
    path: &Path,
    sectors: Option<&str>,
    out: &mut Out,
) -> Result<(), Fail> {
    let scheme = Scheme::parse(scheme_name)?;
    let (ledger, backend_url) = open_from_cli(flags)?;
    let generated = leaflease_crypto::keygen(scheme)?;
    let key_file = KeyFile {
        v: 1,
        scheme: scheme.name().to_string(),
        key_id: generated.key_id_hex.clone(),
        public_key: generated.public_key.clone(),
        private_key: generated.private_key,
        warning: leaflease_crypto::software_warning().to_string(),
    };
    write_key_file(path, &key_file)?;
    let public_path = PathBuf::from(format!("{}.pub", path.display()));
    let public_doc = serde_json::json!({
        "key_id": generated.key_id_hex,
        "scheme": scheme.name(),
        "public_key_hex": hex::encode(&generated.public_key),
        "warning": leaflease_crypto::software_warning(),
    });
    write_out_file(&public_path, public_doc.to_string().as_bytes())?;
    let key_id = KeyId::from_hex(&generated.key_id_hex)?;
    let sector_list = parse_sectors(sectors, scheme.leaves())?;
    let bodies = propose_create_key(
        &ledger.derived()?,
        CreateKey {
            key_id: key_id.clone(),
            scheme: scheme.name().to_string(),
            total_leaves: scheme.leaves(),
            sectors: sector_list,
            now_ms: now_ms(),
        },
    )?;
    ledger.apply("cli", &format!("key-{key_id}"), now_ms(), bodies)?;
    out.add("key_id", key_id);
    out.add("scheme", scheme.name());
    out.add("leaves", scheme.leaves());
    out.add("key_file", path.display());
    out.add("public", public_path.display());
    out.add("backend", backend_url);
    out.add(
        "note",
        "stored q is u32::MAX so a raw library load cannot sign; the ledger reserves the index",
    );
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn cmd_acquire(
    flags: &Flags,
    key: &str,
    count: u64,
    holder: &str,
    path: &Path,
    sector: Option<&str>,
    key_file: &Path,
    ttl_secs: u64,
    out: &mut Out,
) -> Result<(), Fail> {
    let (ledger, backend_url) = open_from_cli(flags)?;
    let key_id = KeyId::from_hex(key)?;
    let file = signing::read_key_file(key_file)?;
    if file.key_id != key_id.as_str() {
        return Err(Fail::msg(2, "key file does not match --key"));
    }
    let lease_id = LeaseId::new(Uuid::now_v7().simple().to_string())?;
    let mut nonce = [0u8; 32];
    getrandom::getrandom(&mut nonce).map_err(|e| Fail::io(e.to_string()))?;
    let now = now_ms();
    let sector_owned = sector.map(str::to_string);
    let holder_owned = holder.to_string();
    let id_for_plan = lease_id.clone();
    let derived = ledger.apply_with("cli", &format!("acquire-{lease_id}"), now, |d| {
        propose_acquire(
            d,
            Acquire {
                key_id: key_id.clone(),
                sector: sector_owned.clone(),
                count,
                holder: holder_owned.clone(),
                lease_id: id_for_plan.clone(),
                nonce,
                now_ms: now,
                ttl_ms: ttl_secs.saturating_mul(1000),
            },
        )
    })?;
    let lease = derived
        .leases
        .get(&lease_id)
        .ok_or_else(|| Fail::msg(1, "lease was not recorded"))?;
    let cursor = Cursor {
        v: 1,
        lease_id: lease_id.to_string(),
        nonce_hex: hex::encode(nonce),
        next: lease.range.start,
        end: lease.range.end,
        key_id: key_id.to_string(),
        epoch: lease.epoch,
        sector: lease.sector.clone(),
        backend: backend_url,
        key_file: key_file.display().to_string(),
        scheme: file.scheme,
        poisoned: false,
    };
    write_cursor(path, &cursor)?;
    out.add("lease_id", lease.lease_id.as_str());
    out.add(
        "range",
        format!("[{}, {})", lease.range.start, lease.range.end),
    );
    out.add("epoch", lease.epoch);
    out.add("cursor", path.display());
    out.add("holder", holder);
    Ok(())
}

fn cmd_close(
    flags: &Flags,
    cursor_path: Option<&Path>,
    lease: Option<&str>,
    out: &mut Out,
) -> Result<(), Fail> {
    let (ledger, _) = open_from_cli(flags)?;
    let lease_id = if let Some(path) = cursor_path {
        let cursor = signing::read_cursor(path)?;
        LeaseId::new(cursor.lease_id)?
    } else if let Some(id) = lease {
        LeaseId::new(id.to_string())?
    } else {
        return Err(Fail::msg(2, "pass --cursor or --lease"));
    };
    let id_text = lease_id.to_string();
    let bodies = propose_close(&ledger.derived()?, &lease_id)?;
    ledger.apply("cli", &format!("close-{id_text}"), now_ms(), bodies)?;
    out.add("closed", id_text);
    Ok(())
}

fn cmd_sign(
    flags: &Flags,
    cursor: &Path,
    input: &Path,
    output: &Path,
    format: &str,
    out: &mut Out,
) -> Result<(), Fail> {
    let cfg = load_config(&flags.config)?;
    let done = sign_software(&SignArgs {
        cursor: cursor.to_path_buf(),
        input: input.to_path_buf(),
        output: output.to_path_buf(),
        backend_override: flags.backend.clone(),
        pin: decode_pin(&cfg.ledger_public)?,
        allow_volatile: flags.allow_volatile || cfg.allow_volatile,
        crash: CrashPoint::None,
        format: format.to_string(),
    })?;
    out.add("leaf_index", done.index);
    out.add("signature", output.display());
    out.add("receipt", format!("{}.receipt.json", output.display()));
    out.add("newly_signed", done.newly_signed);
    Ok(())
}

fn cmd_verify(public: &Path, input: &Path, sig: &Path, out: &mut Out) -> Result<(), Fail> {
    let doc: serde_json::Value =
        serde_json::from_slice(&fs::read(public).map_err(|e| Fail::io(e.to_string()))?)
            .map_err(|e| Fail::msg(2, e.to_string()))?;
    let scheme = Scheme::parse(doc["scheme"].as_str().unwrap_or(""))?;
    let pk = hex::decode(doc["public_key_hex"].as_str().unwrap_or(""))
        .map_err(|e| Fail::msg(2, e.to_string()))?;
    let message = fs::read(input).map_err(|e| Fail::io(e.to_string()))?;
    let signature = fs::read(sig).map_err(|e| Fail::io(e.to_string()))?;
    leaflease_crypto::verify(scheme, &pk, &message, &signature)?;
    let index = leaflease_crypto::parse_leaf_index(&signature)?;
    out.add("ok", true);
    out.add("leaf_index", index);
    out.add("scheme", scheme.name());
    Ok(())
}

fn cmd_status(flags: &Flags, key: &str, out: &mut Out) -> Result<(), Fail> {
    let (ledger, _) = open_from_cli(flags)?;
    let key_id = KeyId::from_hex(key)?;
    let report = status(&ledger.derived()?, &key_id, now_ms())?;
    out.add("key_id", report.key_id);
    out.add("scheme", report.scheme);
    out.add("epoch", report.epoch);
    out.add("used", report.used);
    out.add("burned", report.burned);
    out.add("outstanding", report.outstanding);
    out.add("remaining", report.remaining);
    out.add("percent_used", format!("{:.1}", report.percent_used));
    match report.forecast_days {
        Some(days) => out.add("forecast_days", format!("{days:.1}")),
        None => out.add("forecast_days", "unknown"),
    }
    for warning in &report.warnings {
        eprintln!("warning: {warning}");
    }
    Ok(())
}

fn cmd_audit(flags: &Flags, out: &mut Out) -> Result<(), Fail> {
    let (ledger, _) = open_from_cli(flags)?;
    let records = ledger.records()?;
    let derived = leaflease_core::audit_log(&records)?;
    derived.check_invariants()?;
    out.add("ok", true);
    out.add("records", records.len());
    out.add("keys", derived.keys.len());
    Ok(())
}

fn cmd_backup(
    flags: &Flags,
    path: &Path,
    key_file: Option<&Path>,
    out: &mut Out,
) -> Result<(), Fail> {
    let (ledger, _) = open_from_cli(flags)?;
    let software = match key_file {
        Some(path) => Some(fs::read(path).map_err(|e| Fail::io(e.to_string()))?),
        None => None,
    };
    let bytes = ledger.backup(software)?;
    write_out_file(path, &bytes)?;
    out.add("backup", path.display());
    out.add("cold", true);
    Ok(())
}

fn cmd_restore(
    from: &Path,
    backend: &str,
    evidence: Option<&Path>,
    safety_gap: Option<u64>,
    accept_burn: Option<u64>,
    allow_volatile: bool,
    out: &mut Out,
) -> Result<(), Fail> {
    let bytes = fs::read(from).map_err(|e| Fail::io(e.to_string()))?;
    let evidence_max = match evidence {
        Some(dir) => scan_evidence(dir)?,
        None => None,
    };
    let path = match backend
        .strip_prefix("file://")
        .or_else(|| backend.strip_prefix("file:"))
    {
        Some(path) => PathBuf::from(path),
        None => {
            return Err(Fail::msg(
                2,
                "restore in this build writes a new file ledger; pass file://DIR",
            ))
        }
    };
    let dest = FileBackend::create(&path, allow_volatile)?;
    let outcome = restore_backup(
        &bytes,
        &dest,
        evidence_max,
        safety_gap,
        accept_burn,
        now_ms(),
    )?;
    out.add("backend", backend);
    out.add("epoch", outcome.epoch);
    out.add("high_water", outcome.high_water);
    out.add("ledger_public", hex::encode(outcome.public_key));
    out.add(
        "safety_gap_default_note",
        format!(
            "when --safety-gap is omitted the gap is {}",
            default_safety_gap(
                outcome
                    .derived
                    .keys
                    .values()
                    .next()
                    .map(|k| k.total_leaves)
                    .unwrap_or(1)
            )
        ),
    );
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn cmd_hsm(
    flags: &Flags,
    uri: &str,
    key: &str,
    input: &Path,
    output: &Path,
    holder: &str,
    format: &str,
    out: &mut Out,
) -> Result<(), Fail> {
    if format != "raw" {
        return Err(Fail::msg(2, "only --format raw is in this build"));
    }
    let uri = parse_uri(uri)?;
    let message = fs::read(input).map_err(|e| Fail::io(e.to_string()))?;
    let signature = sign(&uri, &message)?;
    let index = u64::from(leaflease_crypto::parse_leaf_index(&signature)?);
    let (ledger, _) = open_from_cli(flags)?;
    let key_id = KeyId::from_hex(key)?;
    let derived = ledger.derived()?;
    let epoch = derived
        .keys
        .get(&key_id)
        .ok_or_else(|| Fail::msg(2, "key is not in the ledger"))?
        .epoch;
    let mut nonce = [0u8; 32];
    getrandom::getrandom(&mut nonce).map_err(|e| Fail::io(e.to_string()))?;
    let lease_id = LeaseId::new(format!("hsm{}", Uuid::now_v7().simple()))?;
    let sig_digest: [u8; 32] = Sha256::digest(&signature).into();
    let message_digest: [u8; 32] = Sha256::digest(&message).into();
    let plan = propose_hsm_leaf(
        &derived,
        HsmLeaf {
            index,
            receipt: SignatureReceipt {
                key_id: key_id.clone(),
                leaf_index: index,
                message_digest,
                sig_digest,
                lease_id: lease_id.clone(),
                ts_ms: now_ms(),
                epoch,
                mode: "hsm".into(),
            },
            lease_id,
            nonce,
            holder: holder.to_string(),
            now_ms: now_ms(),
            ttl_ms: 60_000,
        },
    )?;
    if !plan.republish {
        ledger.apply(
            "hsm",
            &format!("hsm-{key_id}-{index}"),
            now_ms(),
            plan.bodies,
        )?;
    }
    write_out_file(output, &signature)?;
    out.add("leaf_index", index);
    out.add("skipped", plan.skipped);
    out.add("mode", "hsm");
    if plan.skipped > 0 {
        return Err(Fail::msg(
            11,
            format!(
                "HSM index {index} was ahead of the ledger; burned {} leaves. The signature was recorded. Investigate the module.",
                plan.skipped
            ),
        ));
    }
    Ok(())
}

fn open_from_cli(flags: &Flags) -> Result<(Ledger, String), Fail> {
    let cfg = load_config(&flags.config)?;
    let backend = flags.backend.clone().unwrap_or(cfg.backend);
    let pin = decode_pin(&cfg.ledger_public)?;
    let opened = open_backend(&backend, flags.allow_volatile || cfg.allow_volatile)?;
    Ok((Ledger::new(opened, Some(pin)), backend))
}

fn load_config(path: &Path) -> Result<Config, Fail> {
    let text = fs::read_to_string(path).map_err(|_| {
        Fail::msg(
            2,
            format!(
                "cannot read {}. Run `leaflease init` first.",
                path.display()
            ),
        )
    })?;
    toml::from_str(&text).map_err(|e| Fail::msg(2, format!("config: {e}")))
}

fn decode_pin(hex_key: &str) -> Result<[u8; 32], Fail> {
    let bytes =
        hex::decode(hex_key.trim()).map_err(|e| Fail::msg(2, format!("ledger public key: {e}")))?;
    bytes
        .try_into()
        .map_err(|_| Fail::msg(2, "ledger public key must be 32 bytes"))
}

fn write_out_file(path: &Path, bytes: &[u8]) -> Result<(), Fail> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| Fail::msg(2, format!("bad path {}", path.display())))?;
    leaflease_store::atomic_write(parent, name, bytes)?;
    Ok(())
}

fn parse_sectors(text: Option<&str>, leaves: u64) -> Result<Vec<Sector>, Fail> {
    let Some(text) = text else {
        return Ok(Vec::new());
    };
    let mut sectors = Vec::new();
    for part in text.split(',') {
        let (name, range) = part
            .split_once(':')
            .ok_or_else(|| Fail::msg(2, format!("sector `{part}` needs name:start..end")))?;
        let (start, end) = range
            .split_once("..")
            .ok_or_else(|| Fail::msg(2, format!("sector `{part}` needs start..end")))?;
        let start: u64 = start
            .parse()
            .map_err(|_| Fail::msg(2, "bad sector start"))?;
        let end: u64 = end.parse().map_err(|_| Fail::msg(2, "bad sector end"))?;
        if end > leaves {
            return Err(Fail::msg(2, "sector extends past the tree"));
        }
        sectors.push(Sector {
            name: name.to_string(),
            holder: String::new(),
            range: leaflease_core::Range { start, end },
            high_water: start,
        });
    }
    Ok(sectors)
}
