//! Ledgers that make a leaf index durable before anyone may sign with it.
//!
//! The file backend is the supported ledger. The S3 backend is experimental:
//! it has only been tested against the in-process server in this crate, not
//! against real AWS S3. `hosted:` is accepted and fails closed: the hosted
//! tier is phase 2, and [`engine::Backend`] is the extension point.

#![forbid(unsafe_code)]

mod engine;
mod error;
mod evidence;
mod file;
mod hosted;
mod memory;
mod s3;
mod sigv4;
mod snapshot;

pub use engine::{restore_backup, Backend, Ledger, RestoreOutcome};
pub use error::StoreError;
pub use evidence::scan_evidence;
pub use file::{atomic_write, is_volatile, FileBackend};
pub use hosted::HostedBackend;
pub use memory::MemoryBackend;
pub use s3::{Emulator, S3Backend, S3Config};
pub use snapshot::{public_from_seed, BackupEnvelope};

use snapshot::{fresh_snapshot, random_seed};
use std::path::PathBuf;
use std::sync::Arc;

pub enum Opened {
    File(PathBuf),
    S3(S3Config),
    Memory,
    Hosted(String),
}

pub fn parse_backend(url: &str) -> Result<Opened, StoreError> {
    if let Some(rest) = url.strip_prefix("file://") {
        return Ok(Opened::File(PathBuf::from(rest)));
    }
    if let Some(rest) = url.strip_prefix("file:") {
        return Ok(Opened::File(PathBuf::from(rest)));
    }
    if url.starts_with("s3://") {
        return Ok(Opened::S3(S3Config::from_url(url)?));
    }
    if url.starts_with("memory:") {
        return Ok(Opened::Memory);
    }
    if url.starts_with("hosted:") || url.starts_with("https://") {
        return Ok(Opened::Hosted(url.to_string()));
    }
    Err(StoreError::Invalid(format!(
        "backend must be file:, s3:, memory:, or hosted: (got {url})"
    )))
}

pub fn init_backend(
    url: &str,
    allow_volatile: bool,
) -> Result<(Arc<dyn Backend>, [u8; 32]), StoreError> {
    let seed = random_seed()?;
    let public = public_from_seed(&seed);
    let snap = fresh_snapshot(ledger_id_from(url), &seed);
    match parse_backend(url)? {
        Opened::File(path) => {
            let backend = FileBackend::create(&path, allow_volatile)?;
            backend.write_secret(&seed)?;
            backend.store(None, &snap)?;
            Ok((Arc::new(backend), public))
        }
        Opened::S3(cfg) => {
            let backend = S3Backend::new(cfg)?;
            backend.write_secret(&seed)?;
            backend.store(None, &snap)?;
            Ok((Arc::new(backend), public))
        }
        Opened::Memory => {
            let backend = MemoryBackend::new();
            backend.write_secret(&seed)?;
            backend.store(None, &snap)?;
            Ok((Arc::new(backend), public))
        }
        Opened::Hosted(_) => Err(StoreError::HostedUnavailable),
    }
}

pub fn open_backend(url: &str, allow_volatile: bool) -> Result<Arc<dyn Backend>, StoreError> {
    match parse_backend(url)? {
        Opened::File(path) => Ok(Arc::new(FileBackend::open(&path, allow_volatile)?)),
        Opened::S3(cfg) => Ok(Arc::new(S3Backend::new(cfg)?)),
        Opened::Memory => Err(StoreError::Invalid(
            "memory backends do not survive a new process; use file: or s3:".into(),
        )),
        Opened::Hosted(_) => Err(StoreError::HostedUnavailable),
    }
}

fn ledger_id_from(url: &str) -> String {
    url.chars().take(80).collect()
}
