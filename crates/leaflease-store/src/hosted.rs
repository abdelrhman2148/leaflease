//! Extension point for the phase-2 hosted ledger. This build does not speak
//! to Cloudflare Workers or Durable Objects.

use crate::engine::{Backend, Loaded};
use crate::error::{Result, StoreError};
use crate::snapshot::Snapshot;

pub struct HostedBackend {
    pub url: String,
}

impl HostedBackend {
    pub fn new(url: impl Into<String>) -> Self {
        Self { url: url.into() }
    }
}

impl Backend for HostedBackend {
    fn load(&self) -> Result<Loaded> {
        let _ = &self.url;
        Err(StoreError::HostedUnavailable)
    }

    fn store(&self, _expected: Option<&str>, _snapshot: &Snapshot) -> Result<String> {
        Err(StoreError::HostedUnavailable)
    }

    fn write_secret(&self, _secret: &[u8; 32]) -> Result<()> {
        Err(StoreError::HostedUnavailable)
    }
}
