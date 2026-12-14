//! In-process ledger for tests. One optional "lost response": the write lands
//! and the caller still sees a conflict, so the retry must notice the request id.

use crate::engine::{Backend, Loaded};
use crate::error::{Result, StoreError};
use crate::snapshot::Snapshot;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

struct State {
    snapshot: Option<Snapshot>,
    secret: Option<[u8; 32]>,
    token: u64,
}

pub struct MemoryBackend {
    state: Mutex<State>,
    /// Next successful store is persisted, then reported as a conflict.
    lie_once: AtomicBool,
}

impl MemoryBackend {
    pub fn new() -> Self {
        Self {
            state: Mutex::new(State {
                snapshot: None,
                secret: None,
                token: 0,
            }),
            lie_once: AtomicBool::new(false),
        }
    }

    pub fn lie_once(&self) {
        self.lie_once.store(true, Ordering::SeqCst);
    }
}

impl Default for MemoryBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl Backend for MemoryBackend {
    fn load(&self) -> Result<Loaded> {
        let state = self.state.lock().expect("memory ledger lock");
        let snapshot = state
            .snapshot
            .clone()
            .ok_or_else(|| StoreError::Invalid("memory ledger is empty".into()))?;
        let secret = state
            .secret
            .ok_or_else(|| StoreError::Invalid("memory ledger has no signing key".into()))?;
        Ok(Loaded {
            snapshot,
            token: state.token.to_string(),
            secret,
        })
    }

    fn store(&self, expected: Option<&str>, snapshot: &Snapshot) -> Result<String> {
        let mut state = self.state.lock().expect("memory ledger lock");
        match expected {
            None => {
                if state.snapshot.is_some() {
                    return Err(StoreError::Conflict);
                }
            }
            Some(token) => {
                if state.token.to_string() != token {
                    return Err(StoreError::Conflict);
                }
            }
        }
        state.token = state.token.saturating_add(1);
        state.snapshot = Some(snapshot.clone());
        let token = state.token.to_string();
        drop(state);
        if self.lie_once.swap(false, Ordering::SeqCst) {
            return Err(StoreError::Conflict);
        }
        Ok(token)
    }

    fn write_secret(&self, secret: &[u8; 32]) -> Result<()> {
        let mut state = self.state.lock().expect("memory ledger lock");
        if state.secret.is_some() {
            return Err(StoreError::Invalid("secret already set".into()));
        }
        state.secret = Some(*secret);
        Ok(())
    }
}
