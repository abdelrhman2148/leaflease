//! Compare-and-swap over a backend. One request id is applied at most once.
//! An empty proposal does not bump the generation.

use crate::error::{Result, StoreError};
use crate::snapshot::{
    self, sign_head, verify_head, BackupEnvelope, Disposition, Snapshot, FORMAT,
};
use leaflease_core::{
    append_records, audit_log, default_safety_gap, propose_restore, Derived, RecordBody,
    RestoreRequest,
};
use std::sync::Arc;

pub struct Loaded {
    pub snapshot: Snapshot,
    pub token: String,
    pub secret: [u8; 32],
}

pub trait Backend: Send + Sync {
    fn load(&self) -> Result<Loaded>;
    /// `expected` is `None` only when creating the object.
    /// Returns the new token.
    fn store(&self, expected: Option<&str>, snapshot: &Snapshot) -> Result<String>;
    fn write_secret(&self, secret: &[u8; 32]) -> Result<()>;
}

pub struct Ledger {
    backend: Arc<dyn Backend>,
    pin: Option<[u8; 32]>,
}

impl Ledger {
    pub fn new(backend: Arc<dyn Backend>, pin: Option<[u8; 32]>) -> Self {
        Self { backend, pin }
    }

    pub fn load(&self) -> Result<Loaded> {
        let loaded = self.backend.load()?;
        if loaded.snapshot.disposition != Disposition::Hot {
            return Err(StoreError::Cold);
        }
        if snapshot::public_from_seed(&loaded.secret) != loaded.snapshot.ledger_public {
            return Err(StoreError::TrustPin);
        }
        if let Some(pin) = self.pin {
            if pin != loaded.snapshot.ledger_public {
                return Err(StoreError::TrustPin);
            }
        }
        verify_head(&loaded.snapshot)?;
        Ok(loaded)
    }

    pub fn derived(&self) -> Result<Derived> {
        Ok(audit_log(&self.load()?.snapshot.records)?)
    }

    pub fn records(&self) -> Result<Vec<leaflease_core::LedgerRecord>> {
        Ok(self.load()?.snapshot.records)
    }

    /// Apply one planned mutation. `propose` runs against the ledger as it
    /// was just read, and again after a conflict, so two acquirers do not
    /// submit the same range.
    pub fn apply_with(
        &self,
        actor: &str,
        request_id: &str,
        ts_ms: u64,
        mut propose: impl FnMut(&Derived) -> std::result::Result<Vec<RecordBody>, leaflease_core::Error>,
    ) -> Result<Derived> {
        if request_id.is_empty() || actor.is_empty() {
            return Err(StoreError::Invalid(
                "actor and request id are required".into(),
            ));
        }
        for _ in 0..64 {
            let loaded = self.load()?;
            if loaded
                .snapshot
                .records
                .iter()
                .any(|r| r.request_id == request_id)
            {
                return Ok(audit_log(&loaded.snapshot.records)?);
            }
            let current = audit_log(&loaded.snapshot.records)?;
            let bodies = propose(&current)?;
            if bodies.is_empty() {
                return Ok(current);
            }
            let records =
                append_records(&loaded.snapshot.records, bodies, ts_ms, actor, request_id)?;
            if records.len() == loaded.snapshot.records.len() {
                return Ok(audit_log(&records)?);
            }
            let mut next = loaded.snapshot.clone();
            next.records = records;
            next.generation = next.generation.saturating_add(1);
            next.head_signature = sign_head(&loaded.secret, &next.records);
            next.disposition = Disposition::Hot;
            match self.backend.store(Some(&loaded.token), &next) {
                Ok(_) => return Ok(audit_log(&next.records)?),
                Err(StoreError::Conflict) => continue,
                Err(e) => return Err(e),
            }
        }
        Err(StoreError::Conflict)
    }

    pub fn apply(
        &self,
        actor: &str,
        request_id: &str,
        ts_ms: u64,
        bodies: Vec<RecordBody>,
    ) -> Result<Derived> {
        self.apply_with(actor, request_id, ts_ms, move |_| Ok(bodies.clone()))
    }

    pub fn backup(&self, software_key: Option<Vec<u8>>) -> Result<Vec<u8>> {
        let loaded = self.load()?;
        let mut snapshot = loaded.snapshot;
        snapshot.disposition = Disposition::Cold;
        let envelope = BackupEnvelope {
            v: 1,
            cold: true,
            snapshot,
            ledger_secret: loaded.secret,
            software_key,
        };
        snapshot::encode_backup(&envelope)
    }
}

pub struct RestoreOutcome {
    pub derived: Derived,
    pub public_key: [u8; 32],
    pub epoch: u64,
    pub high_water: u64,
}

/// Write a restored ledger to an empty backend. The backup is never opened as live.
pub fn restore_backup(
    envelope_bytes: &[u8],
    dest: &dyn Backend,
    evidence_max_inclusive: Option<u64>,
    safety_gap: Option<u64>,
    accept_burn: Option<u64>,
    now_ms: u64,
) -> Result<RestoreOutcome> {
    let envelope = snapshot::decode_backup(envelope_bytes)?;
    let derived = audit_log(&envelope.snapshot.records)?;
    let gap = match safety_gap {
        Some(g) => g,
        None => {
            let leaves = derived
                .keys
                .values()
                .map(|k| k.total_leaves)
                .max()
                .unwrap_or(1);
            default_safety_gap(leaves)
        }
    };
    let bodies = propose_restore(
        &derived,
        RestoreRequest {
            evidence_max_inclusive,
            safety_gap: gap,
            accept_burn,
            source: "backup".into(),
        },
    )?;
    let records = append_records(
        &envelope.snapshot.records,
        bodies,
        now_ms,
        "restore",
        "restore",
    )?;
    let derived = audit_log(&records)?;
    let mut secret = envelope.ledger_secret;
    let snapshot = Snapshot {
        format: FORMAT,
        ledger_id: envelope.snapshot.ledger_id.clone(),
        incarnation: envelope.snapshot.incarnation.saturating_add(1),
        disposition: Disposition::Hot,
        generation: 1,
        ledger_public: envelope.snapshot.ledger_public,
        head_signature: sign_head(&secret, &records),
        records,
    };
    dest.write_secret(&secret)?;
    secret.zeroize();
    dest.store(None, &snapshot)?;
    let epoch = derived.keys.values().next().map(|k| k.epoch).unwrap_or(0);
    let high_water = derived
        .keys
        .values()
        .flat_map(|k| k.sectors.values())
        .map(|s| s.high_water)
        .max()
        .unwrap_or(0);
    Ok(RestoreOutcome {
        derived,
        public_key: snapshot.ledger_public,
        epoch,
        high_water,
    })
}

use zeroize::Zeroize;
