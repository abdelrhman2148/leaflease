//! Durable snapshot of a hash-chained ledger, signed at the head.
//!
//! The Ed25519 key detects accidental corruption and a snapshot swapped without
//! its signing key. A bucket admin who can replace both the snapshot and the
//! secret (or the client's pinned public key) is outside this check. Pin the
//! public key in `leaflease.toml`, out of band of the bucket.

use crate::error::{Result, StoreError};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use leaflease_core::{head_hash, head_signing_message, LedgerRecord};
use serde::{Deserialize, Serialize};

pub const FORMAT: u32 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Disposition {
    Hot,
    Cold,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Snapshot {
    pub format: u32,
    pub ledger_id: String,
    pub incarnation: u64,
    pub disposition: Disposition,
    pub generation: u64,
    pub ledger_public: [u8; 32],
    pub head_signature: Vec<u8>,
    pub records: Vec<LedgerRecord>,
}

#[derive(Serialize, Deserialize)]
pub struct BackupEnvelope {
    pub v: u32,
    pub cold: bool,
    pub snapshot: Snapshot,
    /// 32-byte Ed25519 seed. Sensitive. Not an LMS private key.
    pub ledger_secret: [u8; 32],
    /// Optional software LMS key file bytes, included only when the operator asks.
    pub software_key: Option<Vec<u8>>,
}

pub fn random_seed() -> Result<[u8; 32]> {
    let mut seed = [0u8; 32];
    getrandom::getrandom(&mut seed).map_err(|e| StoreError::Io(format!("rng: {e}")))?;
    Ok(seed)
}

pub fn public_from_seed(seed: &[u8; 32]) -> [u8; 32] {
    SigningKey::from_bytes(seed).verifying_key().to_bytes()
}

pub fn sign_head(seed: &[u8; 32], records: &[LedgerRecord]) -> Vec<u8> {
    let head = head_hash(records);
    let msg = head_signing_message(&head);
    let key = SigningKey::from_bytes(seed);
    let sig = key.sign(&msg);
    sig.to_bytes().to_vec()
}

pub fn verify_head(snapshot: &Snapshot) -> Result<()> {
    if snapshot.format != FORMAT {
        return Err(StoreError::Invalid(format!(
            "unknown snapshot format {}",
            snapshot.format
        )));
    }
    let vk = VerifyingKey::from_bytes(&snapshot.ledger_public)
        .map_err(|e| StoreError::Invalid(format!("ledger public key: {e}")))?;
    let sig_bytes: [u8; 64] = snapshot
        .head_signature
        .as_slice()
        .try_into()
        .map_err(|_| StoreError::Invalid("ledger head signature must be 64 bytes".into()))?;
    let sig = Signature::from_bytes(&sig_bytes);
    let head = head_hash(&snapshot.records);
    let msg = head_signing_message(&head);
    vk.verify(&msg, &sig).map_err(|_| {
        StoreError::Core(leaflease_core::Error::Chain(
            "ledger head signature does not verify".into(),
        ))
    })?;
    leaflease_core::audit_log(&snapshot.records)?;
    Ok(())
}

pub fn fresh_snapshot(ledger_id: String, seed: &[u8; 32]) -> Snapshot {
    let records = Vec::new();
    Snapshot {
        format: FORMAT,
        ledger_id,
        incarnation: 1,
        disposition: Disposition::Hot,
        generation: 1,
        ledger_public: public_from_seed(seed),
        head_signature: sign_head(seed, &records),
        records,
    }
}

pub fn encode(snapshot: &Snapshot) -> Result<Vec<u8>> {
    let mut buf = Vec::new();
    ciborium::into_writer(snapshot, &mut buf)
        .map_err(|e| StoreError::Invalid(format!("cbor: {e}")))?;
    Ok(buf)
}

pub fn decode(bytes: &[u8]) -> Result<Snapshot> {
    ciborium::from_reader(bytes).map_err(|e| StoreError::Invalid(format!("snapshot cbor: {e}")))
}

pub fn encode_backup(envelope: &BackupEnvelope) -> Result<Vec<u8>> {
    let mut buf = Vec::new();
    ciborium::into_writer(envelope, &mut buf)
        .map_err(|e| StoreError::Invalid(format!("backup cbor: {e}")))?;
    Ok(buf)
}

pub fn decode_backup(bytes: &[u8]) -> Result<BackupEnvelope> {
    let env: BackupEnvelope = ciborium::from_reader(bytes)
        .map_err(|e| StoreError::Invalid(format!("backup cbor: {e}")))?;
    if !env.cold || env.snapshot.disposition != Disposition::Cold {
        return Err(StoreError::Invalid(
            "backup envelope is not marked cold; refusing to treat it as a backup".into(),
        ));
    }
    if env.v != 1 {
        return Err(StoreError::Invalid(format!(
            "unknown backup version {}",
            env.v
        )));
    }
    let public = public_from_seed(&env.ledger_secret);
    if public != env.snapshot.ledger_public {
        return Err(StoreError::TrustPin);
    }
    verify_head(&env.snapshot)?;
    Ok(env)
}
