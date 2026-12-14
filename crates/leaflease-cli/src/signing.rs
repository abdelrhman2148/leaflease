//! Write-ahead software signing.
//!
//! The cursor moves, and that move is fsynced, before `sign_at`. A crash burns
//! the leaf. The signature file is written only after the ledger commit.

use fs4::fs_std::FileExt;
use leaflease_core::{
    propose_close, propose_commit, propose_reserve, LeaseId, Reserve, SignatureReceipt,
};
use leaflease_crypto::{self, Scheme};
use leaflease_store::{atomic_write, open_backend, Ledger};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::path::{Path, PathBuf};
use zeroize::Zeroize;

use crate::Fail;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CrashPoint {
    None,
    AfterCursor,
    AfterReserve,
    AfterPending,
    AfterCommit,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Cursor {
    pub v: u32,
    pub lease_id: String,
    pub nonce_hex: String,
    pub next: u64,
    pub end: u64,
    pub key_id: String,
    pub epoch: u64,
    pub sector: String,
    pub backend: String,
    pub key_file: String,
    pub scheme: String,
    pub poisoned: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Pending {
    index: u64,
    signature_hex: String,
    message_sha256: String,
    out: String,
}

#[derive(Clone, Debug)]
pub struct SignArgs {
    pub cursor: PathBuf,
    pub input: PathBuf,
    pub output: PathBuf,
    pub backend_override: Option<String>,
    pub pin: [u8; 32],
    pub allow_volatile: bool,
    pub crash: CrashPoint,
    pub format: String,
}

#[derive(Clone, Debug)]
pub struct SignDone {
    pub index: u64,
    pub newly_signed: bool,
}

pub fn sign_software(args: &SignArgs) -> Result<SignDone, Fail> {
    if args.format != "raw" {
        return Err(Fail::msg(
            2,
            "only --format raw is in this build (wolfBoot, COSE, and MCUboot adapters were cut)",
        ));
    }
    let _lock = lock_file(&lock_path(&args.cursor))?;
    let mut cursor = read_cursor(&args.cursor)?;
    if cursor.v != 1 {
        return Err(Fail::msg(2, "unsupported cursor version"));
    }
    if cursor.poisoned {
        return Err(Fail::msg(
            11,
            "cursor is poisoned after a clone or epoch failure; acquire a new lease",
        ));
    }
    let backend_url = args
        .backend_override
        .clone()
        .unwrap_or_else(|| cursor.backend.clone());
    let pending_path = pending_path(&args.cursor);
    if pending_path.is_file() {
        return recover(args, &mut cursor, &backend_url, &pending_path);
    }
    if cursor.next >= cursor.end {
        return Err(Fail::msg(10, "lease is exhausted"));
    }
    let index = cursor.next;
    cursor.next = index + 1;
    write_cursor(&args.cursor, &cursor)?;
    if args.crash == CrashPoint::AfterCursor {
        return Err(Fail::injected(CrashPoint::AfterCursor));
    }
    let ledger = open_ledger(&backend_url, args.pin, args.allow_volatile)?;
    if let Err(err) = reserve(&ledger, &cursor, index) {
        poison(&args.cursor, &mut cursor)?;
        let _ = close_lease(&ledger, &cursor);
        return Err(err);
    }
    if args.crash == CrashPoint::AfterReserve {
        return Err(Fail::injected(CrashPoint::AfterReserve));
    }
    let message = fs::read(&args.input).map_err(|e| Fail::io(e.to_string()))?;
    let signature = sign_leaf(&cursor, index, &message)?;
    let pending = Pending {
        index,
        signature_hex: hex::encode(&signature),
        message_sha256: hex::encode(Sha256::digest(&message)),
        out: args.output.display().to_string(),
    };
    write_json(&pending_path, &pending)?;
    if args.crash == CrashPoint::AfterPending {
        return Err(Fail::injected(CrashPoint::AfterPending));
    }
    commit(&ledger, &cursor, &pending, Some(&message))?;
    if args.crash == CrashPoint::AfterCommit {
        return Err(Fail::injected(CrashPoint::AfterCommit));
    }
    publish(&cursor, &pending, &signature)?;
    let _ = fs::remove_file(&pending_path);
    Ok(SignDone {
        index,
        newly_signed: true,
    })
}

fn recover(
    args: &SignArgs,
    cursor: &mut Cursor,
    backend_url: &str,
    pending_path: &Path,
) -> Result<SignDone, Fail> {
    let pending: Pending = read_json(pending_path)?;
    if pending.index + 1 != cursor.next {
        poison(&args.cursor, cursor)?;
        return Err(Fail::msg(
            11,
            "pending signature does not match the cursor; refusing to sign",
        ));
    }
    let ledger = open_ledger(backend_url, args.pin, args.allow_volatile)?;
    let signature = hex::decode(&pending.signature_hex)
        .map_err(|e| Fail::msg(2, format!("pending signature: {e}")))?;
    let message = fs::read(&args.input).map_err(|e| Fail::io(e.to_string()))?;
    let digest = hex::encode(Sha256::digest(&message));
    let same = digest == pending.message_sha256 && pending.out == args.output.display().to_string();
    // Finish the leaf that was already signed. A different message does not get a new signature.
    commit(&ledger, cursor, &pending, None)?;
    publish(cursor, &pending, &signature)?;
    let _ = fs::remove_file(pending_path);
    if same {
        Ok(SignDone {
            index: pending.index,
            newly_signed: false,
        })
    } else {
        Err(Fail::msg(
            11,
            format!(
                "recovered the previous signature to {}; this message was not signed",
                pending.out
            ),
        ))
    }
}

fn reserve(ledger: &Ledger, cursor: &Cursor, index: u64) -> Result<(), Fail> {
    let lease_id = LeaseId::new(cursor.lease_id.clone())?;
    let nonce = decode_nonce(&cursor.nonce_hex)?;
    let now = crate::now_ms();
    let bodies = propose_reserve(
        &ledger.derived()?,
        Reserve {
            lease_id,
            nonce,
            index,
            epoch: cursor.epoch,
            now_ms: now,
        },
    )?;
    let request = format!("reserve-{}-{index}", cursor.lease_id);
    ledger.apply("signer", &request, now, bodies)?;
    Ok(())
}

fn commit(
    ledger: &Ledger,
    cursor: &Cursor,
    pending: &Pending,
    message: Option<&[u8]>,
) -> Result<(), Fail> {
    let signature = hex::decode(&pending.signature_hex)
        .map_err(|e| Fail::msg(2, format!("pending signature: {e}")))?;
    let parsed = leaflease_crypto::parse_leaf_index(&signature)?;
    if u64::from(parsed) != pending.index {
        return Err(Fail::msg(
            30,
            format!(
                "signature index {parsed} does not match reserved {}",
                pending.index
            ),
        ));
    }
    let message_digest = match message {
        Some(message) => Sha256::digest(message).to_vec(),
        None => hex::decode(&pending.message_sha256)
            .map_err(|e| Fail::msg(2, format!("pending digest: {e}")))?,
    };
    if message_digest.len() != 32 {
        return Err(Fail::msg(2, "message digest must be 32 bytes"));
    }
    let mut digest = [0u8; 32];
    digest.copy_from_slice(&message_digest);
    let sig_digest: [u8; 32] = Sha256::digest(&signature).into();
    let receipt = SignatureReceipt {
        key_id: leaflease_core::KeyId::from_hex(&cursor.key_id)?,
        leaf_index: pending.index,
        message_digest: digest,
        sig_digest,
        lease_id: LeaseId::new(cursor.lease_id.clone())?,
        ts_ms: crate::now_ms(),
        epoch: cursor.epoch,
        mode: "software".into(),
    };
    let bodies = propose_commit(&ledger.derived()?, receipt)?;
    let request = format!("commit-{}-{}", cursor.lease_id, pending.index);
    ledger.apply("signer", &request, crate::now_ms(), bodies)?;
    Ok(())
}

fn publish(cursor: &Cursor, pending: &Pending, signature: &[u8]) -> Result<(), Fail> {
    let out = PathBuf::from(&pending.out);
    write_bytes(&out, signature)?;
    let receipt_path = PathBuf::from(format!("{}.receipt.json", out.display()));
    let receipt = serde_json::json!({
        "key_id": cursor.key_id,
        "leaf_index": pending.index,
        "message_sha256": pending.message_sha256,
        "sig_sha256": hex::encode(Sha256::digest(signature)),
        "lease_id": cursor.lease_id,
        "ts_ms": crate::now_ms(),
        "epoch": cursor.epoch,
        "mode": "software",
    });
    write_bytes(&receipt_path, receipt.to_string().as_bytes())?;
    Ok(())
}

fn sign_leaf(cursor: &Cursor, index: u64, message: &[u8]) -> Result<Vec<u8>, Fail> {
    let scheme = Scheme::parse(&cursor.scheme)?;
    let mut key = read_key_file(Path::new(&cursor.key_file))?;
    if key.key_id != cursor.key_id {
        return Err(Fail::msg(2, "cursor key id does not match the key file"));
    }
    if key.scheme != cursor.scheme {
        return Err(Fail::msg(2, "cursor scheme does not match the key file"));
    }
    let signature = leaflease_crypto::sign_at(
        scheme,
        &key.private_key,
        &key.public_key,
        u32::try_from(index).map_err(|_| Fail::msg(2, "index does not fit in u32"))?,
        message,
    )?;
    key.private_key.zeroize();
    Ok(signature)
}

fn close_lease(ledger: &Ledger, cursor: &Cursor) -> Result<(), Fail> {
    let lease_id = LeaseId::new(cursor.lease_id.clone())?;
    let bodies = propose_close(&ledger.derived()?, &lease_id)?;
    let request = format!("close-{}", cursor.lease_id);
    ledger.apply("signer", &request, crate::now_ms(), bodies)?;
    Ok(())
}

fn poison(path: &Path, cursor: &mut Cursor) -> Result<(), Fail> {
    cursor.poisoned = true;
    write_cursor(path, cursor)
}

pub fn read_cursor(path: &Path) -> Result<Cursor, Fail> {
    read_json(path)
}

pub fn write_cursor(path: &Path, cursor: &Cursor) -> Result<(), Fail> {
    write_json(path, cursor)
}

fn lock_path(cursor: &Path) -> PathBuf {
    PathBuf::from(format!("{}.lock", cursor.display()))
}

fn pending_path(cursor: &Path) -> PathBuf {
    PathBuf::from(format!("{}.pending", cursor.display()))
}

struct LockGuard {
    file: File,
}

impl Drop for LockGuard {
    fn drop(&mut self) {
        let _ = FileExt::unlock(&self.file);
    }
}

fn lock_file(path: &Path) -> Result<LockGuard, Fail> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| Fail::io(e.to_string()))?;
        }
    }
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)
        .map_err(|e| Fail::io(e.to_string()))?;
    file.lock_exclusive().map_err(|e| Fail::io(e.to_string()))?;
    Ok(LockGuard { file })
}

fn open_ledger(url: &str, pin: [u8; 32], allow_volatile: bool) -> Result<Ledger, Fail> {
    let backend = open_backend(url, allow_volatile)?;
    Ok(Ledger::new(backend, Some(pin)))
}

fn decode_nonce(hex_nonce: &str) -> Result<[u8; 32], Fail> {
    let bytes = hex::decode(hex_nonce).map_err(|e| Fail::msg(2, format!("nonce: {e}")))?;
    let nonce: [u8; 32] = bytes
        .try_into()
        .map_err(|_| Fail::msg(2, "nonce must be 32 bytes"))?;
    Ok(nonce)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct KeyFile {
    pub v: u32,
    pub scheme: String,
    pub key_id: String,
    pub public_key: Vec<u8>,
    pub private_key: Vec<u8>,
    pub warning: String,
}

pub fn write_key_file(path: &Path, key: &KeyFile) -> Result<(), Fail> {
    let mut buf = Vec::new();
    ciborium::into_writer(key, &mut buf).map_err(|e| Fail::msg(2, format!("key cbor: {e}")))?;
    write_bytes(path, &buf)
}

pub fn read_key_file(path: &Path) -> Result<KeyFile, Fail> {
    let bytes = fs::read(path).map_err(|e| Fail::io(e.to_string()))?;
    ciborium::from_reader(bytes.as_slice()).map_err(|e| Fail::msg(2, format!("key cbor: {e}")))
}

fn write_json<T: Serialize>(path: &Path, value: &T) -> Result<(), Fail> {
    let bytes = serde_json::to_vec_pretty(value).map_err(|e| Fail::msg(2, e.to_string()))?;
    write_bytes(path, &bytes)
}

fn read_json<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<T, Fail> {
    let bytes = fs::read(path).map_err(|e| Fail::io(e.to_string()))?;
    serde_json::from_slice(&bytes).map_err(|e| Fail::msg(2, format!("{}: {e}", path.display())))
}

fn write_bytes(path: &Path, bytes: &[u8]) -> Result<(), Fail> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| Fail::msg(2, format!("bad path {}", path.display())))?;
    atomic_write(parent, name, bytes)?;
    Ok(())
}
