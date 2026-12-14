//! Ledger records, the fold that rebuilds state, and the operations that
//! append to the chain. Every successful operation is checked against the
//! never-reuse invariants before it is returned.

use crate::Error;
use ciborium::Value;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct KeyId(String);

impl KeyId {
    pub fn from_hex(hex_id: impl AsRef<str>) -> Result<Self, Error> {
        let s = hex_id.as_ref().trim().to_ascii_lowercase();
        if s.len() != 64 || !s.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(Error::Invalid(
                "key id must be 64 lowercase hex characters (sha256 of the public key)".into(),
            ));
        }
        Ok(Self(s))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for KeyId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct LeaseId(String);

impl LeaseId {
    pub fn new(id: impl Into<String>) -> Result<Self, Error> {
        let s = id.into();
        if s.is_empty() || s.len() > 80 || s.chars().any(|c| c.is_whitespace()) {
            return Err(Error::Invalid(
                "lease id must be 1..=80 characters without whitespace".into(),
            ));
        }
        Ok(Self(s))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for LeaseId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Range {
    pub start: u64,
    pub end: u64,
}

impl Range {
    pub fn new(start: u64, end: u64) -> Result<Self, Error> {
        if start >= end {
            return Err(Error::Invalid("range must be non-empty and ordered".into()));
        }
        Ok(Self { start, end })
    }

    pub fn len(self) -> u64 {
        self.end.saturating_sub(self.start)
    }

    pub fn is_empty(self) -> bool {
        self.len() == 0
    }

    pub fn contains(self, index: u64) -> bool {
        index >= self.start && index < self.end
    }
}

/// Coalesced half-open ranges. Burned leaves are stored this way so a safety
/// gap does not allocate one entry per index.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RangeSet {
    ranges: Vec<Range>,
}

impl RangeSet {
    pub fn insert(&mut self, start: u64, end: u64) {
        if start >= end {
            return;
        }
        self.ranges.push(Range { start, end });
        self.ranges.sort_by_key(|r| r.start);
        let mut merged: Vec<Range> = Vec::new();
        for r in self.ranges.drain(..) {
            if let Some(last) = merged.last_mut() {
                if r.start <= last.end {
                    last.end = last.end.max(r.end);
                    continue;
                }
            }
            merged.push(r);
        }
        self.ranges = merged;
    }

    pub fn contains(&self, index: u64) -> bool {
        self.ranges.iter().any(|r| r.contains(index))
    }

    pub fn covers(&self, start: u64, end: u64) -> bool {
        if start >= end {
            return true;
        }
        let mut cursor = start;
        for r in &self.ranges {
            if r.end <= cursor {
                continue;
            }
            if r.start > cursor {
                return false;
            }
            cursor = r.end;
            if cursor >= end {
                return true;
            }
        }
        false
    }

    pub fn len_indices(&self) -> u64 {
        self.ranges.iter().map(|r| r.len()).sum()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sector {
    pub name: String,
    pub holder: String,
    pub range: Range,
    pub high_water: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyState {
    pub key_id: KeyId,
    pub scheme: String,
    pub total_leaves: u64,
    pub epoch: u64,
    pub sectors: BTreeMap<String, Sector>,
    pub created_at_ms: u64,
    #[serde(default)]
    pub exhausted: BTreeSet<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Lease {
    pub lease_id: LeaseId,
    pub key_id: KeyId,
    pub sector: String,
    pub range: Range,
    pub holder: String,
    pub epoch: u64,
    pub nonce: [u8; 32],
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    pub observed_next: u64,
    pub closed: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignatureReceipt {
    pub key_id: KeyId,
    pub leaf_index: u64,
    pub message_digest: [u8; 32],
    pub sig_digest: [u8; 32],
    pub lease_id: LeaseId,
    pub ts_ms: u64,
    pub epoch: u64,
    pub mode: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RecordBody {
    KeyCreated(KeyState),
    SectorAssigned {
        key_id: KeyId,
        sector: Sector,
    },
    LeaseIssued(Lease),
    IndexReserved {
        lease_id: LeaseId,
        index: u64,
    },
    LeafCommitted(SignatureReceipt),
    LeafBurned {
        key_id: KeyId,
        lease_id: LeaseId,
        range: Range,
    },
    LeaseClosed {
        lease_id: LeaseId,
        span: Range,
    },
    EpochBumped {
        key_id: KeyId,
        epoch: u64,
        high_waters: Vec<(String, u64)>,
    },
    RestoreDeclared {
        source: String,
        evidence_max: Option<u64>,
        safety_gap: u64,
        accept_burn: Option<u64>,
    },
    Exhausted {
        key_id: KeyId,
        sector: String,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LedgerRecord {
    pub seq: u64,
    pub prev_hash: [u8; 32],
    pub ts_ms: u64,
    pub actor: String,
    pub request_id: String,
    pub body: RecordBody,
    pub record_hash: [u8; 32],
}

impl LedgerRecord {
    pub fn seal(
        seq: u64,
        prev_hash: [u8; 32],
        ts_ms: u64,
        actor: impl Into<String>,
        request_id: impl Into<String>,
        body: RecordBody,
    ) -> Result<Self, Error> {
        let actor = actor.into();
        let request_id = request_id.into();
        if actor.is_empty() || request_id.is_empty() {
            return Err(Error::Invalid(
                "actor and request id are required on every record".into(),
            ));
        }
        let mut rec = Self {
            seq,
            prev_hash,
            ts_ms,
            actor,
            request_id,
            body,
            record_hash: [0u8; 32],
        };
        rec.record_hash = hash_record(&rec)?;
        Ok(rec)
    }
}

#[derive(Serialize)]
struct Preimage<'a> {
    seq: u64,
    prev_hash: &'a [u8; 32],
    ts_ms: u64,
    actor: &'a str,
    request_id: &'a str,
    body: &'a RecordBody,
}

pub fn hash_record(rec: &LedgerRecord) -> Result<[u8; 32], Error> {
    let pre = Preimage {
        seq: rec.seq,
        prev_hash: &rec.prev_hash,
        ts_ms: rec.ts_ms,
        actor: &rec.actor,
        request_id: &rec.request_id,
        body: &rec.body,
    };
    let mut buf = Vec::new();
    ciborium::into_writer(&pre, &mut buf).map_err(|e| Error::Invalid(format!("cbor: {e}")))?;
    Ok(Sha256::digest(&buf).into())
}

pub fn head_hash(records: &[LedgerRecord]) -> [u8; 32] {
    records.last().map(|r| r.record_hash).unwrap_or([0u8; 32])
}

/// Domain-separated message the ledger key signs. Classical Ed25519, over the
/// chain head only: this is integrity of an internal log, not a long-term artifact.
pub fn head_signing_message(head: &[u8; 32]) -> Vec<u8> {
    let mut msg = b"leaflease-head-v1".to_vec();
    msg.extend_from_slice(head);
    msg
}

#[derive(Clone, Debug, Default)]
pub struct Derived {
    pub keys: BTreeMap<KeyId, KeyState>,
    pub leases: BTreeMap<LeaseId, Lease>,
    pub committed: BTreeMap<(KeyId, u64), SignatureReceipt>,
    pub burned: BTreeMap<KeyId, RangeSet>,
    pub restores: u64,
}

impl Derived {
    pub fn is_committed(&self, key: &KeyId, index: u64) -> bool {
        self.committed.contains_key(&(key.clone(), index))
    }

    pub fn is_burned(&self, key: &KeyId, index: u64) -> bool {
        self.burned.get(key).is_some_and(|s| s.contains(index))
    }

    fn burned_mut(&mut self, key: &KeyId) -> &mut RangeSet {
        self.burned.entry(key.clone()).or_default()
    }

    pub fn apply(&mut self, body: &RecordBody) -> Result<(), Error> {
        match body {
            RecordBody::KeyCreated(key) => {
                if self.keys.contains_key(&key.key_id) {
                    return Err(Error::Invalid(format!("duplicate key {}", key.key_id)));
                }
                validate_key_shape(key)?;
                self.keys.insert(key.key_id.clone(), key.clone());
            }
            RecordBody::SectorAssigned { key_id, sector } => {
                let key = self
                    .keys
                    .get(key_id)
                    .ok_or_else(|| Error::NotFound(format!("key {key_id}")))?;
                let existing = key.sectors.get(&sector.name).ok_or_else(|| {
                    Error::Invalid(format!(
                        "sector {} was not created with the key",
                        sector.name
                    ))
                })?;
                if existing != sector {
                    return Err(Error::Invalid(format!(
                        "sector {} does not match the key record",
                        sector.name
                    )));
                }
            }
            RecordBody::LeaseIssued(lease) => {
                if self.leases.contains_key(&lease.lease_id) {
                    return Err(Error::Invalid(format!(
                        "duplicate lease {}",
                        lease.lease_id
                    )));
                }
                let key = self
                    .keys
                    .get_mut(&lease.key_id)
                    .ok_or_else(|| Error::NotFound(format!("key {}", lease.key_id)))?;
                if lease.epoch != key.epoch {
                    return Err(Error::EpochMismatch {
                        expected: key.epoch,
                        found: lease.epoch,
                    });
                }
                let sector = key.sectors.get_mut(&lease.sector).ok_or_else(|| {
                    Error::NotFound(format!("sector {} on {}", lease.sector, lease.key_id))
                })?;
                if lease.range.start != sector.high_water {
                    return Err(Error::Invariant(format!(
                        "lease does not start at sector high water {}",
                        sector.high_water
                    )));
                }
                if lease.range.end > sector.range.end || lease.range.start < sector.range.start {
                    return Err(Error::Invalid("lease escapes its sector".into()));
                }
                if lease.observed_next != lease.range.start || lease.closed {
                    return Err(Error::Invalid(
                        "a new lease must start unreserved and open".into(),
                    ));
                }
                if lease.holder.is_empty() {
                    return Err(Error::Invalid("lease holder is required".into()));
                }
                sector.high_water = lease.range.end;
                self.leases.insert(lease.lease_id.clone(), lease.clone());
            }
            RecordBody::IndexReserved { lease_id, index } => {
                let (closed, range, observed, key_id) = {
                    let lease = self
                        .leases
                        .get(lease_id)
                        .ok_or_else(|| Error::NotFound(format!("lease {lease_id}")))?;
                    (
                        lease.closed,
                        lease.range,
                        lease.observed_next,
                        lease.key_id.clone(),
                    )
                };
                if closed {
                    return Err(Error::CloneSuspected("lease is closed".into()));
                }
                if *index < range.start || *index >= range.end {
                    return Err(Error::Invalid("reserved index is outside the lease".into()));
                }
                if *index < observed {
                    return Err(Error::CloneSuspected(format!(
                        "index {index} is behind observed {observed}"
                    )));
                }
                if self.is_burned(&key_id, *index) {
                    return Err(Error::Reuse { index: *index });
                }
                if *index > observed
                    && !self
                        .burned
                        .get(&key_id)
                        .is_some_and(|s| s.covers(observed, *index))
                {
                    return Err(Error::Invalid(
                        "reservation skipped indexes that were not burned".into(),
                    ));
                }
                if let Some(lease) = self.leases.get_mut(lease_id) {
                    lease.observed_next = index + 1;
                }
            }
            RecordBody::LeafBurned {
                key_id,
                lease_id,
                range,
            } => {
                let lease = self
                    .leases
                    .get(lease_id)
                    .ok_or_else(|| Error::NotFound(format!("lease {lease_id}")))?;
                if &lease.key_id != key_id {
                    return Err(Error::Invalid("burn key does not match lease".into()));
                }
                if range.start < lease.range.start || range.end > lease.range.end {
                    return Err(Error::Invalid("burn escapes the lease".into()));
                }
                if let Some(((_, index), _)) = self
                    .committed
                    .range((key_id.clone(), range.start)..(key_id.clone(), range.end))
                    .next()
                {
                    return Err(Error::Reuse { index: *index });
                }
                self.burned_mut(key_id).insert(range.start, range.end);
            }
            RecordBody::LeafCommitted(receipt) => {
                let key_index = (receipt.key_id.clone(), receipt.leaf_index);
                if let Some(prev) = self.committed.get(&key_index) {
                    return Err(Error::Reuse {
                        index: prev.leaf_index,
                    });
                }
                if self.is_burned(&receipt.key_id, receipt.leaf_index) {
                    return Err(Error::Reuse {
                        index: receipt.leaf_index,
                    });
                }
                let lease = self
                    .leases
                    .get(&receipt.lease_id)
                    .ok_or_else(|| Error::NotFound(format!("lease {}", receipt.lease_id)))?;
                if lease.closed {
                    return Err(Error::CloneSuspected(
                        "cannot commit on a closed lease".into(),
                    ));
                }
                if lease.key_id != receipt.key_id {
                    return Err(Error::Invalid("receipt key does not match lease".into()));
                }
                if receipt.epoch != lease.epoch {
                    return Err(Error::EpochMismatch {
                        expected: lease.epoch,
                        found: receipt.epoch,
                    });
                }
                if !lease.range.contains(receipt.leaf_index) {
                    return Err(Error::Invalid("commit outside the lease".into()));
                }
                if receipt.leaf_index >= lease.observed_next {
                    return Err(Error::Invalid(
                        "commit of an index that was not reserved".into(),
                    ));
                }
                let key = self
                    .keys
                    .get(&receipt.key_id)
                    .ok_or_else(|| Error::NotFound(format!("key {}", receipt.key_id)))?;
                if receipt.epoch != key.epoch {
                    return Err(Error::EpochMismatch {
                        expected: key.epoch,
                        found: receipt.epoch,
                    });
                }
                self.committed.insert(key_index, receipt.clone());
            }
            RecordBody::LeaseClosed { lease_id, span } => {
                let lease = self
                    .leases
                    .get_mut(lease_id)
                    .ok_or_else(|| Error::NotFound(format!("lease {lease_id}")))?;
                if lease.range != *span {
                    return Err(Error::Invalid("close span does not match the lease".into()));
                }
                if lease.closed {
                    return Err(Error::Invalid("lease closed twice".into()));
                }
                lease.closed = true;
            }
            RecordBody::EpochBumped {
                key_id,
                epoch,
                high_waters,
            } => {
                if self
                    .leases
                    .values()
                    .any(|l| &l.key_id == key_id && !l.closed)
                {
                    return Err(Error::Invariant("epoch bump with an open lease".into()));
                }
                let mut gap_burns = Vec::new();
                {
                    let key = self
                        .keys
                        .get_mut(key_id)
                        .ok_or_else(|| Error::NotFound(format!("key {key_id}")))?;
                    if *epoch != key.epoch + 1 {
                        return Err(Error::Invalid(format!(
                            "epoch must advance by exactly 1 (have {}, got {epoch})",
                            key.epoch
                        )));
                    }
                    if high_waters.len() != key.sectors.len() {
                        return Err(Error::Invalid("epoch bump must name every sector".into()));
                    }
                    for (name, hw) in high_waters {
                        let sector = key
                            .sectors
                            .get_mut(name)
                            .ok_or_else(|| Error::NotFound(format!("sector {name}")))?;
                        if *hw < sector.high_water || *hw > sector.range.end {
                            return Err(Error::Invariant(format!(
                                "high water for {name} would move from {} to {hw}",
                                sector.high_water
                            )));
                        }
                        if *hw > sector.high_water {
                            gap_burns.push((sector.high_water, *hw));
                        }
                        sector.high_water = *hw;
                    }
                    key.epoch = *epoch;
                }
                for (start, end) in gap_burns {
                    self.burned_mut(key_id).insert(start, end);
                }
            }
            RecordBody::RestoreDeclared { .. } => {
                self.restores += 1;
            }
            RecordBody::Exhausted { key_id, sector } => {
                let key = self
                    .keys
                    .get_mut(key_id)
                    .ok_or_else(|| Error::NotFound(format!("key {key_id}")))?;
                if !key.sectors.contains_key(sector) {
                    return Err(Error::NotFound(format!("sector {sector}")));
                }
                key.exhausted.insert(sector.clone());
            }
        }
        Ok(())
    }

    pub fn check_invariants(&self) -> Result<(), Error> {
        for (key_id, key) in &self.keys {
            let mut leased = 0u64;
            let mut pool = 0u64;
            for sector in key.sectors.values() {
                if sector.high_water < sector.range.start || sector.high_water > sector.range.end {
                    return Err(Error::Invariant("high water escaped the sector".into()));
                }
                pool += sector.range.len();
                leased += sector.high_water - sector.range.start;
                let mut leases: Vec<&Lease> = self
                    .leases
                    .values()
                    .filter(|l| &l.key_id == key_id && l.sector == sector.name)
                    .collect();
                leases.sort_by_key(|l| l.range.start);
                let mut prev_end = sector.range.start;
                for lease in leases {
                    if lease.range.start != prev_end {
                        let burned = self.burned.get(key_id);
                        if !burned.is_some_and(|set| set.covers(prev_end, lease.range.start)) {
                            return Err(Error::Invariant(
                                "leases are not packed against the sector cursor".into(),
                            ));
                        }
                    }
                    if lease.observed_next < lease.range.start
                        || lease.observed_next > lease.range.end
                    {
                        return Err(Error::Invariant("observed cursor escaped the lease".into()));
                    }
                    if !lease.closed && lease.epoch != key.epoch {
                        return Err(Error::Invariant(
                            "open lease epoch does not match the key".into(),
                        ));
                    }
                    prev_end = lease.range.end;
                }
                if prev_end > sector.high_water {
                    return Err(Error::Invariant("a lease extends past high water".into()));
                }
                if prev_end < sector.high_water {
                    let burned = self.burned.get(key_id);
                    if !burned.is_some_and(|set| set.covers(prev_end, sector.high_water)) {
                        return Err(Error::Invariant(
                            "indexes below high water are neither leased nor burned".into(),
                        ));
                    }
                }
            }
            let used = self
                .committed
                .range((key_id.clone(), 0)..(key_id.clone(), u64::MAX))
                .count() as u64;
            let burned = self
                .burned
                .get(key_id)
                .map(|s| s.len_indices())
                .unwrap_or(0);
            let mut outstanding = 0u64;
            for lease in self
                .leases
                .values()
                .filter(|l| &l.key_id == key_id && !l.closed)
            {
                outstanding += lease.range.end - lease.observed_next;
                for idx in lease.range.start..lease.observed_next {
                    if !self.is_committed(key_id, idx) && !self.is_burned(key_id, idx) {
                        outstanding += 1;
                    }
                }
            }
            if used + burned + outstanding != leased {
                return Err(Error::Invariant(format!(
                    "accounted {used}+{burned}+{outstanding} != leased {leased} (pool {pool})"
                )));
            }
            for (id, index) in self.committed.keys() {
                if id != key_id {
                    continue;
                }
                if self.is_burned(key_id, *index) {
                    return Err(Error::Invariant(format!(
                        "index {index} is both committed and burned"
                    )));
                }
            }
        }
        Ok(())
    }
}

pub fn audit_log(records: &[LedgerRecord]) -> Result<Derived, Error> {
    let mut prev = [0u8; 32];
    let mut derived = Derived::default();
    for (i, rec) in records.iter().enumerate() {
        let expect_seq = (i as u64) + 1;
        if rec.seq != expect_seq {
            return Err(Error::Chain(format!(
                "record {i} has seq {}, expected {expect_seq}",
                rec.seq
            )));
        }
        if rec.prev_hash != prev {
            return Err(Error::Chain(format!(
                "record {} breaks the hash link",
                rec.seq
            )));
        }
        let expect = hash_record(rec)?;
        if rec.record_hash != expect {
            return Err(Error::Chain(format!(
                "record {} hash does not match its body",
                rec.seq
            )));
        }
        derived.apply(&rec.body).map_err(|e| match e {
            Error::Reuse { index } => Error::Reuse { index },
            other => Error::Chain(other.to_string()),
        })?;
        prev = rec.record_hash;
    }
    derived
        .check_invariants()
        .map_err(|e| Error::Chain(e.to_string()))?;
    Ok(derived)
}

pub fn append_records(
    records: &[LedgerRecord],
    bodies: Vec<RecordBody>,
    ts_ms: u64,
    actor: &str,
    request_id: &str,
) -> Result<Vec<LedgerRecord>, Error> {
    if bodies.is_empty() {
        return Ok(records.to_vec());
    }
    let mut derived = audit_log(records)?;
    let mut out = records.to_vec();
    for body in bodies {
        derived.apply(&body)?;
        let (seq, prev) = match out.last() {
            Some(last) => (last.seq + 1, last.record_hash),
            None => (1, [0u8; 32]),
        };
        out.push(LedgerRecord::seal(
            seq, prev, ts_ms, actor, request_id, body,
        )?);
    }
    derived.check_invariants()?;
    Ok(out)
}

fn validate_key_shape(key: &KeyState) -> Result<(), Error> {
    if key.total_leaves == 0 || key.epoch == 0 {
        return Err(Error::Invalid(
            "key needs leaves and a non-zero epoch".into(),
        ));
    }
    if key.sectors.is_empty() {
        return Err(Error::Invalid("key needs at least one sector".into()));
    }
    let mut spans: Vec<&Sector> = key.sectors.values().collect();
    spans.sort_by_key(|s| s.range.start);
    let mut prev_end = 0u64;
    let mut first = true;
    for sector in spans {
        if sector.name.is_empty() {
            return Err(Error::Invalid("sector name is required".into()));
        }
        if sector.high_water != sector.range.start {
            return Err(Error::Invalid(
                "a new sector's high water starts at the beginning of its range".into(),
            ));
        }
        if sector.range.end > key.total_leaves {
            return Err(Error::Invalid("sector extends past the tree".into()));
        }
        if !first && sector.range.start < prev_end {
            return Err(Error::Invalid(format!(
                "sector {} overlaps another sector",
                sector.name
            )));
        }
        prev_end = sector.range.end;
        first = false;
    }
    Ok(())
}

fn trial(d: &Derived, bodies: &[RecordBody]) -> Result<(), Error> {
    let mut copy = d.clone();
    for body in bodies {
        copy.apply(body)?;
    }
    copy.check_invariants()
}

pub struct CreateKey {
    pub key_id: KeyId,
    pub scheme: String,
    pub total_leaves: u64,
    pub sectors: Vec<Sector>,
    pub now_ms: u64,
}

pub fn propose_create_key(d: &Derived, req: CreateKey) -> Result<Vec<RecordBody>, Error> {
    if d.keys.contains_key(&req.key_id) {
        return Err(Error::Invalid(format!("key {} already exists", req.key_id)));
    }
    let sectors = if req.sectors.is_empty() {
        vec![Sector {
            name: "default".into(),
            holder: String::new(),
            range: Range {
                start: 0,
                end: req.total_leaves,
            },
            high_water: 0,
        }]
    } else {
        req.sectors
    };
    let mut map = BTreeMap::new();
    for sector in sectors {
        if map.insert(sector.name.clone(), sector.clone()).is_some() {
            return Err(Error::Invalid(format!(
                "duplicate sector name {}",
                sector.name
            )));
        }
    }
    let key = KeyState {
        key_id: req.key_id.clone(),
        scheme: req.scheme,
        total_leaves: req.total_leaves,
        epoch: 1,
        sectors: map,
        created_at_ms: req.now_ms,
        exhausted: BTreeSet::new(),
    };
    validate_key_shape(&key)?;
    let mut bodies = vec![RecordBody::KeyCreated(key.clone())];
    for sector in key.sectors.values() {
        bodies.push(RecordBody::SectorAssigned {
            key_id: req.key_id.clone(),
            sector: sector.clone(),
        });
    }
    trial(d, &bodies)?;
    Ok(bodies)
}

pub struct Acquire {
    pub key_id: KeyId,
    pub sector: Option<String>,
    pub count: u64,
    pub holder: String,
    pub lease_id: LeaseId,
    pub nonce: [u8; 32],
    pub now_ms: u64,
    pub ttl_ms: u64,
}

pub fn propose_acquire(d: &Derived, req: Acquire) -> Result<Vec<RecordBody>, Error> {
    if req.count == 0 {
        return Err(Error::Invalid("lease count must be at least 1".into()));
    }
    if req.holder.is_empty() {
        return Err(Error::Invalid("holder is required".into()));
    }
    if req.ttl_ms == 0 {
        return Err(Error::Invalid("ttl must be non-zero".into()));
    }
    let key = d
        .keys
        .get(&req.key_id)
        .ok_or_else(|| Error::NotFound(format!("key {}", req.key_id)))?;
    let sector = select_sector(key, req.sector.as_deref())?;
    let end = sector
        .high_water
        .checked_add(req.count)
        .ok_or(Error::Exhausted)?;
    if end > sector.range.end {
        return Err(Error::Exhausted);
    }
    let expires = req
        .now_ms
        .checked_add(req.ttl_ms)
        .ok_or_else(|| Error::Invalid("ttl overflow".into()))?;
    let lease = Lease {
        lease_id: req.lease_id,
        key_id: req.key_id,
        sector: sector.name.clone(),
        range: Range {
            start: sector.high_water,
            end,
        },
        holder: req.holder,
        epoch: key.epoch,
        nonce: req.nonce,
        issued_at_ms: req.now_ms,
        expires_at_ms: expires,
        observed_next: sector.high_water,
        closed: false,
    };
    let bodies = vec![RecordBody::LeaseIssued(lease)];
    trial(d, &bodies)?;
    Ok(bodies)
}

pub struct Reserve {
    pub lease_id: LeaseId,
    pub nonce: [u8; 32],
    pub index: u64,
    pub epoch: u64,
    pub now_ms: u64,
}

pub fn propose_reserve(d: &Derived, req: Reserve) -> Result<Vec<RecordBody>, Error> {
    let lease = d
        .leases
        .get(&req.lease_id)
        .ok_or_else(|| Error::NotFound(format!("lease {}", req.lease_id)))?;
    if lease.nonce != req.nonce {
        return Err(Error::CloneSuspected(
            "cursor nonce does not match the lease".into(),
        ));
    }
    let key = d
        .keys
        .get(&lease.key_id)
        .ok_or_else(|| Error::NotFound(format!("key {}", lease.key_id)))?;
    // Epoch before the closed check: a restore closes the lease and bumps the
    // epoch together, and the operator should see the epoch mismatch.
    if lease.epoch != key.epoch || req.epoch != key.epoch {
        return Err(Error::EpochMismatch {
            expected: key.epoch,
            found: req.epoch,
        });
    }
    if lease.closed {
        return Err(Error::CloneSuspected("lease is closed".into()));
    }
    if req.now_ms >= lease.expires_at_ms {
        return Err(Error::LeaseExpired);
    }
    if !lease.range.contains(req.index) {
        return Err(Error::Invalid("index is outside the lease".into()));
    }
    if req.index < lease.observed_next {
        return Err(Error::CloneSuspected(format!(
            "index {} was already reserved (observed {})",
            req.index, lease.observed_next
        )));
    }
    let mut bodies = Vec::new();
    if req.index > lease.observed_next {
        bodies.push(RecordBody::LeafBurned {
            key_id: lease.key_id.clone(),
            lease_id: lease.lease_id.clone(),
            range: Range {
                start: lease.observed_next,
                end: req.index,
            },
        });
    }
    bodies.push(RecordBody::IndexReserved {
        lease_id: lease.lease_id.clone(),
        index: req.index,
    });
    trial(d, &bodies)?;
    Ok(bodies)
}

pub fn propose_commit(d: &Derived, receipt: SignatureReceipt) -> Result<Vec<RecordBody>, Error> {
    let key_index = (receipt.key_id.clone(), receipt.leaf_index);
    if let Some(prev) = d.committed.get(&key_index) {
        if prev.sig_digest == receipt.sig_digest {
            return Ok(Vec::new());
        }
        return Err(Error::Reuse {
            index: receipt.leaf_index,
        });
    }
    if d.is_burned(&receipt.key_id, receipt.leaf_index) {
        return Err(Error::Reuse {
            index: receipt.leaf_index,
        });
    }
    let bodies = vec![RecordBody::LeafCommitted(receipt)];
    trial(d, &bodies)?;
    Ok(bodies)
}

pub fn propose_close(d: &Derived, lease_id: &LeaseId) -> Result<Vec<RecordBody>, Error> {
    let lease = d
        .leases
        .get(lease_id)
        .ok_or_else(|| Error::NotFound(format!("lease {lease_id}")))?;
    if lease.closed {
        return Ok(Vec::new());
    }
    let mut bodies = burn_uncommitted(d, lease);
    bodies.push(RecordBody::LeaseClosed {
        lease_id: lease_id.clone(),
        span: lease.range,
    });
    trial(d, &bodies)?;
    Ok(bodies)
}

fn burn_uncommitted(d: &Derived, lease: &Lease) -> Vec<RecordBody> {
    let mut bodies = Vec::new();
    let mut run: Option<Range> = None;
    let flush = |bodies: &mut Vec<RecordBody>, run: Option<Range>| {
        if let Some(range) = run {
            bodies.push(RecordBody::LeafBurned {
                key_id: lease.key_id.clone(),
                lease_id: lease.lease_id.clone(),
                range,
            });
        }
    };
    for idx in lease.range.start..lease.observed_next {
        let free = !d.is_committed(&lease.key_id, idx) && !d.is_burned(&lease.key_id, idx);
        if free {
            run = Some(match run {
                Some(r) if r.end == idx => Range {
                    start: r.start,
                    end: idx + 1,
                },
                Some(r) => {
                    flush(&mut bodies, Some(r));
                    Range {
                        start: idx,
                        end: idx + 1,
                    }
                }
                None => Range {
                    start: idx,
                    end: idx + 1,
                },
            });
        } else if let Some(r) = run.take() {
            flush(&mut bodies, Some(r));
        }
    }
    flush(&mut bodies, run);
    if lease.observed_next < lease.range.end {
        bodies.push(RecordBody::LeafBurned {
            key_id: lease.key_id.clone(),
            lease_id: lease.lease_id.clone(),
            range: Range {
                start: lease.observed_next,
                end: lease.range.end,
            },
        });
    }
    bodies
}

pub struct RestoreRequest {
    pub evidence_max_inclusive: Option<u64>,
    pub safety_gap: u64,
    pub accept_burn: Option<u64>,
    pub source: String,
}

pub fn propose_restore(d: &Derived, req: RestoreRequest) -> Result<Vec<RecordBody>, Error> {
    if req.evidence_max_inclusive.is_none() {
        match req.accept_burn {
            Some(n) if n >= 1 => {}
            _ => {
                return Err(Error::Invalid(
                    "restore will not trust a backup as current. Pass evidence of signatures, or --i-accept-burn N with N >= 1".into(),
                ));
            }
        }
    }
    let mut bodies = Vec::new();
    let ids: Vec<LeaseId> = d.leases.keys().cloned().collect();
    for id in ids {
        let lease = &d.leases[&id];
        if lease.closed {
            continue;
        }
        bodies.extend(burn_uncommitted(d, lease));
        bodies.push(RecordBody::LeaseClosed {
            lease_id: id,
            span: lease.range,
        });
    }
    // Trial the closes first so epoch planning sees closed leases and the
    // same high water (closes do not move high water).
    let mut mid = d.clone();
    for body in &bodies {
        mid.apply(body)?;
    }
    for (key_id, key) in &mid.keys {
        let high_waters = jump_sectors(key, &mid, &req)?;
        bodies.push(RecordBody::EpochBumped {
            key_id: key_id.clone(),
            epoch: key.epoch + 1,
            high_waters,
        });
    }
    bodies.push(RecordBody::RestoreDeclared {
        source: req.source,
        evidence_max: req.evidence_max_inclusive,
        safety_gap: req.safety_gap,
        accept_burn: req.accept_burn,
    });
    trial(d, &bodies)?;
    Ok(bodies)
}

fn jump_sectors(
    key: &KeyState,
    d: &Derived,
    req: &RestoreRequest,
) -> Result<Vec<(String, u64)>, Error> {
    let committed_exclusive = d
        .committed
        .range((key.key_id.clone(), 0)..(key.key_id.clone(), u64::MAX))
        .map(|((_, index), _)| index + 1)
        .max()
        .unwrap_or(0);
    let evidence_exclusive = req
        .evidence_max_inclusive
        .map(|i| i.saturating_add(1))
        .unwrap_or(0);
    let global_seen = committed_exclusive.max(evidence_exclusive);
    let mut out = Vec::new();
    for (name, sector) in &key.sectors {
        let new_hw = if req.evidence_max_inclusive.is_none() {
            let burn = req.accept_burn.unwrap_or(0);
            sector.high_water.saturating_add(burn).min(sector.range.end)
        } else {
            let gap = req.safety_gap.max(req.accept_burn.unwrap_or(0));
            let frontier = global_seen.saturating_add(gap);
            if sector.high_water >= sector.range.end
                || (frontier <= sector.range.start && global_seen <= sector.range.start)
            {
                sector.high_water
            } else if sector.range.end <= global_seen {
                sector.range.end
            } else {
                sector.high_water.max(frontier).min(sector.range.end)
            }
        };
        if new_hw < sector.high_water {
            return Err(Error::Invariant(
                "restore tried to move high water backwards".into(),
            ));
        }
        out.push((name.clone(), new_hw));
    }
    Ok(out)
}

pub struct HsmLeaf {
    pub index: u64,
    pub receipt: SignatureReceipt,
    pub lease_id: LeaseId,
    pub nonce: [u8; 32],
    pub holder: String,
    pub now_ms: u64,
    pub ttl_ms: u64,
}

pub struct HsmPlan {
    pub bodies: Vec<RecordBody>,
    /// Indexes burned because the module's counter was ahead of the ledger.
    pub skipped: u64,
    /// The same signature digest was already committed. Do not sign again.
    pub republish: bool,
}

pub fn propose_hsm_leaf(d: &Derived, req: HsmLeaf) -> Result<HsmPlan, Error> {
    if req.receipt.leaf_index != req.index {
        return Err(Error::Invalid(
            "receipt index does not match the HSM signature index".into(),
        ));
    }
    let key_index = (req.receipt.key_id.clone(), req.index);
    if let Some(prev) = d.committed.get(&key_index) {
        if prev.sig_digest == req.receipt.sig_digest {
            return Ok(HsmPlan {
                bodies: Vec::new(),
                skipped: 0,
                republish: true,
            });
        }
        return Err(Error::Reuse { index: req.index });
    }
    if d.is_burned(&req.receipt.key_id, req.index) {
        return Err(Error::Reuse { index: req.index });
    }
    let key = d
        .keys
        .get(&req.receipt.key_id)
        .ok_or_else(|| Error::NotFound(format!("key {}", req.receipt.key_id)))?;
    if req.receipt.epoch != key.epoch {
        return Err(Error::EpochMismatch {
            expected: key.epoch,
            found: req.receipt.epoch,
        });
    }
    let sector = key
        .sectors
        .values()
        .find(|s| s.range.contains(req.index))
        .ok_or_else(|| Error::Invalid(format!("index {} is outside every sector", req.index)))?;
    if req.index < sector.high_water {
        if let Some(lease) = d
            .leases
            .values()
            .find(|l| l.key_id == req.receipt.key_id && l.range.contains(req.index) && !l.closed)
        {
            if req.index != lease.observed_next {
                return Err(Error::CloneSuspected(format!(
                    "HSM index {} is inside lease {} but is not the next reserved leaf",
                    req.index, lease.lease_id
                )));
            }
            let mut reserve = propose_reserve(
                d,
                Reserve {
                    lease_id: lease.lease_id.clone(),
                    nonce: lease.nonce,
                    index: req.index,
                    epoch: key.epoch,
                    now_ms: req.now_ms,
                },
            )?;
            let mut mid = d.clone();
            for body in &reserve {
                mid.apply(body)?;
            }
            reserve.extend(propose_commit(&mid, req.receipt)?);
            return Ok(HsmPlan {
                bodies: reserve,
                skipped: 0,
                republish: false,
            });
        }
        return Err(Error::CloneSuspected(format!(
            "HSM index {} is below the sector cursor and has no open lease",
            req.index
        )));
    }
    let skipped = req.index - sector.high_water;
    let acquire = propose_acquire(
        d,
        Acquire {
            key_id: req.receipt.key_id.clone(),
            sector: Some(sector.name.clone()),
            count: skipped + 1,
            holder: req.holder,
            lease_id: req.lease_id,
            nonce: req.nonce,
            now_ms: req.now_ms,
            ttl_ms: req.ttl_ms,
        },
    )?;
    let mut mid = d.clone();
    for body in &acquire {
        mid.apply(body)?;
    }
    let mut bodies = acquire;
    let reserve = propose_reserve(
        &mid,
        Reserve {
            lease_id: req.receipt.lease_id.clone(),
            nonce: req.nonce,
            index: req.index,
            epoch: key.epoch,
            now_ms: req.now_ms,
        },
    )?;
    for body in &reserve {
        mid.apply(body)?;
    }
    bodies.extend(reserve);
    bodies.extend(propose_commit(&mid, req.receipt)?);
    Ok(HsmPlan {
        bodies,
        skipped,
        republish: false,
    })
}

pub fn exhausted_note(d: &Derived, key_id: &KeyId, sector: &str) -> Option<RecordBody> {
    let key = d.keys.get(key_id)?;
    let sector_state = key.sectors.get(sector)?;
    if sector_state.high_water == sector_state.range.end && !key.exhausted.contains(sector) {
        Some(RecordBody::Exhausted {
            key_id: key_id.clone(),
            sector: sector.to_string(),
        })
    } else {
        None
    }
}

fn select_sector<'a>(key: &'a KeyState, name: Option<&str>) -> Result<&'a Sector, Error> {
    match name {
        Some(name) => key
            .sectors
            .get(name)
            .ok_or_else(|| Error::NotFound(format!("sector {name}"))),
        None if key.sectors.len() == 1 => Ok(key.sectors.values().next().expect("len checked")),
        None => Err(Error::Invalid(
            "this key has more than one sector; pass --sector".into(),
        )),
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct StatusReport {
    pub key_id: String,
    pub scheme: String,
    pub epoch: u64,
    pub total_leaves: u64,
    pub used: u64,
    pub burned: u64,
    pub outstanding: u64,
    pub remaining: u64,
    pub percent_used: f64,
    pub forecast_days: Option<f64>,
    pub warnings: Vec<String>,
    pub sectors: Vec<SectorStatus>,
    pub open_leases: Vec<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct SectorStatus {
    pub name: String,
    pub start: u64,
    pub end: u64,
    pub high_water: u64,
    pub remaining: u64,
}

pub fn status(d: &Derived, key_id: &KeyId, now_ms: u64) -> Result<StatusReport, Error> {
    let key = d
        .keys
        .get(key_id)
        .ok_or_else(|| Error::NotFound(format!("key {key_id}")))?;
    let used = d
        .committed
        .range((key_id.clone(), 0)..(key_id.clone(), u64::MAX))
        .count() as u64;
    let burned = d.burned.get(key_id).map(|s| s.len_indices()).unwrap_or(0);
    let mut outstanding = 0u64;
    let mut open_leases = Vec::new();
    for lease in d
        .leases
        .values()
        .filter(|l| &l.key_id == key_id && !l.closed)
    {
        outstanding += lease.range.end - lease.observed_next;
        for idx in lease.range.start..lease.observed_next {
            if !d.is_committed(key_id, idx) && !d.is_burned(key_id, idx) {
                outstanding += 1;
            }
        }
        open_leases.push(format!(
            "{} holder={} range=[{}, {}) observed={}",
            lease.lease_id, lease.holder, lease.range.start, lease.range.end, lease.observed_next
        ));
    }
    let mut remaining = 0u64;
    let mut sectors = Vec::new();
    for sector in key.sectors.values() {
        let left = sector.range.end - sector.high_water;
        remaining += left;
        sectors.push(SectorStatus {
            name: sector.name.clone(),
            start: sector.range.start,
            end: sector.range.end,
            high_water: sector.high_water,
            remaining: left,
        });
    }
    let pool: u64 = key.sectors.values().map(|s| s.range.len()).sum();
    let percent_used = if pool == 0 {
        100.0
    } else {
        (pool - remaining) as f64 * 100.0 / pool as f64
    };
    let mut warnings = Vec::new();
    for threshold in [95u8, 90, 80] {
        if percent_used >= f64::from(threshold) {
            warnings.push(format!(
                "key is {percent_used:.1}% consumed (alert threshold {threshold}%)"
            ));
            break;
        }
    }
    let stamps: Vec<u64> = d
        .committed
        .range((key_id.clone(), 0)..(key_id.clone(), u64::MAX))
        .map(|(_, r)| r.ts_ms)
        .collect();
    Ok(StatusReport {
        key_id: key_id.to_string(),
        scheme: key.scheme.clone(),
        epoch: key.epoch,
        total_leaves: key.total_leaves,
        used,
        burned,
        outstanding,
        remaining,
        percent_used,
        forecast_days: forecast_days(&stamps, now_ms, remaining),
        warnings,
        sectors,
        open_leases,
    })
}

pub fn forecast_days(timestamps_ms: &[u64], now_ms: u64, remaining: u64) -> Option<f64> {
    if remaining == 0 {
        return Some(0.0);
    }
    const WINDOW_MS: u64 = 30 * 24 * 60 * 60 * 1000;
    let window_start = now_ms.saturating_sub(WINDOW_MS);
    let mut recent: Vec<u64> = timestamps_ms
        .iter()
        .copied()
        .filter(|ts| *ts >= window_start && *ts <= now_ms)
        .collect();
    if recent.is_empty() {
        return None;
    }
    recent.sort_unstable();
    let span_ms = now_ms.saturating_sub(recent[0]);
    if span_ms < 3_600_000 {
        return None;
    }
    let span_days = span_ms as f64 / 86_400_000.0;
    let rate = recent.len() as f64 / span_days;
    if rate == 0.0 {
        None
    } else {
        Some(remaining as f64 / rate)
    }
}

/// Default restore gap. Trees of at least 4096 leaves burn 1024 (or 1% if that
/// is larger). Smaller dev trees burn 1% so a restore does not exhaust them,
/// and never less than one leaf.
pub fn default_safety_gap(total_leaves: u64) -> u64 {
    let one_percent = (total_leaves / 100).max(1);
    if total_leaves >= 4096 {
        1024.max(one_percent)
    } else {
        one_percent
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SectorPlan {
    pub name: String,
    pub start: u64,
    pub end: u64,
}

pub fn sectorize(hsms: u32, regions: u32, height: u32) -> Result<Vec<SectorPlan>, Error> {
    if hsms == 0 || regions == 0 {
        return Err(Error::Invalid(
            "need at least one HSM and one region".into(),
        ));
    }
    if !(5..=25).contains(&height) {
        return Err(Error::Invalid("LMS height must be between 5 and 25".into()));
    }
    let leaves = 1u64 << height;
    let parts = u64::from(hsms) * u64::from(regions);
    if parts > leaves {
        return Err(Error::Invalid(
            "more sectors than leaves; lower height or fewer modules".into(),
        ));
    }
    let base = leaves / parts;
    let rem = leaves % parts;
    let mut cursor = 0u64;
    let mut plans = Vec::new();
    let mut n = 0u64;
    for h in 0..hsms {
        for r in 0..regions {
            let len = base + u64::from(n < rem);
            plans.push(SectorPlan {
                name: format!("hsm{h}-region{r}"),
                start: cursor,
                end: cursor + len,
            });
            cursor += len;
            n += 1;
        }
    }
    if cursor != leaves {
        return Err(Error::Invariant(
            "sector plan did not cover the tree".into(),
        ));
    }
    Ok(plans)
}

pub fn provisioning_checklist(plans: &[SectorPlan], height: u32) -> String {
    let leaves = 1u64 << height;
    let mut out = String::new();
    out.push_str("# leaflease sector plan\n");
    out.push_str(&format!(
        "# single-tree LMS height {height} ({leaves} leaves), {} sectors\n",
        plans.len()
    ));
    out.push_str(
        "# CNSA 2.0: do not use HSS or XMSS^MT. Give each HSM its own single-tree LMS key\n",
    );
    out.push_str("# and the disjoint index range below. leaflease does not run these steps.\n");
    out.push_str(
        "# SP 800-208: generate and sign inside the module. Do not export private state.\n",
    );
    out.push_str("# A backup of a module is cold. Import it only through `leaflease restore`.\n");
    for plan in plans {
        out.push_str(&format!("\n[{}]\n", plan.name));
        out.push_str(&format!("range = {}..{}\n", plan.start, plan.end));
        out.push_str(&format!(
            "leaves = {}\n",
            plan.end.saturating_sub(plan.start)
        ));
        out.push_str("# 1. Generate one LMS key in this module (SHA-256/192 for CNSA).\n");
        out.push_str(&format!(
            "# 2. Allot indexes [{}, {}) to this module and no other.\n",
            plan.start, plan.end
        ));
        out.push_str(
            "# 3. Register the public key and this range in the leaflease ledger (one key record, this sector).\n",
        );
        out.push_str("# 4. Sign only through `leaflease sign --hsm` so the ledger records the index the module used.\n");
    }
    out
}

/// Decode CBOR as a generic value. Fuzz and the audit path use this to reject
/// garbage without panicking. Unknown bytes are an error, not a successful parse
/// of a ledger record — call [`decode_records`] for that.
pub fn decode_cbor_value(bytes: &[u8]) -> Result<Value, Error> {
    ciborium::from_reader(bytes).map_err(|e| Error::Invalid(format!("cbor: {e}")))
}

pub fn decode_records(bytes: &[u8]) -> Result<Vec<LedgerRecord>, Error> {
    ciborium::from_reader(bytes).map_err(|e| Error::Invalid(format!("ledger cbor: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kid() -> KeyId {
        KeyId::from_hex("ab".repeat(32)).unwrap()
    }

    fn nonce(byte: u8) -> [u8; 32] {
        [byte; 32]
    }

    fn receipt(index: u64, epoch: u64, lease: &LeaseId, digest_byte: u8) -> SignatureReceipt {
        SignatureReceipt {
            key_id: kid(),
            leaf_index: index,
            message_digest: [digest_byte; 32],
            sig_digest: [digest_byte.wrapping_add(1); 32],
            lease_id: lease.clone(),
            ts_ms: 1_000 + index,
            epoch,
            mode: "software".into(),
        }
    }

    fn setup(leaves: u64) -> (Vec<LedgerRecord>, Derived) {
        let d = Derived::default();
        let bodies = propose_create_key(
            &d,
            CreateKey {
                key_id: kid(),
                scheme: "lms-sha256-m32-h5-w4".into(),
                total_leaves: leaves,
                sectors: vec![],
                now_ms: 1,
            },
        )
        .unwrap();
        let records = append_records(&[], bodies, 1, "test", "create").unwrap();
        let derived = audit_log(&records).unwrap();
        (records, derived)
    }

    #[test]
    fn leases_are_disjoint_and_high_water_only_grows() {
        let (mut records, d) = setup(32);
        let hw0 = d.keys[&kid()].sectors["default"].high_water;
        let a = propose_acquire(
            &d,
            Acquire {
                key_id: kid(),
                sector: None,
                count: 4,
                holder: "runner-a".into(),
                lease_id: LeaseId::new("lease-a").unwrap(),
                nonce: nonce(1),
                now_ms: 10,
                ttl_ms: 1_000,
            },
        )
        .unwrap();
        records = append_records(&records, a, 10, "test", "acq-a").unwrap();
        let d = audit_log(&records).unwrap();
        let b = propose_acquire(
            &d,
            Acquire {
                key_id: kid(),
                sector: None,
                count: 4,
                holder: "runner-b".into(),
                lease_id: LeaseId::new("lease-b").unwrap(),
                nonce: nonce(2),
                now_ms: 11,
                ttl_ms: 1_000,
            },
        )
        .unwrap();
        records = append_records(&records, b, 11, "test", "acq-b").unwrap();
        let d = audit_log(&records).unwrap();
        let la = &d.leases[&LeaseId::new("lease-a").unwrap()];
        let lb = &d.leases[&LeaseId::new("lease-b").unwrap()];
        assert_eq!((la.range.start, la.range.end), (0, 4));
        assert_eq!((lb.range.start, lb.range.end), (4, 8));
        let hw1 = d.keys[&kid()].sectors["default"].high_water;
        assert!(hw1 > hw0);
        assert!(propose_acquire(
            &d,
            Acquire {
                key_id: kid(),
                sector: None,
                count: 100,
                holder: "x".into(),
                lease_id: LeaseId::new("too-big").unwrap(),
                nonce: nonce(3),
                now_ms: 12,
                ttl_ms: 10,
            },
        )
        .is_err());
    }

    #[test]
    fn commit_is_once_and_a_crash_gap_is_burned() {
        let (mut records, d) = setup(32);
        let lease_id = LeaseId::new("lease-a").unwrap();
        records = append_records(
            &records,
            propose_acquire(
                &d,
                Acquire {
                    key_id: kid(),
                    sector: None,
                    count: 4,
                    holder: "runner".into(),
                    lease_id: lease_id.clone(),
                    nonce: nonce(9),
                    now_ms: 10,
                    ttl_ms: 5_000,
                },
            )
            .unwrap(),
            10,
            "test",
            "acq",
        )
        .unwrap();
        let d = audit_log(&records).unwrap();
        records = append_records(
            &records,
            propose_reserve(
                &d,
                Reserve {
                    lease_id: lease_id.clone(),
                    nonce: nonce(9),
                    index: 0,
                    epoch: 1,
                    now_ms: 11,
                },
            )
            .unwrap(),
            11,
            "test",
            "res0",
        )
        .unwrap();
        // Crash: no commit. Next reserve skips ahead and burns 0.
        let d = audit_log(&records).unwrap();
        // The ledger already reserved 0, so the next index does not burn it.
        // It stays outstanding until close, and it is still committable once.
        assert!(!d.is_burned(&kid(), 0));
        records = append_records(
            &records,
            propose_reserve(
                &d,
                Reserve {
                    lease_id: lease_id.clone(),
                    nonce: nonce(9),
                    index: 1,
                    epoch: 1,
                    now_ms: 12,
                },
            )
            .unwrap(),
            12,
            "test",
            "res1",
        )
        .unwrap();
        let d = audit_log(&records).unwrap();
        assert!(!d.is_burned(&kid(), 0));
        records = append_records(
            &records,
            propose_close(&d, &lease_id).unwrap(),
            13,
            "test",
            "close-burn",
        )
        .unwrap();
        let d = audit_log(&records).unwrap();
        assert!(d.is_burned(&kid(), 0));
        assert!(propose_commit(&d, receipt(0, 1, &lease_id, 1)).is_err());

        // A cursor that moved locally before the ledger reserved anything burns the gap.
        let (records2, d2) = setup(32);
        let lease_b = LeaseId::new("lease-b").unwrap();
        let records2 = append_records(
            &records2,
            propose_acquire(
                &d2,
                Acquire {
                    key_id: kid(),
                    sector: None,
                    count: 4,
                    holder: "runner".into(),
                    lease_id: lease_b.clone(),
                    nonce: nonce(9),
                    now_ms: 10,
                    ttl_ms: 5_000,
                },
            )
            .unwrap(),
            10,
            "test",
            "acq2",
        )
        .unwrap();
        let d2 = audit_log(&records2).unwrap();
        let records2 = append_records(
            &records2,
            propose_reserve(
                &d2,
                Reserve {
                    lease_id: lease_b.clone(),
                    nonce: nonce(9),
                    index: 1,
                    epoch: 1,
                    now_ms: 12,
                },
            )
            .unwrap(),
            12,
            "test",
            "skip0",
        )
        .unwrap();
        let d2 = audit_log(&records2).unwrap();
        assert!(d2.is_burned(&kid(), 0));
        assert!(propose_commit(&d2, receipt(0, 1, &lease_b, 1)).is_err());
        records = records2;
        let d = d2;
        let lease_id = lease_b;
        records = append_records(
            &records,
            propose_commit(&d, receipt(1, 1, &lease_id, 2)).unwrap(),
            14,
            "test",
            "commit1",
        )
        .unwrap();
        let d = audit_log(&records).unwrap();
        let again = propose_commit(&d, receipt(1, 1, &lease_id, 7));
        assert!(matches!(again, Err(Error::Reuse { index: 1 })));
        // Same digest is an idempotent replay, not a second signature.
        assert!(propose_commit(&d, receipt(1, 1, &lease_id, 2))
            .unwrap()
            .is_empty());
    }

    #[test]
    fn rolled_back_cursor_is_clone_suspected() {
        let (mut records, d) = setup(16);
        let lease_id = LeaseId::new("lease-a").unwrap();
        records = append_records(
            &records,
            propose_acquire(
                &d,
                Acquire {
                    key_id: kid(),
                    sector: None,
                    count: 4,
                    holder: "runner".into(),
                    lease_id: lease_id.clone(),
                    nonce: nonce(4),
                    now_ms: 10,
                    ttl_ms: 5_000,
                },
            )
            .unwrap(),
            10,
            "test",
            "acq",
        )
        .unwrap();
        let d = audit_log(&records).unwrap();
        records = append_records(
            &records,
            propose_reserve(
                &d,
                Reserve {
                    lease_id: lease_id.clone(),
                    nonce: nonce(4),
                    index: 0,
                    epoch: 1,
                    now_ms: 11,
                },
            )
            .unwrap(),
            11,
            "test",
            "res",
        )
        .unwrap();
        let d = audit_log(&records).unwrap();
        let err = propose_reserve(
            &d,
            Reserve {
                lease_id: lease_id.clone(),
                nonce: nonce(4),
                index: 0,
                epoch: 1,
                now_ms: 12,
            },
        )
        .unwrap_err();
        assert!(matches!(err, Error::CloneSuspected(_)));
        let err = propose_reserve(
            &d,
            Reserve {
                lease_id,
                nonce: nonce(1),
                index: 1,
                epoch: 1,
                now_ms: 12,
            },
        )
        .unwrap_err();
        assert!(matches!(err, Error::CloneSuspected(_)));
    }

    #[test]
    fn restore_without_evidence_is_refused_and_with_evidence_jumps() {
        let (mut records, d) = setup(32);
        let err = propose_restore(
            &d,
            RestoreRequest {
                evidence_max_inclusive: None,
                safety_gap: 1,
                accept_burn: None,
                source: "backup".into(),
            },
        )
        .unwrap_err();
        assert!(matches!(err, Error::Invalid(_)));
        let lease_id = LeaseId::new("lease-a").unwrap();
        records = append_records(
            &records,
            propose_acquire(
                &audit_log(&records).unwrap(),
                Acquire {
                    key_id: kid(),
                    sector: None,
                    count: 2,
                    holder: "runner".into(),
                    lease_id: lease_id.clone(),
                    nonce: nonce(1),
                    now_ms: 10,
                    ttl_ms: 5_000,
                },
            )
            .unwrap(),
            10,
            "test",
            "acq",
        )
        .unwrap();
        let d = audit_log(&records).unwrap();
        records = append_records(
            &records,
            propose_reserve(
                &d,
                Reserve {
                    lease_id: lease_id.clone(),
                    nonce: nonce(1),
                    index: 0,
                    epoch: 1,
                    now_ms: 11,
                },
            )
            .unwrap(),
            11,
            "test",
            "res",
        )
        .unwrap();
        let d = audit_log(&records).unwrap();
        records = append_records(
            &records,
            propose_commit(&d, receipt(0, 1, &lease_id, 3)).unwrap(),
            12,
            "test",
            "c",
        )
        .unwrap();
        let d = audit_log(&records).unwrap();
        let bodies = propose_restore(
            &d,
            RestoreRequest {
                evidence_max_inclusive: Some(0),
                safety_gap: 1,
                accept_burn: None,
                source: "backup".into(),
            },
        )
        .unwrap();
        records = append_records(&records, bodies, 20, "test", "restore").unwrap();
        let d = audit_log(&records).unwrap();
        let key = &d.keys[&kid()];
        assert_eq!(key.epoch, 2);
        // seen exclusive = 1, gap = 1, frontier = 2. Index 0 stays committed.
        assert!(key.sectors["default"].high_water >= 2);
        assert!(d.leases[&lease_id].closed);
        let err = propose_reserve(
            &d,
            Reserve {
                lease_id,
                nonce: nonce(1),
                index: 1,
                epoch: 1,
                now_ms: 21,
            },
        )
        .unwrap_err();
        assert!(matches!(
            err,
            Error::EpochMismatch {
                expected: 2,
                found: 1
            }
        ));
    }

    #[test]
    fn injected_duplicate_and_tampered_chain_fail_audit() {
        let (mut records, d) = setup(8);
        let lease_id = LeaseId::new("lease-a").unwrap();
        records = append_records(
            &records,
            propose_acquire(
                &d,
                Acquire {
                    key_id: kid(),
                    sector: None,
                    count: 1,
                    holder: "runner".into(),
                    lease_id: lease_id.clone(),
                    nonce: nonce(1),
                    now_ms: 10,
                    ttl_ms: 100,
                },
            )
            .unwrap(),
            10,
            "test",
            "acq",
        )
        .unwrap();
        let d = audit_log(&records).unwrap();
        records = append_records(
            &records,
            propose_reserve(
                &d,
                Reserve {
                    lease_id: lease_id.clone(),
                    nonce: nonce(1),
                    index: 0,
                    epoch: 1,
                    now_ms: 11,
                },
            )
            .unwrap(),
            11,
            "test",
            "r",
        )
        .unwrap();
        let d = audit_log(&records).unwrap();
        records = append_records(
            &records,
            propose_commit(&d, receipt(0, 1, &lease_id, 4)).unwrap(),
            12,
            "test",
            "c",
        )
        .unwrap();
        let committed = records
            .iter()
            .rev()
            .find(|r| matches!(r.body, RecordBody::LeafCommitted(_)))
            .unwrap()
            .body
            .clone();
        let dup = LedgerRecord::seal(
            records.last().unwrap().seq + 1,
            records.last().unwrap().record_hash,
            13,
            "test",
            "dup",
            committed,
        )
        .unwrap();
        let mut bad = records.clone();
        bad.push(dup);
        assert!(matches!(audit_log(&bad), Err(Error::Reuse { index: 0 })));

        let mut tampered = records;
        tampered[0].actor = "edited".into();
        assert!(matches!(audit_log(&tampered), Err(Error::Chain(_))));
    }

    #[test]
    fn sector_plan_covers_the_tree_without_overlap() {
        let plans = sectorize(3, 2, 20).unwrap();
        assert_eq!(plans.len(), 6);
        assert_eq!(plans[0].start, 0);
        assert_eq!(plans.last().unwrap().end, 1 << 20);
        for pair in plans.windows(2) {
            assert_eq!(pair[0].end, pair[1].start);
        }
        let text = provisioning_checklist(&plans, 20);
        assert!(text.contains("SP 800-208"));
        assert!(text.contains("HSS"));
    }

    #[test]
    fn forecast_needs_an_hour_of_history() {
        assert!(forecast_days(&[], 1_000_000, 10).is_none());
        let day = 86_400_000u64;
        let now = 10 * day;
        let stamps = vec![0, 10 * day];
        let days = forecast_days(&stamps, now, 8).unwrap();
        assert!((days - 40.0).abs() < 0.01);
    }

    #[test]
    fn record_hash_is_stable() {
        let rec = LedgerRecord::seal(
            1,
            [0u8; 32],
            5,
            "a",
            "r",
            RecordBody::RestoreDeclared {
                source: "s".into(),
                evidence_max: None,
                safety_gap: 1,
                accept_burn: Some(1),
            },
        )
        .unwrap();
        assert_eq!(hash_record(&rec).unwrap(), rec.record_hash);
        assert_eq!(hash_record(&rec).unwrap(), hash_record(&rec).unwrap());
    }

    #[test]
    fn fuzz_smoke_cbor_does_not_panic() {
        for bytes in [
            b"".as_slice(),
            b"\xff".as_slice(),
            b"not cbor",
            &[0x00],
            &[0x80],
        ] {
            let _ = decode_cbor_value(bytes);
            let _ = decode_records(bytes);
        }
    }
}
