//! Live S3 conditional writes.
//!
//! Skipped unless `LEAFLEASE_S3_LIVE_BUCKET`, `AWS_ACCESS_KEY_ID`, and
//! `AWS_SECRET_ACCESS_KEY` are set. CI does not set them. See
//! `docs/live-s3.md`. This test writes a signing key into the bucket.

use leaflease_core::{propose_acquire, propose_create_key, Acquire, CreateKey, KeyId, LeaseId};
use leaflease_store::{init_backend, Ledger, StoreError};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

#[test]
fn live_s3_conditional_writes_never_issue_an_index_twice() {
    let bucket = match std::env::var("LEAFLEASE_S3_LIVE_BUCKET") {
        Ok(bucket) if !bucket.is_empty() => bucket,
        _ => {
            eprintln!("skip: LEAFLEASE_S3_LIVE_BUCKET is unset");
            return;
        }
    };
    if std::env::var("AWS_ACCESS_KEY_ID")
        .unwrap_or_default()
        .is_empty()
        || std::env::var("AWS_SECRET_ACCESS_KEY")
            .unwrap_or_default()
            .is_empty()
    {
        eprintln!("skip: AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY are required");
        return;
    }

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let url = format!("s3://{bucket}/leaflease-live/{nanos}");
    eprintln!("live s3 prefix {url}");

    let (backend, public) = init_backend(&url, false).expect("If-None-Match create");
    let ledger = Ledger::new(Arc::clone(&backend), Some(public));
    let created = ledger.load().expect("load after create");
    let again = backend.store(None, &created.snapshot);
    assert!(
        matches!(again, Err(StoreError::Conflict)),
        "If-None-Match must reject an existing snapshot: {again:?}"
    );

    let key_id = KeyId::from_hex("ab".repeat(32)).expect("key id");
    let bodies = propose_create_key(
        &ledger.derived().expect("derived"),
        CreateKey {
            key_id: key_id.clone(),
            scheme: "live-s3".into(),
            total_leaves: 64,
            sectors: vec![],
            now_ms: 1,
        },
    )
    .expect("propose create");
    ledger
        .apply("live", "create", 1, bodies)
        .expect("create key");

    let before = ledger.load().expect("load before update");
    ledger
        .apply_with("live", "solo", 2, |derived| {
            propose_acquire(
                derived,
                Acquire {
                    key_id: key_id.clone(),
                    sector: None,
                    count: 1,
                    holder: "solo".into(),
                    lease_id: LeaseId::new("solo").expect("lease id"),
                    nonce: [7u8; 32],
                    now_ms: 2,
                    ttl_ms: 60_000,
                },
            )
        })
        .expect("solo acquire");
    let stale = backend.store(Some(&before.token), &before.snapshot);
    assert!(
        matches!(stale, Err(StoreError::Conflict)),
        "If-Match must reject a stale etag: {stale:?}"
    );

    let mut handles = Vec::new();
    for i in 0..4u8 {
        let backend = Arc::clone(&backend);
        let key_id = key_id.clone();
        handles.push(std::thread::spawn(move || {
            let ledger = Ledger::new(backend, Some(public));
            ledger
                .apply_with("live", &format!("a{i}"), 10, |derived| {
                    propose_acquire(
                        derived,
                        Acquire {
                            key_id: key_id.clone(),
                            sector: None,
                            count: 1,
                            holder: format!("h{i}"),
                            lease_id: LeaseId::new(format!("L{i}")).expect("lease id"),
                            nonce: [i; 32],
                            now_ms: 10,
                            ttl_ms: 60_000,
                        },
                    )
                })
                .expect("contended acquire");
        }));
    }
    for handle in handles {
        handle.join().expect("writer thread");
    }

    let derived = ledger.derived().expect("derived after contention");
    let mut ranges: Vec<_> = derived
        .leases
        .values()
        .map(|lease| (lease.range.start, lease.range.end))
        .collect();
    ranges.sort();
    let mut indexes = Vec::new();
    for (start, end) in &ranges {
        assert!(start < end, "empty range {ranges:?}");
        indexes.extend(*start..*end);
    }
    let mut unique = indexes.clone();
    unique.sort();
    unique.dedup();
    assert_eq!(unique, indexes, "an index was issued twice: {ranges:?}");
    assert_eq!(unique, (0..5).collect::<Vec<_>>(), "ranges {ranges:?}");
}
