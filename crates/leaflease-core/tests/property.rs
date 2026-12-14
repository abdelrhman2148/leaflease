//! Random interleavings of acquire / reserve / commit / crash / close / restore.
//! `PROPTEST_CASES` raises the count (nightly CI targets a much larger run).

use leaflease_core::*;
use proptest::prelude::*;

fn cases() -> u32 {
    std::env::var("PROPTEST_CASES")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(64)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(cases()))]
    #[test]
    fn invariants_hold_across_random_holder_interleavings(seed in any::<u64>()) {
        check_seed(seed).unwrap();
    }
}

fn check_seed(seed: u64) -> Result<(), TestCaseError> {
    let mut rng = seed | 1;
    let key_id = KeyId::from_hex("cd".repeat(32)).unwrap();
    let mut records = Vec::new();
    let mut derived = Derived::default();
    let created = propose_create_key(
        &derived,
        CreateKey {
            key_id: key_id.clone(),
            scheme: "test".into(),
            total_leaves: 64,
            sectors: vec![],
            now_ms: 1,
        },
    )
    .unwrap();
    records = append_records(&records, created, 1, "prop", "create").unwrap();
    derived = audit_log(&records).unwrap();

    let mut open: Vec<(LeaseId, [u8; 32], u64)> = Vec::new();
    let mut committed: Vec<u64> = Vec::new();
    let mut high_water = 0u64;

    for step in 0..40 {
        let roll = next(&mut rng) % 100;
        let now = 1_000 + step * 10;
        if roll < 25 || open.is_empty() {
            let count = 1 + (next(&mut rng) % 3);
            let id = LeaseId::new(format!("L{step}")).unwrap();
            let mut nonce = [0u8; 32];
            nonce[0] = (step % 255) as u8;
            nonce[1] = 7;
            match propose_acquire(
                &derived,
                Acquire {
                    key_id: key_id.clone(),
                    sector: None,
                    count,
                    holder: format!("holder-{step}"),
                    lease_id: id.clone(),
                    nonce,
                    now_ms: now,
                    ttl_ms: 10_000,
                },
            ) {
                Ok(bodies) => {
                    let start = derived.keys[&key_id].sectors["default"].high_water;
                    records =
                        append_records(&records, bodies, now, "prop", &format!("a{step}")).unwrap();
                    derived = audit_log(&records).unwrap();
                    let hw = derived.keys[&key_id].sectors["default"].high_water;
                    prop_assert!(hw >= high_water);
                    prop_assert_eq!(hw, start + count);
                    high_water = hw;
                    open.push((id, nonce, start));
                }
                Err(Error::Exhausted) => {}
                Err(e) => prop_assert!(false, "unexpected acquire error {e}"),
            }
        } else if roll < 80 {
            let slot = (next(&mut rng) as usize) % open.len();
            let (id, nonce, cursor) = open[slot].clone();
            let lease_end = derived.leases[&id].range.end;
            let lease_closed = derived.leases[&id].closed;
            if lease_closed || cursor >= lease_end {
                continue;
            }
            let reserve = propose_reserve(
                &derived,
                Reserve {
                    lease_id: id.clone(),
                    nonce,
                    index: cursor,
                    epoch: derived.keys[&key_id].epoch,
                    now_ms: now,
                },
            );
            let bodies = match reserve {
                Ok(b) => b,
                Err(Error::CloneSuspected(_)) | Err(Error::LeaseExpired) => continue,
                Err(e) => {
                    prop_assert!(false, "unexpected reserve {e}");
                    unreachable!()
                }
            };
            records = append_records(&records, bodies, now, "prop", &format!("r{step}")).unwrap();
            derived = audit_log(&records).unwrap();
            let crash = next(&mut rng) % 5 == 0;
            if !crash {
                let digest = [(step % 200) as u8; 32];
                let receipt = SignatureReceipt {
                    key_id: key_id.clone(),
                    leaf_index: cursor,
                    message_digest: digest,
                    sig_digest: digest,
                    lease_id: id.clone(),
                    ts_ms: now,
                    epoch: derived.keys[&key_id].epoch,
                    mode: "software".into(),
                };
                let bodies = propose_commit(&derived, receipt).unwrap();
                records =
                    append_records(&records, bodies, now, "prop", &format!("c{step}")).unwrap();
                derived = audit_log(&records).unwrap();
                prop_assert!(!committed.contains(&cursor));
                committed.push(cursor);
            }
            open[slot].2 = cursor + 1;
            let again = propose_commit(
                &derived,
                SignatureReceipt {
                    key_id: key_id.clone(),
                    leaf_index: cursor,
                    message_digest: [9; 32],
                    sig_digest: [255; 32],
                    lease_id: id,
                    ts_ms: now,
                    epoch: derived.keys[&key_id].epoch,
                    mode: "software".into(),
                },
            );
            if committed.contains(&cursor) {
                let reused = matches!(again, Err(Error::Reuse { .. }));
                prop_assert!(reused);
            }
        } else if roll < 95 {
            let slot = (next(&mut rng) as usize) % open.len();
            let (id, _, _) = open[slot].clone();
            let bodies = propose_close(&derived, &id).unwrap();
            records = append_records(&records, bodies, now, "prop", &format!("k{step}")).unwrap();
            derived = audit_log(&records).unwrap();
            open.remove(slot);
        } else {
            let evidence = committed.iter().copied().max();
            let bodies = propose_restore(
                &derived,
                RestoreRequest {
                    evidence_max_inclusive: evidence,
                    safety_gap: 1,
                    accept_burn: if evidence.is_none() { Some(1) } else { None },
                    source: "prop".into(),
                },
            )
            .unwrap();
            let before = derived.keys[&key_id].sectors["default"].high_water;
            records = append_records(&records, bodies, now, "prop", &format!("s{step}")).unwrap();
            derived = audit_log(&records).unwrap();
            let after = derived.keys[&key_id].sectors["default"].high_water;
            prop_assert!(after >= before);
            high_water = after;
            open.clear();
        }
        let hw = derived.keys[&key_id].sectors["default"].high_water;
        prop_assert!(hw >= high_water);
        high_water = hw;
        derived.check_invariants().unwrap();
    }
    Ok(())
}

fn next(state: &mut u64) -> u64 {
    let mut x = *state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *state = x;
    x
}
