# leaflease

leaflease keeps post-quantum stateful hash-based signature keys from ever using the same one-time leaf twice. LMS (RFC 8554, NIST SP 800-208) spends a leaf index on every signature. Two CI jobs, a restored disk, or a crash that retries the same index silently destroys the key. leaflease is the ledger, the CI glue, and the evidence that the index was reserved before anyone signed.

**This is not a FIPS-validated module.** NIST SP 800-208 requires key generation and signing inside a FIPS 140-3 Level 3 (or higher) hardware module. For those deployments leaflease is the vendor-neutral state ledger around an HSM (PKCS#11): it does not hold the private key. Software signing is for labs, OSS, and commercial devices that are not asking for a validated module. The CLI prints that warning in software mode.

CNSA 2.0 disallows HSS and XMSS^MT. leaflease manages many single-tree LMS keys and gives each HSM or region a non-overlapping index range. It does not implement multi-tree signatures, and it does not implement LMS math. Software mode wraps RustCrypto `lms-signature` 0.1.0-rc.2 and checks it against the RFC 8554 Appendix F vectors.

Apache-2.0. Personal project of Abdelrhman Fikri, separate from any employer.

## Quickstart

```bash
cargo build -p leaflease-cli
export PATH="$PWD/target/debug:$PATH"
mkdir demo && cd demo

leaflease init --backend "file://$PWD/ledger"
# prints ledger_public=... and writes leaflease.toml

leaflease keygen --scheme lms-sha256-m32-h5-w4 --out key.ll
# stderr: SP 800-208 warning. stdout includes key_id=
# The spec's m24/h20 set is refused: this build does not invent n=24 or height-20 math.

leaflease lease acquire --key "$KEY_ID" --count 4 --holder demo \
  --key-file key.ll --out cursor.json

printf 'firmware-v1' > firmware.bin
leaflease sign --cursor cursor.json --in firmware.bin --out firmware.bin.sig
leaflease verify --pub key.ll.pub --in firmware.bin --sig firmware.bin.sig
leaflease status --key "$KEY_ID"
leaflease audit verify
```

`KEY_ID` is the `key_id=` line from `keygen`. The same flow, plus the two refusals below, is `examples/firmware-signing-ci/demo.sh` and `cargo test -p leaflease-cli --test quickstart`.

### A copied cursor is refused

```bash
cp cursor.json cursor.old.json
printf 'more' > more.bin
leaflease sign --cursor cursor.json --in more.bin --out more.bin.sig
cp cursor.old.json cursor.json
leaflease sign --cursor cursor.json --in more.bin --out reuse.bin.sig
# exit 11, cursor poisoned, reuse.bin.sig is not written
```

The cursor is advanced and fsynced *before* signing. The ledger records the reservation before the signature file exists. Putting the old cursor back asks for an index the ledger has already seen.

### A restored backup is refused

```bash
leaflease backup --out backup.ll
# sign more on the live ledger, then:
leaflease restore --from backup.ll --backend "file://$PWD/restored" --evidence .
# epoch bumps; indexes that showed up in *.sig and *.receipt.json are burned past
leaflease --backend "file://$PWD/restored" sign --cursor cursor.json \
  --in firmware.bin --out again.bin.sig
# exit 13, epoch mismatch
```

`restore` without `--evidence` and without `--i-accept-burn N` (N ≥ 1) fails. A cold backup does not open as a live ledger. `examples/firmware-signing-ci/demo.sh` checks the no-evidence refusal.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | ok |
| 2 | usage, or a bad argument |
| 10 | lease or sector exhausted |
| 11 | clone suspected, poisoned cursor, trust-pin mismatch, cold backup, HSM counter jumped |
| 12 | durability probe failed, or (Linux only) the filesystem is tmpfs/overlay without `--allow-volatile`. Other operating systems do not read `/proc/self/mountinfo`, so this check does not run. |
| 13 | epoch mismatch (a restore killed this lease) |
| 20 | backend compare-and-swap conflict after retries |
| 30 | reuse, or the hash chain / head signature does not verify |

`audit verify` uses 30 for a broken chain or a duplicate index. The spec's prose said exit 1; the numbered table says 30, and the table wins.

## How a sign stays single-use

1. The ledger compare-and-swaps a lease: high water only moves forward, under a file lock or, on the experimental S3 backend, `If-Match`. That S3 path has only been tested against a local S3-compatible server, not real AWS S3.
2. The local cursor's `next` is fsynced to `i+1` before `sign_at`.
3. The ledger records `IndexReserved` for `i`. A second reservation is clone-suspected.
4. The signer checks that the signature's first four bytes (LMS `q`) equal `i`, and that it verifies.
5. `LeafCommitted` is durable before `firmware.bin.sig` is written.

A crash in the middle wastes `i`. That is intentional.

## Layout

| Crate | Role |
| --- | --- |
| `leaflease-core` | No I/O. State machine, hash chain, invariants, property tests. |
| `leaflease-crypto` | `lms-signature` wrapper. `sign_at(index)` only. |
| `leaflease-store` | File ledger, experimental S3 conditional writes (local test server only, not real AWS S3), memory ledger. `hosted:` fails closed. |
| `leaflease-hsm` | PKCS#11 open/login/find. No LMS mechanism means no `C_Sign`. |
| `leaflease-cli` | The `leaflease` binary. |

`plan sectorize --hsms 3 --regions 2 --height 20` prints disjoint ranges and an operator checklist. It does not talk to an HSM.

## Threat model

See [docs/threat-model.md](docs/threat-model.md). Short version: we burn a leaf we might have used. We do not claim to stop someone who copied the software private key and signed outside leaflease. The file backend is one host; copies of a *hot* directory are a second authority. Use `backup` (marked cold). The S3 backend is experimental and has only been tested against a local S3-compatible test server, not against real AWS S3.

The Ed25519 ledger key detects corruption of the log. Pin `ledger_public` from `leaflease.toml` out of band of the bucket. Someone who can replace the snapshot, the secret, *and* that pin can forge history.

## S3

The S3 backend is experimental. It has only been tested against the in-process S3-compatible server in `leaflease-store`, not against real AWS S3.

```bash
export AWS_ACCESS_KEY_ID=... AWS_SECRET_ACCESS_KEY=...
# Optional temporary credentials. When set, the token is sent as
# x-amz-security-token and included in the SigV4 signed headers.
# That signing is covered by a unit test, not by a call to AWS.
export AWS_SESSION_TOKEN=...
export LEAFLEASE_S3_ENDPOINT=http://127.0.0.1:9000   # path-style, local only
export LEAFLEASE_S3_REGION=us-east-1
leaflease init --backend s3://bucket/prefix
```

The signing seed is stored in the bucket so every writer can append. Treat the bucket as sensitive. A lost conditional write (HTTP 409 or 412) is a retryable conflict, the same outcome the file backend uses. See [docs/live-s3.md](docs/live-s3.md).

`hosted:` is parsed and rejected. The `Backend` trait is where a Durable Object ledger would plug in. That service is not in this build.

## HSM

```bash
export LEAFLEASE_HSM_PIN=...   # not a command-line flag
leaflease sign --hsm 'pkcs11:token=LABEL;object=KEY;module=/usr/lib/softhsm/libsofthsm2.so' \
  --key "$KEY_ID" --in firmware.bin --out firmware.bin.sig
```

Without `mechanism=0x...` the command refuses to call `C_Sign`. SoftHSM2 has no LMS mechanism; the test in `leaflease-hsm` initializes a token and expects that refusal. A module whose counter is ahead of the ledger gets the gap burned and exit 11 after the observation is durable.

## Decisions that differ from the build spec

- **MSRV is 1.88**, not 1.82. `lms-signature` 0.1.0-rc.2 is edition 2024 (Rust 1.85) and its `sha2` 0.11 stack wants 1.88.
- **Software schemes** are `lms-sha256-m32-h5-w4` (quickstart, 32 leaves), `lms-sha256-m32-h5-w8` (RFC 8554 leaf), and `lms-sha256-m32-h10-w4` (RFC 8554 top public key). SHA-256/192, HSS, XMSS, and heights 15+ are refused with an explanation. The library rebuilds the whole tree on every load, so H20 keygen is not practical here and is not reimplemented.
- **`IndexReserved`** is part of the log, so a reservation is durable before the signature.
- **High water is per sector.** One global cursor cannot represent disjoint regions.
- **An equal observed index is clone-suspected**, not only a strictly higher one.
- **Safety gap** is 1024 (or 1% of the tree, if larger) only when the tree has at least 4096 leaves. Smaller trees burn 1% so a restore of the 32-leaf dev key does not exhaust it. Never less than one leaf. `--safety-gap` overrides it.
- **S3** is a small SigV4 client, not `aws-sdk-s3`. It is experimental and has not been tested against real AWS S3.
- **No `cisco/hash-sigs` FFI.** The RFC vectors are verified by the wrapped library, which is the cross-check in this build. Botan’s LMS vectors are not full signatures.
- **Audit exits 30** on reuse, matching the exit-code table.

## Cut from the MVP, and why

| Item | Why |
| --- | --- |
| Homebrew tap, GHCR/Docker image | Spec says cut these first. `dist-workspace.toml` builds archives and asks for GitHub attestations. No tap, no image. |
| wolfBoot, COSE, MCUboot adapters | Spec says cut the adapter and keep raw signatures. `--format` other than `raw` errors. |
| Hosted Cloudflare ledger | Out of scope. The trait and the `hosted:` URL are the seam. |
| Utimaco simulator | SoftHSM2 is what this environment can run. It proves session open and fail-closed behavior, not an LMS `C_Sign`. |
| `cargo-mutants`, a docs site, 1,000,000 property cases on every `cargo test` | Default property tests are 64 cases (`PROPTEST_CASES` raises it). Fuzz targets live in `fuzz/` and are excluded from the workspace; parsers are also smoke-tested in unit tests. |
| XMSS, evidence PDF, billing | Phase 2 in the spec. |

## Development

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

CI runs those, plus `cargo-deny` and `cargo-audit`. See [SECURITY.md](SECURITY.md) and [CONTRIBUTING.md](CONTRIBUTING.md).

Release shape is [dist-workspace.toml](dist-workspace.toml). This tree does not cut a GitHub release by itself.
