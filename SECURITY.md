# Security policy

leaflease is a state ledger for one-time signature indexes. A bug that reissues a leaf, releases a signature before the commit is durable, or accepts a restored backup as current is a vulnerability.

## Reporting

Use GitHub private vulnerability reporting on this repository (Security → Advisories → Report a vulnerability). Please include the version, the backend (file or S3), and whether you can reproduce it with `cargo test`.

Do not open a public issue for a suspected reuse bug until a fix is released.

## What is in scope

- Reuse of an LMS leaf index across processes, crashes, or a restored backup
- A signature file appearing before the ledger commit is durable
- A cold backup opening as a live ledger
- Ledger chain or head-signature verification that accepts a tampered record
- Secret material in logs or world-readable key files

## What is not a vulnerability by itself

- Software signatures are not FIPS 140-3 validated and are not SP 800-208 compliant. That is the design of software mode, and the CLI says so.
- The Ed25519 ledger key detects accidental corruption. An attacker who can replace both the snapshot and the signing secret (or the pinned public key in `leaflease.toml`) can forge the chain. Pin the public key out of band.
- A byte-for-byte copy of a *hot* file ledger is a second authority. Use `leaflease backup` (cold) and `leaflease restore`. The file backend's tmpfs refusal is Linux-only. The S3 backend is experimental and has only been tested against a local S3-compatible test server, not against real AWS S3.
- This build does not implement LMS, HSS, or XMSS math. Parameter sets it refuses are not a bypass.
- `ed25519-dalek` 2 depends on `curve25519-dalek` 4.1.3. [RUSTSEC-2026-0620](https://rustsec.org/advisories/RUSTSEC-2026-0620) is the nightly AVX-512 backend. This project builds with stable rustc 1.88 and does not set `curve25519_dalek_backend`. `deny.toml` and `.cargo/audit.toml` ignore that advisory until a 4.x release that `ed25519-dalek` 2 can depend on exists.

## Supported versions

The 0.1.x line on the default branch. There is no long-term support branch yet.
