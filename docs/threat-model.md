# Threat model

leaflease's job is one invariant: a leaf index of a stateful hash-based key is handed to a signing operation at most once, including after crashes, copies, and restores.

## Assets

- The one-time index space of each LMS key
- Software private keys (`.ll` files), when software mode is used
- The ledger signing seed, which authenticates the hash chain
- Signature receipts, which are the evidence a restore uses to burn indexes

## Actors

- CI runners that lease a range and sign firmware
- An operator restoring a backup
- A second process that copied a cursor file or a hot ledger directory
- A bucket operator who can read or replace S3 objects

## What we defend

| Event | Response |
| --- | --- |
| Crash after the cursor moves, before the signature exists | That index is not issued again. The next sign burns it or, if the ledger already reserved it, leaves it outstanding until close burns it. |
| Crash after the signature exists in memory, before the caller sees the file | A pending file finishes the same signature. A different message does not get a second signature on that index. |
| Two runners acquire at once | Compare-and-swap. Ranges do not overlap. The loser recomputes against the new high water. |
| Cursor file copied and both copies sign | The ledger has seen the index. The loser gets clone-suspected (exit 11) and the cursor is poisoned. |
| Backup restored and used as if it were current | Cold backups do not open. `restore` closes old leases, burns a gap, and bumps the epoch. Old cursors fail with epoch mismatch (exit 13). |
| No evidence of which indexes were used | Restore refuses unless `--i-accept-burn N` with N ≥ 1. |
| Tampered ledger record | Hash chain or Ed25519 head signature fails audit (exit 30). |
| HSM counter ahead of the ledger | The gap is burned, the observed index is recorded, and the process exits 11 so a human looks. |

## What we do not defend

- NIST SP 800-208 compliance of software signatures. Key generation and signing for a validated module happen inside the HSM. leaflease is the ledger and the evidence around that module.
- A malicious holder of the software private key who signs without leaflease. The tool cannot stop a key that has left the process.
- A hot directory that was copied byte for byte and used as a second file backend. The file backend is single-host, and its tmpfs refusal is Linux-only. Copies go through `backup` / `restore`. The S3 backend's conditional writes are experimental and have only been tested against a local S3-compatible test server, not against real AWS S3.
- An attacker who replaces the S3 snapshot *and* the ledger signing secret, and also the client's pinned public key. The pin in `leaflease.toml` is the out-of-band check. That S3 path is experimental.
- Multi-tree HSS and XMSS^MT. CNSA 2.0 disallows them. Scale with many single-tree keys and disjoint ranges (`plan sectorize`).
- FIPS 140 validation. Nothing in this repository is a validated module.

## Residual choices, on purpose

Burning a leaf we are not sure was used is preferred to reissuing it. A crash wastes indexes. That is the product.
