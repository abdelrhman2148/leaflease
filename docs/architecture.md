# Architecture

```mermaid
flowchart LR
  subgraph CI["CI runners"]
    A[leaflease-action] --> C[leaflease CLI]
  end
  C -->|acquire / reserve / commit| L{{Ledger}}
  L --> F[(File + flock + fsync)]
  L --> S[(S3 If-Match / If-None-Match)]
  L --> H[(Hosted: interface only, phase 2)]
  C -->|software mode| K[lms-signature wrapper]
  C -->|HSM mode| P[PKCS#11]
  C --> O[raw signature + receipt]
```

`leaflease-core` has no I/O. It folds a hash-chained log into leases, high waters, burned ranges, and committed indexes, and it refuses any proposal that would break the invariants.

`IndexReserved` is an extra record kind. The spec's list had `LeafCommitted` but not the reservation that happens before signing. The reservation is what makes a crash-safe "this index is taken" durable. A second reservation of the same index is clone-suspected. An equal observed cursor is already taken; the check is not only "strictly higher".

High water is per sector. Disjoint ranges for two regions cannot share one cursor. The key-level picture used by status is the sum of those sectors.

The Ed25519 key signs `leaflease-head-v1 || head_hash`. It is integrity of the log, not a long-term artifact signature. The LMS private key is not stored in the ledger.

Software `sign_at` patches `q` in a copy of the serialized private key because `lms-signature` 0.1.0-rc.2 has no public setter. Stored files keep `q = u32::MAX`, so loading them in the library and signing "whatever is next" fails.

S3 uses a small SigV4 client, not `aws-sdk-s3`. The S3 backend is experimental and has only been tested against the in-process S3-compatible server in `leaflease-store`, not against real AWS S3. `LEAFLEASE_S3_ENDPOINT` selects path-style addressing for that local server. When `AWS_SESSION_TOKEN` is set, the client signs and sends `x-amz-security-token`; that path is covered by a unit test, not by an AWS call. A conditional write that returns 409 or 412 is a retryable conflict. The hosted URL is accepted and returns a clear "not in this build" error. `Backend` is the extension point. The file backend's tmpfs refusal reads `/proc/self/mountinfo` and is Linux-only.
