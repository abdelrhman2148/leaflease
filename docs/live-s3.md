# S3 backend status

The S3 backend is experimental. It has only been tested against the in-process S3-compatible server in `crates/leaflease-store/src/s3.rs`, not against real AWS S3.

There is no live AWS integration test in v0.1. Do not point the client at a real bucket expecting that path to have been exercised.

What the local server covers:

- SigV4, including `x-amz-security-token` when `AWS_SESSION_TOKEN` is set. The signature is also checked by a unit test in `sigv4.rs`. That is not an AWS call. This action and this crate do not mint OIDC credentials; a workflow that already has temporary credentials can pass `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, and `AWS_SESSION_TOKEN`.
- Conditional create (`If-None-Match: *`) and conditional update (`If-Match`).
- HTTP 409 and HTTP 412 on a lost conditional write. Both are `StoreError::Conflict`. The ledger retries that the same way it retries a file-backend compare-and-swap conflict (bounded, no extra sleep).

`cargo test -p leaflease-store` runs those checks. It does not need AWS credentials and it does not open a network connection except to `127.0.0.1`.
