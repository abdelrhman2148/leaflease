# Live S3 integration test

`crates/leaflease-store/tests/live_s3.rs` talks to a real S3 bucket. It does not run unless every variable below is set. `cargo test` without them prints `skip:` and exits 0. CI does not set them.

The test:

1. Creates a ledger with `If-None-Match: *`, then repeats that create and expects a conflict.
2. Updates the snapshot with `If-Match`, then repeats the write with the previous etag and expects a conflict.
3. Starts four writers at once, plus the writer from step 2, and checks that the five leases cover indexes `0..5` with no index issued twice.

Objects are left under `s3://$LEAFLEASE_S3_LIVE_BUCKET/leaflease-live/<unix-nanos>/` (`snapshot.cbor` and `ledger-key.secret`). The signing key is in the bucket. Delete that prefix when you are done. Use a bucket you control.

## Run

```bash
LEAFLEASE_S3_LIVE_BUCKET=your-bucket \
AWS_ACCESS_KEY_ID=... \
AWS_SECRET_ACCESS_KEY=... \
AWS_REGION=us-east-1 \
cargo test -p leaflease-store --test live_s3 -- --nocapture
```

`LEAFLEASE_S3_REGION` overrides `AWS_REGION` (default `us-east-1`). Set `LEAFLEASE_S3_ENDPOINT` only for a path-style endpoint such as MinIO. Leave it unset for AWS.

The bucket must allow `PutObject` with `If-None-Match` and `If-Match`. The caller needs `s3:GetObject` and `s3:PutObject` on `leaflease-live/*`.
