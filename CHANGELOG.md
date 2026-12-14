# Changelog

## 0.1.1

v0.1.0 was an internal pre-release tag with no published artifacts. It stays on the old commit. This is the first release that publishes binaries.

- The file backend is the supported ledger. Its refusal of tmpfs, ramfs, and overlay reads `/proc/self/mountinfo` and is Linux-only.
- The S3 backend is experimental. It has only been tested against the in-process S3-compatible server in `leaflease-store`, not against real AWS S3.
- When `AWS_SESSION_TOKEN` is set, the S3 client sends it as `x-amz-security-token` and includes that header in the SigV4 signature. A unit test covers the signature. No call to real AWS S3 has been made, and the client does not mint OIDC credentials.
- A conditional write that returns HTTP 409 or HTTP 412 is a retryable conflict, the same outcome the file backend uses, not an I/O error.
