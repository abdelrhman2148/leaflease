# leaflease-action

Composite action: acquire a lease, sign each file with a raw LMS signature, close the lease, upload `.sig` and `.receipt.json`.

Leases from one ledger do not overlap, so two jobs can sign the same key without a concurrency group. A concurrency group per key still wastes fewer leaves when a job is cancelled mid-lease.

Software keys belong in a GitHub Environment with required reviewers. The S3 backend is experimental and has only been tested against leaflease's in-process S3 server, not against real AWS S3. The client reads `AWS_SESSION_TOKEN` and sends it as a signed `x-amz-security-token` when that variable is set; a unit test covers the signature, and no AWS call has been made. This action does not mint credentials and does not perform an OIDC exchange. Pass `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, and, for temporary credentials, `AWS_SESSION_TOKEN` yourself.

`binary-path` skips the release download and the attestation check. The download path checks a `.sha256` file and `gh attestation verify`. The action needs `GH_TOKEN` to verify the release attestation (not needed with `binary-path`). Set it on the step that uses the action, along with `permissions: contents: read` and `attestations: read` on the job. The README example is the full snippet.

`format` other than `raw` fails. wolfBoot and MCUboot adapters are not in this build.
