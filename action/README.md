# leaflease-action

Composite action: acquire a lease, sign each file with a raw LMS signature, close the lease, upload `.sig` and `.receipt.json`.

Leases from one ledger do not overlap, so two jobs can sign the same key without a concurrency group. A concurrency group per key still wastes fewer leaves when a job is cancelled mid-lease.

Software keys belong in a GitHub Environment with required reviewers. S3 credentials should be an OIDC role (`LEAFLEASE_S3_ENDPOINT` plus the usual AWS env vars), not a long-lived key in the repo. This action does not mint AWS credentials.

`binary-path` skips the release download. Until a GitHub release exists, that is how CI in this repo would call the action. The download path checks a `.sha256` file and `gh attestation verify`.

`format` other than `raw` fails. wolfBoot and MCUboot adapters are not in this build.
