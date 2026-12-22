# S3 evidence and export encryption

Use versioned Amazon S3 for discovery evidence, recovery artifacts, runtime telemetry and receipts, security tests, compliance exports and private archives. Choose the same encryption setting for every writer and reader of a bucket. The setting controls Zasp storage. It leaves customer discovery credentials and [recovery signing](infrastructure-providers.md) independent.

| `ZASP_EVIDENCE_ENCRYPTION` | Key ARN | New objects | Pinned reads |
| --- | --- | --- | --- |
| `provider-managed` | Empty | SSE-S3 (`AES256`) | SSE-S3 |
| `provider-managed` | Previous key | SSE-S3 | SSE-S3 and historical SSE-KMS versions under that exact key |
| `aws-kms` | Required | SSE-KMS | The configured key |
| Omitted | Empty | SSE-S3 | SSE-S3 |
| Omitted | Present | SSE-KMS for existing deployments | The configured key |

Unknown modes, malformed keys and a missing key under `aws-kms` fail validation. The S3 clients pin bucket ownership, use create-only writes and verify immutable versions, encryption metadata and SHA-256. A timed-out or conflicting write reconciles only against matching content under the requested encryption mode. An older KMS object cannot satisfy a new SSE-S3 write. The discovery cache holds only verified immutable bytes and rechecks current authorization for each scoped batch.

## Settings by workload

| Workload | Helm encryption setting | Key ARN environment variable |
| --- | --- | --- |
| Discovery, recovery | `discovery.evidenceEncryption`, `recovery.evidenceEncryption` | `ZASP_EVIDENCE_KMS_KEY_ARN` |
| Red team and security agent tests, attack lab | `redTeam.evidenceEncryption`, `attackLab.evidenceEncryption` | `ZASP_EVIDENCE_KMS_KEY_ARN` |
| Reconcilers | `testReconciler.evidenceEncryption`, `attackLabReconciler.evidenceEncryption` | `ZASP_EVIDENCE_KMS_KEY_ARN` |
| Runtime ingestion | `runtime.rawEncryption` | `ZASP_RUNTIME_RAW_KMS_KEY_ARN` |
| Runtime processing stages | `runtime.rawEncryption` | `ZASP_EVIDENCE_KMS_KEY_ARN` |
| Compliance export reader, writer and cleanup | `complianceExports.evidenceEncryption` | `ZASP_COMPLIANCE_EXPORT_KMS_KEY_ARN` |
| [Private retention S3 backend](private-addon-worker.md) | Set the environment directly | `ZASP_PRIVATE_ADDON_RETENTION_KMS_KEY_ARN` |

Runtime ingestion and processing use the same bucket and key history. In the core chart, set the optional `ZASP_EVIDENCE_ENCRYPTION` and `ZASP_RUNTIME_RAW_KMS_KEY_ARN` keys on the `zasp-core-event-ingest-runtime` Secret. Restart the deployment after changing those keys. For SSE-S3 exports without a key, the API uses `ZASP_CONNECTOR_AWS_REGION` and the worker uses `ZASP_AWS_REGION`. Keep both in the bucket region.

### Audit export policies

Audit storage uses immutable policy revisions. The storage driver and current baseline schema accept `"kms_key_arn": ""` for SSE-S3. A nonempty ARN selects SSE-KMS for that revision. Keep historical revisions and their keys available for outstanding jobs and downloads. Missing fields, JSON null and invalid ARNs fail validation.

**The legacy audit export deployment on schema versions 52–58 still requires a KMS ARN.** Its signed-off release fingerprints cover the SQL constraint and configuration function. The current baseline schema change does not activate the legacy export service or register its worker roles. Its [queue settings](audit-export-queue-encryption.md) are independent, so the queue and DLQ can use SSE-SQS.

## Deployment and cutover

1. Drain pending writes and export reconciliation. Record scoped object references, immutable versions and digests from each affected bucket. Keep the original KMS keys and access policies for all retained versions.
2. Run `agentsec-migrate ensure-baseline` on baseline installations before writing SSE-S3 runtime data. Review the Terraform plan for `evidence_encryption = "provider-managed"`. Verify versioning, AES256 defaults, bucket policies and permissions on every affected bucket. Review other AWS services using the same keys before retiring any key.
3. Configure matching Helm settings on all readers and writers. Retain a previous key ARN as a historical read pin when needed. Readiness checks for a pinned historical key still need `kms:DescribeKey`, and version reads require `kms:Decrypt`. Installations with no KMS history can omit those pins.
4. Confirm readiness, retrieve each saved version and compare its digest. Write a new test artifact. Check that HEAD and GET for the returned version report AES256 with no KMS key and the expected SHA-256. Rehearse recovery across both generations before resuming jobs.

Before the first SSE-S3 write, restore the original bucket default and Helm settings to roll back. Once SSE-S3 objects exist, preserve a reader that accepts both generations. A KMS-only binary rejects SSE-S3 versions. Re-encrypting objects creates new S3 versions, so a migration must also update and verify all signed references.

SSE-S3 avoids application KMS encryption requests for new evidence. Select SSE-KMS where customer-managed key policy, revocation or audit requirements demand it. Keep version storage, retrieval, lifecycle and cross-region transfer charges in the cost estimate. [Amazon S3 encryption](https://docs.aws.amazon.com/AmazonS3/latest/userguide/specifying-s3-encryption.html) · [S3 Bucket Keys and historical encryption contexts](https://docs.aws.amazon.com/AmazonS3/latest/userguide/bucket-key.html)

## R2 compatibility

Use a versioned Amazon S3 bucket for core evidence in this release. R2 supports atomic conditional creation. The current evidence and private archive contracts also pin a provider version for GET, enumerate exact versions for recovery, and in cleanup require a provider-confirmed missing version before releasing accounting. R2's S3 interface does not supply these version operations or AWS owner and KMS metadata. Its bucket locks provide a separate retention mechanism. Moving core evidence requires a provider-tagged reference format, immutable keys, an explicitly stored digest, and a migration for historical records and signed manifests. Changing the S3 endpoint or putting the ETag into the version field would invalidate these guarantees. [R2 S3 compatibility](https://developers.cloudflare.com/r2/api/s3/api/) · [Conditional operations](https://developers.cloudflare.com/r2/api/s3/conditional-operations/) · [R2 bucket locks](https://developers.cloudflare.com/r2/buckets/bucket-locks/)
