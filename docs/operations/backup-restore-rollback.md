# Backup, restore and rollback

## Backup

Before every schema or application release, take a provider-native encrypted PostgreSQL snapshot and record its immutable identifier, schema version, creation time, region and restore-retention deadline. Verify backup completion; an initiated backup is not evidence. Export Helm values with secret references redacted and retain the reviewed image digests and rendered manifest fingerprint.

Run a restore drill at least quarterly into a newly created isolated database. Apply network isolation first, restore the snapshot, run schema/readiness checks, compare scoped row counts and sampled checksums, exercise a read-only authenticated workflow, and destroy only the drill resources by their ownership label.

## Application rollback

Stop promotion when error, latency, auth, dependency or canary budgets fail. Preserve correlation and trace IDs. Confirm the previous release's readers and exact schema requirements remain compatible with the installed [release phase](production-deployment.md#configure) before using Helm rollback to its attested image digests. Verify every API, gateway, ingest, Attack Lab, recovery, and worker readiness check plus the read-only synthetic before reopening traffic.

Do not run `agentsec-migrate down` as a routine rollback. The command removes migrations through the baseline and is destructive. When a release cannot run safely on the current schema, block writes, restore the pre-release snapshot into a new isolated database, validate it, switch the secret reference atomically, and keep the failed database for investigation. Prefer a forward-compatible repair migration whenever possible.

The explicit `agentsec-migrate down-to-49` command only rolls schema 50 back to 49 when the existing rollback guards permit it; retained evidence can refuse the operation. It does not roll back schema 51. No schema-51 down command is exposed. Do not substitute plain `down` for either boundary.

For the run-context release, `agentsec-migrate down-to-53` is the explicit54-to53
boundary. It restores predecessor functions and removes54-owned projection and
readiness objects, preserving53 budget data. Verify exact53 compiled readiness
and compatible reviewed images before reopening traffic; local rollback tests
are not a substitute for the pre-release snapshot or a deployed restore drill.
This command does not roll back53 to52 or authorize a live database transition.

## Historical release-62 reads

For an installation using the registered release-61 schema with the ordered release-62 extension, run `agentsec-migrate up-legacy-run-reader-62` with the registered operator connection. It uses `ZASP_POSTGRES_DSN`, `ZASP_MIGRATION_DB_PRINCIPAL`, and `ZASP_MIGRATION_TIMEOUT`. The command verifies the installed release and read functions. Repeating it on a healthy upgraded database is safe. A failed integrity check requires investigating the reported database state before retrying.

Verify the upgrade with a user who has `view` in the target environment. Request `GET /api/v1/security-agent-runs/{id}` for a known historical run with `X-Zasp-Run-Context: v1` and `X-Zasp-Action-Details: v1`. The API should return the run, its redacted context and any public step details. A run in another authorized environment should appear missing when requested from the original scope. The historical reader applies with either setting of the ordered HTTP feature flag.

New release-62 installations include a reader for saved supervised activation receipts. On an existing release-62 installation, the operator command above installs it. After a definition is soft-deleted, the actor who activated it can repeat the exact request with the original idempotency key and version. With current `view`, `manage_workflows` and `run_tests` permissions in the original environment, the actor receives the saved response and its original receipt ID. A new key for the deleted definition returns HTTP 404. The console refreshes the definition and its activation state before displaying current actions.

## Queue and provider recovery

Provider calls use bounded timeout, concurrency and retry rules; non-idempotent mutations are never retried automatically. Keep the API ready only while PostgreSQL and required identity provider checks pass. For queue recovery, stop consumers, measure visible/in-flight/DLQ counts, redrive only after the poison message cause is fixed, preserve idempotency keys, and confirm each durable effect once. Never delete a queue or DLQ to clear an alert.

For stale projections, keep PostgreSQL authoritative, disable the affected read surface, and retain immutable evidence. Verify the OpenSearch mapping/marker or Neo4j constraints with the separate init authority; never grant DDL to a runtime worker. Rebuild from version-pinned discovery snapshots or runtime-raw object versions, compare scope/source/generation-keyed counts and content digests, then re-enable. Do not replay provider mutations or surface stale OpenSearch/Neo4j data as authoritative truth.
