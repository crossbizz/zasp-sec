# Production deployment

## Supported topology

Zasp deploys immutable `web`, `agentsec-api`, `agentsec-worker`, `red-team-worker`, `event-ingest`, `gateway-control`, `runtime-gateway`, and `sensor-agent` images. The hosted chart also pins the reviewed free Nango server and OpenTelemetry Collector Contrib dependency images. Web and API use the product TLS ingress. A separate bounded runtime ingress on the same TLS origin routes only the private gateway-control and sensor heartbeat/event paths, with a 64 MiB limit isolated from the 16 KiB product API limit. Scheduler, outbox, discovery, Red Team, projection, and runtime pipeline workers expose only private health, readiness, and metrics port 8081. Nango, the Red Team target adapter, and the Collector use private ClusterIP Services only.

The supported hosted profile is `values-saas.yaml`. Single-tenant requires its own release evidence before use. The `customer_edge` profile renders a database-free runtime gateway, a sensor-agent DaemonSet with a non-root consumer, and Tetragon 1.8.0. It uses a durable policy-cache PVC and node-local sensor state, with bounded egress, no cloud identity and no public ingress. Only Tetragon’s `mount-bpf-fs` init container runs with `privileged: true`.

## Build and attest

Use the repository root as the build context. Supply the reviewed version to every Go build and record all eight resulting product digests. Record the two reviewed dependency digests from `global.images.nango` and `global.images.otelCollector` with the same release evidence:

```sh
docker build --pull --build-arg VERSION="$REVIEWED_SHA" -f deploy/production/api.Dockerfile -t "$API_IMAGE" .
docker build --pull --build-arg VERSION="$REVIEWED_SHA" -f deploy/production/worker.Dockerfile -t "$WORKER_IMAGE" .
docker build --pull --build-arg VERSION="$REVIEWED_SHA" -f deploy/production/redteam-worker.Dockerfile -t "$RED_TEAM_WORKER_IMAGE" .
docker build --pull --build-arg VERSION="$REVIEWED_SHA" -f deploy/production/event-ingest.Dockerfile -t "$EVENT_INGEST_IMAGE" .
docker build --pull --build-arg VERSION="$REVIEWED_SHA" -f deploy/production/gateway-control.Dockerfile -t "$GATEWAY_CONTROL_IMAGE" .
docker build --pull --build-arg VERSION="$REVIEWED_SHA" -f deploy/production/runtime-gateway.Dockerfile -t "$RUNTIME_GATEWAY_IMAGE" .
docker build --pull --build-arg VERSION="$REVIEWED_SHA" -f deploy/production/sensor-agent.Dockerfile -t "$SENSOR_AGENT_IMAGE" .
docker build --pull -f deploy/production/web.Dockerfile -t "$WEB_IMAGE" .
npm run production:release:gate
```

The hosted chart needs a ninth product image that this list omits: `attack-lab-runner`, built from `deploy/production/attack-lab-runner.Dockerfile` with the same `VERSION` argument (`global.productImages.attackLabRunner`). `./zasp --profile aws install images` builds and pushes all nine and writes their digest references in the chart's shape; see [the administrator guide](../getting-started/administrator.md#install-on-aws-production).

The required CI gate scans all tracked Git history with the pinned Gitleaks version, produces and license-checks npm and shipped Go-package SPDX inventories, and checks every Docker `FROM` by exact manifest digest. The protected promotion job verifies independent advisory-intake, candidate-build and scanner signatures, checks the exact lockfile, rendered images and binaries, and enforces the severity and expiry policy. Missing evidence blocks promotion. [Configure the release evidence workflow](release-advisories.md). The release system must also create an SPDX SBOM for each built image, scan the built image digests, reject critical/high findings without an approved exception, sign the digests, and retain provenance. The repository gate does not claim that an unbuilt image was scanned.

## Configure

Create secret values only in the approved secret manager. Helm values contain object names and credential references, never values. Every PostgreSQL principal has its own DSN object and service account. Discovery receives only its queue, evidence bucket/KMS key, connector references, and explicit web identity. Risk is DB-only. Graph and search use separate runtime and schema-init authorities. Task 6 adds a distinct runtime-events queue/DLQ, versioned runtime-raw bucket and KMS key, runtime OpenSearch index, and a non-union role for ingest, gateway control, outbox, coordinator, archive, index, correlation, projection, and completion. Web and the recurring canary receive no cloud identity, and application containers disable ambient service-account tokens. Configure exact TLS host, certificate secret, trusted ingress CIDRs, fixed provider/dependency CIDRs, immutable implementation versions, and immutable product image digests. `global.publicOrigin` must equal `https://<ingress.host>` exactly. Before rendering a release, copy Terraform's exact `s3_cidr_snapshot` output into the release `awsS3CIDRs` field. Native Kubernetes NetworkPolicy cannot reference the AWS-managed S3 prefix list, so these regional public destination CIDRs are required even though the S3 gateway endpoint keeps the traffic on the AWS network. Recreate and review the snapshot after AWS changes the endpoint ranges; never replace it with `0.0.0.0/0` or a manually aggregated supernet.

### Schema installation

The product database defaults to Supabase. Populate the existing operator and service DSN secrets with connections to the same dedicated Supabase database. Use TCP on port 5432 with the direct endpoint or the shared Session pooler. Set `database.provider: neon` or `database.provider: postgres` to use another provider and supply its DSNs. [Database setup](baseline-schema-install.md#requirements)

The hosted chart's schema job has two forms, selected by `schema.install`.

| `schema.install` | What the job runs | Database role |
| --- | --- | --- |
| `baseline` (default) | `ensure-baseline`, followed by the verifier registrations | `zasp_operator`, not a superuser |
| `chain` | The historical migration chain: `up-to-<schema.expectedVersion>` and the release-specific registrations described below | A PostgreSQL superuser |

Use `baseline` for every new installation. It is the only form that works on managed PostgreSQL. [Installing the product schema](baseline-schema-install.md) describes the installer, its requirements and its refusals. `chain` is kept for the historical rollout phases in the table below and is never selected unless a release sets it.

#### What the baseline job does

The job is the `pre-install,pre-upgrade` hook `agentsec-schema-v<schema.expectedVersion>`. It runs these commands in order and stops at the first failure:

1. `agentsec-migrate ensure-baseline` installs an empty database, upgrades an intact supported predecessor in place, or verifies an already-current catalog. It refuses unknown artifacts and catalog drift. [Supported schema upgrades](baseline-schema-install.md#upgrading-an-existing-baseline)
2. `register-authorization-verifier`, `register-worker-authorization-verifier`, `register-compensation-authorization-verifier` and `register-approval-maintenance-verifier` run on every install and upgrade.
3. When `schema.registerIdentityVerifiers` is `true`, the job also runs `register-identity-session-verifier` and `register-identity-webhook-verifier`.

The job does not run `register-temporal-executor-principals` or any `up-` command: the baseline already binds its service logins. The audit-export, compliance-export, Attack Lab reconciler and test reconciler workloads are limited by the chart to schema 58 and earlier, so their registration commands are never part of a baseline job.

#### Before the first install

1. Create the `zasp_operator` role and the empty database as [the installer requires](baseline-schema-install.md#requirements). On managed PostgreSQL the administrative role is not a superuser and needs the `GRANT` shown there before `CREATE DATABASE`. Store the operator DSN as the Secrets Manager object named by `secrets.migrationPostgresDSNObjectName`. The DSN's user must be `zasp_operator`; the chart refuses any other `databasePrincipals.migration`.
2. Create these Kubernetes Secrets in the release namespace. The job is a pre-install hook, so they must exist before `helm upgrade --install`:

   | Secret | Key | Content |
   | --- | --- | --- |
   | `authorizationTemporal.forwardKey.secretName` | `seed` | Worker authorization key |
   | `authorizationTemporal.compensationKey.secretName` | `seed` | Compensation authorization key |
   | `approvalMaintenance.key.secretName` | `seed` | Approval-notification delivery key: exactly 32 raw bytes |

3. Set the release values:

   | Value | Setting |
   | --- | --- |
   | `database.provider` | `supabase` (the default), `neon`, or `postgres` |
   | `schema.install` | `baseline` (the default) |
   | `schema.expectedVersion` | `61` |
   | `runtime.sessionSearchPhase`, `rollout.discoveryScheduleReplayPhase` | `precision-intake`, `active` |
   | `authorizationTemporal.profile` and its Secrets, ConfigMaps and roles | The named current profile. The baseline requires it: it supplies runtime services, the worker keys and the permission projector. |
   | `runtimeServices.*` | As in [the Temporal and OpenFGA guide](temporal-openfga.md) |
   | `approvalMaintenance.profileChecksum` | Output of `agentsec-migrate approval-maintenance-checksum` from this release's API image |
   | `approvalMaintenance.dsnSecret` | Name of a Kubernetes Secret created in step 5 below |
   | `schema.registerIdentityVerifiers` | `false` until the first Organization exists |

   `databasePrincipals.*` and the four `authorizationTemporal.*Principal` values default to the fixed baseline names (`zasp_operator` and `zasp_svc_*`). Leave them unset.

The chart refuses to render a baseline release that lacks the profile, the operator name, the checksum or either approval-maintenance Secret name.

#### After the first install

The first `helm upgrade --install` runs the schema job before any workload starts. The workloads cannot become ready yet, because the service logins have no passwords and no Organization exists. Run it without `--atomic` and `--wait` this once, or expect the wait to time out, then complete these steps:

4. As the operator, set a password on each `zasp_svc_*` login and store each DSN where the chart reads it: the `secrets.*PostgresDSNObjectName` objects, and the Kubernetes Secrets named by `authorizationTemporal.executorDSNSecret`, `compensationDSNSecret` and `adapterDSNSecret` (key `postgres-dsn`).
5. Create the Kubernetes Secret named by `approvalMaintenance.dsnSecret` with key `postgres-dsn`. It holds the DSN of `zasp_svc_approval_maintenance`, with the same host, database and parameters as the Security Agent API DSN. The API refuses a DSN that differs in any of those or that reuses another login.
6. Create the first Organization with [`zasp-bootstrap`](first-organization-bootstrap.md), using the operator DSN. Store the provider Organization reference it prints as the Secrets Manager object named by `secrets.stytchOrganizationIDObjectName`.
7. Set `schema.registerIdentityVerifiers: true` and run `helm upgrade` again. The schema job then registers the identity session and webhook verifiers. Keep the value `true` afterwards: registration with unchanged inputs changes nothing.

The chart does not run `zasp-bootstrap` and does not set login passwords.

Alternatively, install the schema yourself before the first Helm install, as [the installer guide](baseline-schema-install.md#install) describes, then do steps 4 to 6 and install the chart once with `schema.registerIdentityVerifiers: true`. The job then finds the baseline installed, verifies it and runs the registrations. The production Neon project was installed outside the chart in this way. To run the registrations yourself as well, see [Registering the verification keys by hand](baseline-schema-install.md#registering-the-verification-keys-by-hand).

Neither sequence has been run end to end against a cluster. On 2026-11-14 the second sequence was run by hand, without the chart, against a Neon development branch over the WebSocket transport: a new database, `install-baseline`, the 31 passwords, the four registrations, `zasp-bootstrap`, and the two identity registrations. The API and the scheduler, outbox and discovery workers of the [local stack](../../deploy/local/real-stack/README.md) then reported ready against it.

#### Settings the chart supplies on the baseline

| Setting | Workloads |
| --- | --- |
| `ZASP_APPROVAL_MAINTENANCE_PROFILE_CHECKSUM` | Every workload that connects to Temporal and OpenFGA: the API, the discovery scheduler and worker, the Security Agent worker, the Red Team worker and adapter, and the permission projector. A process without runtime services refuses this setting, so the other workers do not receive it. |
| `ZASP_APPROVAL_MAINTENANCE_POSTGRES_DSN` | The API only |
| `ZASP_APPROVAL_MAINTENANCE_KEY_FILE` | The API and the schema job. An init container copies the key into memory as a 0400 file owned by the process user, because the API and the registration command refuse the symbolic link a Secret volume serves. |
| `ZASP_POSTGRES_TRANSPORT` | Set from `postgres.transport` (empty by default) on the schema job, the API, every `agentsec-worker` Deployment except the export and reconciler workloads that exist only up to schema 58, the Red Team adapter, the Attack Lab proxy and the permission projector |

`postgres.transport: websocket` also adds the NetworkPolicy `postgres-websocket-egress`, which lets every pod labelled `app.kubernetes.io/part-of: zasp` reach `network.postgresCIDR` on TCP 443. Event ingest and gateway control do not support this transport and keep using port 5432, so a network that blocks 5432 cannot run them. Set the transport at the first install: a NetworkPolicy added by an upgrade is applied after that upgrade's schema job has run.

#### The permission projector

The profile renders the CronJob `zasp-authorization-projector`. Every minute it runs `zasp-authorization-reconcile --mode reconcile --limit 20 --timeout 2m` with the outbox login, and overlapping runs are forbidden. The projector applies permission changes to OpenFGA. A newly added administrator sees **Logging in** while the browser retries automatically and waits for the next pass, normally within about a minute. If **Session unavailable** appears after those retries, choose **Retry**. The chart has no other projector and none runs without the profile.

#### What has been checked

| Check | Result |
| --- | --- |
| `helm lint` and `helm template` of a baseline release through `renderRelease`, with Helm 3.16.4 | Rendered and accepted by the release contract on 2026-11-13, with and without `schema.registerIdentityVerifiers` |
| The job's shell control flow, against a stand-in for `agentsec-migrate` | Empty, installed, changed-database and failed-registration cases behave as described above |
| Applying a baseline release to a cluster | Not done |
| Running the rendered job against PostgreSQL | Not done. The same command sequence runs in [the local real stack](../../deploy/local/real-stack/README.md) outside Kubernetes. |
| The approval-maintenance key and DSN wiring in a running API pod | Not done |
| `postgres.transport: websocket` | Rendered only. The release contract does not accept this option yet. |
| Terraform in `deploy/staging` | Checked statically on 2026-11-13, not applied. `schema_install = "baseline"` (the default) fixes the login names to `zasp_operator` and `zasp_svc_*`, and the named profile adds Secrets Manager entries for the approval-maintenance key and DSN. The `helm_values` output carries the chart values Terraform determines. See [the AWS runbook](production-aws-runbook.md). |

### Historical chain phases

The rest of this section, up to the Helm commands, describes `schema.install: chain`. The release renderer selects it for every schema below 61.

The release renderer accepts these exact `schema.expectedVersion` and `runtime.sessionSearchPhase` pairs. Its default remains schema 49 compatibility; schema 51 is explicit, not a default upgrade.

| Schema | Session search phase | Runtime selection |
| --- | --- | --- |
| 48 or 49 | `compatibility` | API and index worker use target v1; 32 hosted Deployments |
| 50 | `backfill` | Add the independent v2 index worker/init Job; API stays on v1; 33 hosted Deployments |
| 50 | `query` | Keep both index workers; API selects target v2 |
| 51 | `precision-consumers` | Dual-schema outbox/coordinator, archive v2, correlation v4, projection/completion v3 and side index v2; intake stays v1 |
| 51 | `precision-intake` | Same consumers, images and resources as `precision-consumers`; only intake changes to v2 |
| 52 or 53 | `precision-consumers` or `precision-intake` | Preserve the selected precision phase; schema52 adds audit-export authority and schema53 adds durable Security Agent budgets. Export workloads remain explicitly opt-in. |
| 54 | `precision-consumers` or `precision-intake` | Preserve the selected phase and audit-export opt-in; add scoped Security Agent trigger/rationale projection and application-pinned54 readiness. |

Schemas52,53 and54 require explicit `up-to-52`, `up-to-53` or `up-to-54` migration targets.
When audit exports are enabled, the hook runs the selected target, registers
the configured discovery API login for export capability, registers the two
export worker logins, then configures the selected policy with its
expected predecessor. Every step must succeed. The rendered API and export
worker schema annotations must match that target. The default remains49;
Schemas53 and54 accept only the two precision phases and do not change intake
selection implicitly.

This manifest support is not live rollout authorization. Verify compatible
worker/API images, registered identities, compiled readiness and retained-work
rollback gates before applying53 or54. Audit-export API capability registration is
a separate gate: worker registration and policy configuration do not grant API
access. The explicit `register-audit-export-api` command reads
`ZASP_DISCOVERY_API_DB_PRINCIPAL`; it must be an existing, separately registered
discovery API login. The command creates no login and adds no role grants.
The Runner binds exact compiled52/53/54 release readiness before and after SQL
authorization. Missing or rejected registration stops the hook. Do not work
around refusal with broader roles. Paid planner dispatch also requires verified cost
authority; a schema upgrade does not supply pricing or a tenant budget.

Schema54 exposes optional run context only for an exact `X-Zasp-Run-Context: v1`
request. Older response shapes remain unchanged. Use matching reviewed API,
worker and migration images; registered consumer and manifest tests do not prove
that every historical binary is safe on54, or that a live rollout is complete.
Run-context summaries are server-redacted explanations, not authorization.

Complete and verify the schema-50 query cutover before entering either schema-51 phase. Installing schema 51 itself routes newly first-committed OTLP `runtime-event-v1` batches to archive/index/correlation/projection/completion versions `1/1/3/2/2`, even while intake stays v1. Previously accepted tuples stay unchanged. Old correlation/projection/completion readers leave that new semantic work queued until the superset readers are ready; the migration hook is not a zero-downtime guarantee.

Before V2 intake or source activation, require zero old coordinator replicas, ready/current consumers, verified provider checkpoints and explicit source configuration. A manifest or selector value does not establish those conditions or authorize the transition. The [precision rollout evidence](../internal/2026-09-11-precision-rollout-evidence.md) records this boundary and rollback refusals: retained V2 authority or pending, retryable or leased OTLP `3/2/2` work can prevent schema-51 rollback. The CLI exposes no schema-51 down command; preserve incompatible retained work and follow the [rollback runbook](backup-restore-rollback.md).

`agentsec-migrate up-to-48`, `up-to-49`, `up-to-50` and `up-to-51` select the exact guarded migration target and register release principals. Plain `up` still stops at 49. With `schema.install: chain` the chart uses `up-to-<schema.expectedVersion>`; schema installation alone does not authorize a query cutover or producer activation. The [cutover design](../internal/2026-09-11-sandbox-query-cutover-design.md) requires verified release provenance and receipt/provider/consumer checks. Its tested adapters do not yet provide a trusted live entry point.

The corresponding process selectors are closed values: `ZASP_RUNTIME_SESSION_INDEX` is `zasp-runtime-sessions-v1` or `zasp-runtime-sessions-v2`; `ZASP_RUNTIME_INGEST_SCHEMA` and coordinator/runtime-outbox `ZASP_RUNTIME_DELIVERY_SCHEMA` accept `runtime-event-v1` or `runtime-event-v2`. Empty process values retain v1 behavior. Use the reviewed phase manifest to keep these selections paired; arbitrary mixed selections are rejected.

Render and review before applying. These commands are not authorization to advance a live phase:

```sh
helm lint deploy/staging/product -f deploy/staging/product/values-saas.yaml -f release-values.yaml
helm template zasp deploy/staging/product --namespace agentsec -f deploy/staging/product/values-saas.yaml -f release-values.yaml > rendered-release.yaml
helm upgrade --install zasp deploy/staging/product --namespace agentsec --create-namespace --atomic --timeout 15m -f deploy/staging/product/values-saas.yaml -f release-values.yaml
```

The schema-60 automatic-discovery schedule/replay release is the exception to
the direct `helm upgrade` command above. Do not apply schema 59 or 60 directly.
Use the guarded transition below after separately reviewing both rendered
manifests and recording the immutable scheduler image and namespace UID:

```sh
node deploy/production/discovery-schema60-transition.mjs \
  --kubeconfig /absolute/path/to/kubeconfig \
  --context production \
  --namespace agentsec \
  --namespace-uid recorded-namespace-uid \
  --release zasp \
  --chart "$PWD/deploy/staging/product" \
  --values "$PWD/deploy/staging/product/values-saas.yaml" \
  --values /absolute/path/to/release-values.yaml \
  --scheduler-image registry.example/agentsec-worker@sha256:reviewed-digest
```

Set `database.provider: postgres` or `database.provider: neon` for this historical migration-chain release in the reviewed release values file. New Supabase installations use the baseline job.

The command performs two atomic Helm applications. It first installs the
schema-59 maintenance phase and then reads the live cluster. It refuses to
continue unless the namespace identity is unchanged, the scheduler Deployment
is observed at zero replicas on schema 59 with the reviewed digest, every
scheduler pod (including terminating pods) is absent, and the scheduler HPA is
absent. Only then does it apply schema 60. It finishes by requiring two ready
schema-60 scheduler pods running that digest and the restored HPA. Any rejected
observation stops the transition before the next phase. Do not bypass this
guard after a failure; investigate the live state and rerun the entire command.

### Configure Generic Webhook

Generic Webhook requires the v36 migration, included in every supported release phase above. Connections accepts one saved
HTTPS destination with a public hostname, default HTTPS port or explicit 443,
and no query, fragment, user information, or parent-directory path. Root URLs
are sent as `/`. Configure the exact approved public destination ranges in
`ZASP_FINDING_TICKET_EGRESS_CIDRS`; every resolved address must be allowed.
The sender pins the selected address and verifies TLS for the destination host.
Redirects and private or non-allowlisted destinations are rejected.

Provision 32–4,096 bytes of signing material in the approved Secrets Manager
prefix. If `ZASP_CONNECTOR_SECRET_PREFIX` is `zasp/production/connectors/oauth`,
then `secret_ref_notifications` resolves to
`zasp/production/connectors/webhook/notifications`. Save only the reference in
Connections. Never put secret bytes in Helm values, URLs, or action inputs.

Use **Test signed delivery** after saving configuration. The fixed
`integration.webhook.test` JSON body includes the tenant scope, integration
version, delivery ID, and timestamp. Verify `X-Zasp-Signature` as
`sha256=<hex HMAC-SHA256 of the exact request bytes>`, compare it in constant
time, and deduplicate `X-Zasp-Delivery-ID` before processing. The receiver must
return HTTP 204 with an empty body. Reject signatures before processing events.

The UI reports `signed` only when Zasp signed the request and the endpoint
accepted it. This does not prove the receiver verified the signature. Missing
secrets, timeout, TLS, destination, and response failures remain `unconfirmed`.
Retry a lost response with its retained key; do not create a new operation.
Changing integration configuration invalidates the displayed test evidence.
Migration rollback refuses to drop delivery history once any test is recorded.

When a provider closes a finding ticket, send `POST /api/v1/webhooks/finding-ticket` with an `application/json` body of at most 4,096 bytes. Set `version` to `1`, `event` to `finding.ticket.closed`, and `closed_at` to the RFC 3339 closure timestamp. Include the original Zasp `delivery_id` and the exact provider `ticket_id` returned when the ticket was created.

Sign the exact request bytes with the current ticket route's webhook secret. Send `X-Zasp-Signature` in the `sha256=<hex HMAC-SHA256>` format and `X-Zasp-Payload-Digest` in the `sha256:<lowercase hexadecimal SHA-256>` format. Set `X-Zasp-Delivery-ID` to the same `delivery_id` as the signed body. An accepted event and its exact replay return HTTP 204. An unauthorized or mismatched event returns HTTP 401. Retry the same signed bytes after a temporary HTTP 503. A closure records the provider's delivery state. The finding still needs independent production verification.

#### Connect a Linear project for finding tickets

Run the bridge as an operator-managed process for one Zasp Environment and one approved Linear project. Use an Environment whose Generic Webhook destination is dedicated to finding tickets. Use a dedicated Linear OAuth grant that can read the organization, team and project and create issues there. Select the initial Linear assignee for that project. Subsequent reassignment happens on the same Linear issue. The Zasp finding and Linear issue retain their own owner settings.

Build `./cmd/zasp-linear-ticket-bridge` from the `services/platform` module. Start the binary with `-config /etc/zasp/linear-ticket-bridge.json`. It listens on `127.0.0.1:8088` by default and `-port` selects another loopback port. Put it behind an HTTPS reverse proxy. Expose only `POST /zasp/finding-tickets` to the Zasp API and `POST /linear/issue-events` to Linear. The process needs TLS egress to `api.linear.app` and to the configured Zasp origin. Keep provider and product signing files readable only by the service identity. Use the exact signing bytes from each system.

Set these fields in the configuration file.

```json
{
  "organization_id": "<Zasp organization ID>",
  "workspace_id": "<Zasp workspace ID>",
  "environment_id": "<Zasp environment ID>",
  "product_origin": "https://zasp.example.com",
  "linear_workspace": "<workspace URL slug>",
  "linear_organization_id": "<Linear workspace UUID>",
  "linear_team_id": "<Linear team UUID>",
  "linear_project_id": "<Linear project UUID>",
  "linear_assignee_id": "<Linear assignee UUID>",
  "linear_access_token_file": "/etc/zasp/secrets/linear-access-token",
  "linear_webhook_secret_file": "/etc/zasp/secrets/linear-webhook-secret",
  "product_webhook_secret_file": "/etc/zasp/secrets/zasp-webhook-secret"
}
```

Set the Environment's Generic Webhook destination to the bridge's HTTPS `/zasp/finding-tickets` URL. Allow its exact public destination ranges and use the product secret reference that contains the bytes mounted as `product_webhook_secret_file`. Run **Test signed delivery**. In Linear, enroll an Issue webhook for the approved team at the HTTPS `/linear/issue-events` URL and provide its independent signing secret. The bridge checks the signed organization and timestamp and reads current issue status within the configured project before submitting a closure to Zasp.

From Findings, create a ticket and open the retained issue link. Restore a revoked Linear grant with the same organization, team and project and restart the process with the new token. Use the original ticket request when recovering an interrupted delivery. The bridge locates the issue by the canonical delivery UUID and preserves a provider-side reassignment. Confirm that closing the issue records a verification request while independent production evidence is pending.

Set the optional `reconciliation_directory` to an absolute, private directory on durable storage to recover from missed issue updates. The bridge retains each verified ticket delivery before returning its acknowledgement. On startup and once a minute, it checks up to four due deliveries for current closure in the same Linear workspace, team and project. Only a currently authorized Zasp callback completes reconciliation. Already acknowledged closures remain in the private journal. Existing tickets can enter the journal only when their original signed delivery reaches the bridge.

#### Send a scoped period export to a SIEM

In **Compliance**, capture a Code-to-cloud period snapshot for the selected Environment and record its ID. Build `./cmd/zasp-siem-publish` from the `services/platform` module on the operator-managed Linux delivery host. Run `zasp-siem-publish -config /etc/zasp/siem-publisher.json -snapshot-id <snapshot-id>` after the SIEM owner authorizes the fixed HTTPS endpoint and signing key.

Set `organization_id`, `workspace_id`, `environment_id`, and `export_actor` to the snapshot's exact scope and requesting principal. Set `product_origin` to the Zasp HTTPS origin and `product_session_file` to the absolute path of a private regular file containing the current `__Host-zasp_session` cookie value for the export actor. Set `destination` to the single approved HTTPS intake URL, `signing_key_file` to the file containing the 32–4,096 shared key bytes and `receipt_directory` to a private absolute directory on durable storage. Keep the same endpoint and directory for retries. The publisher reads the original snapshot through the product API, then rechecks access to each linked finding before sending its versioned event. Each event contains the finding and Environment IDs, event time and permission-checked Zasp link. The original report and provider error bodies stay outside the SIEM event and receipt.

Verify `X-Zasp-Signature` over the exact POST body and deduplicate `Idempotency-Key` against the body's `event_id`. Return HTTP 200 with `application/json` and both `event_id` and `receipt_id` to acknowledge an accepted event. The publisher records HTTP 202 or 204 as sent while awaiting acknowledgement. HTTP 400, 413 or 422 records a failed delivery with the status code. Re-run the command against the same unexpired snapshot to recover pending acknowledgements. If a finding read fails, its receipt keeps `source_access_unconfirmed` without using a provider attempt. Restore current product access before retrying. The local receipts retain `queued`, `sent`, `acknowledged`, or `failed` state and retry with the same event ID.

#### Send period evidence to a Drata control

Enable this delivery after the buyer selects Drata and approves the destination control. In Drata, create a dedicated Custom Connection with one workspace and one custom resource. Configure a published custom monitoring test for that resource and map the test to the approved control only. The resource schema accepts strings `id`, `schema`, `control_id`, `evidence_scope`, `period_start`, `period_end` and `captured_at`, plus integers `eligible_assets`, `assessed_assets`, `unknown_assets` and `scoped_exceptions`. Limit the dedicated grant to reading the connection and monitoring test and upserting the custom data record. [Drata Custom Connections](https://developers.drata.com/developer-portal/v2/recipes/custom-connections/) [Drata control mapping](https://help.drata.com/en/articles/11825614-part-3-create-run-and-map-a-custom-test)

In **Compliance**, select the period, capture the evidence and record the snapshot ID. Build `./cmd/zasp-drata-evidence` from the `services/platform` module. Run `zasp-drata-evidence -config /etc/zasp/drata-evidence.json -snapshot-id <snapshot-id>` from the operator-managed delivery host.

Set `organization_id`, `workspace_id`, `environment_id` and `export_actor` to the authorized snapshot's exact scope and principal. Set `product_origin` to the Zasp HTTPS origin and `product_session_file` to the absolute path of a private regular file containing that principal's current `__Host-zasp_session` cookie value. Set numeric `drata_workspace_id`, `drata_control_id`, `drata_test_id`, `drata_connection_id` and `drata_resource_id` from the approved mapping. Use the workspace-scoped `testId` field for `drata_test_id`. Set `drata_token_file` to the dedicated Drata Bearer credential file. The command reads the authorized snapshot, checks the resource and current control mapping and revalidates the exact snapshot before sending the SOC 2 Security finding-review coverage counts and selected period to Drata. [Monitoring test reference](https://developers.drata.com/openapi/reference/v2/tag/Monitoring-Tests/) [Drata record upsert](https://developers.drata.com/openapi/reference/v2/tag/Custom-Data-Records/)

Keep the original snapshot ID and mapping for retry during the snapshot's seven-day window. Restore a revoked Drata grant by replacing its credential file. Restore expired product access with the original export actor's current session. Then rerun the command with the same snapshot ID. The stable record key lets Drata reconcile repeated delivery to one provider record ID. Save the returned JSON receipt and confirm the record is visible under the approved monitoring test and control in the partner workspace.

### Configure Red Team

Red Team has three distinct service accounts, PostgreSQL principals, and DSN objects: outbox, Promptfoo worker, and target adapter. Its `agentsec-red-team-tests` queue and DLQ use the isolated Red Team KMS key. Normalized immutable evidence uses the versioned Red Team evidence bucket and the same isolated key. Do not reuse discovery, runtime, API, or migration identities.

Provision the adapter token as 64–16,384 non-whitespace bytes. Provision the adapter certificate object as a PEM chain whose leaf is currently valid for `agentsec-red-team-adapter.agentsec.svc.cluster.local` and whose trust root is included; provision the matching PEM private key separately. A same-UID, non-root init container reads the named files from its isolated read-only CSI mount, copies only those files into a memory-backed `emptyDir`, and sets mode 0400. Runtime containers mount only that private copy; the worker receives only the token and certificate chain as `NODE_EXTRA_CA_CERTS` and never mounts the adapter private key or CSI source. Rotation requires a controlled pod rollout because the private files are materialized at pod start.

Every target credential is an opaque binary Secrets Manager value under `zasp/red-team/targets/<id>`, between 32 and 4,096 bytes. The target adapter role can read only that prefix. Before promotion, populate `zasp/red-team/targets/readiness-0001`, then use the migration identity to call `zasp_attack_lab_register_credential_binding` with the exact tenant scope, discovered target ID, opaque `ref:red-team/readiness-0001` reference, credential class, monotonic version, SHA-256 digest of the provisioned secret version, and an expiry no more than 90 days away. Runtime API, controller, proxy, and outbox identities cannot call this function. Rotation uses the same function with the next version; decommissioning calls `zasp_attack_lab_revoke_credential_binding` with the exact scope, binding ID, and current version. Both functions serialize the tenant target/reference, validate the live discovered target, and return a redacted replay-aware descriptor. Prove the target endpoint certificate, DNS answers, and every allowed address are contained by the reviewed public target CIDRs. Arbitrary destinations, prompts, production environments, production-write credentials, shell access, redirects, and provider response text are rejected. A missing, expired, revoked, or drifted target credential, queue, bucket, key, release fingerprint, or principal keeps the corresponding pod unready and prevents claims.

### Configure private Nango

Create `nango.storageSecretName` before the Helm release. It must contain only `database-url`, `encryption-key`, and `service-key`. Generate `service-key` as a random UUID version 4 (on Linux, `uuidgen --random`); the chart uses it as Nango's managed production key and mounts that key into the product API and, when enabled, the SaaS discovery worker. The database URL must select a dedicated PostgreSQL role and database on port 5432 and have exactly one query parameter, `sslmode=verify-full`. Nango's startup guard rejects missing, duplicated, downgraded, or extra TLS parameters and rejects different main/records URLs before database I/O. The exact pinned image proof runs both Nango database configurations through its bundled PostgreSQL driver, then proves a trusted certificate and matching hostname connect while a wrong hostname and an untrusted certificate fail. Do not place secret values in Helm values or a rendered manifest. Set `nango.databaseEgressCIDRs` to nonoverlapping RFC 1918 database snapshots with prefixes from `/24` through `/32`. Set `nango.providerEgressCIDRs` to nonoverlapping public provider snapshots with prefixes from `/16` through `/32`; loopback, link-local, carrier NAT, benchmark, private, multicast, and larger ranges are rejected.

The chart creates hook-owned migration network and identity resources before it runs one serialized Nango migration from the pinned server image, then starts two free server replicas with startup migration disabled. The server command makes Node PID 1, so Kubernetes `SIGTERM` reaches the pinned `beginShutdown` and database-close handlers. Both database pools require verified TLS and read the same `database-url`; `NANGO_CLOUD` and `NANGO_ENTERPRISE` stay false. The NetworkPolicy admits the product API and, when the SaaS collector is enabled, its discovery worker. Administration stays on the private service. `NANGO_SERVER_URL` and `NANGO_PUBLIC_SERVER_URL` are the product's public `/api/v1/integrations` base so upstream OAuth redirects land on the product callback; `NANGO_PUBLIC_CONNECT_URL` is the private ClusterIP `/connect` base returned only through the authenticated product start flow. The product mounts the private Auth lifecycle for the Slack launch adapter and stores only tenant-bound connection references. The Slack launch adapter checks its configured Nango integration. For the registered SaaS discovery adapters, enable `discovery.saasCollectorVersion: collector_v1` and configure each provider in the same Nango environment. Product code must not invoke or depend on Functions, Webhooks, MCP, RBAC, or Enterprise workers; upstream route presence is not treated as proof of product support. The Nango Service is not part of core readiness, and first-party AWS, Kubernetes, GitHub, and Okta discovery remain usable when Nango is unavailable.

After the first private Nango rollout, use a namespace-scoped port-forward to its ClusterIP service, create the local account, and configure the `prod` environment with one OAuth2 integration whose exact unique key and provider are both `slack`. Register `https://<product-host>/api/v1/integrations/oauth/callback` as the Slack redirect URI and grant the read-only `team:read` scope required by the single allowlisted `team.info` validation call. The product's capability probe authenticates with `service-key`, reads that exact integration, and keeps Slack absent from the public catalog until the environment, key, and integration all agree. OAuth activation then calls `team.info` through the production Nango proxy wrapper, rejects path/host/query/redirect/secret drift, and persists the verified Slack workspace ID with only the tenant-scoped opaque connection reference. For the bundled service, forward `service/nango` in the product namespace from local port 13003 to service port 3003, then call the Nango API at `http://127.0.0.1:13003`. For a separate TLS-protected Nango service, use its port 8443 and service certificate name. [Private API access and provider setup](independent-nango.md#access-nango-and-configure-a-provider)

#### Opt in to GitHub repository assessments

In the hosted chart, set `nango.githubAppSlug` to the approved read-only GitHub App slug. Configure `github-app-oauth` as the integration key and provider in Nango's `prod` environment. Use the same App ID for `connectors.githubAppID` and `discovery.githubAppID` and provision their existing credential references through the connector secret store. Register the GitHub App setup and authorization callback at the product's `/api/v1/integrations/oauth/callback`. Grant Metadata, Contents and Actions read access to the selected repositories. [GitHub discovery integration](../../fern/docs/pages/integrations/github.mdx)

After setting the GitHub App slug, set `connectors.githubInstallationWebhookSecret` to the Secret containing `webhook-secret`. Configure the GitHub App to send installation events to `/api/v1/webhooks/github-installation` using that signing secret. The Secret is mounted only in the API.

Create a ConfigMap in the hosted discovery worker's namespace with key `advisories.json` and the approved npm advisory snapshot. Set `discovery.githubAssessment.advisorySnapshotConfigMap` to its name and `discovery.githubAssessment.advisorySnapshotSHA256` to the 64-character lowercase SHA-256 of the exact bytes. The worker verifies the snapshot before assessing the selected `package-lock.json`.

To qualify a dependency review in Fix, use snapshot format `zasp-npm-advisories-2`. Keep the `matches` array and add a `patches` array. Each patch records `name`, `advisoryId`, `version`, `fixedVersion`, `before` and `after`. Obtain `before` and `after` from approved npm v3 resolution evidence for the exact package index entry, including both registry URLs and SHA-512 integrity values. The worker checks the current entry and the direct dependency pin against the selected Git revision. The proposal covers same-minor patch updates with unchanged dependency metadata. Version 1 snapshots and unsupported changes continue to provide the guided handoff. Drafting requires the separate repository-scoped Fix App grant.

Set `ZASP_GITHUB_FIX_MODE=reconcile` on the API replicas to pause new GitHub drafts while retaining recovery for already submitted attempts. The API mints read-only tokens for the original repository. Retrying the original submission with the same idempotency key can record its existing verified draft. A missing draft leaves the attempt queued. Resume normal draft delivery with `ZASP_GITHUB_FIX_MODE=write` after resolving the incident and verifying the repository grant.

Secret scanning reads a bounded source archive of the selected revision. Approve TLS egress from the discovery worker to `api.github.com` and `codeload.github.com` under the existing connector network policy. Unsupported archive entries leave source coverage partial. Enable scanning with a reviewed worker image carrying pinned Betterleaks v1.10.1 at `/app/betterleaks` and `discovery.githubAssessment.fingerprintKeySecret` set to the Secret containing the 32-byte `fingerprint-key`. This key is mounted only in the discovery worker. [Hosted chart values](../../deploy/staging/product/values.yaml)

An enrolled Linux AMD64 discovery worker can add native checks to its scan-enabled repositories. The restricted site worker refuses both scanner settings. Provision the reviewed Opengrep 2.1.0 and Trivy 0.77.0 executables on read-only storage in the separate discovery worker and set `ZASP_GITHUB_OPENGREP_SCANNER_FILE` and `ZASP_GITHUB_TRIVY_SCANNER_FILE` to the absolute paths. The worker verifies both executable digests and applies the repository selection fence before using its local rule pack. It runs the authored Go TLS rule and the Trivy embedded Dockerfile user policy without provider, module or rule-pack downloads during the scan. The worker stores bounded locations, rule metadata and coverage, including exclusions and unsupported files. Dockerfile findings carry source evidence only. The repository panel reports native coverage when the latest permitted assessment has a receipt. [Opengrep 2.1.0 and LGPL-2.1 license](https://github.com/opengrep/opengrep/tree/v2.1.0) · [Trivy 0.77.0 and Apache-2.0 license](https://github.com/aquasecurity/trivy/tree/v0.77.0)

The repository coverage API includes a scoped `onboarding` summary over the previous 30 days. Setup counts use distinct authorization attempt IDs starting when the installer opens. Direct installation time runs to a confirmed grant. Admin wait uses the verified approval request and the confirmed grant for the same attempt. It reports unresolved requests separately. Baseline outcome counts use each currently authorized repository's first terminal assessment in the cohort. Complete, partial and unknown each have their own count. The p90 complete baseline clock starts at the installation grant used by the job and ends at the first complete assessment of that repository. A clean complete assessment contributes a sample. First owned finding time comes from the commit that records the findings and their confirmed route. The endpoint includes denominators for all timing measures. The summary is unavailable when recorded times are inconsistent or its source window exceeds 256 attempts or 2,000 terminal runs. Evaluate the two-minute median install and ten-minute p90 baseline targets for the agreed repository-size cohort in the partner environment.

Disconnect the exact GitHub integration in **Integrations** to stop queued scans and check publication. After provider revocation is recorded and the Environment's **Data & Retention** policy permits deletion, the installed database owner can call `zasp_code_cloud.purge_retired_github_source` with the Organization, Workspace, Environment and integration IDs. The function checks the elapsed retention window and returns a stable scoped tombstone with the policy version and removed counts. A repeated call returns the same tombstone. Shared findings retain evidence from independent sources. Qualify physical removal from external search and graph storage under the site's retention policy.

For the installed private k3s `zasp` release, review any new GitHub credentials, settings and mounts as part of site chart enrollment. The public evaluation chart uses placeholder GitHub App settings. The site's normal production image handoff reuses its enrolled chart, which keeps the deployment and credential changes under the site's operator approval. [Private site enrollment](https://github.com/crossbizz/zasp-deploy/blob/main/site/provision/README.md) · [Public evaluation entrypoint](../../deploy/kubernetes/zasp/files/entrypoint.sh)

#### Opt in to GitHub pull request checks

After a complete baseline, configure `connectors.githubChecks` for the hosted API and discovery worker. Supply the separately approved read App and Checks App IDs and their `ref:github/checks/` private-key references. The PR-read token is scoped to one repository with Metadata, Contents and Pull requests read permissions. The publication token is scoped to the same repository with Metadata read and Checks write permissions. Branch rule read-back uses a separate token with Administration read. The API mounts only the PR-read App’s signing Secret. Subscribe that App to Pull request events at `/api/v1/webhooks/github-pull-request`. The chart sets a 256 KiB limit for that exact path. [Hosted chart values](../../deploy/staging/product/values.yaml)

With the existing database operator role, register the exact organization, workspace, environment, integration and repository IDs through `zasp_code_cloud.github_set_check_binding`. Supply the read and Checks App IDs and installation IDs. Use an empty branch array and a null budget receipt for advisory operation. Registration requires an active selected repository and its completed baseline. The worker verifies each GitHub installation and each narrowed token again before access. Same-repository pull requests are supported. The repository coverage panel shows pending, complete, partial or unavailable results.

After the partner approves the measured check latency and cost, register the required branch names and the approval receipt ID. Configure the branch rules in GitHub to require the exact app and the check name shown in the repository panel, such as `Zasp required / main`. Zasp posts `Zasp advisory` separately on the head commit. A verified active matching rule marks the branch Required. A denied or stale rule read marks enforcement unverified. Verify through the partner’s normal merge controls that an introduced advisory prevents a regular merge only on the opted-in branch. [GitHub Checks](https://docs.github.com/en/rest/checks/runs) · [GitHub rules for a branch](https://docs.github.com/en/rest/repos/rules#get-rules-for-a-branch)

To pause checks for one repository, call `zasp_code_cloud.github_set_check_binding` with its scope and `enabled_value=false`. Existing check runs remain on their original commits. Update rules in GitHub separately when disabling a required context.

#### Compare triage quality with reviewers

Capture All and Zasp refined in the same authorized workspace and environment, with the same filters and recency setting. Select the top ten groups from each view, or use the same smaller queue size when fewer are available. Sample groups omitted by refinement, including any shadow suppression candidates under review. Retain the original evidence references from the authorized finding response. [Triage acceptance test](../v8/zasp_implementation_plan.md)

Prepare a private snapshot JSON file with `scope` containing `organization_id`, `workspace_id` and `environment_id`. Record `observed_at` and `rule_version`, ordered `baseline` and `refined` arrays of finding IDs, and `groups` with `id` and `evidence_ids`. Add an `omitted` array with `id` and `bucket` for each sampled group. The supported reasons are `awaiting_context`, `fully_suppressed` and `shadow_suppression`. Keep the captured file with the original evidence under the same access controls.

Ask a security lead and an application owner to label each sampled group independently. Create a reviews file with the `snapshot_digest` in `sha256:<hex>` form and the `reviews` array. Each row contains `id` and the available `security_lead` and `app_owner` labels. Each label has `actionable` and `elapsed_seconds`. Run `node scripts/release-security/compare-v8-triage-review.mjs --snapshot <snapshot-file> --reviews <reviews-file>` and retain the report with the snapshot. The report records the reviewed counts, disagreement, investigation time, actionable precision and missed actionable groups. Use the partner results to decide whether a proposed suppression can leave shadow mode.

### Publish a private Slack finding digest

The `zasp-slack-digest` operator command reads an existing code-to-cloud period snapshot through the product API. Enroll one authorized Zasp principal and its verified Slack user in the route. Use a private, unshared Slack channel containing only that user and the digest bot. The bot needs private channel read access and permission to post. The command checks the live workspace, channel and membership and reads the snapshot and each linked finding with that principal's current browser session. Use a separate route and snapshot for each principal. This mode supports up to 12 finding groups in a digest.

Store the route as a private JSON file using format `zasp.slack-private-digest-route.v1`. Set `organization_id`, `workspace_id`, `environment_id`, `export_actor` and `product_origin`. Set `slack_workspace_id`, `slack_channel_id`, `slack_user_id` and `slack_bot_id` to the enrolled IDs. Set `product_session_file`, `slack_bot_token_file` and `receipt_directory` to absolute, private paths. Use `zasp-slack-digest --publish --route <route-file> --snapshot-id <snapshot-id>` for an approved publication. The product session must still belong to the principal who captured the snapshot.

The receipt records the snapshot ID, recipient principal, Slack channel and terminal delivery state. A replay returns the same receipt. If Slack acknowledgement is unavailable, reconcile the unknown receipt in the enrolled private channel before scheduling another publication.

### Configure the Collector

`telemetry.backend=none` is the safe default. It starts the private OTLP receiver and product-pod health endpoint, applies a 384 MiB memory limiter, clears untrusted schema and scope metadata, drops link-bearing spans, allowlists metric names, blanks untrusted log bodies and span/event names, removes unapproved attributes, and batches within fixed limits. The `nop` exporter discards the result. This mode requires no remote credential or remote egress.

For Grafana, set `telemetry.backend=grafana`, an exact `https://otlp-gateway-<stack>.grafana.net/otlp` endpoint, one authorization Secret name, and exact remote CIDRs. For New Relic, set `telemetry.backend=newrelic`, endpoint `https://otlp.nr-data.net`, one authorization Secret name, and exact remote CIDRs. Each Collector egress snapshot must be public, nonoverlapping, and between `/16` and `/32`; private, loopback, link-local, carrier NAT, benchmark, multicast, and broader ranges are rejected. The Secret must contain only `authorization`. Remote exporters use two consumers, at most 256 queued requests, nonblocking overflow, a five-second attempt timeout, and at most 60 seconds of retry. Full queues drop new telemetry instead of consuming unbounded memory or blocking the application. `ZaspOTelCollectorQueueLoss` pages immediately when enqueue failures rise. `ZaspOTelCollectorQueueMetricMissing` pages when the remote queue-capacity series stays absent for ten minutes.

The Collector deployment does not prove that application processes emit OTLP. SDK instrumentation and a live remote-backend trace remain separate release gates.

## Install the Kubernetes sensor

In **Sensors → Enroll sensor**, select Tetragon for the organization, workspace, and environment you intend to monitor. Copy the token and enrollment binding. Extract the installer bundle for the released sensor, enter its directory, and run:

```sh
./zasp sensor install --binding '<enrollment-binding>'
```

The installer shows the Kubernetes context, checks the intake routes, and prompts privately for the token. It creates `zasp-sensor` if needed and stores the token in its `zasp-sensor-token` Secret. The charts install Tetragon and the collector. The collector uploads to `https://app.zasp.dev` by default. Use `--origin` for another HTTPS origin that serves the two event-ingest routes. After the DaemonSets are ready, open the sensor in Zasp and check its heartbeat and event rate.

For automation, pass `--context` and either `--token-file` with a protected file or `--existing-secret` with a Secret that contains the `token` key. A retry reuses the installer-managed Secret for the same enrollment. Token rotation is a separate operation in Zasp, then update the Secret in the cluster.

The installer uses Python 3.9 or later, Helm and kubectl. It resolves the intake host and reads the Kubernetes API endpoints and Linux node addresses to scope network policies. Use `--intake-cidr`, `--api-cidr`, or `--node-cidr` for stable network ranges and `--dry-run` to render both charts before writing to Kubernetes. The same Linux, Kubernetes and Tetragon admission requirements below apply.

Use this installer for clusters whose monitored workloads belong to the same Zasp scope. The collector sends every event that passes its filters to that enrollment.

The **Tetragon runtime sensor** workflow can publish a tested `linux/amd64` image and installer bundle by running it on `main` with publication enabled. The cluster needs pull access to the image in the bundle. When installing from a repository checkout, supply the released image with `--image '<image>@sha256:<digest>'`.

## Install the customer edge

`sensorAgent.sourceProfile` defaults to `tetragon-local-stream-v2` and accepts only that value or explicit `tetragon-local-stream-v3`. The release renderer exposes the same `sourceProfile` option and passes it as `ZASP_LINEAGE_SOURCE_PROFILE` to the lineage producer. V3 retains precise source/process times; selecting it does not establish live enrollment or permission to activate a producer. See the [source startup evidence](../internal/2026-09-11-precision-source-startup-evidence.md) for the tested boundary.

Install the cluster-scoped CRDs and RBAC, and use a dedicated namespace with privileged Pod Security admission for the host-networked Tetragon DaemonSet. The 1.8.0 DaemonSet runs a privileged init container to mount bpffs at `/sys/fs/bpf` with bidirectional mount propagation. The long-running Tetragon container drops all capabilities and adds back `SYS_ADMIN`, `SYS_PTRACE`, `SYS_RESOURCE`, `DAC_OVERRIDE` and `SYSLOG`. It requests `privileged: false` and an `Unconfined` AppArmor profile. The cluster must support the structured `securityContext.appArmorProfile` field (Kubernetes 1.30 or later) and admit those settings on the target Linux nodes. [Upstream 1.8.0 upgrade notes](https://github.com/cilium/tetragon/blob/v1.8.0/contrib/upgrade-notes/v1.8.0.md)

Supply exact immutable `runtimeGateway` and `sensorAgent` image digests, three distinct Secret names, encrypted storage class, the SaaS control-plane CIDRs, Kubernetes API service/control-plane CIDRs, and the customer node CIDRs. `sensorAgent.stateHostPath` must remain `/var/lib/zasp-sensor`. Restrict the host-networked Tetragon pod’s egress to the Kubernetes API and approved operational dependencies using the node security group or host firewall.

The sensor Secret contains one key named `token`. Its value is the exact one-time enrolled 81-byte sensor credential. The chart mounts the Secret read-only in the sensor consumer with file mode 0440 and `fsGroup: 65532`. The separate lineage producer has access to the Tetragon socket and receives no sensor credential. Runtime-gateway credential and policy-key Secrets keep their existing exact keys. The gateway stores the signed policy cache and its incremental decision-evidence database on a private 32 GiB PVC. `ZASP_GATEWAY_EVIDENCE_MAX_BYTES` limits replay-receipt content to 8 GiB. The database separately stops admitting new receipts before 16 GiB of allocated files, leaving at least half of the PVC for LSM/WAL churn, compaction, and the policy cache. The pod uses `fsGroupChangePolicy: OnRootMismatch`; the evidence directory remains 0700 and every database file remains 0600.

The evidence database survives an offline restart and replays cached-policy decisions in order after the exact gateway authority reconnects. It persists a nondecreasing UTC observation floor. A wall-clock rollback makes readiness fail and causes `/v1/evaluate` to return unavailable without adding evidence; service resumes only after the clock reaches the persisted floor. Do not edit the Badger files or change their timestamps, modes, ownership, or directory identity.

Each accepted signed-policy evaluation stores the SHA-256 digest of its exact request and the exact response before returning it. Repeating the same `event_id` and intent returns that response without allocating another replay sequence, including after the event drains or the pod restarts; reusing the ID with changed input fails closed. Completed receipts remain available for the server's 24-hour record window and expire incrementally. Receipt admission is byte-bounded by `ZASP_GATEWAY_EVIDENCE_MAX_BYTES`, not by a fixed daily event count. Callers must create a fresh product ID for each new action and reuse an ID only for an exact retry inside that window.

A decision that reaches 23 hours 59 minutes is still sent to the control plane first. Release v16 returns the previously committed result for an exact lost-response retry even when the original event is now older than 24 hours, but still rejects a new expired event. Only an authenticated `record_window_expired` result whose exact control-plane floor has not advanced enters durable quarantine. A timeout, transport failure, or 5xx response remains pending and retryable. Quarantine makes readiness fail and rejects new evaluations while recordable events retain their evidence.

Resolve quarantine one event at a time. Capture an incident record containing the event ID, request digest, current control-plane floor, and an incident product ID. Scale the Deployment to zero, start one administrative pod with the same immutable image, configuration Secrets, and PVC, then run:

```sh
/app/runtime-gateway acknowledge-quarantine EVENT_ID LOWERCASE_REQUEST_DIGEST CONFIRMED_FLOOR INCIDENT_ID
```

The command rechecks the live credential authority and exact remote floor, then atomically removes only the matching quarantined event and stores a durable acknowledgment. Its canonical JSON result is safe to retry after a lost response. Do not move, copy over, truncate, or recreate the evidence directory to clear quarantine; that would discard the clock floor, replay receipts, and unrelated pending evidence.

Alert at `zasp_gateway_evidence_receipt_utilization_ratio` 0.8 and 0.95, page when `zasp_gateway_evidence_database_utilization_ratio` reaches 0.8, page when the PVC has 25 percent free space or less, page on `zasp_gateway_evidence_quarantined > 0`, and page when `agentsec_ready` is absent or zero. Capacity recovery must come from normal 24-hour receipt expiry or a larger reviewed PVC and byte limit, never manual database-file deletion.

```sh
kubectl create namespace agentsec-edge
kubectl label namespace agentsec-edge pod-security.kubernetes.io/enforce=privileged --overwrite
helm lint deploy/staging/tetragon --namespace agentsec-edge
helm lint deploy/staging/product --namespace agentsec-edge -f deploy/staging/product/values-customer-edge.yaml -f customer-edge-values.yaml
helm upgrade --install zasp-tetragon deploy/staging/tetragon --namespace agentsec-edge --atomic --timeout 15m
helm upgrade --install zasp deploy/staging/product --namespace agentsec-edge --atomic --timeout 15m -f deploy/staging/product/values-customer-edge.yaml -f customer-edge-values.yaml
```

The release renderer checks the vendored `tetragon-1.8.0.tgz` archive against SHA-256 `38a10bca4bffd3efac7cbcc7f99b24dbcd3ef76402aa7bbb72c0b2e2dc0c8111`. The wrapper keeps the file export at `/var/run/cilium/tetragon/tetragon.log`, mode 0644, with four uncompressed 32 MiB rotations. It exports process exec/exit and the file/network kprobes, excluding process arguments and working directories. Metric labels omit pod and binary names.

The live lineage producer reads events through the root-owned Unix socket at `/var/run/tetragon/tetragon.sock`. Preserve its root-owned parent directory and restrict socket mounts to the producer and optional egress-discovery pod. The socket also grants access to Tetragon control methods. The consumer reads the node-local spool and forwards events. Each node writes a bounded report Lease. One elected consumer sends the cluster heartbeat and persists it before transmission so a successor can replay the same sequence after a lost response.

For an existing 1.7.0 deployment, schedule the two Helm upgrades above together. Record both current release revisions first. The producer checks Tetragon’s exact version at startup. While the two DaemonSets roll independently, mismatched nodes can lose readiness and miss live events. Retain `/var/lib/zasp-sensor` for replay of already-spooled records. If either upgrade fails, restore the matching pair of Helm revisions and check coverage on every node before closing the rollout.

Before promotion, require the desired and ready counts to match for both `zasp-tetragon` and `sensor-agent`. In each Tetragon pod, use `tetra tracingpolicy list` to confirm that `zasp-sensitive-file` and `zasp-network-connect` are enabled. Confirm process, file and connection events from a test workload reach the sensor. Verify every `zasp-sensor-node-*` Lease is fresh, exactly one `zasp-sensor-heartbeat-leader` is unexpired, and the SaaS sensor detail advances without drop growth. Test leader failover and the producer's reconnection after Tetragon restarts on a test node. `ZaspSensorAgentNotReady` and `ZaspEdgeDaemonSetUnavailable` must stay clear.

The hosted pre-install/pre-upgrade lifecycle is serialized. The migration service account (-30), secret-provider class (-20), and bounded migration Job (-10) establish the selected exact schema first. Neo4j and v1 OpenSearch init authorities run at -7; phases with target v2 add its separate OpenSearch init Job at -6. They install exact constraints, mappings, and immutable markers before Helm rolls discovery, Red Team, Attack Lab, recovery, projection, gateway-control, ingest, and runtime pipeline Deployments. On the historical chain without the named profile, this hook ordering supports a fresh install without pre-existing Kubernetes Secrets. A baseline install needs the three key Secrets listed under [Schema installation](#schema-installation) first. Both require the Secrets Store CSI driver/provider, exact IRSA trusts, VPC CNI strict pod-network enforcement, and reachable private dependency CIDRs. A failed hook or readiness check blocks promotion. Do not bypass, reorder, or reuse an init identity for a runtime worker.

## Verify and promote

Require every hosted Deployment selected by the phase above to be available, every schema/init Job complete, PDBs, topology spread, HPAs, default-deny NetworkPolicies, and internal Services/ServiceMonitors present. Prove port 8081 is unreachable outside the monitoring namespace and that no worker, recovery worker, Red Team adapter, Attack Lab proxy, Nango, or Collector Service is a LoadBalancer or NodePort. Verify exact identities, schema/principal readiness, Nango database-backed readiness, Red Team queue redrive and target-adapter TLS/readiness, Attack Lab queue redrive, recovery queue redrive and signing authority, versioned evidence bucket, runner/proxy security groups, proxy TLS/readiness, runner namespace/Fargate profile, Collector health and queue metrics, every queue redrive policy, every versioned bucket and KMS key, graph constraints, discovery and runtime search mappings/markers, gateway policy readiness, and the read-only public canary before promotion. Recovery stays inert until its canary gate is explicitly promoted. Capacity/readiness alerts must be healthy; queue and projection lag evidence remains a required external metric gate until each source exports a bounded durable lag series. Record the reviewed Git SHA, eleven image digests, chart fingerprint, init receipts, CI run, public URL, and all external gate results.

Never run this procedure against a shared namespace from a developer harness. The local combined proof owns its PostgreSQL/API/web/Chrome processes and temporary root, fingerprints them, and removes only those resources.
