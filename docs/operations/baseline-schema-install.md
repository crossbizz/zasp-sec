# Installing the product schema (baseline)

`agentsec-migrate install-baseline` installs the complete product schema into an empty PostgreSQL database in one transaction. Supabase is the default provider. The same installer supports Neon and other PostgreSQL servers with the privileges and version listed below.

It replaces the historical migration chain for new installations. The chain needs a superuser and cannot run on managed PostgreSQL: PostgreSQL 16 and later give the role that creates another role an administrative membership the creator cannot remove, and the chain's own checks reject that membership.

## Requirements

| Requirement | Why |
| --- | --- |
| PostgreSQL 16 or later (18 is the reference) | The installer uses PostgreSQL 16 role-membership options. |
| Database collation `C` or `C.UTF-8` | Stored orderings in the schema assume it. |
| A role named `zasp_operator` with `LOGIN`, `CREATEROLE` and `BYPASSRLS`, that owns the database | The schema records this role as the grantor of its privileges, so the name is fixed. It does not need `SUPERUSER` or `CREATEDB`. |
| An empty database | The installer refuses a database that already holds a product schema. |
| The `pgcrypto` extension available | It is a trusted extension, so the database owner can create it. |

Create the operator and database once, as the provider's administrative role:

```sql
CREATE ROLE zasp_operator LOGIN CREATEROLE BYPASSRLS PASSWORD '...';
-- Run this grant when the administrative role is not a superuser.
GRANT zasp_operator TO CURRENT_USER WITH SET TRUE, INHERIT FALSE;
CREATE DATABASE zasp OWNER zasp_operator TEMPLATE template0 LC_COLLATE 'C' LC_CTYPE 'C';
-- Only when the GRANT above was run:
REVOKE zasp_operator FROM CURRENT_USER;
```

The `GRANT` is needed because PostgreSQL 16 and later let a role give a database to another role only if it may `SET ROLE` to it, and the role that creates `zasp_operator` receives administration of it but not that right. Without it `CREATE DATABASE` fails with `must be able to SET ROLE "zasp_operator"`. The `REVOKE` removes only the grant made here; the administrative role keeps the administration of `zasp_operator` that PostgreSQL gave it. A superuser needs neither statement.

On Supabase, run the provisioning SQL while connected to the project's `postgres` database as the administrative `postgres` role. The new `zasp` database provides the required collation and keeps product tables separate from Supabase-managed schemas. It appears in PostgreSQL clients and is accessed through the product's existing service roles. [Supabase custom databases](https://supabase.com/kb/troubleshooting/manually-created-databases-are-not-visible-in-the-supabase-dashboard-4415aa)

Copy the connection host from the project's **Connect** dialog. Use the direct connection if your network supports it, or the shared **Session pooler** on port 5432 for an IPv4-only network. Use the `/zasp` database in both cases. A direct connection authenticates as `zasp_operator` or `zasp_svc_*`. The shared pooler authenticates as `zasp_operator.<project-ref>` or `zasp_svc_*.<project-ref>`. Set `sslmode=verify-full` and point `PGSSLROOTCERT` to the provider CA. The migrator and long-lived service processes require a persistent session, so keep them off port 6543. [Supabase PostgreSQL connections](https://supabase.com/docs/guides/database/connecting-to-postgres)

For a Neon override, create the role and database with SQL as shown and connect to the direct endpoint. The Neon console and API create roles with different privileges.

Check the result as the operator: `select current_user, datcollate from pg_database where datname = current_database()` returns `zasp_operator` and `C`.

## Install

```bash
export PGSSLROOTCERT=/path/to/supabase-ca.crt
export ZASP_POSTGRES_DSN='postgres://zasp_operator:...@db.<project-ref>.supabase.co:5432/zasp?sslmode=verify-full'
/app/agentsec-migrate install-baseline
```

On success it prints `{"artifact":"<sha256>","installed":true}`. It takes a few seconds. If any step fails, nothing is left behind.

With Helm, use `database.provider` to select a provider. For shell commands and installers, set `DATABASE_PROVIDER=neon` or `DATABASE_PROVIDER=postgres` to override Supabase and supply the corresponding PostgreSQL DSNs. Supabase operator commands use `SUPABASE_MIGRATION_DATABASE_URL` when `ZASP_POSTGRES_DSN` is unset. From the repository, `npm run db:migrate` ensures the baseline and `npm run db:verify` checks it.

The installer:

1. Creates the product roles: the non-login authority roles and the 31 service logins (`zasp_svc_api`, `zasp_svc_outbox`, and so on). Service logins are created without passwords and with no privilege beyond membership in their own authority role.
2. Creates every schema, table, function, policy and reference row as the operator.
3. Hands each object to its owning role. For this step only, the operator becomes a member of each owning role and each owning role may create in each schema. Both are removed again before the transaction ends.
4. Seals the catalog (see below) and checks that authorization readiness passes.

Afterwards the operator holds one membership it can use, in `zasp_discovery_authority`, which the registration commands require.

On 2026-11-14 `install-baseline` installed this release's artifact into a new database on a Neon development branch, over the WebSocket transport described below, in 7 seconds. It was run twice: once with the product roles of an earlier installation still in the cluster, and once after they had been dropped.

### After installing

1. Set a password on each service login, as the operator: `ALTER ROLE zasp_svc_api PASSWORD '...';`. `SELECT rolname FROM pg_roles WHERE rolname LIKE 'zasp_svc_%'` lists the 31 logins. Setting a password does not break the seal. `psql` needs port 5432 and cannot use the WebSocket transport; from a network with HTTPS egress only, send the statements through the provider's HTTPS SQL endpoint or SQL console.
2. Register the deployment's verification keys with `agentsec-migrate`, as the operator: `register-authorization-verifier`, `register-worker-authorization-verifier`, `register-compensation-authorization-verifier` and `register-approval-maintenance-verifier`, then, once the first Organization exists, `register-identity-session-verifier` and `register-identity-webhook-verifier`. The settings each command reads are listed under [Registering the verification keys by hand](#registering-the-verification-keys-by-hand). Each registration is safe to repeat with the same keys.
3. Configure approval-notification delivery on the API, the workers and the permission projector: see the approval-maintenance bundle in [Cloud launch configuration](cloud-launch-configuration.md). The API does not report ready without it.
4. Create the first Organization: see [First Organization bootstrap](first-organization-bootstrap.md).

The service logins already hold their database bindings. `register-temporal-executor-principals` is not needed on a baseline installation.

### Registering the verification keys by hand

The Helm chart's schema job supplies these settings itself. When you run the commands yourself, set `ZASP_POSTGRES_DSN` to the operator DSN and:

| Command | Settings |
| --- | --- |
| `register-authorization-verifier` | `ZASP_MIGRATION_DB_PRINCIPAL=zasp_operator`, `ZASP_MIGRATION_TIMEOUT` (for example `5m`), `ZASP_WORKFLOW_SIGNING_KEY` (the API's value) |
| `register-worker-authorization-verifier` | `ZASP_MIGRATION_DB_PRINCIPAL`, `ZASP_MIGRATION_TIMEOUT`, `ZASP_AUTHORIZATION_WORKER_KEY_FILE` |
| `register-compensation-authorization-verifier` | `ZASP_MIGRATION_DB_PRINCIPAL`, `ZASP_MIGRATION_TIMEOUT`, `ZASP_AUTHORIZATION_COMPENSATION_KEY_FILE` |
| `register-approval-maintenance-verifier` | `ZASP_APPROVAL_MAINTENANCE_KEY_FILE` |
| `register-identity-session-verifier`, `register-identity-webhook-verifier` | `ZASP_MIGRATION_DB_PRINCIPAL`, `ZASP_MIGRATION_TIMEOUT`, `ZASP_WORKFLOW_SIGNING_KEY`, `ZASP_DISCOVERY_API_DB_PRINCIPAL=zasp_svc_api`, and the API's values of `ZASP_PUBLIC_ORIGIN`, `ZASP_DEPLOYMENT_MODE`, `ZASP_ORGANIZATION_ID`, `ZASP_STYTCH_BASE_URL`, `ZASP_STYTCH_PROJECT_ID` and `ZASP_STYTCH_ORGANIZATION_ID` (the provider Organization reference `zasp-bootstrap` prints) |

Each key file is named by an absolute path and must be a regular file with mode `0400`, not a symbolic link. The two authorization key files hold 32 to 4096 bytes; the approval-maintenance key file holds exactly 32 bytes.

`ZASP_MIGRATION_TIMEOUT` has no default for the three authorization registrations and the two identity registrations. When it, or any other setting in the table, is missing or malformed, those commands print only `release migration configuration rejected` and exit with status 1, without naming the setting. `register-approval-maintenance-verifier` prints `approval maintenance refused: stage=<stage>` instead.

On 2026-11-14 the four deployment registrations, run by hand this way over the WebSocket transport against a Neon development branch, took about one second each.

### With the Helm chart

The hosted chart's schema job runs `ensure-baseline` as `zasp_operator`, followed by the four registrations of step 2. The command installs an empty database, upgrades an intact supported predecessor or rechecks the current catalog. With `schema.registerIdentityVerifiers: true` it also runs the two identity registrations. It does not set passwords or create the first Organization. [Production deployment](production-deployment.md#schema-installation) lists the values, the Secrets to create first, and what has and has not been checked.

The private k3s `zasp` release runs `ensure-baseline` in its `schema` init container. The protected image rollout pins that container to the same API digest as the main API container. The site installer verifies a PostgreSQL recovery checkpoint before applying the new images. The schema init then uses the installed `zasp_operator` connection and must succeed before the API starts. [Private k3s deployment and checkpoint](release-advisories.md#continuous-deployment-to-private-k3s)

The separate `zasp-core` chart runs `verify-baseline` in its API init container. For that chart, apply the supported operator upgrade before rolling out an API image with a new catalog seal. [Core chart API init](../../deploy/kubernetes/zasp-core/templates/workloads.yaml)

## Connecting to Neon where only HTTPS egress is allowed

Set `DATABASE_PROVIDER=neon` and `ZASP_POSTGRES_TRANSPORT=websocket` on `agentsec-migrate`, `zasp-bootstrap`, the API and the workers to carry the PostgreSQL protocol inside a TLS WebSocket on port 443 of the DSN's host (path `/v2`). Sessions, transactions and authentication retain their PostgreSQL semantics. The server certificate is always verified against the DSN's host, and the standard `HTTPS_PROXY` setting is honoured. The DSN must name a DNS host and use `sslmode=require` or stricter. TCP is the default transport.

With this setting `install-baseline` and `verify-baseline` work from an HTTPS-only network, so the script form below is needed only where WebSockets are blocked too.

## Installing over an HTTPS SQL endpoint

Where port 5432 is not reachable but the provider offers an HTTPS SQL endpoint (Neon does), print the installation as single statements and send them as one transaction:

```bash
ZASP_BASELINE_EXISTING_ROLES=zasp_operator /app/agentsec-migrate baseline-script > script.json
```

`script.json` is a JSON array of about 12,000 statements. Send them in order, in one transaction on one session, as `zasp_operator` (for Neon: one `POST https://<endpoint host>/sql` with `{"queries":[{"query":...,"params":[]},...]}`). The last statement seals the catalog and raises an error unless it is intact and ready, which rolls everything back. `ZASP_BASELINE_EXISTING_ROLES` lists product roles the cluster already has, so they are not created twice. Check the preconditions yourself first: this form cannot.

The production Neon project was installed this way on 2026-11-12 in 7 seconds.

## Upgrading an existing baseline

For an operator-run V8 upgrade, use the reviewed release's binary and a direct or supported session-pooler connection as `zasp_operator`, the database owner. Take a backup and rehearse on a restored copy before upgrading a customer deployment.

```bash
/app/agentsec-migrate upgrade-feature-v8
/app/agentsec-migrate verify-baseline
```

Both commands use `ZASP_POSTGRES_DSN`, or `SUPABASE_MIGRATION_DATABASE_URL` when using the Supabase provider without an explicit DSN. The V8 patch accepts the original V8 seal and adds a database notification for each committed permission outbox transaction. It also recognizes the V7 release at `90b1c97d`, the Supabase provider release at `56670add`, and earlier sealed releases recorded in the upgrade source. The migration obtains the catalog lock, applies the ordered changes for the predecessor, restores temporary grants, seals the catalog and checks readiness in one transaction. Existing tenant data and service credentials carry forward. An error during the schema transaction rolls it back. Repeating the command against the current release checks readiness again. The older command names invoke the same upgrade. [Baseline command and supported artifacts](../../services/platform/migrations/baseline/upgrade.go)

For V10, rehearse `upgrade-feature-v10` and `verify-baseline` against a restored copy of the deployed V9 baseline. The upgrade writes explicit compatibility grants for existing organizations and preserves their approved managed endpoint operations. The Production CD rollout starts with Discovery sign-in and public signup disabled. [V10 release checks](../v10-user-tiers/verification.md#release-acceptance)

Keep the enrolled database provider and DSNs for an in-place schema upgrade. A separately planned move between providers requires a restore and coordinated cutover. [Moving an existing Neon installation to Supabase](#moving-an-existing-neon-installation-to-supabase)

If the upgrade refuses an unknown artifact or reports drift, keep the database and its backup. Record the installed artifact with `verify-baseline` and identify the source version or catalog change before planning its migration.

## Moving an existing Neon installation to Supabase

### Empty deployment

If the Neon deployment has no data to retain and no active users, use the fresh-install procedure. Prepare Supabase, run `ensure-baseline`, then set the service role passwords, bootstrap the first Organization, and register the deployment verifiers in the order described above. Select Supabase and switch the operator, API, worker, and authorization DSNs together in the rollout that starts the workloads. Check that `verify-baseline` reports `"current":true` and that the workloads are ready. [Baseline installation](#install) · [AWS installation sequence](production-aws-runbook.md#8-first-helm-install-the-schema)

### Deployment with data to retain

Rehearse a logical backup and restore into an isolated Supabase project before scheduling the cutover. Provision the dedicated database and the product roles and preserve the source's object ownership, grants, schema seal, sequences, and tenant data. Use PostgreSQL clients compatible with both server versions. Retain the source backup and the existing credential and signing material. [Backup, restore and rollback](backup-restore-rollback.md) · [Supabase PostgreSQL migration guide](https://supabase.com/kb/guides/migrate-from-postgres)

For the cutover, quiesce every product writer, take the final backup, and restore it into the verified Supabase target. Run `verify-baseline` with the destination operator DSN. Check counts and sample records, then test representative reads and writes with the actual service roles. Switch all product DSNs, including the migration, API, workers, and authorization components, together before resuming writers. An empty destination passed to `ensure-baseline` receives a new schema and requires a separate restore to carry over existing rows.

## Reinstalling over an earlier artifact

Use the steps below only for an intentional reset that discards the contents of the old database, including tenants, memberships, sessions, API tokens, integrations and registered verification keys.

1. Stop every workload that connects to the database.
2. Confirm which database you are connected to before dropping anything, for example `select current_database(), inet_server_addr()`, the provider's branch or instance identifier, and `select name from zasp_organizations`.
3. As `zasp_operator`, connected to another database of the cluster (on Neon, `neondb`):

   ```sql
   DROP DATABASE zasp WITH (FORCE);
   ```

4. Optional: drop the product roles, so that the installer creates them again. As `zasp_operator`, run the statement this query prints:

   ```sql
   SELECT 'DROP ROLE ' || string_agg(quote_ident(rolname), ', ') FROM pg_roles
   WHERE rolname LIKE 'zasp\_%' AND rolname <> 'zasp_operator';
   ```

   It succeeds only when no other database of the cluster holds product objects. Keep `zasp_operator`. If you skip this step the installer reuses the roles it finds and applies this release's attributes and memberships to them, and the service logins keep their passwords. It does not remove a membership that an earlier artifact granted and this one does not.
5. As the administrative role, create the database again with the `GRANT`, `CREATE DATABASE` and `REVOKE` statements under [Requirements](#requirements).
6. Run `install-baseline`, then everything under [After installing](#after-installing): passwords (when the roles were dropped), the verifier registrations, and `zasp-bootstrap`. A provider Organization and members that `zasp-bootstrap` created earlier are found again and reused, and no second invitation is sent, when it is run with the same name, domain and administrator addresses. The product Organization, Workspace and Environments receive new identifiers.
7. Give the new installation a new OpenFGA store, or delete the old store's tuples: they name identifiers that no longer exist.

On 2026-11-14 a Neon development branch that held an artifact from 2026-11-12 was reinstalled this way, both with and without step 4. Dropping the database took under a second and dropping the 73 product roles likewise.

## Refusals

A refusal prints one line and exits with status 1:

```text
baseline refused: stage=<stage> [reason=<reason>] [sqlstate=<code> message=<message>]
```

| Stage | Cause |
| --- | --- |
| `configuration` | The provider selection is invalid or the operator DSN is missing. The Supabase provider can use `SUPABASE_MIGRATION_DATABASE_URL`. |
| `database` | The database is unreachable. |
| `preconditions` | A requirement above is not met. The reason says which. |
| `roles` | A product role could not be created or altered. Usually a role of the same name already exists and belongs to another role. |
| `objects`, `ownership` | A statement failed. The SQLSTATE and message name the object. |
| `seal`, `verification` | The installed catalog did not seal or did not pass readiness. |

The message can contain object names. It never contains a credential: installation runs definitions only.

## Integrity

The historical releases verified one another by hashing each other's function bodies and comparing fingerprints with constants. The baseline replaces all of that with one check, `zasp_baseline.intact()`: is the catalog still the one that was installed?

At installation the catalog is sealed. The seal records a digest of every definition, owner and privilege in the product schemas and of the product roles and their memberships. Every readiness predicate, and the worker startup gate, depends on `intact()`. If any product function, table, policy, privilege, role attribute or membership changes, readiness turns false and the workers refuse to start. A changed catalog cannot be re-sealed.

```bash
ZASP_POSTGRES_DSN=... /app/agentsec-migrate verify-baseline
```

prints `{"sealed":true,"intact":true,"artifact":"<sha256>","current":true}` and exits 0 when the database holds this release's catalog unchanged. `current` is false when the database was installed from a different artifact.

Maintenance that rewrites catalog rows without changing their meaning (`VACUUM FULL`, `REINDEX`, a restore) does not break the seal. The check falls back from a fast comparison of row versions to the full digest, which costs about 150 ms per readiness evaluation until `verify-baseline` is run once to refresh the fast path. Run `verify-baseline` after a restore or a major-version upgrade.

Extension functions (`pgcrypto`) are outside the seal: on managed PostgreSQL they belong to the provider and change with extension upgrades.

A later, reviewed schema change must end by calling `zasp_baseline.accept('<artifact sha256>')` as the operator. Nothing else can re-seal a changed catalog.

## What changed relative to the historical chain

The baseline is generated from the chain, so it is the same schema. `services/platform/migrations/baseline/generate.sh` checks that on every regeneration: 147 readiness predicates return the same value on both, and about 13,900 structural facts (every schema, table, column, constraint, index, trigger, policy, function signature, owner, privilege, role and membership) are identical.

Five things differ on purpose:

- **Integrity checks.** Function bodies that hashed other functions or compared fingerprint constants call `zasp_baseline.intact()` instead (`rules.sql`).
- **Role memberships** are read through `zasp_baseline.role_memberships`, which hides the administrative membership PostgreSQL gives a non-superuser that creates a role.
- **The worker startup gate is open.** The chain shipped `zasp_authorization80_worker.runtime_ready()` as `... AND false`. In the baseline it follows catalog integrity. The Security Agent, discovery and scheduler worker modes pass their database startup check; before, they could not start on any database.

- **Approval-notification delivery is installed and active.** The chain shipped the approval-maintenance profile as an inactive candidate with no installer, so no approval notification was ever delivered and the API never reported ready. The baseline installs it, binds its dedicated login (`zasp_svc_approval_maintenance`), marks it active and adds `zasp_approval_maintenance.activate_projection`, which `zasp-bootstrap` calls for each Organization (`activation.sql`). The profile's own origin, delegation, reservation and settlement code is unchanged.

- **The product completion is applied** (`completion.sql`). The chain moved about half of the product onto the current authorization model. The baseline adds the authorized reads the rest needs (Security Agent definitions, execution controls, runs and approvals; tests, test runs and Attack Lab runs; the Organization, members, group mappings and the identity-provider organization lookup), capability readiness that is valid on the 61-release catalog, the inventory cutover of every new Environment, and one readiness check per candidate resolution instead of one per nested kind. It also adds the authorized Security Agent writes (create, update, delete, activate, run, execution controls) and the two single-object reads they need, the authorized single sign-on and SCIM connection writes, the per-Environment planner pricing binding the Security Agent worker reads instead of a mounted file, an approval page that filters before it pages, an audit page that checks resolver readiness once per page, and it revokes the direct grants on historical readers that the authorized functions replace wherever no historical role-shape check requires the grant. Its hardening sections (X1 to X9) then make the sealed request proof the only way an API login reaches tenant data: they revoke every other direct grant of the two API roles on historical functions and tables (keeping readiness predicates and the few statements the API sends before or outside a checked request, each named in the file), make the historical functions whose grant a role-shape check requires refuse an API session that carries no proof for the scope and actor it names, remove `PUBLIC` execution of `zasp_core_read`, replace the direct session lookup with `zasp_authorization80_identity.authenticate_session`, reveal a SCIM secret once, add the authorized planner pricing approval, bind a run's trigger to a second attested decision, serve the Security Agent counts of the home summary on the Security Agent database, and align the pinned inventory rule catalog digest with the compiled catalog. These objects change catalogs the historical layers hash, so `generate.sh` records the superuser installation's readiness predicates before applying the file and compares the finished baseline with that record. The structural comparison includes the new objects.

Service login names are fixed (`zasp_svc_*`). Set the `ZASP_*_DB_PRINCIPAL` settings to those names.

## Regenerating the artifact

`baseline.sql.gz`, `roles.sql` and `baseline.sha256` in `services/platform/migrations/baseline/` are generated. After changing the chain, `prelude.sql`, `rules.sql`, `activation.sql` or `completion.sql`, run:

```bash
services/platform/migrations/baseline/generate.sh
```

It needs Docker, Go and `psql`, and takes about five minutes. Without Docker, set `ZASP_BASELINE_PG_BIN` to the `bin` directory of a PostgreSQL 18 installation (and, when running as root, `ZASP_BASELINE_PG_USER` to an unprivileged account); the two servers then run from throwaway data directories. It stops if a rewrite rule no longer matches anything, or if the baseline's predicates or structure differ from the superuser installation.

## Not covered

- **Installing with `install-baseline` on production.** The production Neon project was installed over Neon's HTTPS SQL endpoint (above), not with `install-baseline`. Both run the same statements, and `verify-baseline` has since confirmed that installation over the WebSocket transport. `install-baseline` itself has been run on a Neon development branch only (2026-11-14).
- **Other upgrade origins.** The historical migration chain and unrecognized baseline artifacts need a migration designed for that catalog.
- **Removing the historical chain.** It stays in the repository as the generator's input.

## Rehearsing populated upgrades

Run `scripts/test-feature-v2-upgrade.sh --upgrade-only` as a non-root user with PostgreSQL 18, pgcrypto, Python 3, Go and the predecessor commits available in the checkout. Omit the flag to also run installed product tests, including member invitations, member removal and organization renaming. The full rehearsal runs the guardrails SDK with `python3` from `PATH` and requires Python 3.11 or later.

The V4-to-V5 rehearsal installs the preceding release at `a647c7a2`, seeds two tenants, runs the upgrade twice and compares the full tenant snapshots and final schema with a fresh V5 installation.

The V8 rehearsal installs the predecessors from `90b1c97d` and `56670add` and seeds a reviewed endpoint finding in each. It runs `ensure-baseline`, retries with `upgrade-feature-v8`, verifies the seal after each invocation and checks that the review survives. Both catalogs must match a fresh V8 candidate install. The Supabase case exercises the migrator's provider-specific DSN setting against the local PostgreSQL fixture. The rehearsal also checks the earlier relationship graph release at `afbcb82f`. [Supported predecessor rehearsal](../../scripts/test-feature-v2-upgrade.sh)

The V9 rehearsal adds the patched V8 baseline from `67fadc95`. It verifies transactional rollback on a failed readiness check, then rehearses `ensure-baseline` and `upgrade-feature-v9` on that same sealed predecessor. The new authorization, enrollment, usage, policy and issuer paths use a disposable installed database. Application rollback uses the predecessor binaries on the additive schema. [Managed endpoint MCP rollout](managed-endpoint-mcp.md)

The rehearsal installs the release at `2f2ad720f069180dfa473b63e435a608c57aa865` in a private cluster and restores two tenants' workspaces, environments, memberships, scoped API tokens, browser sessions, gateway policies, guardrail decisions and queued compliance exports. It compares their complete joined rows after an injected transactional failure, successful upgrade, idempotent retry and restart of the predecessor application code. The token's expected change to its last-used timestamp is excluded. It also compares the upgraded catalog with a fresh installation of the current release.

Two persistent API contract processes compile the actual PostgreSQL repository, HTTP gateway-policy handler and authorization logic from each source revision. They exercise authenticated reads and cross-tenant refusals concurrently on the upgraded database. Both API service roles must satisfy that release's authorization readiness check. The previous process also reads before the upgrade and after the injected failure. A newly started predecessor process repeats the checks after both processes have stopped, modeling application rollback on the upgraded schema. The rehearsal uses a fixture OpenFGA decision with real PostgreSQL service credentials and authorization fences. Full service startup, external providers, other application routes and restoring a production backup require their own deployment rehearsal.
