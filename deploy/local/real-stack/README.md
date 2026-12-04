# Real-dependency local stack

`stack.sh` runs the unmodified product API binary on one machine against real dependencies:

- Supabase PostgreSQL with the sealed schema installed by `agentsec-migrate ensure-baseline`. Set `DATABASE_PROVIDER=postgres` to run the bundled PostgreSQL 18.3 server.
- the pinned Temporal 1.32.0 and OpenFGA 1.21.0 servers from `../temporal-openfga.compose.yaml`
- the product authorization model published to that OpenFGA
- a real Stytch B2B project, through its API credentials
- LocalStack 4.7.0 standing in for AWS STS, IAM, Secrets Manager, KMS, S3, SQS, EC2 and Lambda (function records only; nothing is invoked), including one emulated customer account for an AWS integration to connect to
- a single-node OpenSearch 3.8.0 standing in for the managed search domain
- Neo4j 5.26 Community standing in for the managed graph database, serving Bolt over TLS only

It exists because every other harness in this repository replaces Stytch with a loopback fake and seeds memberships with hand-written SQL. This one uses the operator commands a deployment uses: `agentsec-migrate`, `zasp-bootstrap` and `zasp-authorization-reconcile`. See [the baseline installation guide](../../../docs/operations/baseline-schema-install.md).

It is local component evidence. It does not prove a deployment. AWS is emulated, so nothing here proves IAM policy, KMS key policy or network behavior in a real account.

## Development mode and the local cloud endpoint

The binaries are the production binaries. One setting redirects every AWS client to LocalStack:

```bash
export ZASP_ENVIRONMENT=development   # or test
export ZASP_LOCAL_CLOUD_ENDPOINT=http://127.0.0.1:4566
```

The endpoint must be plain HTTP on a loopback or private address with an explicit port. It is honored only when `ZASP_ENVIRONMENT` is `development` or `test`. With any other environment value, including `production`, a process that finds `ZASP_LOCAL_CLOUD_ENDPOINT` set refuses to start and prints `startup refused: stage=local-cloud`. Without the setting, the code path is unchanged: clients use the real regional AWS endpoints. The same switch lets the search driver use the local OpenSearch node over HTTP.

`stack.sh` sets both for the processes it starts.

### What behaves differently in development mode

Everything below is active only when the local cloud endpoint is accepted, that is only with `ZASP_ENVIRONMENT` set to `development` or `test`. Each has a unit test showing the production behavior is unchanged.

| Behavior | Production | Development mode | Why |
| --- | --- | --- | --- |
| Regions the AWS collector reads instances from | Every region AWS lists as enabled. A region that is not enabled in the answer refuses the whole collection. | Regions listed as `not-opted-in`, and `cn-*` and `us-gov-*` regions, are skipped. | LocalStack lists regions that a real account never sees, and answers for China and GovCloud regions with the `us-east-1` instances. |
| Where the posture analyzer (Prowler) re-attests the customer credential | `https://sts.us-east-1.amazonaws.com`, over TLS | The local cloud endpoint. The analyzer applies the same rule itself and refuses a local endpoint in any other environment. | Credentials that LocalStack issued are unknown to AWS. The check is the same; only the host differs. |
| Worker health port | `:8081` | `127.0.0.1:$ZASP_LOCAL_HEALTH_PORT` when that is set to a port number | Several worker modes run on one machine. |
| Certificate authorities the graph worker trusts for Neo4j | The system trust store | Only the authorities in the PEM file `ZASP_LOCAL_NEO4J_CA_FILE` names, when it is set. Certificate and host name verification stay on, and the `neo4j+s` scheme stays required. A named file that cannot be read refuses the start. | The local Neo4j serves a certificate from an authority created on this machine. |
| What the graph worker verifies about its Neo4j user | The user name, that its roles are exactly `PUBLIC` and the expected role, that the role holds exactly four privileges, and the five owned constraints | Against a server that reports the Community edition: the user name, that no password change is pending, and the five owned constraints. Any other edition gets the production check. | Community has no roles and cannot list privileges (`CREATE ROLE` and `SHOW USER ... PRIVILEGES` answer "Unsupported administration command"). Only Neo4j Enterprise can satisfy the production check. |

Nothing is skipped: role assumption with the external ID, the caller identity check, the allow-list of customer roles and both analyzers run as they do in production. LocalStack does not enforce IAM, so it accepts any external ID and never denies an action. A connection that succeeds here says nothing about the trust policy or the permissions of a real customer role.

## Requirements

`./zasp doctor` in the repository root checks everything in this section and prints the command that fixes each missing item.

Docker (or the programs under [Native dependencies](#native-dependencies-no-docker)), Go (the toolchain in `services/platform/go.mod`), `curl` and `openssl`. Configure a [product database](#product-database) before installing. The web application needs Node.js (the version in `package.json`) and `npm ci`. For bundled PostgreSQL, the script uses `psql` from the host or the container. The script is written for bash 3.2, the macOS system bash, as well as current bash; it has not been run on macOS. Stytch credentials in the environment:

```bash
export STYTCH_PROJECT_ID=... STYTCH_SECRET=... STYTCH_PUBLIC_TOKEN=...
```

The same three lines without `export` can be kept in `$ZASP_REAL_STACK_STATE/provider.env` instead; every command reads that file.

The public origin defaults to `https://zasp.local-stack.test:8443`. It must be HTTPS and must not be `localhost`, `*.localhost`, `*.local` or an IP address, because the connector OAuth callbacks refuse those hosts. Map it to loopback:

```bash
echo '127.0.0.1 zasp.local-stack.test' | sudo tee -a /etc/hosts
```

The API and workers read their workload identity token, the Security Agent key files and the two analyzers from fixed paths (`/var/run/secrets/...`, `/var/run/zasp-policy-verifier` and `/opt/zasp/security`), the ones a pod has. Locally those paths start from a private directory the stack owns, `<state directory>/runtime`, so nothing needs root: the token is at `<state directory>/runtime/var/run/secrets/eks.amazonaws.com/serviceaccount/token`. `stack.sh up` writes a placeholder token there (LocalStack accepts any token; it is not a credential).

`ZASP_REAL_STACK_RUNTIME_ROOT` moves that directory. Set it to `system` to use `/var/run` and `/opt/zasp` themselves; those directories must then exist and be writable by the user running the script, which takes root once:

```bash
sudo mkdir -p /var/run/secrets/eks.amazonaws.com/serviceaccount
sudo chown "$USER" /var/run/secrets/eks.amazonaws.com/serviceaccount
```

The programs accept the moved paths only outside Kubernetes, and only when the directory is owned by the user running them and closed to everyone else.

## Everything at once

A tester's walk-through is in [docs/operations/local-self-test.md](../../../docs/operations/local-self-test.md).

```bash
deploy/local/real-stack/stack.sh start    # everything, in the background
deploy/local/real-stack/stack.sh status   # one line per dependency and process
deploy/local/real-stack/stack.sh stop     # stops the processes 'start' started
deploy/local/real-stack/stack.sh reset --yes   # deletes the containers, their data and the state directory
```

`start` runs `up` when it has not completed or a dependency is not running, then starts the API, seven workers (scheduler, discovery, outbox, the three projection workers and the Security Agent action worker), the Security Agent planning worker when `OPENROUTER_API_KEY` is set, the permission projector and the web application behind its TLS front. Each runs the foreground command described below, with its pid in `$ZASP_REAL_STACK_STATE/run/` and its output in `$ZASP_REAL_STACK_STATE/logs/`. It is safe to repeat: a process that already runs, or whose port already answers, is left alone. Before the first `bootstrap` it stops after `up` and prints the `bootstrap` command. It rebuilds the web application when its sources are newer than the last build; it does not rebuild the Go binaries (`up` does). After a restart of the machine `start` is all that is needed: on 2026-11-14, with Docker started again and the containers stopped, it brought the stack back with its data in 5 minutes, most of it the Go build without a cache.

What runs when everything is up:

| `status` line | Command | Health port | Started by `start` |
| --- | --- | --- | --- |
| `api` | `stack.sh api` | 4081 (product listener 4000) | yes |
| `worker-scheduler` | `stack.sh worker scheduler` | 8081 | yes |
| `worker-discovery` | `stack.sh worker discovery` | 8082 | yes |
| `worker-outbox` | `stack.sh worker outbox` | 8083 | yes |
| `worker-projection-graph` | `stack.sh worker projection-graph` | 8091 | yes |
| `worker-projection-search` | `stack.sh worker projection-search` | 8092 | yes |
| `worker-projection-risk` | `stack.sh worker projection-risk` | 8093 | yes |
| `worker-security-agent-action` | `stack.sh worker security-agent-action` | 8085 | yes |
| `worker-security-agent` | `OPENROUTER_API_KEY=... stack.sh worker security-agent` | 8084 | only when `OPENROUTER_API_KEY` is set, in the environment or in `provider.env` |
| `projector` | `stack.sh project` | none | yes |
| `ui` | `stack.sh ui` | serves 8443 | yes |

The Security Agent planning worker is the eighth worker. Without it a Security Agent run stays `queued`, and `status` lists it as `stopped`. Until 2026-11-14 it was always started by hand; `start` starting it has not been run with Docker. Without the permission projector nothing new can be read.

## The `./zasp` entry point

For a fresh local evaluation, run `./zasp --profile local config init` from the repository root. An existing local config retains its profile. The new-install default is the [single-node VPS profile](../../../docs/operations/vps-first-deployment.md). With the local configuration selected, `./zasp doctor` checks the requirements below and prints what is missing, `./zasp up` runs `up`, `bootstrap` and `start` in one command, and `./zasp backup`, `restore`, `upgrade` and `uninstall` use the commands under [Other commands](#other-commands). See [the administrator guide](../../../docs/getting-started/administrator.md).

## Other commands

| Command | What it does |
| --- | --- |
| `stack.sh keys` | Generates the keys `up` would generate, and starts nothing. |
| `stack.sh build` | Rebuilds the Go programs from this checkout. |
| `stack.sh verify` | Runs `agentsec-migrate verify-baseline`: prints whether the installed schema is sealed, intact, and from this checkout's artifact (`"current":true`). |
| `stack.sh dump <directory>` | Writes `postgres.sql`, a `pg_dumpall` of the product database server, and `openfga.sql`, a dump of the OpenFGA database, into the directory. Not for an external database. |
| `stack.sh load <directory>` | Stops the processes, loads `postgres.sql` (and `openfga.sql`), and verifies the schema. The load drops and recreates every database and role; its errors are in `$ZASP_REAL_STACK_STATE/restore.log`. |

`dump` and `load` were run on 2026-11-14 with native dependencies only: a stack was dumped, reset, installed again and loaded, after which `verify` printed `"sealed":true,"intact":true,"current":true` and the Organization had its original identifier. With Docker they have not been run; in particular, that `pg_dump` inside the `openfga-db` container needs no password is an assumption.

## Native dependencies (no Docker)

```bash
export DATABASE_PROVIDER=postgres
export ZASP_REAL_STACK_DEPENDENCIES=native
```

With this setting no container is started. `up` runs, as local processes with their pid in `run/dependency-*.pid` and their output in `logs/dependency-*.log`:

| Dependency | Program | Setting to name another program |
| --- | --- | --- |
| PostgreSQL 18 | `initdb` and `pg_ctl`, data in `$ZASP_REAL_STACK_PG_DATA` (default `$ZASP_REAL_STACK_STATE-postgres`). Loopback only, trust authentication, as in the container. As root the server runs as the system user `postgres` (`ZASP_REAL_STACK_PG_OS_USER`), which must be able to reach the data directory. | `ZASP_REAL_STACK_PG_BIN` |
| OpenFGA 1.21.0 | `openfga`, with a database named `openfga` in that PostgreSQL. HTTP on `127.0.0.1:8088`; gRPC is moved to 8089, off the scheduler worker's health port. | `ZASP_REAL_STACK_OPENFGA_BIN` |
| Temporal | `temporal server start-dev`, the Temporal command line's development server, with a SQLite file in the state directory | `ZASP_REAL_STACK_TEMPORAL_BIN` |
| AWS | `moto_server` on `127.0.0.1:4566`, and the `aws` command line to create the resources | `ZASP_REAL_STACK_MOTO_BIN`, `ZASP_REAL_STACK_AWS_BIN` |

It is a reduced stack:

- OpenSearch and Neo4j have no native mode. The search and graph schema jobs and the `projection-search` and `projection-graph` workers are not run, and the API's `/readyz` answers `503` with the check `policy-history`. `status` reports the API as ready when `/healthz` answers.
- The `outbox`, `discovery` and `security-agent` workers are not started. Started by hand against moto on 2026-11-14 they refused: `outbox` with `stage=dependencies:compose:outbox` (it requires the queue's redrive count as a string; moto returns a number), `discovery` with `stage=dependencies:discovery-readiness-cloud`, and `security-agent` with `stage=dependencies:security-agent-temporal-worker`, whose cause was not investigated. So nothing can be synced.
- Native mode uses bundled PostgreSQL for the product and the separate `openfga` database.

Run on 2026-11-14 on Linux as root, with PostgreSQL 18.3, OpenFGA 1.21.0 and the Temporal command line 1.10.1 (server 1.32.2) built from source, moto 5.1.0, and a loopback stand-in for Stytch (`deploy/zasp/testing/fake-identity-provider.mjs`, accepted because the stack runs with `ZASP_ENVIRONMENT=test`): `up`, `bootstrap` and `start` completed; the API answered `/healthz` with `200` and `/api/v1/session/bootstrap` through the front with `401 authentication_required`; `/sign-in` answered `200`; sign-in start answered `302` to the identity provider; the scheduler, risk projection and Security Agent action workers reported ready. No sign-in was completed.

## The web application and its TLS front

```bash
deploy/local/real-stack/stack.sh ui
```

Runs `front.mjs` in the foreground: an HTTPS listener on the public origin's port, on loopback. It starts the built web application (`dist/standalone/server.js`, the file the production web image runs) on `127.0.0.1:3100` and forwards everything to it except `/api`, which goes to the API on `127.0.0.1:4000`. Whatever the browser sent as `Host`, `Forwarded` or `X-Forwarded-*` is dropped and replaced with the public origin's values, which is what the API requires of its ingress. A request for any other host name gets `421` and a note naming the right address.

The certificate is created on first use in `$ZASP_REAL_STACK_STATE/tls/`: a certificate authority (`ca.crt`) whose name constraint permits only the stack's host name, and a server certificate valid for 825 days. The authority's private key is deleted once the server certificate is signed. Trust `ca.crt` in the browser or accept the warning.

The script checks `/etc/hosts` for the host name and prints the line to add. It never edits system files.

## The permission projector

```bash
deploy/local/real-stack/stack.sh project
```

Runs `zasp-authorization-reconcile -mode reconcile -limit 20` every 5 seconds (`ZASP_REAL_STACK_PROJECT_INTERVAL`), the command the production CronJob runs once a minute. Without it a new member, session or resource answers `authorization_pending` or `authorization_unavailable` until someone runs a pass, so it must keep running while the product is used. On 2026-11-13 a new browser session answered `authorization_pending` for a few seconds until the next pass. On 2026-11-14, with the projector running, the read that follows a change in the browser answered `503 authorization_unavailable` or `409 authorization_changed` for 5 to 15 seconds; the web application repeats such a request and shows "Applying recent changes…" meanwhile.

## Use

```bash
deploy/local/real-stack/stack.sh up
```

Starts Temporal, OpenFGA, LocalStack, OpenSearch and Neo4j, initializes the search and graph schemas, creates the [emulated AWS resources](#the-emulated-aws-account), installs the product schema, registers its verifiers, and publishes the authorization model. The bundled PostgreSQL setup also starts the database and creates the `zasp_operator` role and database. For Supabase or another managed provider, create those before running `up`.

```bash
deploy/local/real-stack/stack.sh bootstrap "Acme Security" acme.example admin@acme.example
```

Creates or resolves the Stytch Organization, invites or resolves the administrator, writes the product records, binds this stack's sign-in to that Organization, and runs one projector pass. See [the bootstrap guide](../../../docs/operations/first-organization-bootstrap.md) for the Stytch dashboard settings an invitation needs.

```bash
deploy/local/real-stack/stack.sh api
```

Runs the API in the foreground. The product listener is `127.0.0.1:4000` and the health listener is `127.0.0.1:4081`. The product listener only accepts requests that carry the headers a trusted TLS proxy sends:

```bash
curl -i http://127.0.0.1:4000/api/v1/session/bootstrap \
  -H 'Host: zasp.local-stack.test:8443' -H 'X-Forwarded-Proto: https' \
  -H 'X-Forwarded-Host: zasp.local-stack.test:8443' -H 'X-Forwarded-Port: 8443' \
  -H 'X-Forwarded-For: 198.51.100.7'
```

That returns `401 authentication_required`. `GET /api/v1/session/start?return_to=/` returns a `302` to the Stytch OAuth start. `curl http://127.0.0.1:4081/readyz` returns `200 {"status":"ready"}` about 20 seconds after start.

```bash
deploy/local/real-stack/stack.sh security-workers
```

Installs the two Python analyzers the AWS collector runs as subprocesses (Cartography 0.139.1 and Prowler 5.39.1) into `opt/zasp/security` beneath the runtime directory, the fixed path the worker executes, from the hash-pinned lock files the worker image is built from. It needs Python 3.13, access to PyPI and about 4 GB of disk. Run it once, and again after changing `workers/security-python`. Without it the discovery worker starts, and every AWS discovery run fails at its second page.

```bash
deploy/local/real-stack/stack.sh worker scheduler   # health on 127.0.0.1:8081
deploy/local/real-stack/stack.sh worker discovery   # health on 127.0.0.1:8082
deploy/local/real-stack/stack.sh worker outbox      # health on 127.0.0.1:8083
```

Runs one worker mode in the foreground. The three can run at the same time. `scheduler` polls its schedules. `outbox` publishes queued discovery jobs, for example a sync requested through the API, to the discovery queue. `discovery` consumes that queue, starts the Temporal workflow and runs the collector. `outbox` and `discovery` first create what they address in LocalStack: the job queue with its dead-letter queue, a versioned KMS-encrypted evidence bucket, placeholder provider secrets and the emulated AWS account. That takes about 30 seconds.

A refused start prints `agentsec-worker startup refused: stage=<stage>`, for example `stage=dependencies:discovery-readiness-queue`.

```bash
deploy/local/real-stack/stack.sh worker projection-graph    # health on 127.0.0.1:8091
deploy/local/real-stack/stack.sh worker projection-search   # health on 127.0.0.1:8092
deploy/local/real-stack/stack.sh worker projection-risk     # health on 127.0.0.1:8093
```

The three projection workers; see [The projection workers](#the-projection-workers).

```bash
OPENROUTER_API_KEY=... deploy/local/real-stack/stack.sh worker security-agent   # health on 127.0.0.1:8084
deploy/local/real-stack/stack.sh worker security-agent-action                   # health on 127.0.0.1:8085
```

The two Security Agent workers. `security-agent` plans and executes runs through Temporal; it needs an OpenRouter API token (written only to the fixed path the worker reads) and direct egress to `openrouter.ai`, and it is started by hand. `security-agent-action` executes temporary-policy, session-isolation and connector-revocation effects and signs the policy envelopes; it needs only the database and the gateway signing key the script generates, and `start` launches it.

A planner request the provider refuses outright ends the run within seconds in state `needs_human` with the stop reason `planner_provider_rejected`: nothing was generated, nothing was charged and the reserved budget is released. The worker treats HTTP 401, 402 (the OpenRouter account has no credits) and 429 this way. Other failures, for example 403, a timeout or a 5xx answer, may have been processed by the provider; such a run ends in `needs_human` with `budget_usage_unknown`, and it keeps holding its agent's capacity. A run that ended before any request left the product records `planner_not_sent`. `GET /api/v1/security-agent-runs/{id}` with `X-Zasp-Run-Lifecycle: v1` returns the code as `stop_reason` (and `X-Zasp-Budget-Details: v1` the budget stop). On 2026-11-14 every run started from the web application ended with `planner_provider_rejected`, about 15 seconds after it was started; nothing after planning has been exercised on this stack.

A run in `needs_human` is closed by a person: `POST /api/v1/security-agent-runs/{id}/close` with a reason (`no_action_required` or `resolved_outside_product`; `usage_unknown_accepted` is required, and only accepted, for a run with unknown usage). The run keeps its state, the closure is recorded, and a closed run no longer holds its agent's capacity. The web application offers this as **Close run** in the run's dialog.

A planner request needs the Environment's pricing approval first (`PUT /api/v1/security-agent-planner-pricing`, a browser session with fresh authentication and `manage_identity`). Without one the planning step is refused before anything is sent and the run stays `queued`, so approve pricing before activating an agent. There is no screen for it and no route that reads the approval back; [the tester's guide](../../../docs/operations/local-self-test.md#planner-pricing) has a snippet for the browser's developer console, which replaced the approval of this stack on 2026-11-14.

An enabled agent whose trigger mode is not "Manual only" starts runs on its own: on 2026-11-14 enabling a Finding Response agent with the default trigger mode started one run for each of the nine open findings with the rule `credential` in the local database. A Finding Response agent acts on findings of one rule, its trigger source. The emulated AWS account produces two findings, with the rules `iam_role_administratoraccess_policy` and `ec2_instance_imdsv2_enabled`, and none with the rule `credential` that the web application fills in by default. A run requested on a finding of another rule is refused with `409 trigger_source_mismatch` ("The finding's rule is not this Security Agent's trigger source"); before 2026-11-14 it was an unexplained `409 operation_conflict`. On a fresh stack, give the agent the rule of a finding of the sync as its trigger source: through the API as `trigger_source`, in the web application as **Finding rule** under the trigger mode **Manual only**, or as **Finding family** under **Configured automatic trigger**. The finding's detail shows its rule, and the web application shows the refusal as "409 trigger_source_mismatch: …" with the rule the agent accepts. On 2026-11-14, on a fresh stack, a manual agent created in the web application with the rule `iam_role_administratoraccess_policy` started a run on that finding (`needs_human` with `planner_provider_rejected` about 15 seconds later, as every run here), which was then closed there; the same was done through the API. `POST /api/v1/security-agents/{id}/runs` accepts both documented request bodies: with `trigger_version` and `trigger_source`, or with the trigger alone, in which case the run starts on the finding's current version.

A requested sync passes through all three: the API writes the sync and an outbox row, `outbox` publishes it, `discovery` starts the Temporal workflow and collects four pages, then applies the snapshot. Syncs of the emulated account requested from the browser took 97 seconds on 2026-11-13 and 77 and 78 seconds on 2026-11-14 on this machine; every provider request of a page is authorized on its own. Since the collector also asks every region for Bedrock agents, AgentCore runtimes and Lambda functions (the automatic agent discovery merged on 2026-11-14), a sync takes 2 minutes to 2 minutes 30 seconds here.

Three things end a run early here that a quiet deployment does not see:

- **A worker configured with another collector version.** The installed schema hands every run the collector version `collector_v1`; `stack.sh` sets the worker to the same value.
- **Stopping the discovery worker during a page.** The page is recorded as `outcome_unknown`, the sync fails, and the integration stays reserved for that run: a later sync waits in `queued` with `last_error_code` `retryable`. Once the abandoned run has been quiet for ten minutes it is released (`zasp_temporal72.release_abandoned` in `completion.sql`): by the next sync of that integration that reaches its first page, or, without one, by the `scheduler` worker, which asks the database once a minute (`zasp_temporal72.release_abandoned_due`). The released sync ends `failed` with `last_error_code` `outcome_unknown`. On 2026-11-14 a sync whose discovery worker was killed 4 seconds after it started was released by the scheduler 10 minutes 26 seconds after its last page was prepared, with the discovery worker still stopped; the next sync of the integration succeeded.
- **Changing the schema during a run.** The per-request authorization is refused while the baseline seal is open, and the run ends as `revoked`. Restarting the API and the workers alone (`stop`, `up`, `start`) did not end a running sync on 2026-11-14: it continued and succeeded.
- **A machine restart during a run.** On 2026-11-14 the cut sync ended `failed` with `outcome_unknown`, and the next sync of that integration waited in `queued` until the ten-minute release described above.

## The projection workers

A discovery run that completes stores a snapshot and queues three rows in `zasp_projection_work`, one each of kind `graph`, `search` and `risk` (`zasp_discovery_apply_snapshot` does both). There is no queue in between: each projection worker polls that table through `zasp_execution_claim_projection_work`, reads the snapshot's entities, relationships and evidence page by page, applies them, and records a receipt in `zasp_discovery_projection_receipts`.

| Worker | Reads | Writes | Needs |
| --- | --- | --- | --- |
| `projection-graph` | entities and relationships | Neo4j: one `ZaspInventoryGraphNode` per entity, one `ZASP_INVENTORY_GRAPH_EDGE` per relationship and one `ZaspGraphProjection` marker per integration | Neo4j at `neo4j+s://localhost:7687`, the secret `zasp-real-stack/projection/neo4j/auth/graph-worker`, the role `arn:aws:iam::000000000000:role/zasp-real-stack-projection-graph`, the five constraints the graph-schema job creates |
| `projection-search` | entities | OpenSearch index `zasp-inventory-v1`: one document per entity and one snapshot marker | the search node on `127.0.0.1:4092`, the role `...:role/zasp-real-stack-projection-search`, the index the search-schema job creates |
| `projection-risk` | entities, relationships and evidence | PostgreSQL: `zasp_discovery_risk_projection_current` and `_items`, then findings (`zasp_risk_findings` with their evidence, factors and break options) and attack paths (`zasp_risk_attack_paths` with their nodes and evidence) | the product database only |

The API reads none of this from Neo4j or from the inventory index. `GET /api/v1/search`, `/findings`, `/attack-paths` and `/agents/{id}/relationships` answer from PostgreSQL, so of the three only the risk projection changes what those routes return. The graph and the search index are written and can be inspected directly. `GET /api/v1/integrations/{id}/freshness`, and the integration dialog in the web application, report the state of all three.

`up` starts Neo4j in the container `zasp-real-stack-neo4j` (image `ZASP_REAL_STACK_NEO4J_IMAGE`, by default `public.ecr.aws/docker/library/neo4j:5.26-community`) on `127.0.0.1:7687`. Bolt refuses plaintext; the HTTP interface and usage reporting are off. The certificate is created in `$ZASP_REAL_STACK_STATE/tls/neo4j/`: an authority (`ca.crt`) whose name constraint permits only `localhost`, and a server certificate from it. The authority's private key is deleted once the certificate is signed. The files in that directory are world-readable because the container reads them as another user; the directory above it is private to the user running the script.

`up` also creates the Neo4j user `zasp_graph_worker` and stores two credentials in LocalStack Secrets Manager, in the JSON form the workers read (`{"scheme":"basic","principal":...,"credentials":...}`): `zasp-real-stack/projection/neo4j/auth/graph-schema` (the administrator, used once by the graph-schema job) and `zasp-real-stack/projection/neo4j/auth/graph-worker`. Both passwords are generated into `$ZASP_REAL_STACK_STATE/secrets/`. The administrator password takes effect only when the container is first created: after deleting the state directory, remove the container as well (`reset --yes` does both).

The graph worker is told to expect the role `zasp_graph_writer`. Community has no roles, so nothing creates it and the worker's role and privilege check is replaced as described under [What behaves differently in development mode](#what-behaves-differently-in-development-mode). On Community every user can do everything, including changing the schema, so this stack proves nothing about the worker's least-privilege role. To run the production check locally, run Neo4j Enterprise (it needs a license or its evaluation terms accepted, which this script does not do), create the role with the four privileges listed in `expectedWorkerPrivilegeCommands` (`services/platform/graphstore/neo4jstore/adapter.go`) and grant it to the user. That has not been tried.

To look at the result:

```bash
# Graph: nodes and relationships by kind.
NEO4J_USERNAME=neo4j NEO4J_PASSWORD="$(cat ~/.local/state/zasp-real-stack/secrets/neo4j-admin.password)" \
  docker exec -e NEO4J_USERNAME -e NEO4J_PASSWORD zasp-real-stack-neo4j cypher-shell -a neo4j+ssc://localhost:7687 \
  "MATCH (n:ZaspInventoryGraphNode) RETURN n.kind, count(*); MATCH ()-[r:ZASP_INVENTORY_GRAPH_EDGE]->() RETURN r.kind, count(*);"
# Search index: number of documents (one is the schema marker).
curl -s http://127.0.0.1:4092/zasp-inventory-v1/_count
# Work queue: one row per snapshot and kind.
psql "postgres://postgres@127.0.0.1:55434/zasp?sslmode=disable" -c 'select kind, state, attempt, last_error from zasp_projection_work'
```

Verified on 2026-11-13 on Linux: the three workers start and report ready against these dependencies, and `projection-graph-init` creates the constraints over verified TLS. A sync of the emulated account requested from the web application completed at 22:29:27 UTC, and the three projections of its snapshot were recorded as `current` by 22:29:31. Afterwards Neo4j held 13 `ZaspInventoryGraphNode` nodes (kinds `account` 1, `role` 4, `policy` 6, `service` 1, `resource` 1) and 21 `ZASP_INVENTORY_GRAPH_EDGE` relationships, and the index `zasp-inventory-v1` held 15 documents. `zasp_projection_work` also holds earlier rows in state `failed` with `projection_rejected` for all three kinds, from syncs earlier that day.

On 2026-11-14, on a fresh stack with the merged agent discovery, the first sync stored 17 entities; afterwards Neo4j held 17 nodes (`account` 1, `role` 4, `policy` 6, `service` 4, `resource` 1, `inferred_agent` 1) and 26 relationships, the index held 19 documents, and all three work rows were `succeeded`.

## The emulated AWS account

`stack.sh up`, `api` (when the role is missing), `worker outbox` and `worker discovery` create the customer side of an AWS integration in LocalStack account `000000000000`. LocalStack keeps nothing across a restart, so the same commands recreate it.

| Resource | Value |
| --- | --- |
| Role the product assumes | `arn:aws:iam::000000000000:role/zasp-reference/customer-read`. The API only assumes roles below a path prefix it is configured with (`ZASP_AWS_CUSTOMER_ROLE_PREFIXES`) that are also listed exactly (`ZASP_AWS_CUSTOMER_ROLE_ARNS`), so a role without a path can never be connected. |
| External ID | A random value kept in `$ZASP_REAL_STACK_STATE/secrets/aws-external-id` and stored as two secrets: `zasp-real-stack/connectors/aws/external-id/localstack-dev-0001` for the API and `zasp-real-stack/discovery/aws/external-id/localstack-dev-0001` for the discovery worker. Both resolve the reference `ref:aws/external-id/localstack-dev-0001`. |
| Fixture | Three roles under `/agents/` (`agent-orchestrator`, `support-copilot-runtime`, `claims-triage-agent`) with five customer-managed policies for model, tool and data access, a trust from the orchestrator to `claims-triage-agent`, the AWS-managed `AdministratorAccess` policy on the orchestrator, one EC2 instance that allows IMDSv1, and one Lambda function, `support-copilot-handler`, under the role `support-copilot-runtime` with an environment variable named `OPENAI_API_KEY` (a placeholder value; the collector reads names only). The function is never invoked; LocalStack reports its state as `Failed` because it has no container runtime for it. |

Create the integration with this configuration:

```json
{"region": "us-east-1", "role_arn": "arn:aws:iam::000000000000:role/zasp-reference/customer-read", "external_id_reference": "ref:aws/external-id/localstack-dev-0001"}
```

A collection of this account yields 17 entities (the account, 4 roles, 6 policies, 4 services, the instance and one inferred agent), 26 relationships and 5 posture results, 2 of them failing: administrator access on `agent-orchestrator` and IMDSv1 on the instance. The collector reads IAM roles with their attached managed policies and, in every enabled region, EC2 instances, Bedrock agents, AgentCore runtimes and gateways, and Lambda functions.

LocalStack Community does not emulate Bedrock Agents or AgentCore: it answers those requests with HTTP 500 and "Unable to find operation for request to service bedrock". The collector takes that answer for a service that is not offered, the sync succeeds, and the integration's freshness lists both services under `coverage_gaps` with the status `unavailable` (the dialog shows "Agent discovery coverage … not offered in this account's regions"). Until 2026-11-14 the collector took the answer for a server error and repeated the first page for ever: no AWS sync could succeed on this stack with the agent discovery merged.

The Lambda function is the one agent this account produces. The collector infers it from the name of a model-provider credential among its environment variable names and from its role's permission to invoke a model: `GET /api/v1/agents` lists `support-copilot-handler` with `source_kind` `aws_inferred_agent`, `discovery.method` `inferred`, the signals `env:openai` and `iam:bedrock_invoke_model`, 60% confidence and `management_state` `unmanaged`, and the risk projection raises the finding `ownerless_agent` ("Agent has no owner"). Marking it as not an agent (`PATCH /api/v1/agents/{id}` with an owner, a team and the tag `not-an-agent`; **Not an agent** in the web application) sets `management_state` `dismissed` and resolves the finding. All of this was run through the API and in the web application on 2026-11-14.

Posture results become findings only through the `projection-risk` worker: after a run with that worker running, `GET /api/v1/findings` lists the two failing checks, and the Findings page shows them as "Discovered AWS control iam_role_administratoraccess_policy" and "Discovered AWS control ec2_instance_imdsv2_enabled". After the sync of 2026-11-13 22:27 UTC the integration's freshness reported the risk, graph and search projections as `current`.

The product classifies an IAM role as an identity and every other AWS entity as an asset. After a run, `GET /api/v1/identities` and the Identities page list the four roles (`customer-read` and the three under `/agents/`), and `/agents` lists the inferred agent. `/tools` and `/runtimes` stay empty: AgentCore gateways would be tools, and the rest comes from the Kubernetes, Okta and GitHub connectors.

```bash
deploy/local/real-stack/stack.sh down
```

The product database listens on `127.0.0.1:55434`, uses `trust` authentication and accepts loopback connections only: any local process can connect as any role, including the cluster superuser `postgres`. It is a disposable database for one developer machine.

Stops the processes `start` started, then the containers, and keeps their data. State lives in `$ZASP_REAL_STACK_STATE`, by default `~/.local/state/zasp-real-stack`.

```bash
deploy/local/real-stack/stack.sh reset --yes
```

Starts over. It stops the processes, removes the product database, Neo4j, OpenSearch and LocalStack containers with their data, removes the Temporal and OpenFGA services with their volumes (`docker compose down --volumes`), deletes the state directory except `provider.env`, and forgets that this state directory holds the machine. The next `start` is a first start. It refuses while a process that `start` did not start still answers on one of the stack's ports (for example a planning worker started by hand on port 8084), and for a state directory that does not hold the machine. With native dependencies it stops the dependency processes and deletes the PostgreSQL data directory instead of containers. An external database is not touched.

Removing only the product database and the state directory is not a reset. Temporal then still holds the schedules and workflows of the old database and runs them against the new one (on 2026-11-14 the database log showed `automatic catch-up definition scope denied` every 30 seconds after such a reset), the search index keeps the old documents (46 where a fresh stack has 19) and OpenFGA keeps the old store.

## Two things that fail without a clear message

- **Schema installation.** A refused installation prints `baseline refused: stage=<stage>` with a reason, for example `reason=the database collation must be C or C.UTF-8`. `stack.sh` creates the database with `C` collation.
- **API startup.** A refused start now prints `agentsec-api startup refused: stage=<stage>` on stderr, for example `stage=configuration` or `stage=dependency:connector-providers`.
- **API readiness.** When `/readyz` returns 503 the API logs one line naming the first check that refused, for example `{"event":"readiness_refused","service":"agentsec-api","check":"approval-notifications"}`. The name comes from a fixed list and carries no configuration value.

## What this stack cannot do

| Not available | Why |
| --- | --- |
| Completing a sign-in without a person | Stytch must have this origin's redirect URLs registered, and a person must complete OAuth or follow the invitation email in a browser, through `stack.sh ui`. On 2026-11-13 a headless browser reached the Google sign-in page through this front; nobody has completed a sign-in through it yet. The signed-in pages were walked on 2026-11-13 and 2026-11-14 with a session issued in the local database as a test fixture; the second time every change of the golden path was made in the browser. See [the tester's guide](../../../docs/operations/local-self-test.md) for what they showed and what failed. |
| Withdrawing anything at a provider when an integration is deleted | Deleting an `active` AWS integration moves it to `revoking`; the API's connector reconciler then completes the revocation and the integration is deleted (15 to 20 seconds on 2026-11-14; before that day it stayed in `revoking`). For an AWS or Kubernetes integration the product holds only a reference to a role or cluster credential the customer owns, so the revocation is the local transition: nothing is called at the provider. OAuth connectors, whose revocation does call the provider, are not configured on this stack. |
| A successful webhook test delivery | `GET /api/v1/integrations/{id}/delivery-status` and `POST /api/v1/integrations/{id}/test-delivery` work (they answered `503` until 2026-11-14 because of a superseded release check). A delivery needs a destination reachable over HTTPS on port 443 and its signing secret in the secret store; neither exists here, so the one test delivery made on 2026-11-14 ended `failed` with `delivery_failed`. |
| Exports | The export routes are not mounted and answer `404`. |
| Discovery of a real account | LocalStack answers the AWS calls for one emulated account with a small fixture. There is no third-party provider, and the GitHub and Okta secrets are placeholders. |
| Proving IAM | LocalStack accepts any external ID and never denies an action. |
| Worker modes other than `scheduler`, `outbox`, `discovery`, the three projection modes and the two Security Agent modes | Each needs queues, keys and endpoints the script does not create yet. |
| Connecting an integration without a person | `POST /api/v1/integrations/{id}/reference-authorization` accepts only a browser session that authenticated minutes ago. |

## One stack per machine

The containers (`zasp-real-stack-pg`, `zasp-real-stack-neo4j`, `zasp-real-stack-localstack`, `zasp-real-stack-opensearch`, Temporal and OpenFGA), their ports, the API and worker ports and the secret file paths are fixed: every state directory uses the same ones. The secrets a stack puts into them are generated per state directory: the password of the Neo4j user, the graph and external-ID secrets in LocalStack and the trust policy of the customer role, the verification keys registered in the database, and the Security Agent key files. `stack.sh` has no setting that moves a port, a container name or the LocalStack account.

A command run with a second `ZASP_REAL_STACK_STATE` would therefore replace the first stack's secrets and break it. `up`, `start`, `bootstrap`, `api`, `worker` and `project` first claim the machine for their state directory and refuse when another one holds it:

```
real-stack: this machine's stack belongs to the state directory '<first>'; '<second>' is another one.
```

The holder is recorded in `~/.local/state/zasp-real-stack.owner` (`ZASP_REAL_STACK_OWNER_FILE`, or under `XDG_STATE_HOME`). For a stack created before this check existed, the holder is the state directory whose certificate directory the Neo4j container mounts. A holder whose state directory no longer has a `secrets` directory holds nothing. To move the machine to another state directory on purpose, stop the first stack (`stack.sh down` with its state directory) and run the command once with `ZASP_REAL_STACK_TAKE_OVER=1`; the first stack no longer works afterwards. `status`, `stop`, `down`, `reset`, `ui` and `security-workers` do not claim.

`node --test deploy/local/real-stack/stack-owner.test.mjs` checks the refusal, and what `reset` removes and keeps, with a stand-in for `docker`.

## Product database

Supabase is the default for new installs. Provision the `zasp` database and its `zasp_operator` owner, then set these values in `zasp.env` for `./zasp` or in the shell for `stack.sh`. Run `./zasp install` to create the service roles, set their passwords using the schema guide, then run `./zasp up` to bootstrap and start the product. [Baseline installation guide](../../../docs/operations/baseline-schema-install.md)

| Setting | Value |
| --- | --- |
| `DATABASE_PROVIDER` | Defaults to `supabase`. Use `neon` for Neon or `postgres` for another PostgreSQL server. With `postgres` and an empty host, the stack uses bundled PostgreSQL. |
| `ZASP_REAL_STACK_DATABASE_HOST` | The direct or session-pooler hostname and optional port. Supabase uses port 5432. |
| `ZASP_REAL_STACK_DATABASE_PROJECT_REF` | Required for a shared Supabase session-pooler host. The stack uses `<login>.<project-ref>` in service DSNs. |
| `ZASP_REAL_STACK_OPERATOR_DSN_FILE` | A private file holding the migration DSN to `/zasp` as `zasp_operator`, using `sslmode=require` or stricter. Add the project reference to the username in a shared session-pooler DSN. |
| `ZASP_REAL_STACK_DATABASE_PASSWORD_FILE` | A private file holding the raw shared password configured for this evaluation stack's `zasp_svc_*` database logins. |

`up` installs or verifies the schema on the configured provider and registers this state directory's verification keys. Use a dedicated development database for this stack because it writes LocalStack resource names and a local OpenFGA store. Existing bundled installs retain their provider. Use your database provider's backup and restore tools for an external database.

Because of [one stack per machine](#one-stack-per-machine), an external database cannot run beside a stack on the local container:

- Using the state directory of the local stack with the external settings registers that directory's keys in the external database and points every process at it; the local database is left as it is, and the OpenFGA store, the Temporal history and the graph and search data still describe the local database. Stop the local stack first (`stack.sh stop`) and expect stale projections.
- Using a new state directory is refused until the machine is taken over with `ZASP_REAL_STACK_TAKE_OVER=1`, which replaces the local stack's secrets as described above.

What has been run this way:

- On 2026-11-12 `up` and the scheduler worker ran against a development branch of the Neon project, over the WebSocket transport, with the script as it was then.
- On 2026-11-14 a reinstall rehearsal against the Neon development branch ran the API, the scheduler, outbox and discovery workers, the risk projection worker and the permission projector beside the running local stack, and completed `bootstrap`, an AWS integration and one sync (2 minutes 51 seconds). It did not use this script as it is: it used a modified copy with other API and worker ports, another LocalStack account, another evidence bucket and other Temporal task queues, and without the Docker, Neo4j and search steps of `up`. The graph and search projection workers were not started there, because they would have written to the local stack's Neo4j and OpenSearch. `stack.sh` has no such overrides, so that arrangement cannot be reproduced with it.
