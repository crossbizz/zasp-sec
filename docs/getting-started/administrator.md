# Administrator guide

This guide is for the person who installs and operates Zasp. The person who uses it once it runs wants the [user guide](user.md).

Zasp is an agent security platform. It finds the AI agents, identities, tools and model access in your cloud accounts and SaaS tenants by reading provider APIs with read-only credentials, so nothing is installed in the environments it watches. It then shows findings and attack paths, tests agents, and lets a Security Agent propose fixes that a person approves.

## How this guide marks what was tried

The installation examples document the original authoring checks. That environment had no Docker, Kubernetes cluster, AWS account, or identity provider project. See [What was and was not verified](#what-was-and-was-not-verified) for the results by profile.

## One entry point

For a self-managed installation, start with `./zasp` in the repository root and its configuration file, `zasp.env`. A new `./zasp config init` selects the single-node VPS profile. Existing configurations retain their chosen profile and providers. [VPS first-deployment guide](../operations/vps-first-deployment.md)

The enrolled production site uses private k3s and its protected Helm deployment workflow. CI tests the exact `main` commit, and the production workflow records the source commit and immutable web, API, and site-worker digests. Use the deployment receipt and readiness evidence to confirm which release is serving. [Production deployment and recovery](../operations/release-advisories.md#continuous-deployment-to-private-k3s)

| You want | Profile | What you get |
| --- | --- | --- |
| To prepare a single-node k3s installation | `vps` | Independent services, provider checks and encrypted backup operations. Full product startup is gated. |
| To try it on your laptop | `local` | The product and every dependency on one machine. AWS is emulated. |
| To try it on a cluster with one Helm chart | `kubernetes` | The same stack in one pod, on any cluster, from one values file. AWS is emulated. |
| To prepare a self-managed AWS deployment | `aws` | An EKS topology created with Terraform and the hosted chart. |

For the local, Kubernetes evaluation and AWS profiles, the command guide is below. The VPS guide lists component targets, restore staging and the operations available for that profile.

| Command | What it does |
| --- | --- |
| `./zasp config init` | Writes a new private `zasp.env`. Select `--profile local`, `--profile kubernetes` or `--profile aws` for those examples. |
| `./zasp doctor` | Checks prerequisites and configuration. Prints exactly what is missing and how to fix it. Changes nothing. |
| `./zasp secrets init` | Generates the keys that can be generated. Lists the ones a person must supply. Never prints a value. |
| `./zasp install` | Installs dependencies and the database schema. |
| `./zasp bootstrap-admin` | Creates the first organization and invites its first administrator. |
| `./zasp up` | `install`, `bootstrap-admin` (when configured) and `start`, in one command. |
| `./zasp start`, `stop`, `status`, `logs` | Day-to-day operation. |
| `./zasp upgrade` | Rolls out the current checkout. |
| `./zasp backup`, `restore` | Writes a backup; replaces the data with one. |
| `./zasp uninstall --yes` | Removes the deployment and its data. |

Select the target with `--config` and its recorded `ZASP_PROFILE`. The CLI rejects a conflicting profile on backup, upgrade, stop, restore or uninstall. A config without a recorded profile requires an explicit choice. `--dry-run` previews supported actions in the VPS, Kubernetes and AWS profiles. Destructive operations require `--yes`.

## Architecture at a glance

| Component | What it is | What it needs |
| --- | --- | --- |
| Web application | The browser interface. Static pages and a small Node.js server. | The API, on the same origin. |
| API (`agentsec-api`) | Every product request. Also serves the hosted gateway when enabled. | PostgreSQL, Temporal, OpenFGA, the identity provider, AWS APIs, a search endpoint. |
| Workers (`agentsec-worker`, one process per mode) | Scheduler, discovery, outbox publisher, three projection workers (risk, graph, search), Security Agent planner and action worker. | PostgreSQL. Discovery also needs a queue, an evidence bucket and its key. The graph worker needs Neo4j, the search worker OpenSearch. |
| Permission projector | Copies permission changes from PostgreSQL to OpenFGA. Local and evaluation Kubernetes stacks wake on database notifications and poll as a fallback. The hosted chart runs a pass once a minute. | PostgreSQL, OpenFGA. |
| PostgreSQL 16 or later (18 is the reference) | The system of record. Every decision is made from it. | A database with `C` collation and a role named `zasp_operator`. |
| Temporal 1.32 | Runs long workflows: discovery and Security Agent runs. | Its own database. |
| OpenFGA 1.21 | Answers "may this member do this". | Its own database. |
| OpenSearch 3 | Search index and policy history. A projection: it can be rebuilt. | — |
| Neo4j 5 | Relationship graph. A projection: it can be rebuilt. | A TLS certificate the workers can verify. |
| AWS: STS, IAM, Secrets Manager, KMS, S3, SQS | Workload identity, connector secrets, evidence storage, job queues. | An AWS account for the `aws` profile. LocalStack in the two evaluation profiles. |
| Identity provider: Stytch B2B | Sign-in, organizations, invitations. A hosted service. | A Stytch project. It cannot be self-hosted. |
| Model provider: OpenRouter | Plans Security Agent runs. Optional. | An API key. |
| Nango | Holds SaaS provider credentials and connects the catalog to the providers configured for this installation. | Its own database. Available in the Kubernetes evaluation and production charts. |

Two requirements are worth knowing before you choose a profile:

- **The product uses AWS APIs** for object storage and queues. The `local` and `kubernetes` profiles use LocalStack when `ZASP_ENVIRONMENT` is `test` or `development`. LocalStack emulates AWS behavior and permissions. Configure a real AWS account for the `aws` profile.
- **The product needs Stytch.** No profile works without a Stytch B2B project, and a person must complete the first sign-in in a browser. A test project is enough for evaluation.

Deeper references: [production deployment](../operations/production-deployment.md), [Temporal and OpenFGA](../operations/temporal-openfga.md), [the local stack](../../deploy/local/real-stack/README.md).

## Prerequisites

### Profile `vps`

Prepare the k3s host, persistent storage, workload identities and independent recovery material using the [first-deployment guide](../operations/vps-first-deployment.md). It includes DNS, TLS, supported alternatives, backup and rollback.

### Profile `local`

| Need | Why |
| --- | --- |
| Linux or macOS, about 8 GB of free memory and 10 GB of disk | Six dependency containers and ten product processes. The script was run on Linux only. |
| Docker with the Compose plugin | Runs PostgreSQL, Temporal, OpenFGA, LocalStack, OpenSearch and Neo4j. See [Without Docker](#without-docker) for the reduced alternative. |
| Go | Builds the API and worker programs. The exact toolchain in `services/platform/go.mod` is downloaded automatically. |
| Node.js 22.23.1 and npm | Builds and serves the web application. |
| `curl`, `openssl` | Used by every step. |
| A Stytch B2B project | Sign-in. See [Stytch settings](#stytch-settings). |
| Permission to add one line to `/etc/hosts` | The browser must reach the stack under a real host name. `./zasp doctor` prints the exact command. This is the only step that needs root; see [Running without root](#running-without-root). |
| Python 3.13, optional | The AWS collector runs two analyzers (Cartography and Prowler). Without them an AWS sync fails. `./zasp install --with-analyzers` installs them (about 4 GB). |

### Profile `kubernetes`

| Need | Why |
| --- | --- |
| A cluster running Kubernetes 1.29 or later | The chart orders its dependencies with restartable init containers. |
| One node with about 8 GB of free memory | Everything runs in one pod. |
| A default StorageClass, or `persistence.enabled: false` | PostgreSQL and Temporal data. |
| Helm 3.16 or later, `kubectl`, `openssl` | On the machine you install from. |
| A registry the cluster can pull from, and Docker to build | The evaluation instructions build and push three product images to your configured registry. |
| A Stytch B2B project | Sign-in. |

### Profile `aws`

A self-managed AWS deployment requires an AWS account with administrator access, a domain, a Supabase PostgreSQL project or another configured PostgreSQL provider, a live Stytch project, and an OpenRouter key. The operator tools are Terraform 1.15.8, Helm, `kubectl`, the AWS CLI v2, Docker with buildx, `psql`, `openssl`, and `jq`. The runbook covers region, network access, graph database, and TLS. [AWS runbook](../operations/production-aws-runbook.md)

## Quick start: local

Nine steps, six of them commands. The first command is not run in the authoring environment; the others were run there with `ZASP_DEPENDENCIES=native`, because it has no Docker.

1. Get the code. Not run in the authoring environment.

```bash
git clone https://github.com/zasp-ai/zasp-sec.git
```

2. Enter the directory.

```bash
cd zasp-sec
```

3. Write the configuration file. It is created readable by you only.

```bash
./zasp --profile local config init
```

4. Fill in the three `STYTCH_` values and the settings for the first organization (`ZASP_ORGANIZATION_NAME`, `ZASP_ORGANIZATION_DOMAIN` and `ZASP_ADMIN_EMAIL`). Configure a dedicated Supabase database, or set `DATABASE_PROVIDER=postgres` to run PostgreSQL locally. [Local database settings](../../deploy/local/real-stack/README.md#product-database)

5. Ask what is missing.

```bash
./zasp doctor
```

It prints one line per check. A line that starts with `MISSING` comes with the command or the setting that fixes it. For example:

```text
  MISSING  zasp.local-stack.test is not mapped to this machine
           run: echo '127.0.0.1 zasp.local-stack.test' | sudo tee -a /etc/hosts
```

Fix every `MISSING` line and run it again until it ends with `0 missing`.

6. Generate the keys. The command lists every key with `present` or `MISSING` and never prints a value.

```bash
./zasp secrets init
```

7. Install, create the first administrator, and start. With Supabase, run `./zasp install` and set the service role passwords before starting the stack. [Local database settings](../../deploy/local/real-stack/README.md#product-database)

```bash
./zasp up
```

The first run pulls images and builds the programs and the web application; allow ten minutes. A repeat run takes under a minute. It ends with:

```text
Zasp is running.
  Open       https://zasp.local-stack.test:8443/
  Sign in    The first administrator opens the invitation email from the identity provider (Stytch) and accepts it
             on the page it leads to. Later sign-ins use the sign-in page (OAuth: google).
```

8. Check it.

```bash
./zasp status
```

9. Open `https://zasp.local-stack.test:8443/` in a browser. The certificate comes from an authority created on your machine: trust `~/.local/state/zasp-real-stack/tls/ca.crt`, or accept the warning once. Then follow [First sign-in](#first-sign-in).

What to do next in the product, starting with connecting the emulated AWS account, is in the [user guide](user.md) and in [the tester's walk-through](../operations/local-self-test.md).

### Without Docker

Set `ZASP_DEPENDENCIES=native` and `DATABASE_PROVIDER=postgres` in `zasp.env`. PostgreSQL, OpenFGA, the Temporal development server and moto (an AWS emulator) then run as ordinary processes that you install yourself. Run `./zasp doctor` for the native prerequisites. This is a **reduced stack**:

- Nothing can be synced. The outbox and discovery workers are not started, because they verify details of SQS, S3 and KMS that moto answers differently from AWS and LocalStack.
- There is no search and no graph: OpenSearch and Neo4j have no native mode here.
- The API's `/readyz` answers `503` with the check `policy-history`, because it has no search endpoint. `/healthz` answers `200` and the product pages load.
- The Security Agent planning worker is not started.

It is enough to see the product start, sign in, and look around. As root, PostgreSQL runs as the system user `postgres`; set `ZASP_POSTGRES_DATA` to a directory that user can reach.

### Running without root

No program in the `local` profile runs as root, and nothing it installs needs root.

- **Key files and analyzers.** In a pod the programs read their key files from fixed paths under `/var/run`, and the analyzers from `/opt/zasp/security`. Locally the same paths start from a private directory inside the state directory, `<state directory>/runtime`, which `./zasp` creates for you.
- **PostgreSQL.** The server runs as the user who runs `./zasp`. PostgreSQL refuses to run as root, so when `./zasp` itself is run by root the server runs as the system user `postgres`.
- **The host name.** Adding a line to `/etc/hosts` is the one step that needs root. A name that already resolves to `127.0.0.1` avoids it: set `ZASP_ORIGIN` to that name.

| Setting | Meaning |
| --- | --- |
| `ZASP_RUNTIME_DIR` unset | `<state directory>/runtime`. No root. |
| `ZASP_RUNTIME_DIR=/some/directory` | A directory you own, used instead. |
| `ZASP_RUNTIME_DIR=system` | `/var/run` and `/opt/zasp` themselves, as in a pod. Creating those directories takes root once; `./zasp doctor` prints the commands. |

The programs accept the moved paths only outside Kubernetes, and only when the directory is owned by the user running them and closed to other users. In a cluster the setting is ignored and the paths are exactly the ones Kubernetes mounts.

## Install on Kubernetes

The chart is `deploy/kubernetes/zasp`. It is an evaluation chart: one StatefulSet with one pod that holds the product and every dependency, the cluster form of the local stack. It does not scale out and AWS is emulated inside the pod. Its header in [`values.yaml`](../../deploy/kubernetes/zasp/values.yaml) explains why.

The steps below were checked by rendering the standalone evaluation configuration with Helm 3.16.4. The enrolled production site uses its own reviewed values and protected Helm rollout.

1. On a new evaluation installation run `./zasp --profile kubernetes config init`. In its `zasp.env`, set `ZASP_ORIGIN` (for example `https://zasp.example.test:8443`), the `STYTCH_` values, the first organization, and `ZASP_IMAGE_REGISTRY` (a registry you can push to and the cluster can pull from).

   Use `ZASP_KUBE_DATABASE_HOST`, `ZASP_KUBE_OPERATOR_DSN_FILE` and `ZASP_KUBE_SERVICE_PASSWORD_FILE` for the Supabase product database. Set `ZASP_KUBE_DATABASE_PROJECT_REF` when using the shared Session pooler and `ZASP_KUBE_DATABASE_CA_SECRET` to the Secret containing the database CA under `ca.crt`. For an evaluation with an embedded product database, set `DATABASE_PROVIDER=postgres`. [Database provisioning](../operations/baseline-schema-install.md) · [Chart settings](../../deploy/kubernetes/zasp/README.md)

2. Generate the values file. This writes `zasp-values.yaml`, readable by you only, with every generated key and certificate, and `zasp-values.ca.crt`, the authority your browser must trust.

```bash
./zasp secrets init
```

3. Build and push the three product images, and install. Not run in the authoring environment.

```bash
./zasp up --build-images
```

That is the whole installation. If you prefer plain Helm, the same thing is one command once the images are in the values file. Not run in the authoring environment.

```bash
helm upgrade --install zasp deploy/kubernetes/zasp --namespace zasp --create-namespace -f zasp-values.yaml
```

To see what would be installed without a cluster (this was run):

```bash
helm template zasp deploy/kubernetes/zasp --kube-version 1.29.0 -f zasp-values.yaml
```

4. Reach it. The service is not exposed outside the cluster by default. Forward its port and map the host name to your machine. Not run in the authoring environment.

```bash
kubectl -n zasp port-forward service/zasp 8443:8443
```

Add `127.0.0.1 zasp.example.test` to `/etc/hosts`, then open the origin.

To expose it properly, set `service.type: LoadBalancer`, or `ingress.enabled: true` with an ingress controller that re-encrypts to the service (the pod terminates TLS itself) and a TLS Secret. Replace the generated certificate in `secrets.frontTlsCertificate` and `secrets.frontTlsKey` with one from your own authority.

### Set up Nango in this cluster

New values written by `./zasp --profile kubernetes secrets init` enable Nango and generate its service key, dashboard signing key and credential encryption key. The same Helm install starts a Nango migration and server, creates a dedicated database in the pod's PostgreSQL, and connects the Zasp API and discovery worker to the private `<release>-nango` Service on port 3003. The first Nango account creates the `prod` environment with an empty provider list.

For an existing Kubernetes release, enable `nango.enabled: true` in the existing private values file. Generate a random UUID version 4 for `secrets.nangoServiceKey` (on Linux, `uuidgen --random`), an independent `secrets.nangoAdminKey` with `openssl rand -hex 32`, and `secrets.nangoEncryptionKey` with `openssl rand -base64 32`. If an earlier installation generated a 64-character hexadecimal service key, replace that service key with a UUID version 4 and restart the Nango server and its product clients. Run `./zasp --profile kubernetes upgrade`. To use an operator-managed Secret, set `nango.existingSecret` to its name in the release namespace. Its keys are `service-key`, `admin-key` and `encryption-key`, with no trailing newline. Preserve these keys with the database backup.

1. Open a private tunnel from your workstation. Leave it running while using the dashboard.

   ```bash
   ./zasp --profile kubernetes nango dashboard
   ```

   Open `http://127.0.0.1:3003/` in your browser. For a direct Helm installation, the equivalent command is `kubectl -n zasp port-forward --address=127.0.0.1 service/zasp-nango 3003:3003`. Substitute your release name and namespace if they differ.
2. Create the first local Nango operator account, or sign in to the existing account. This chart runs without SMTP. On first signup, read the verification message privately with `kubectl -n zasp logs zasp-0 -c nango --since=10m` and open its single-use link while the tunnel is running. Treat the message as a credential.
3. Select the **prod** environment. For OAuth, open its environment settings, find **Auth callback** and save the **Callback URL** as `<public Zasp origin>/api/v1/integrations/oauth/callback`. Include the port if your Zasp origin specifies one. Register this exact URL with your OAuth provider. The dashboard uses the local tunnel for its account and session. The provider returns users to the public Zasp callback. [Nango environment callback setting](https://github.com/NangoHQ/nango/blob/7faf2c303bbb0322333f526e9ca31c0fe95ef58e/packages/webapp/src/pages/Environment/Settings/Backend.tsx)
4. In Nango **Integrations**, add the provider and set its integration ID to the key the Zasp adapter uses. For AWS account discovery, choose **AWS Multi-Service**. Enter the provider application's credentials in Nango. In Zasp **Integrations**, select the configured provider, enter its scope, authorize it and run the first sync. For a connection created in the Nango dashboard, use its `ref:nango/connection/<connection-id>` reference in Zasp. [Provider setup and scopes](../operations/saas-connectors.md#configure-an-existing-provider)

To check a rollout, run `kubectl -n zasp logs zasp-0 -c nango-migrate` and `kubectl -n zasp get service zasp-nango`. While the tunnel is open, `curl --fail http://127.0.0.1:3003/ready` verifies Nango startup. Seeing the configured source in Zasp verifies access to the same environment. The independent TLS-protected Helm release has a separate setup procedure. [Independent Nango release](../operations/independent-nango.md)

For AWS discovery in the evaluation chart, add the real read role ARN under `nango.aws.roleARNs`. Place the role in a named IAM path such as `/zasp-reference/`. Set `nango.aws.externalIDsSecret` to the name of a Secret in the release namespace. Each Secret key is the name used in `ref:aws/external-id/<name>`, and its value is the exact external ID with no trailing newline. For example, create the Secret with `kubectl -n zasp create secret generic zasp-aws-external-ids --from-file=customer-0001=/secure/external-id`. The evaluation stack imports these values into its LocalStack connector secret store at startup. Restart the pod after changing values in a separately managed Secret. Allow HTTPS egress to regional STS and the AWS inventory endpoints when your cluster restricts outbound traffic. Use test accounts with the evaluation chart. [AWS account setup](../operations/production-aws-runbook.md#use-a-nango-connection)

### What you can switch off or point elsewhere

| Dependency | In the pod by default | To use your own |
| --- | --- | --- |
| PostgreSQL (product database) | With `database.provider: postgres` and an empty external host | Supabase is the default. Set `database.external.host`, the operator DSN and the service password. Set `database.supabase.projectRef` for the shared Session pooler. [Chart settings](../../deploy/kubernetes/zasp/README.md) |
| Temporal | Yes: the development server with a SQLite file | Not possible in this chart. Outside development mode the programs require Temporal over mutual TLS. Use the `aws` profile. |
| OpenFGA | Yes, with a database in the pod's PostgreSQL | Not possible in this chart, for the same reason: plaintext is accepted on loopback only. |
| OpenSearch, Neo4j | Yes, without persistence. The next sync rebuilds them. | Not possible in this chart. |
| Object store, queue, secrets, keys | LocalStack | Not possible: the product speaks to AWS APIs only, and a real AWS account means the `aws` profile. |
| Nango | Yes with CLI-generated values | The chart runs one instance behind the private `<release>-nango` Service. Set `nango.enabled: false` to omit it. |

This table is the honest answer to "can each dependency be an external managed service": for the product database, yes. For the others the product's own rules tie plaintext dependencies to the loopback interface, so the choice is between this pod and the production topology.

**Users in the pod.** No step runs as root by default. The data volume is made writable through the pod's `fsGroup` (`securityContext.fsGroup`), and PostgreSQL runs as the image's unprivileged user (`securityContext.postgresUser`, 999). The product runs as 65532 and Temporal as 1000. LocalStack and Neo4j keep the users their images define. For storage that ignores `fsGroup`, such as some hostPath and NFS volumes, `volumePermissions.enabled=true` adds one init container that runs as root and hands the data directories to those users.

## Install on AWS (production)

The `aws` profile is for a self-managed AWS installation. It uses the Terraform root `deploy/staging` and the hosted chart `deploy/staging/product`. The original command checks used stand-ins for `terraform`, `helm`, `kubectl`, and `aws`. Use `--dry-run` first and follow the [AWS runbook](../operations/production-aws-runbook.md).

Two files hold your configuration. Copy them outside the repository and edit them:

| File | Copy of | Holds |
| --- | --- | --- |
| `ZASP_AWS_TFVARS` | `deploy/production/example.tfvars` | Account, region, network, sizing. Replace every `REPLACE`. |
| `ZASP_AWS_VALUES` | `deploy/production/values-production.example.yaml` | Public origin, images, what Terraform cannot know. Replace every `REQUIRED`. |

For a fresh EKS installation run `./zasp --profile aws config init`, then set the `ZASP_AWS_` settings in that installation’s `zasp.env`. Set `ZASP_AWS_DATABASE_PROJECT_REF` with the shared Supabase Session pooler and set `PGSSLROOTCERT` to the provider CA for database commands on the operator machine. For a Neon or another PostgreSQL installation, set `product_database_provider` in the Terraform variables or `DATABASE_PROVIDER` in the installer configuration. [AWS database setup](../operations/production-aws-runbook.md#1-prepare-the-product-database)

```bash
./zasp doctor
```

Print the procedure. This was run; it changes nothing.

```bash
./zasp install
```

It lists twelve steps and marks the ones `./zasp` runs. The others need a person, because they are decisions or need access this script should not have: preparing the database, installing cluster add-ons, DNS and TLS, and installing Temporal and OpenFGA.

Each of the following is not run in the authoring environment.

Plan the AWS resources. Nothing is created yet.

```bash
./zasp install infrastructure
```

Apply the plan you reviewed. About 300 resources; 30 to 45 minutes.

```bash
./zasp install infrastructure --yes
```

Build and push the nine product images to ECR.

```bash
./zasp install images
```

Generate the keys into Secrets Manager and see which entries you still have to fill.

```bash
./zasp secrets init
```

Install the chart. The first install runs the schema job.

```bash
./zasp install release
```

Give every service login a password and store its DSN.

```bash
./zasp install dsns
```

Create the first organization.

```bash
./zasp bootstrap-admin "Example Security" example.com admin@example.com
```

Roll out and look.

```bash
./zasp up
```

## Keys, secrets and settings

### Supplied by you

| Name | What it is for | Required | How to obtain it |
| --- | --- | --- | --- |
| `STYTCH_PROJECT_ID`, `STYTCH_SECRET`, `STYTCH_PUBLIC_TOKEN` | Sign-in, organizations and invitations. Read by the API and by `bootstrap-admin`. | Required to run the complete product | Create a B2B project at stytch.com. The three values are on its API keys page. A test project for evaluation, a live project for production. |
| Stytch webhook secret | Verifies webhooks from Stytch. | `aws` only. The evaluation profiles generate a value and receive no webhooks. | Stytch dashboard, webhooks. |
| `ZASP_ORGANIZATION_NAME`, `ZASP_ORGANIZATION_DOMAIN`, `ZASP_ADMIN_EMAIL` | The first organization and its first administrator. | For `./zasp up` to finish in one command | Your choice. Lower case domain and address. |
| `OPENROUTER_API_KEY` | Model provider key for the Security Agent planner. | No. Without it Security Agent runs stay `queued`. | Create a key at openrouter.ai. The model is fixed to `openai/gpt-5-mini`. |
| `ZASP_OAUTH_PROVIDER` | The OAuth provider returning members sign in with. | No, default `google` | Must be enabled in the Stytch project. The production chart is fixed to Google. |
| GitHub App ID, client ID, client secret, private key | The GitHub connector. | No. Placeholders are used until you connect GitHub. | Create a GitHub App in your GitHub organization. `aws`: Terraform variables and the Secrets Manager entries `connectors/github/*`. |
| Okta client ID and client secret | The Okta connector. | No. Placeholders are used. | Create an API services application in Okta. `aws`: as for GitHub, `connectors/okta/client-secret`. |
| Nango service, dashboard and encryption keys | SaaS provider setup, sign-in and discovery. | With Nango | `kubernetes` generates the keys in the private values file and uses the pod's dedicated Nango database. Production also needs a verified TLS database URL in `nango-storage`. [Kubernetes Nango setup](#set-up-nango-in-this-cluster) |
| AWS role ARNs of customer accounts | The roles the product may assume to read a customer account. | To connect a real AWS account | The customer creates a read role under the path `/zasp-reference/`; you list it in the Terraform variables. Runbook step 12. |
| Neo4j endpoint and credentials | The graph projection. | `aws`: yes for three workloads | Your Neo4j (AuraDB or self-run). The evaluation profiles run their own. |
| Operator DSN | Installs the schema, as the database role `zasp_operator`. | `aws`; `kubernetes` with an external database | You create the role and the database: [schema guide](../operations/baseline-schema-install.md). |
| TLS certificate for the public host | HTTPS. | `aws`: yes. Evaluation profiles generate one. | Your certificate authority, or cert-manager. |

### Generated by `./zasp secrets init`

| Key | What it is for | Where it is kept |
| --- | --- | --- |
| Workflow signing key | Signs session and workflow attestations (API). | `local`: `<state>/secrets/keys.env`. `kubernetes`: `secrets.workflowSigningKey`. `aws`: Secrets Manager `workflow-signing-key`. |
| Token reveal key | Encrypts a new API token until it is shown once. | Same places, `tokenRevealKey` / `token-reveal-key`. |
| Authorization worker keys (forward and compensation) | Let the discovery and Security Agent workers prove each provider request was authorized. | `forward.seed`, `compensation.seed`; `aws`: `authorization-worker-forward-key`, `authorization-worker-compensation-key`. |
| Approval delivery key | Signs approval notifications (API, workers, projector). | `approval-delivery.key`; `aws`: `approval-maintenance-key`. |
| OpenFGA token | Shared between the product and OpenFGA. | Evaluation profiles only. In production you create it with OpenFGA. |
| Gateway policy signing key | Signs the policies the Security Agent action worker issues. | Evaluation profiles. `aws`: you supply `gateway-policy-signing-private-key`. |
| Graph database passwords, emulated AWS external ID, TLS certificates | The in-stack Neo4j, the emulated customer account, the local HTTPS front. | Evaluation profiles only. |
| Database passwords | `local`: none; the database listens on loopback and trusts it. `kubernetes`: none in the pod. `aws`: generated by `./zasp install dsns`, one per service login, stored only in Secrets Manager. | — |

`<state>` is `~/.local/state/zasp-real-stack` unless `ZASP_STATE_DIR` says otherwise.

**Keep the generated keys.** The database records which keys it trusts when the schema is installed. A deployment whose keys are lost cannot be repaired; it has to be reinstalled. In the `kubernetes` profile the keys live in `zasp-values.yaml`: back that file up like a secret.

### Stytch settings

In the Stytch dashboard for your project. The API credentials cannot change these:

- **Redirect URLs.** `<origin>/auth/callback?state={}` for Login and Signup, and `<origin>/auth/callback` for Invite. `<origin>` is `ZASP_ORIGIN`, for example `https://zasp.local-stack.test:8443`.
- **An OAuth provider** enabled for returning members: the one named by `ZASP_OAUTH_PROVIDER`.
- **Email sending.** Until billing is verified, Stytch sends email only to addresses on the account owner's own domain. Use such an address as `ZASP_ADMIN_EMAIL`, or verify billing.

Details: [first organization bootstrap](../operations/first-organization-bootstrap.md).

## First administrator

A new installation starts with no organization or member. For a self-managed or invitation-only deployment, run `bootstrap-admin` to create the organization in Stytch and in Zasp, a default workspace with Production, Staging and Development environments, and the first administrator. That administrator receives an invitation by email.

`./zasp up` runs it for you when the three settings are in `zasp.env`. To run it by hand, or to add a second administrator later:

```bash
./zasp bootstrap-admin "Example Security" example.com admin@example.com
```

Every step is safe to repeat. A second run with the same values changes nothing and sends no second invitation.

### First sign-in

1. The administrator opens the invitation email from Stytch and follows the link.
2. The page asks them to accept. This step exists so that a mail scanner opening the link does not use up the single-use token.
3. The page shows **Logging in** while the permission projector applies the new permissions and the browser retries automatically. If **Session unavailable** appears after those retries, choose **Retry**.
4. Later sign-ins start from the sign-in page and go through the OAuth provider.

A sign-in could not be completed in the authoring environment, which has no Stytch project. What was observed there: the sign-in page loads, and sign-in start answers with a redirect to the identity provider.

## Signup on shared SaaS

Keep `ZASP_DISCOVERY_SIGNIN_ENABLED` and `ZASP_PUBLIC_SIGNUP_ENABLED` off in the API and web by default. Qualify Google Discovery in a Stytch Test project and rehearse the sealed database upgrade before enabling Discovery sign-in and then new signup on a shared SaaS canary. Keep the existing organization-pinned sign-in and invitation redirects registered. To pause new signup, turn off `ZASP_PUBLIC_SIGNUP_ENABLED` and keep `ZASP_DISCOVERY_SIGNIN_ENABLED` on for returning members. Corporate SSO requires a separate live connection and callback qualification. [Bootstrap and provider setup](../operations/first-organization-bootstrap.md) · [Signup experience](../../fern/docs/pages/getting-started/sign-up.mdx)

## Assign or renew an organization plan

Run `/app/zasp-plan` from the approved operator environment after installing or upgrading the sealed schema. Use the existing `zasp_operator` connection through `ZASP_POSTGRES_DSN`, or `SUPABASE_MIGRATION_DATABASE_URL` for the configured Supabase provider. The API and workers use their own restricted connections.

Run `show` first and use the latest revision, including a queued future term, as `revision`. Use revision `0` if the organization has no grant. For an immediate conversion of an existing open term in a disposable test tenant, set `organization_id` to its product ID and `starts_at` and `ends_at` to the approved UTC RFC 3339 term boundaries. The term must already have started for `--replace-current`.

```sh
/app/zasp-plan show --organization-id "$organization_id"
/app/zasp-plan set --organization-id "$organization_id" --tier startup \
  --starts-at "$starts_at" --ends-at "$ends_at" --reference 'test-order-001' \
  --reason 'Verify Startup grant in staging' --expected-revision "$revision" --replace-current
/app/zasp-plan show --organization-id "$organization_id"
```

Compare the effective plan and usage with **Plan & usage** while signed in to that organization. Record the actual order or invoice reference for a paid customer term. A future renewal starts at the previous term’s end and omits `--replace-current`. When a revision conflict occurs, read `show` again and reconcile the order before retrying. The audit record captures the database operator, term, reason, and reference.

Move existing organizations from **Existing agreement** after reviewing their agreement, active usage, pending reservations, and enforcement policies. An approved Enterprise grant can include named overrides. Use `--transition-until` only for a contracted paid expiry transition. Keep previously authorized reads and cleanup available during a downgrade, and transition existing enforcement through the approved operator procedure. [Organization plans](../../fern/docs/pages/concepts/organization-plans.mdx)

## Demo data

A new installation has nothing to show until a source is connected. `./zasp demo` fills one environment with sample data, so that a person can look at agents, findings, MCP servers and attack paths before any source exists. The person signs in with their own account, the normal way. No session is created for them and no setting of the deployment is changed.

The sample company is fictional ("Northwind Robotics"): about 60 agents in an AWS account, a Google Cloud project, a Kubernetes cluster, a GitHub organization, an Okta tenant, a Microsoft tenant, a Salesforce org, and Databricks, OpenAI, ServiceNow and Slack tenants. It holds no credential and reaches no provider.

### Seed

See what would be seeded. This connects to nothing:

```bash
./zasp --dry-run demo seed --email person@example.com
```

Seed it:

```bash
./zasp demo seed --email person@example.com
```

Run the same command again to refresh the data. Nothing is duplicated.

Where the data goes depends on who the person is:

| The person | Where the demo goes | How they open it |
| --- | --- | --- |
| Is already a member of the organization this deployment signs people in to | A workspace of its own, `Zasp Demo`, with one environment, `Demo`, inside that organization. Only this person is given access to it. | They sign in as usual and choose the environment `Demo`. |
| Is not a member | An organization of its own, `Zasp Demo`, with one workspace and one environment of that name. The identity provider sends the person an invitation to it. | They open the invitation, as in [First sign-in](#first-sign-in). |

You can decide yourself:

```bash
./zasp demo seed --email person@example.com --into-existing-organization <organization id>
```

```bash
./zasp demo seed --email person@example.com --dedicated-organization
```

`--into-existing-organization` never creates a membership and never sends an invitation: an address that is not an active member of that organization is refused. `--organization`, `--workspace`, `--environment` and `--domain` change the names; `--providers aws,kubernetes` seeds only some providers; `./zasp demo help` lists every option.

A dedicated organization has a limit you should know. Sign-in from the sign-in page is bound to one organization per deployment (see [first organization bootstrap](../operations/first-organization-bootstrap.md), "Known limits"). A person in the dedicated demo organization enters through the invitation link. For a person who already signs in to this deployment, the workspace inside their organization is the better place, and it is what the command chooses.

### What it creates

- Eleven integrations whose names start with `Demo:`. They have no credential, no connection and no schedule, so no worker ever collects them.
- The inventory, relationships, findings, MCP servers and attack paths of those integrations. They are not written by hand: the product's own collectors run over bundled provider answers, and the result is applied with the same database functions the discovery worker uses.
- Four decisions in the approved-servers registry (three approved, one blocked).

What it does not create: red team runs, guardrail decisions, gateway activity, runtime sessions and Security Agent runs. Evidence files of demo entities are not stored, so an evidence download answers that the object is missing. Demo data is not in the search index or the graph database.

Audit records in the demo environment name the person the demo was seeded for as the actor.

### Status and removal

```bash
./zasp demo status
```

```bash
./zasp demo remove --yes
```

Without `--yes`, `remove` lists what it would delete and stops.

`remove` deletes the rows of the demo environment, then the environment and its workspace. The product has no operation that deletes an environment, so this is done directly in the database by the operator role, and only for an environment in which every integration is a demo integration. Three things stay:

- The retired inventory rows of the deleted environment (about 200). The operator role is not allowed to delete them. They belong to an environment that no longer exists and cannot be reached.
- The record of a dedicated demo organization, empty, where the permission service refers to it. A later `seed` uses it again.
- The organization and the member in the identity provider. Delete them in the Stytch dashboard if you want them gone.

### Safety on a production deployment

The command is confined to its own environment:

- It refuses to seed into, or remove, an environment that holds any integration that is not a demo integration, and it refuses a production environment.
- Every statement it runs names the demo environment's organization, workspace and environment.
- It queues no discovery job, so the workers never contact a provider for a demo integration.
- It turns no provider on and changes no deployment setting.

It needs what `bootstrap-admin` needs: the `zasp_operator` database role and, for `seed`, the identity provider settings. On Kubernetes it runs in the toolbox container of the release. On AWS it runs as a one-off container of the API image on your machine:

```bash
./zasp --profile kubernetes demo seed --email person@example.com
```

```bash
./zasp --profile aws demo seed --email person@example.com
```

Both are not run in the authoring environment. With `--dry-run` they print the command they would run; that was run.

What was run in the authoring environment: the dry run above; and `seed` (twice), `status` and `remove --yes` of the same program against an installed schema, as the non-superuser `zasp_operator` role, with the identity provider stand-in of the test suite. `./zasp demo seed` against a running local stack was not run there, because the stack's native dependencies are not installed there.

## Day-2 operations

All of the commands in this section were run in the authoring environment for the `local` profile with native dependencies. For `kubernetes` and `aws` they are not run in the authoring environment.

### Enroll a CI assessment producer

In the target Environment, open **API Access** and create one token per CI producer with **Submit signed CI assessments**. Store the token and signing private key in CI. In **CI assessment producers**, select the token, enter the application name and the Ed25519 public key as 64 hex characters, and enroll an approved repository or exact image digest. Record the producer, application, and any repository ID in the enrollment receipt.

Keep the signed report and intake receipt with the immutable subject and Environment. To stop new submissions, revoke the grant or the dedicated token. [Enroll and submit signed CI evidence](../../fern/docs/pages/guides/api-tokens-and-sdks.mdx#submit-signed-ci-evidence)

### Start, stop, status

```bash
./zasp stop
```

Stops the product and its dependencies. Data is kept.

```bash
./zasp start
```

Starts everything again. After a machine restart this is all that is needed.

```bash
./zasp status
```

Prints one line per dependency and per process: `running` or `stopped`, and `ready` or `not ready`.

| Profile | `stop` does | `start` does |
| --- | --- | --- |
| `local` | Stops the processes, then the containers. | Starts containers and processes; repeats installation steps that are missing. |
| `kubernetes` | Scales the StatefulSet to zero. The volume stays. | Scales it to one and waits. |
| `aws` | Scales every Deployment to zero. | Runs the chart again, which restores every replica count. |

### Logs

```bash
./zasp logs
```

Lists what has logs: process names locally, container names on Kubernetes, Deployments on AWS.

```bash
./zasp logs api
```

Shows the last 100 lines. Add `--follow` to keep reading. The API and the workers log one JSON object per line.

### Upgrade

Back up the deployment and roll out the new checkout.

```bash
git pull
./zasp upgrade
```

Locally this stops the processes, rebuilds the programs and web application, upgrades the schema and restarts the deployment. On Kubernetes and AWS it runs the chart with your values. Build and reference the new images first (`--build-images` on Kubernetes and `./zasp install images` on AWS).

The baseline migration upgrades supported, intact releases in place and preserves organizations, members, API tokens, and integrations. It stops on catalog drift or an unknown artifact. V8 upgrade tests used the V7 baseline, including a repeat upgrade and comparison with a fresh V8 install. Check the installed artifact and prepare a verified recovery checkpoint before a catalog-changing rollout. [Supported schema upgrades](../operations/baseline-schema-install.md#upgrading-an-existing-baseline)

To verify the installed artifact locally, run

```bash
deploy/local/real-stack/stack.sh verify
```

It prints `{"sealed":true,"intact":true,"artifact":"<sha256>","current":true}`. `current` is `false` when the database was installed from a different release.

### Backup and restore

```bash
./zasp backup
```

Writes `zasp-backup-<profile>-<time>.tar.gz` in the current directory, readable by you only. It contains keys: store it like a secret.

```bash
./zasp restore zasp-backup-local-20261114T220100Z.tar.gz --yes
```

Replaces the databases and keys with the backup's, verifies the schema, and tells you to start.

| Profile | A backup contains | It does not contain |
| --- | --- | --- |
| `local` | A dump of the product database server (every database and role), the OpenFGA database, the keys and settings of the state directory. With native dependencies also Temporal's database file. | With Docker: Temporal's workflow history. The search index and the graph, which the next sync rebuilds. |
| `kubernetes` | A dump of the pod's PostgreSQL, the persistent state files, and your values file. | An external product database, Temporal's history, the search index and the graph. |
| `aws` | A logical dump for reference, the release's values and image references. | It is not the backup of record. Take your database provider's snapshot before every release; `./zasp restore` refuses in this profile and points to [backup, restore and rollback](../operations/backup-restore-rollback.md). |

In the authoring environment a native local stack was backed up, uninstalled, installed again and restored; afterwards the organization had its original identifier, the schema verified as sealed and intact, and the product started. The Docker and Kubernetes paths of backup and restore are not run in the authoring environment.

A backup can only be restored into the release it was taken from, because of the schema rule above.

### Rotate secrets

Rotation is not automated, and for some keys the product does not support it yet. Stated plainly:

| Secret | How to rotate |
| --- | --- |
| Stytch secret, OpenRouter key | Create the new one at the provider, put it in `zasp.env` (or the values file, or Secrets Manager), then `./zasp stop` and `./zasp start`. On Kubernetes run `./zasp upgrade`. |
| Service database passwords (`aws`) | Run `./zasp install dsns` again, then restart the workloads. It sets a new password on every login. |
| TLS certificate | Replace the certificate. Locally, delete `<state>/tls` and start; a new authority is created and must be trusted again. |
| Workflow signing key, authorization worker keys, approval delivery key | Not supported in place. The database trusts the keys registered at installation. `agentsec-migrate` has registration commands (`register-authorization-verifier` and others, see [the schema guide](../operations/baseline-schema-install.md#registering-the-verification-keys-by-hand)), and whether registering a new key retires the old one was not established for this guide. Treat a leaked key as a reason to reinstall until that is documented. |
| API tokens and sessions of users | In the product: rotate or revoke the token, revoke the session. See the [user guide](user.md). |

### Scale

| Profile | Scaling |
| --- | --- |
| `local`, `kubernetes` | None. One process of each kind. They are for evaluation. |
| `aws` | The hosted chart runs two or three replicas of every workload with autoscalers. Change `replicas.*` in your values file and run `./zasp upgrade`. The sizes in the examples are guesses, not a measured capacity plan (runbook decision D4). |

### Uninstall

```bash
./zasp uninstall --yes
```

| Profile | Removes | Leaves |
| --- | --- | --- |
| `local` | Containers or processes, every database, the keys. | `zasp.env`, the images, the repository. |
| `kubernetes` | The release and its volume. | The namespace and `zasp-values.yaml`. |
| `aws` | The Helm release. | Every AWS resource, which keeps costing money, and the database. Add `--destroy-infrastructure` to run `terraform destroy`; Terraform asks for its own confirmation. |

## Optional pieces

None of the switches in this section were exercised in the authoring environment. Each links to the page that describes the feature.

| Piece | `local` | `aws` | Reference |
| --- | --- | --- | --- |
| AWS discovery | On. Connect the emulated account with the role, region and external ID reference given in [the local stack README](../../deploy/local/real-stack/README.md#the-emulated-aws-account). | On. Configure an AWS Multi-Service connection in Nango and list each customer role in the Terraform variables. | [Runbook step 12](../operations/production-aws-runbook.md) |
| Kubernetes, GitHub, Okta discovery | Registered, with placeholder credentials. Nothing real to read. | Supply the GitHub App and Okta application. | [Production deployment](../operations/production-deployment.md) |
| Microsoft (Entra, Copilot Studio) and Azure (Azure OpenAI, AI Foundry) | Off. Export `ZASP_DISCOVERY_MICROSOFT_COLLECTOR_VERSION=collector_v1` before `./zasp start`; Azure also needs `ZASP_DISCOVERY_MICROSOFT_AZURE=enabled`. | `discovery.microsoftCollectorVersion`, `discovery.microsoftAzure` and the Microsoft address ranges. | [Runbook step 13](../operations/production-aws-runbook.md) |
| Salesforce (Agentforce) | Off. `ZASP_DISCOVERY_SALESFORCE_COLLECTOR_VERSION=collector_v1`. | `discovery.salesforceCollectorVersion`. | [Runbook step 14](../operations/production-aws-runbook.md) |
| Google Cloud | Off. `ZASP_DISCOVERY_GCP_COLLECTOR_VERSION=collector_v1`. | Terraform `discovery_optional_providers.gcp_collector`. | [Google Cloud connector](../operations/google-cloud-connector.md) |
| SaaS connectors through Nango (Slack, Atlassian, GitLab, Databricks, ServiceNow, Google Workspace, OpenAI, Anthropic) | Not available: the local stack runs no Nango. | `discovery.saasCollectorVersion: collector_v1`, the Secret `nango-storage`, and each platform's address ranges. | [SaaS connectors](../operations/saas-connectors.md) |
| Product usage analytics | Off. Opt in with a PostHog project token and ingestion host. | Off. Enable the Helm settings and configure API egress. | [PostHog setup and events](#posthog-product-analytics) |
| Hosted gateway (MCP gateway and model proxy) | Off. | `hostedGateway.enabled: true` and `hostedGateway.egressCIDRs`. | [Hosted gateway](../operations/hosted-gateway.md) |
| Remediation role (the Security Agent changes a customer AWS account after approval) | Off. | `securityAgentRemediation.*`, and a remediation role in the customer account. | [Runbook step 16](../operations/production-aws-runbook.md) |
| Runtime agent discovery in a customer cluster | Off. | The customer-edge values of the hosted chart. This is the one feature that installs something at a customer. | [Runbook step 15](../operations/production-aws-runbook.md) |
| Security Agent planner | Set `OPENROUTER_API_KEY`. | Secrets Manager `openrouter-security-agent-api-key`. | [Local stack README](../../deploy/local/real-stack/README.md) |

The evaluation chart supports `securityAgent.planner` and the bundled SaaS connection service (`nango.enabled`). [Kubernetes Nango setup](#set-up-nango-in-this-cluster)

### Qualify code-to-cloud coverage

Designate the Environment, GitHub organization and test repository, AWS account, and independent readers. Collect a provider receipt for each qualification in that approved scope.

1. Confirm organization administration and the read-only discovery grant for the approved GitHub repositories. Authorize PR reads, Checks publication, and the optional draft writer separately. A pending Nango connection can resume after organization approval. [GitHub setup and authorization recovery](../../fern/docs/pages/integrations/github.mdx)
2. Verify the exact ECR image digest against the independent EKS reader's cluster, namespace, and running workload evidence. Review the replacement image assessment and the complete eligible workload set, including endpoints that can still serve. While an old digest remains eligible, verification stays pending. A stale or incomplete read leaves current coverage unknown. A confirmed return of the affected digest reopens a verified occurrence. [Rollout verification](../../fern/docs/pages/getting-started/code-to-cloud.mdx#verify-the-running-workload)
3. For a Container Fix draft, confirm the reviewed source binding to the repository commit, Dockerfile path and line, file hash, and current base image digest. A missing, stale, or revoked binding leaves a manual handoff and blocks new draft writes. Production verification uses separate evidence for the built image and rollout. [Container Fix source evidence](https://github.com/crossbizz/zasp-sec/blob/7254e7fe60572857565d4bbd718dc7657ca88153/docs/v8/container-fix-source.md)
4. For period reporting, capture the snapshot in the selected Environment and retain its ID with the reporting period. A downstream delivery requires its own approved destination and receipt. Review any access or coverage gap before sharing the evidence. [Compliance period evidence](../../fern/docs/pages/concepts/compliance.mdx#code-to-cloud-period-evidence)

For CI intake, retain the signed report envelope and intake receipt for the enrolled producer. Confirm that the engineer can open the exact finding and pass its scoped handoff to the owner. Record ticket and PR receipts independently from the provider read-back that verifies the affected scope. [Code-to-cloud workflow](../../fern/docs/pages/getting-started/code-to-cloud.mdx) · [CI producer enrollment](#enroll-a-ci-assessment-producer)

Record live provider evidence and applicable approvals against the tested release revision. [Release evidence checklist](../v8/progress.md)

### PostHog product analytics

PostHog starts off. Self-hosted operators can leave it off or point it at their own project. For Zasp's project `795548`, copy the `phc_` project token from that project's settings and use its region's HTTPS ingestion origin, such as `https://us.i.posthog.com` or `https://eu.i.posthog.com`. The project ID identifies the project in PostHog. The token is what authorizes ingestion. Keep personal API keys (`phx_`) and project secret keys (`phs_`) out of application configuration. [PostHog project settings](https://posthog.com/docs/settings/projects)

| Setting | API environment | Helm value |
| --- | --- | --- |
| API capture | Set `ZASP_POSTHOG_HOST` and `ZASP_POSTHOG_PROJECT_KEY` together. Unset both to turn off the integration. | Set `posthog.enabled: true`, `posthog.host` and `posthog.existingSecret`. The Secret in the release namespace holds the token under `project-key`. The production chart also requires `posthog.egressCIDRs` for the ingestion destination. |
| Signed-in console analytics | Set `ZASP_POSTHOG_BROWSER_ENABLED=true`. Default off. | `posthog.browserEnabled: true` |
| Sampled session replay | `ZASP_POSTHOG_REPLAY_SAMPLE_RATE` takes a fraction from 0 to 1. The default `0.1` samples about 10 percent of eligible sessions. Use `0` to stop replay. | `posthog.replaySampleRate` |
| Error tracking | `ZASP_POSTHOG_ERROR_TRACKING=false` turns off exception events. | `posthog.errorTracking: false` |
| Feature flags | `ZASP_POSTHOG_FEATURE_FLAGS=false` turns off remote flag evaluation. | `posthog.featureFlags: false` |

Restart the API after changing its environment. With `ZASP_POSTHOG_ENABLED=false`, the API ignores the other PostHog settings. On Helm, set `posthog.enabled: false` and upgrade the release to switch off API and browser capture together. Turn off `posthog.browserEnabled` on its own to keep server events and stop data collection from the console. Open console tabs pick up the change the next time they load their session, including on page reload.

For local development, `npm run api:start` and `npm run api:check-config` read the PostHog settings in the repository's `.env`. Set `ZASP_POSTHOG_ENABLED=true` there to use the existing `POSTHOG_API_KEY` as the project token. `POSTHOG_HOST` is optional and defaults to the US ingestion origin. Set `ZASP_POSTHOG_BROWSER_ENABLED=true` for the signed-in browser integration. To stop using the aliases, remove `ZASP_POSTHOG_ENABLED` or set it to `false`.

If you manage your own Content Security Policy, allow the ingestion origin in `connect-src`. With PostHog Cloud, also allow the corresponding configuration origin, `https://us-assets.i.posthog.com` or `https://eu-assets.i.posthog.com`. The production chart adds those entries to `connect-src` when its ingress handles CSP. [PostHog Web SDK security](https://posthog.com/docs/libraries/js/security)

Zasp’s [PostHog project replay settings](https://us.posthog.com/project/795548/settings/project-replay) use 10% sampling and the total privacy preset, with console log and network capture off. Enable recordings in your own PostHog project if you use a separate project. Set the project trigger group to match the sessions you want to record and keep the intended sample rate in mind. The Zasp sample rate takes precedence over the project sample rate. Project replay triggers still apply. Leave console log and network payload collection off. [PostHog recording controls](https://posthog.com/docs/session-replay/how-to-control-which-sessions-you-record)

#### What's in the event stream

| Event | What to look at |
| --- | --- |
| `feature_viewed` | Signed-in console screens. Break down by `feature`, a static route such as `/connectors`. |
| `console_interaction` | Instrumented UI actions within a screen. Use `feature`, `interaction` and `detail` to see what people do after landing. |
| `api_operation` | Registered API operations from authenticated console sessions and product API tokens. Use `operation` (the operation ID), `surface` (`web` or `api`), `method`, `status`, `status_class`, `outcome` and `duration_ms`. Outcomes are `succeeded`, `redirected`, `rejected` and `failed`. |
| `$exception` | Sanitized browser and server errors. Open Error Tracking to inspect frequency by issue. The API reports 5xx failures by operation and status. |
| `$feature_flag_called` | A flag value read by the app. Filter by `$feature_flag` and break down by `$feature_flag_response`. |

The existing `workflow_action` and `workflow_usage` events count organizations. They include successful operations from authenticated browser sessions, grouped by `source`.

| Event | Workflow | Values of `source` |
| --- | --- | --- |
| `workflow_action` | Set up a team | `workspace_created`, `environment_created`, `member_invited` |
| `workflow_action` | Set up discovery | `integration_created`, `integration_sync_requested`, `sensor_enrollment_created` |
| `workflow_action` | Manage a policy or finding | `policy_created`, `policy_rolled_out`, `finding_updated` |
| `workflow_usage` | Read an overview, investigation, or report | `home_summary_read`, `finding_detail_read`, `audit_log_read`, `compliance_coverage_read` |

Console events use a stable, project- and organization-scoped pseudonym for each signed-in user. Matching web API events use the same identity. The browser creates a minimal PostHog person profile for user insights and supplies no name, email or account details. Use `surface=web` for people and report `surface=api` on its own for API token activity.

Analytics use a fixed schema and leave out credentials, request bodies, user-entered text, prompts, raw security evidence, resource IDs and URL query strings. When browser analytics are enabled, signed-in users can accept or decline analytics cookies and change their choice in Cookie settings. Browser events and usage events from console API requests require acceptance. On `app.zasp.dev`, PostHog uses the browser IP to infer country for signed-in feature views. You can report on this in Trends with `feature_viewed`, Unique users, the event filter `$host=app.zasp.dev` and the `$geoip_country_code` breakdown. Server events and self-hosted consoles keep GeoIP disabled.

Replay records interaction with the shell and blocks console content and scope selectors. It masks text and inputs and omits network payloads and console logs. Delivery is best effort, and missing coverage during an outage can affect counts.

#### Who came back this week?

The [Zasp product usage dashboard](https://us.posthog.com/project/795548/dashboard/2465588) in project `795548` has four tables covering weekly active and returning users, feature adoption, console interactions, and API outcomes. You can also use the built-in Product Analytics insights below. Use `feature_viewed` as the activity event so background API polling doesn't count as a visit. [PostHog dashboards](https://posthog.com/docs/product-analytics/dashboards)

| Insight | Settings |
| --- | --- |
| Weekly active users | Trends, `feature_viewed`, Unique users, weekly. This is the count of signed-in users who opened a feature at least once that week. |
| Weekly returning users | Lifecycle, `feature_viewed`, weekly, by user. The **Returning** series counts users active in the previous week and the current week. **Resurrecting** shows people who came back after a gap. |
| Week 1, 2 and 4 retention | Retention, `feature_viewed` as start and return event, weekly, by user. Pick **First ever occurrence** for new-user cohorts or **Recurring** to measure everyone who used the product each week. For feature retention, filter both events to the same `feature`. |

The current week is partial. Compare complete weeks when you use these numbers to make a decision. [Lifecycle](https://posthog.com/docs/product-analytics/lifecycle) · [Retention](https://posthog.com/docs/product-analytics/retention)

For the two counts in one table, paste this query in a SQL insight. Weeks start Monday in the PostHog project time zone. It reads 13 weeks so the first of the 12 reported weeks can match the week before it. [PostHog SQL editor](https://posthog.com/docs/data-warehouse/sql)

```sql
WITH user_weeks AS (
    SELECT DISTINCT
        distinct_id,
        toStartOfWeek(timestamp, 1) AS week_start
    FROM events
    WHERE event = 'feature_viewed'
      AND timestamp >= toDateTime(toStartOfWeek(now(), 1)) - INTERVAL 13 WEEK
      AND timestamp < toDateTime(toStartOfWeek(now(), 1))
), activity AS (
    SELECT
        week_start,
        lagInFrame(week_start, 1) OVER (
            PARTITION BY distinct_id ORDER BY week_start
            ROWS BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW
        ) AS previous_active_week
    FROM user_weeks
)
SELECT
    week_start,
    count() AS weekly_active_users,
    sum(if(previous_active_week = week_start - INTERVAL 1 WEEK, 1, 0)) AS weekly_returning_users
FROM activity
WHERE week_start >= toStartOfWeek(now(), 1) - INTERVAL 12 WEEK
GROUP BY week_start
ORDER BY week_start WITH FILL
    FROM toStartOfWeek(now(), 1) - INTERVAL 12 WEEK
    TO toStartOfWeek(now(), 1)
    STEP INTERVAL 1 WEEK
```

#### Where do people get stuck?

- **Feature adoption.** Add a Unique users Trend on `feature_viewed` with a `feature` breakdown. Open a second Trend on `console_interaction` for a screen with a lot of visits. A screen can be widely visited while the control you care about is rarely used. [PostHog Trends](https://posthog.com/docs/product-analytics/trends/overview)
- Build a connector funnel from `feature_viewed` where `feature=/connectors`, to `api_operation` where `operation=createIntegration` and `outcome=succeeded`, then `api_operation` where `operation=syncIntegration` and `outcome=succeeded`. On that last step, success means the API accepted the request. Use a separate organization funnel on the `workflow_action` sources `integration_created` and `integration_sync_requested` when several members may share the setup work. [PostHog funnels](https://posthog.com/docs/product-analytics/funnels)
- **Failures.** In Trends, filter `api_operation` to `outcome=failed` or `outcome=rejected` and break down by `operation`. Compare with total attempts for the same operation. Open Error Tracking to see how often a 5xx issue occurs. For a browser exception with a replay, open the recording from its issue. [Error Tracking issues](https://posthog.com/docs/error-tracking/managing-issues)

#### Try the flag and verify capture

Zasp’s project has a [`console-overview-setup-guide` Boolean flag](https://us.posthog.com/project/795548/feature-flags/1192583) at 100% rollout. Use the same key if you manage your own PostHog project. It controls the optional setup guide on the console Overview screen. The guide defaults to visible when PostHog flags are disabled or no value is available. To test hiding it for one user, add a first condition matching the pseudonymous `distinct_id` from their events at 0% rollout, then add an everyone condition at 100%. Turn on **Stop evaluation at first matching condition set** so the first condition returns `false` for the test user. Compare `$feature_flag_called` with what you see on Overview. [Creating PostHog feature flags](https://posthog.com/docs/feature-flags/creating-feature-flags)

Sign in to a deployment with capture enabled, open **Tools & MCP**, and click **Add-ons**. In the project's **Activity > Live** view, check for `feature_viewed` on `/inventory/tools` and `console_interaction` with `interaction=tools_section_viewed` and `detail=addons`. Expand an adjacent `api_operation` to check the operation and outcome. In a sampled test session, open the replay and verify that the shell is visible and the sensitive content is blocked. Turn PostHog off for the test deployment and confirm a fresh browser session sends zero requests to PostHog. [PostHog Activity](https://posthog.com/docs/activity)

## Health checks

| What | How | Healthy answer |
| --- | --- | --- |
| Everything, at a glance | `./zasp status` | Every line `running` and `ready`. |
| API is alive | `curl http://127.0.0.1:4081/healthz` (local) | `200` `{"status":"live"}` |
| API can serve | `curl http://127.0.0.1:4081/readyz` (local) | `200` `{"status":"ready"}`, about 20 seconds after start. |
| A worker | The same two paths on its health port: scheduler 8081, discovery 8082, outbox 8083, Security Agent 8084 and 8085, projections 8091 to 8093. | `200` |
| The front and the API through it | `curl --cacert ~/.local/state/zasp-real-stack/tls/ca.crt https://zasp.local-stack.test:8443/api/v1/session/bootstrap` | `401` with `"code":"authentication_required"`. That is the correct answer without a session. |
| The schema | `deploy/local/real-stack/stack.sh verify` | `"sealed":true,"intact":true,"current":true` |

The `curl` lines were run in the authoring environment with `--noproxy '*'`, and the last one with `--resolve zasp.local-stack.test:8443:127.0.0.1` in place of the hosts entry. With native dependencies the log names are `dependency-temporal`, `dependency-openfga` and `dependency-aws-emulator`.

In production each pod serves `/healthz` and `/readyz` on port 8081, and the chart wires them to its probes.

## Troubleshooting

These are the messages the programs really print. Each comes from a fixed list and never contains a credential.

| You see | It means | Do this |
| --- | --- | --- |
| `zasp: prerequisites are missing (see above)` | `doctor` found a `MISSING` line. | Fix the lines above the message. |
| `real-stack: STYTCH_PROJECT_ID is required (Stytch B2B project credentials)` | The identity provider settings are not in `zasp.env`. | Fill in the three `STYTCH_` values. |
| `real-stack: this machine's stack belongs to the state directory '<a>'; '<b>' is another one.` | One machine runs one local stack, and another state directory holds it. | Use that state directory, or see [one stack per machine](../../deploy/local/real-stack/README.md#one-stack-per-machine). |
| `baseline refused: stage=preconditions reason=the database collation must be C or C.UTF-8` | The database was not created with `C` collation. | Create it again as [the schema guide](../operations/baseline-schema-install.md) shows. |
| `baseline refused: stage=preconditions reason=the database already contains a product schema` | The install command requires an empty database. | Identify the installed artifact and check the supported in-place upgrade path. [Upgrade](#upgrade) |
| `bootstrap refused: stage=identity-provider` | Stytch refused. Usually a missing redirect URL, or `billing_not_verified_for_email` for an address outside your own domain. | Check [Stytch settings](#stytch-settings). |
| `bootstrap refused: stage=existing-records` | The organization already exists and disagrees with what you asked for. Nothing was written. | Use the same name and domain as the first time. |
| `agentsec-api startup refused: stage=configuration` | A setting is missing or malformed. | Run `./zasp doctor`. In production compare with [cloud launch configuration](../operations/cloud-launch-configuration.md). |
| `agentsec-api startup refused: stage=local-cloud` | An emulator endpoint is set in an environment that is not `test` or `development`. | Never set `ZASP_LOCAL_CLOUD_ENDPOINT` in production. |
| `agentsec-api startup refused: stage=dependency:native-services` | Temporal or OpenFGA does not answer. | `./zasp status`, then `./zasp logs temporal` or `openfga`. |
| `agentsec-api startup refused: stage=dependency:core-postgres` | The database does not answer, or the service login is refused. | `./zasp status`; in production check the DSN secret. |
| `{"event":"readiness_refused","service":"agentsec-api","check":"<name>"}` in the API log while `/readyz` answers `503` | The named dependency is not ready. `policy-history` is the search endpoint; `identity-provider` is Stytch. | Fix that dependency. With native dependencies `policy-history` is expected. |
| `agentsec-worker startup refused: stage=dependencies:discovery-readiness-queue` | The discovery queue or its dead-letter queue is missing or misconfigured. | Locally run `./zasp start` again: LocalStack keeps nothing across a restart and is provisioned again. |
| `agentsec-worker startup refused: stage=dependencies:discovery-readiness-cloud` | The evidence bucket, its key or a provider secret is missing. | As above. |
| The browser shows `421` and "This is the Zasp local stack. Open https://…" | You opened the stack under another host name or an IP address. | Open exactly `ZASP_ORIGIN`. |
| The sign-in API answers `authorization_pending` | Permissions have changed and the projector has not applied them yet. The page shows **Logging in** while it retries automatically. | If **Session unavailable** appears, choose **Retry**. If the API keeps returning `authorization_pending`, check `./zasp logs projector`. |
| Stytch shows `query_params_do_not_match` at sign-in | The redirect URL is registered without the `?state={}` suffix. | Fix it in the Stytch dashboard. |
| A Security Agent run stays `queued` | No planner key, or no pricing approval for the environment. | Set `OPENROUTER_API_KEY`; see [planner pricing](../operations/local-self-test.md#planner-pricing). |
| A Security Agent run ends `needs_human` with `planner_provider_rejected` | The model provider refused the request (bad key, no credit, rate limit). Nothing was charged. | Check the key and the account at the provider, then close the run. |
| An AWS sync fails at its second page | The security analyzers are not installed. | `./zasp install --with-analyzers`. |

More failure modes of the local stack, with what was observed on each: [testing the product on your own machine](../operations/local-self-test.md#when-something-does-not-start).

## Security notes

### What is exposed

| Profile | Reachable from outside | Everything else |
| --- | --- | --- |
| `local` | Nothing. Every listener binds `127.0.0.1`, including the HTTPS front on port 8443. | The product database trusts loopback connections: any local process can connect as any role. It is a disposable database for one developer machine. |
| `kubernetes` | Port 8443 of the pod: the HTTPS front. | A NetworkPolicy admits ingress to that port only (`networkPolicy.enabled`). It takes effect only where the cluster enforces NetworkPolicy. Egress is not restricted by this chart. OpenSearch runs without its security plugin and PostgreSQL trusts loopback; both are reachable only from inside the pod. |
| `aws` | The ingress, over HTTPS, routing `/api/v1` to the API and everything else to the web application. | The EKS API endpoint is private. Workloads have one IAM role each, limited to their own secret, queue, bucket prefix and key. |

### Default-deny networking

The hosted chart renders one NetworkPolicy per workload as allow-lists of address ranges; whatever is not listed is denied, in both directions. NetworkPolicy matches addresses, not names, so you must supply and refresh the ranges of the database, Stytch, OpenRouter and each provider. Enforcing them is your decision (runbook decision D6): it removes a class of mistakes and adds a maintenance duty. The hosted gateway, when enabled, is the one deliberate wide egress, and it refuses private addresses itself.

The evaluation profiles do not give you this. Do not use them where egress control matters.

### What the product stores

| Stored | Where |
| --- | --- |
| Organizations, members, roles, sessions and API tokens (a token's secret is shown once, through a reveal step) | PostgreSQL |
| Inventory metadata read from providers: agents, identities, roles, policies, tools, resources and their relationships | PostgreSQL; copies in OpenSearch and Neo4j |
| Findings, attack paths, policies, approvals, audit records | PostgreSQL |
| Discovery evidence and retained worker-based exports | The evidence bucket, encrypted with a customer-managed key on deployments with configured evidence storage |
| Code-to-cloud period evidence snapshots | PostgreSQL, with the selected interval and capturing member's scope |
| References to customer credentials: a role ARN, an external ID reference, a secret name | PostgreSQL. The secret values are in Secrets Manager. |
| Hosted gateway decision records, when the gateway is enabled | PostgreSQL, deleted after `decisionRetentionDays` |

### What it does not store

- **Customer credentials in its database.** OAuth tokens and client secrets live in Secrets Manager (or in Nango for the SaaS connectors). The database holds references.
- **Secret values it sees while reading a provider.** Discovery collectors retain names and metadata and omit secrets, tokens, environment-variable values, prompts, and payloads. Repository assessments can produce redacted observations and reviewed change excerpts for an eligible Fix.
- **Passwords.** Sign-in is delegated to the identity provider.

A new Environment starts with metadata-only data controls. Discovery uses read-only provider APIs. Optional runtime discovery installs components in the customer cluster. Supervised AWS remediation and the GitHub draft writer use separately granted credentials. [Optional pieces](#optional-pieces)

### Secrets on the administrator's machine

`zasp.env`, `zasp-values.yaml` and every backup hold credentials or keys. `./zasp` creates them readable by their owner only and `doctor` warns when a configuration file is readable by others. They are listed in `.gitignore`. `./zasp` never prints a value. It hands values to other programs through private files, standard input or the environment, with one exception: in the `aws` profile, `./zasp install dsns` and `./zasp backup` give `psql` and `pg_dump` the operator DSN as a command-line argument for as long as they run. Run those two on a machine where other users cannot list your processes.

## What was and was not verified

Written on 2026-11-14, in an environment with Go, Node.js and PostgreSQL 18, and without Docker, Kubernetes, AWS or a Stytch project.

| Claim | Evidence |
| --- | --- |
| `./zasp` argument handling, the configuration file, `doctor`, and the commands each profile issues | Automated: `node --test deploy/zasp/zasp.test.mjs`, 38 tests, against stand-ins for Docker, Helm, `kubectl`, Terraform and the AWS CLI. |
| Local profile, native dependencies: `up` from nothing, `status`, `logs`, `stop`, `start`, `upgrade`, `backup`, `uninstall`, `up` again, `restore` | Run. `up` took 39 seconds with the programs already built. The API answered `/healthz` `200`, the front served `/sign-in` `200`, `/api/v1/session/bootstrap` answered `401 authentication_required`, and sign-in start answered `302` to the identity provider. `/readyz` answered `503` (`policy-history`), as expected without a search endpoint. |
| The identity provider in that run | A loopback stand-in (`deploy/zasp/testing/fake-identity-provider.mjs`) that answers the four directory requests `bootstrap-admin` makes. It issues no session. No sign-in was completed. |
| Local profile with Docker, through `./zasp` | **Not run.** The commands `./zasp` issues are the ones `deploy/local/real-stack/README.md` records as run on 2026-11-13 and 2026-11-14. The additions in this change (starting the planner worker with the stack, `dump`, `load`) were not run with Docker. |
| The standalone evaluation configuration | Rendered and linted with Helm 3.16.4. Tests checked structure, required values, and switches. The original evaluation instructions did not include a cluster install. |
| The chart's start script (`files/entrypoint.sh`) | Run once outside a cluster, on a machine laid out like the pod (the same paths, the Secret's keys as files from the rendered chart, PostgreSQL on port 5432, OpenFGA, the Temporal development server, moto and the identity stand-in on loopback). Its steps `prepare`, `fga-model`, `schema` (which installed the schema and created the first organization), `api`, three worker modes, `projector`, `front`, `status`, `verify` and `bootstrap` ran; the front answered `/sign-in` with `200` and `/api/v1/session/bootstrap` with `401`. That exercises the script, not Kubernetes: the init container order, probes, volumes, image contents, LocalStack's provisioning hook, OpenSearch and Neo4j were not exercised. |
| Running without root | Automated: the worker accepts a key path beneath the local runtime directory, and refuses it inside Kubernetes or when the directory is open to other users (`services/platform/runtimepath`, `agentsec-worker/local_runtime_root_test.go`); `./zasp doctor` asks for no root-owned directory; the rendered chart has no container running as user 0 unless `volumePermissions.enabled=true`. **Not run:** the local stack end to end with the moved paths, and the chart's `fsGroup` ownership on a real volume. |
| The `aws` profile | The original command checks used stand-ins only. |
| Shell scripts | `./zasp`, `deploy/zasp/lib/*.sh` and the chart's two scripts pass ShellCheck 0.11.0 with no findings. |
