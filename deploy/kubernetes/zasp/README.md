# Product database

New installations use Supabase PostgreSQL. Prepare the `zasp` database and
`zasp_operator` role using the [baseline schema runbook](../../../docs/operations/baseline-schema-install.md).
Use port 5432 on the Supabase direct endpoint or session pooler. For the session
pooler, set `database.supabase.projectRef` and use `zasp_operator.<project-ref>`
in the operator DSN. Leave the project reference empty with the direct endpoint.

```yaml
database:
  provider: supabase
  caSecretName: zasp-db-ca
  external:
    host: aws-0-example.pooler.supabase.com:5432
  supabase:
    projectRef: your-project-ref
secrets:
  existingSecret: zasp-credentials
```

The existing Secret needs `operator-dsn` and `service-password` alongside the
other keys in `templates/secret.yaml`. Put the Supabase root CA from the dashboard
in the `ca.crt` key of `zasp-db-ca` and set `sslmode=verify-full` in the operator DSN.
Use the same URL-safe password for each
`zasp_svc_*` login created by the schema job. After the schema job creates them,
set their passwords before the product workloads can connect. If you manage the
Secret through private Helm values, use `secrets.operatorDsn` and
`secrets.servicePassword`.

For an existing Neon installation, set `database.provider: neon` and keep its
host and DSNs. To use the embedded product database, set `database.provider:
postgres` and leave `database.external.host` empty. The embedded database
continues to serve OpenFGA, Nango and the console in the evaluation chart.

# Permission projector

The projector watches for committed PostgreSQL permission changes and applies
pending revisions to OpenFGA. It also checks the durable queue every five
seconds, or at the interval in seconds supplied through the projector
container's `ZASP_PROJECT_INTERVAL` environment variable. A missed notification
is picked up by polling. Requests still require the current applied revision.

# OpenSearch storage

The chart starts with an embedded OpenSearch node. With `persistence.enabled: true` (the default), that node stores its indexes in the `opensearch` subdirectory of the application's existing `data` claim. Helm upgrades and pod replacements reuse this directory. Setting `persistence.enabled: false` uses temporary storage that lasts for the lifetime of the pod.

Before upgrading an older installation, check the OpenSearch container's mounts. If it has no volume at `/usr/share/opensearch/data`, any indexes you need must be transferred while the old pod is still available. Export the indexes before the upgrade and import them once afterward, or rebuild them from their authoritative source. Adding the mount does not copy the old container's files.

## Add a second data node on the same host

Start with a healthy, PVC-backed single-node installation. Record the primary's cluster UUID, node ID, PVC UID and current index contents before the upgrade. The primary remains the only cluster manager. The second pod holds shard copies on its own volume. Losing this pod leaves the primary available. Losing the VPS takes down both nodes.

With Helm 3 and Python 3 with PyYAML installed, select the existing site's Kubernetes context and release in your operator config. Run these commands from the reviewed checkout. The preview connects to the cluster, checks the primary's storage and compares the rendered changes with the installed release. The upgrade repeats those checks and verifies the resulting shard placements.

```sh
./zasp --profile kubernetes --config /path/to/site.env status opensearch
./zasp --profile kubernetes --config /path/to/site.env upgrade opensearch --preview
./zasp --profile kubernetes --config /path/to/site.env upgrade opensearch
./zasp --profile kubernetes --config /path/to/site.env status opensearch
```

Set `ZASP_KUBE_CONTEXT` in the config. For a site with chart customizations, point `ZASP_KUBE_OPENSEARCH_CHART` to the installed chart with the reviewed data-node templates. The operator command discovers the primary hostname and AppArmor profile. Every existing `zasp-*` index needs one configured replica for the command to verify the expansion.

Use a cluster with an enforcing NetworkPolicy provider. Set the hostname to the primary node's `kubernetes.io/hostname` label. When the primary has an explicit AppArmor profile, set the same profile on the data node, for example `appArmorProfile: {type: Localhost, localhostProfile: <profile>}` or `appArmorProfile: {type: RuntimeDefault}`. Setting an explicit profile requires Kubernetes 1.30 or later. When the primary has no explicit profile, leave `appArmorProfile` empty so the container runtime applies its usual default.

```yaml
opensearch:
  dataNode:
    enabled: true
    nodeHostname: "<primary-node-hostname>"
    storageSize: 10Gi
```

The upgrade restarts the application pod. It reuses the original OpenSearch data directory and changes discovery to accept another node. The replica uses the same OpenSearch image reference and receives its data through normal shard replication. A fresh release must form its persistent singleton before enabling this option. Use `helm template --is-upgrade` to preview the enabled configuration, and keep the topology values in the site's private values file for subsequent Helm upgrades.

For release `zasp`, the second workload is `zasp-opensearch-data` and its claim is `data-zasp-opensearch-data-0`. Both pods serve HTTP only on loopback. Two headless Services and matching NetworkPolicies permit TCP 9300 transport between the specific pods in the release namespace. The replica can also resolve cluster DNS. This same-node evaluation setup uses plaintext transport, so restrict who can create or relabel pods in that namespace. It does not open a Hostinger firewall port or a public Service.

After rollout, verify that the cluster UUID and primary node ID match their recorded values. Check that there are two data nodes, only the original node can be elected manager, the two PVCs are distinct and bound, and the original indexes and documents remain. For indexes requesting one replica, wait for green health with zero unassigned, initializing or relocating shards. A single-host outage still requires recovery from storage independent of that host.

## Move OpenSearch out of the application Pod

Use the dedicated migration on an existing, green release with the embedded node and its persistent replica. Run it with site-admin access, Helm 3, kubectl, Python 3 with PyYAML, and OpenSSL. For release `zasp`, the starting Pods are `zasp-0` and `zasp-opensearch-data-0`. If `status opensearch` shows a singleton, complete the two-node upgrade above first.

For this Hostinger release, set `ZASP_KUBE_SEARCH_EXPECTED_PRIMARIES=7` in the operator config. This checks the known shard count before migration. On other sites, omit the setting to capture the installed cluster's primary count.

Plan a maintenance window for the application Pod replacement. Pause image deployments and allow an active Helm upgrade to finish before starting. Use the same operator account and machine for preview, apply and retries. Keep the installed chart, Helm values, release name and namespace. The VPS needs room to run the old node and both dedicated nodes during migration, plus persistent storage for the new Pod.

```sh
./zasp --profile kubernetes --config /path/to/site.env status opensearch
./zasp --profile kubernetes --config /path/to/site.env upgrade opensearch --dedicated --preview
./zasp --profile kubernetes --config /path/to/site.env upgrade opensearch --dedicated
./zasp --profile kubernetes --config /path/to/site.env status opensearch
```

Preview reads the current cluster and renders the next Helm phase against the API server. It leaves both the cluster and the local state directory untouched. Apply records the original cluster and index identities, claim UIDs, and document fingerprints. It creates the client and server certificate Secrets in the release namespace. The local state directory contains the migration record and the private TLS issuer. The record stores document fingerprints. It can't restore document contents. By default it lives under `${XDG_STATE_HOME:-$HOME/.local/state}/zasp/search/<kube-system-UID>/<namespace>/<release>`. You can set `ZASP_KUBE_SEARCH_STATE_DIR` to another absolute directory private to the operator. On the Hostinger `zasp` installation, set it to `/var/lib/zasp-opensearch-tls` so the migration and the site's renewal service use the same issuer.

The chart moves from `opensearch.mode=embedded` through `prepare` to `dedicated`. In `prepare`, the two dedicated nodes join the original cluster while the embedded OpenSearch process still runs. The operator drains the embedded node before the final Helm upgrade. Use the operator command above to change modes.

In the final layout, `zasp-opensearch-data-0` and `zasp-opensearch-data-1` each own a PVC. The application keeps `data-zasp-0` for its other state. Keep that claim attached to the application. The old OpenSearch data directory on it becomes stale as soon as search writes continue on the dedicated nodes.

Application containers continue to use their loopback search URL. A `search-client` sidecar in the application Pod connects to the namespace-local `zasp-opensearch-client:9443` Service with mutual TLS. The OpenSearch processes run in the dedicated Pods. Both Pods share one VPS, so a host outage interrupts search.

Before the application Pod is replaced, the operator checks that both dedicated Pods agree on the cluster UUID, elected manager and allocation. The embedded node must have left the voting configuration and hold zero shards. Each active primary and replica must sit on a separate dedicated volume. The Hostinger rollout expects seven primary shards and seven replicas. The operator verifies the saved document fingerprints, then queries each product index from the application Pod. It repeats the search through the loopback relay after cutover.

If a stage fails, keep the claims, cluster voting state and private state directory intact. Run `status opensearch`, correct the reported cause and retry `upgrade opensearch --dedicated` using the same site chart and state directory. An interrupted prepare phase needs the original migration record. An installed dedicated release can report its current health without that file.

Keep the updated chart in the site installer used by CD and verify its Helm server dry run before resuming image deployments. On a later web, API or worker upgrade, the dedicated OpenSearch Pods should keep their UIDs when their own Pod template is unchanged.

After a cold restart, both dedicated Pods need their original claims to reform the cluster. Both Pods and both claims must be available for full replication and green health. The elected manager and all accepted and committed voters must belong to the dedicated StatefulSet. The CLI starts both search Pods and the application, then checks the election, shard placement and search. `logs opensearch-0` and `logs opensearch-1` select the corresponding OpenSearch process.

On this VPS, install the site-admin certificate renewal timer. It checks daily, renews one-year certificates when 30 days remain, reloads both ends of the connection and verifies search. Use `systemctl status zasp-search-tls-renew.service zasp-search-tls-renew.timer` to check it. [Site TLS renewal](../../vps/opensearch/tls/)

### Enable disk watermarks on dedicated OpenSearch

Check that the cluster is green and both data paths are below the low disk watermark. From the VPS, enable disk allocation protection through the dedicated node's loopback API.

```sh
sudo k3s kubectl -n zasp exec zasp-opensearch-data-0 -c opensearch -- \
  curl --noproxy '*' -fsS --max-time 15 -X PUT \
  'http://127.0.0.1:9200/_cluster/settings' -H 'Content-Type: application/json' \
  --data '{"persistent":{"cluster.routing.allocation.disk.threshold_enabled":true}}'
```

The setting persists with the cluster state on the data claims. Check that the response is acknowledged and that `zasp status opensearch` still reports a green cluster. Confirm the effective low, high, and flood-stage watermarks in the cluster settings. The installation uses 85%, 90%, and 95%. Include an off-host OpenSearch snapshot in the VPS recovery plan and verify it with a restore. [VPS backup and restore](../../../docs/operations/vps-backups.md)
