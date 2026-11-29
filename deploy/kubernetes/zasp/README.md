# OpenSearch storage

With `persistence.enabled: true` (the default), OpenSearch stores its indexes in the `opensearch` subdirectory of the StatefulSet's existing `data` claim. Helm upgrades and pod replacements reuse this directory. Setting `persistence.enabled: false` uses temporary storage that lasts for the lifetime of the pod.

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
