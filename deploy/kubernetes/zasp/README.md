# OpenSearch storage

With `persistence.enabled: true` (the default), OpenSearch stores its indexes in the `opensearch` subdirectory of the StatefulSet's existing `data` claim. Helm upgrades and pod replacements reuse this directory. Setting `persistence.enabled: false` uses temporary storage that lasts for the lifetime of the pod.

Before upgrading an older installation, check the OpenSearch container's mounts. If it has no volume at `/usr/share/opensearch/data`, any indexes you need must be transferred while the old pod is still available. Export the indexes before the upgrade and import them once afterward, or rebuild them from their authoritative source. Adding the mount does not copy the old container's files.
