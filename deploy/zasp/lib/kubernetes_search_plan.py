#!/usr/bin/env python3
"""Compare an installed evaluation release and its proposed OpenSearch topology in memory."""
import copy
import hashlib
import hmac
import json
import re
import sys

import yaml


def require(condition):
    if not condition:
        raise ValueError("OpenSearch manifest preflight refused the release")


class ManifestLoader(yaml.SafeLoader):
    def compose_node(self, parent, index):
        event = self.peek_event()
        require(getattr(event, "anchor", None) is None and getattr(event, "tag", None) is None)
        return super().compose_node(parent, index)

    def construct_mapping(self, node, deep=False):
        keys = set()
        for key, _ in node.value:
            require(key.tag == "tag:yaml.org,2002:str" and key.value not in keys)
            keys.add(key.value)
        return super().construct_mapping(node, deep)

    def construct_object(self, node, deep=False):
        # Go's YAML decoder can type these implicit scalars differently from PyYAML.
        # Requiring quotes for ambiguous strings keeps the digest tied to the API input.
        if isinstance(node, yaml.ScalarNode) and node.style is None and node.tag.endswith(":str"):
            require(not re.fullmatch(r"[yYnN]|[+-]?(?:\d+\.?\d*|\.\d+)[eE][+-]?\d+", node.value))
        if isinstance(node, yaml.ScalarNode) and node.tag.endswith(":int"):
            require(":" not in node.value)
        return super().construct_object(node, deep)


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def documents(manifest, namespace=""):
    resources = {}
    try:
        for obj in yaml.load_all(manifest, Loader=ManifestLoader):
            if obj is None:
                continue
            meta = obj["metadata"]
            key = (obj["kind"], meta.get("namespace", namespace), meta["name"])
            require(isinstance(obj["apiVersion"], str) and all(isinstance(v, str) for v in key))
            require(key[0] and key[2] and key not in resources and not key[0].endswith("List"))
            require(not any(k.startswith("helm.sh/hook") for k in meta.get("annotations", {})))
            resources[key] = obj
        require(resources)
        encode(list(resources.values()))
        return resources
    except (yaml.YAMLError, TypeError, KeyError, ValueError, RecursionError):
        raise ValueError("Invalid Helm release manifest") from None


def canonical_digest(manifest):
    objects = documents(manifest)
    return hashlib.sha256(encode([objects[key] for key in sorted(objects)])).hexdigest()


def env_value(name, value):
    return {"name": name, "value": value}


def field_env(name, path):
    return {"name": name, "valueFrom": {"fieldRef": {"apiVersion": "v1", "fieldPath": path}}}


def search_env(seed):
    return [env_value("cluster.name", "docker-cluster"), env_value("discovery.seed_hosts", seed + ":9300"),
            env_value("http.host", "127.0.0.1"), field_env("transport.host", "status.podIP"),
            env_value("transport.port", "9300")]


def check_transport(resources, seed, data, primary_labels, data_labels, namespace):
    transport = [{"protocol": "TCP", "port": 9300}]
    for name, labels, peer in ((seed, primary_labels, data_labels), (data, data_labels, primary_labels)):
        service = resources["Service", namespace, name]
        require(service["apiVersion"] == "v1" and encode(service["spec"]) == encode({
            "type": "ClusterIP", "clusterIP": "None", "publishNotReadyAddresses": True, "selector": labels,
            "ports": [{"name": "transport", "protocol": "TCP", "port": 9300, "targetPort": 9300}],
        }))
        policy = {"podSelector": {"matchLabels": labels}, "policyTypes": ["Ingress"],
                  "ingress": [{"from": [{"podSelector": {"matchLabels": peer}}], "ports": transport}]}
        if name == data:
            policy["policyTypes"].append("Egress")
            dns = {"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "kube-system"}},
                   "podSelector": {"matchLabels": {"k8s-app": "kube-dns"}}}
            policy["egress"] = [{"to": [{"podSelector": {"matchLabels": peer}}], "ports": transport},
                                {"to": [dns], "ports": [{"protocol": p, "port": 53} for p in ("UDP", "TCP")]}]
        obj = resources["NetworkPolicy", namespace, name]
        require(obj["apiVersion"] == "networking.k8s.io/v1" and encode(obj["spec"]) == encode(policy))


def check_data_node(obj, primary, original_search, data, seed, labels, primary_labels, storage_class):
    spec = obj["spec"]
    require(obj["apiVersion"] == "apps/v1" and spec["replicas"] == 1 and spec["serviceName"] == data)
    require(set(spec) == {"replicas", "serviceName", "selector", "template", "volumeClaimTemplates"})
    require(spec["selector"] == {"matchLabels": labels} and spec["template"]["metadata"] == {"labels": labels})
    pod = spec["template"]["spec"]
    require(set(pod) <= {"automountServiceAccountToken", "terminationGracePeriodSeconds", "securityContext",
                        "nodeSelector", "affinity", "tolerations", "imagePullSecrets", "containers"})
    require(pod["automountServiceAccountToken"] is False and pod["nodeSelector"] == primary["nodeSelector"])
    rule = {"topologyKey": "kubernetes.io/hostname", "labelSelector": {"matchLabels": primary_labels}}
    require(pod["affinity"] == {"podAffinity": {"requiredDuringSchedulingIgnoredDuringExecution": [rule]}})
    for prop in ("tolerations", "imagePullSecrets"):
        require(pod.get(prop, []) == primary.get(prop, []))
    security = pod["securityContext"]
    expected_security = {"runAsNonRoot": True, "runAsUser": 1000, "runAsGroup": 1000, "fsGroup": 1000,
                         "fsGroupChangePolicy": "OnRootMismatch", "seccompProfile": {"type": "RuntimeDefault"}}
    profile = security.get("appArmorProfile")
    installed_profiles = [c.get("securityContext", {}).get("appArmorProfile") for c in (primary, original_search)]
    require(profile == {"type": "RuntimeDefault"} or (profile is not None and profile in installed_profiles))
    require(encode(security) == encode(dict(expected_security, appArmorProfile=profile)))
    container, = pod["containers"]
    require(set(container) == {"name", "image", "imagePullPolicy", "securityContext", "ports", "env",
                              "startupProbe", "readinessProbe", "resources", "volumeMounts"})
    require(container["name"] == "opensearch" and container["image"] == original_search["image"] and
            container["imagePullPolicy"] == original_search["imagePullPolicy"])
    require(container["securityContext"] == {"allowPrivilegeEscalation": False, "capabilities": {"drop": ["ALL"]}})
    require(container["ports"] == [{"name": "transport", "containerPort": 9300, "protocol": "TCP"}])
    require(container["volumeMounts"] == [{"name": "data", "mountPath": "/usr/share/opensearch/data"}])
    require(container["env"] == [
        env_value("cluster.name", "docker-cluster"), field_env("node.name", "metadata.name"),
        env_value("node.roles", "data"), env_value("discovery.seed_hosts", seed + ":9300"),
        env_value("http.host", "127.0.0.1"), env_value("http.port", "9200"), env_value("transport.port", "9300"),
        field_env("transport.bind_host", "status.podIP"), field_env("transport.publish_host", "status.podIP"),
        env_value("DISABLE_SECURITY_PLUGIN", "true"), env_value("DISABLE_INSTALL_DEMO_CONFIG", "true"),
        env_value("OPENSEARCH_JAVA_OPTS", "-Xms512m -Xmx512m"),
    ])
    for name, seconds, query in (("startupProbe", "3", "local=true"),
                                 ("readinessProbe", "4", "wait_for_status=yellow&timeout=2s")):
        probe = container[name]
        require(set(probe) <= {"exec", "timeoutSeconds", "periodSeconds", "failureThreshold"})
        require(probe["exec"] == {"command": ["curl", "-fsS", "--max-time", seconds,
                                              "http://127.0.0.1:9200/_cluster/health?" + query]})
    require(set(container["resources"]) == {"requests", "limits"} and
            all(set(v) == {"cpu", "memory"} for v in container["resources"].values()))
    claim, = spec["volumeClaimTemplates"]
    require(set(claim) <= {"apiVersion", "kind", "metadata", "spec", "status"} and
            claim["apiVersion"] == "v1" and claim["kind"] == "PersistentVolumeClaim")
    require(claim.get("status", {}) in ({}, {"phase": "Pending"}))
    require(claim["spec"].get("storageClassName") == storage_class)
    require(claim["metadata"] == {"name": "data", "labels": labels} and claim["spec"]["accessModes"] == ["ReadWriteOnce"])
    require(set(claim["spec"]) <= {"accessModes", "storageClassName", "volumeMode", "resources"} and
            claim["spec"]["volumeMode"] == "Filesystem" and
            set(claim["spec"]["resources"]) == {"requests"} and set(claim["spec"]["resources"]["requests"]) == {"storage"})


def verify_plan(current_manifest, candidate_manifest, *, release, namespace, hostname):
    """Accept one transition from the installed singleton to the co-located data node."""
    try:
        current, candidate = (documents(doc, namespace) for doc in (current_manifest, candidate_manifest))
        data, seed = release + "-opensearch-data", release + "-opensearch-seed"
        added = {(kind, namespace, name) for name in (data, seed) for kind in ("Service", "NetworkPolicy")}
        added.add(("StatefulSet", namespace, data))
        require(set(candidate) == set(current) | added and not (set(current) & added))
        key = ("StatefulSet", namespace, release)
        primary = copy.deepcopy(current[key])
        pod = primary["spec"]["template"]["spec"]
        selector = pod.setdefault("nodeSelector", {})
        require(re.fullmatch(r"[a-z0-9](?:[-a-z0-9.]{0,61}[a-z0-9])?", hostname))
        require(selector.setdefault("kubernetes.io/hostname", hostname) == hostname)
        search, = (c for c in pod["initContainers"] if c["name"] == "opensearch")
        fence = env_value("discovery.type", "single-node")
        require(search["env"].count(fence) == 1)
        index = search["env"].index(fence)
        search["env"][index:index + 1] = search_env(seed)
        for identity, prior in current.items():
            expected = primary if identity == key else prior
            require(encode(candidate[identity]) == encode(expected))
        base = {"app.kubernetes.io/name": "zasp", "app.kubernetes.io/instance": release}
        labels = {**base, "app.kubernetes.io/name": "zasp-opensearch-data"}
        require(primary["spec"]["selector"] == {"matchLabels": base})
        require(("NetworkPolicy", namespace, release) in current and ("Service", namespace, release) in current)
        for identity in added:
            obj = candidate[identity]
            require(set(obj) == {"apiVersion", "kind", "metadata", "spec"})
            require(set(obj["metadata"]) <= {"name", "namespace", "labels"})
            expect_labels = labels if identity[0] == "StatefulSet" else base
            require(obj["metadata"]["labels"] == {**expect_labels, "app.kubernetes.io/managed-by": "Helm",
                                                  "helm.sh/chart": primary["metadata"]["labels"]["helm.sh/chart"]})
        claim, = (claim for claim in primary["spec"]["volumeClaimTemplates"] if claim["metadata"]["name"] == "data")
        data_set = candidate["StatefulSet", namespace, data]
        check_data_node(data_set, pod, search, data, seed, labels, base, claim["spec"].get("storageClassName"))
        peer = "statefulset.kubernetes.io/pod-name"
        check_transport(candidate, seed, data, {**base, peer: release + "-0"}, {**labels, peer: data + "-0"}, namespace)
    except (KeyError, ValueError, TypeError, AttributeError, RecursionError):
        raise ValueError("OpenSearch manifest preflight refused the release") from None


if __name__ == "__main__":
    try:
        require(len(sys.argv) == 2 and re.fullmatch(r"[0-9a-f]{64}", sys.argv[1]))
        manifest = sys.stdin.buffer.read()
        require(hmac.compare_digest(canonical_digest(manifest), sys.argv[1]))
    except ValueError:
        sys.exit("OpenSearch Helm manifest differs from the reviewed plan")
    sys.stdout.buffer.write(manifest)
