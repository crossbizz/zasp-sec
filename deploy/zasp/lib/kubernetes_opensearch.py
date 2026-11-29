"""Expand and verify the embedded evaluation OpenSearch cluster without exporting its release values."""
import argparse
import json
import ipaddress
import re
import subprocess
import sys
import time
from pathlib import Path

DATA = "/usr/share/opensearch/data"
SEARCH = "opensearch"
VERSION = "3.8.0"


class Refused(ValueError):
    pass


def require(ok, message):
    if not ok:
        raise Refused(message)


def command(args, *, timeout=25, data=None):
    try:
        result = subprocess.run(args, input=data, capture_output=True, check=False, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired):
        raise Refused(f"{args[0]} unavailable or timed out") from None
    operation = next((a for a in args if a in ("get", "exec", "upgrade", "status")), "operation")
    require(result.returncode == 0, f"{args[0]} {operation} failed on the chosen release")
    return result.stdout


def named(items, name):
    matches = [obj for obj in items if obj.get("name") == name]
    require(len(matches) == 1, f"expected exactly one {name}")
    return matches[0]


def cluster_id(info):
    identifier = info.get("cluster_uuid", "")
    require(isinstance(identifier, str) and re.fullmatch(r"[a-zA-Z0-9_-]{22}", identifier), "OpenSearch has no committed cluster UUID")
    require(info.get("version", {}).get("number") == VERSION, f"expected OpenSearch {VERSION}")
    return identifier


def security_profile(pod, container):
    annotations = pod["metadata"].get("annotations", {})
    legacy = annotations.get("container.apparmor.security.beta.kubernetes.io/" + SEARCH)
    if legacy is not None:
        if legacy == "runtime/default":
            legacy = {"type": "RuntimeDefault"}
        elif legacy.startswith("localhost/") and len(legacy) > len("localhost/"):
            legacy = {"type": "Localhost", "localhostProfile": legacy.split("/", 1)[1]}
        else:
            raise Refused("unrecognized or unconfined OpenSearch AppArmor profile")
    structured = container.get("securityContext", {}).get("appArmorProfile")
    require(not structured or not legacy or structured == legacy, "conflicting OpenSearch AppArmor profiles")
    effective = structured or legacy or pod["spec"].get("securityContext", {}).get("appArmorProfile")
    if effective is not None:
        require(effective == {"type": "RuntimeDefault"} or
                (isinstance(effective, dict) and set(effective) == {"type", "localhostProfile"} and
                 effective["type"] == "Localhost" and isinstance(effective["localhostProfile"], str) and
                 effective["localhostProfile"]),
                "unrecognized or unconfined OpenSearch AppArmor profile")
    return effective


def address(value, port):
    host, separator, number = value.rpartition(":")
    require(separator and number == str(port), "unexpected OpenSearch listener port")
    return ipaddress.ip_address(host.strip("[]"))


def product_shards(rows, nodes, *, replicated, require_replica=False):
    require(isinstance(rows, list) and rows, "there are no zasp-* product shards to verify")
    groups = {}
    for row in rows:
        require(isinstance(row, dict) and str(row.get("index", "")).startswith("zasp-"), "unexpected shard inventory")
        key = row["index"], row["shard"]
        groups.setdefault(key, []).append((row.get("prirep"), row.get("state"), row.get("node")))
    for copies in groups.values():
        primaries = [node for role, state, node in copies if role == "p" and state == "STARTED" and node in nodes]
        require(len(primaries) == 1, "a product shard lacks a started primary")
        if require_replica:
            require(any(role == "r" for role, _, _ in copies), "a product shard has no configured replica; configure one before expanding")
        if replicated:
            require(len(copies) == 2 and ("r", "STARTED", next(iter(nodes - set(primaries)))) in copies,
                    "a product shard lacks a started replica on the other node")
    return len(groups)


class Site:
    def __init__(self, args):
        self.release, self.namespace = args.release, args.namespace
        self.primary = self.release + "-0"
        self.data_set = self.release + "-opensearch-data"
        self.data = self.data_set + "-0"
        self.kube = ["kubectl", "--context", args.context, "-n", args.namespace]
        self.helm = ["helm", "--kube-context", args.context, "-n", args.namespace]
        self.chart = args.chart

    def obj(self, kind, name, optional=False):
        out = command(self.kube + ["get", kind, name, "-o", "json"] + (["--ignore-not-found"] if optional else []))
        return json.loads(out) if out.strip() else None

    def api(self, pod, path):
        return json.loads(command(self.kube + ["exec", pod, "-c", SEARCH, "--", "curl", "-fsS", "--noproxy", "*",
                                                "--max-time", "12", "http://127.0.0.1:9200/" + path]))

    def node(self, pod_name, primary):
        workload = self.release if primary else self.data_set
        owner = self.obj("statefulset", workload)
        metadata = owner["metadata"]
        annotations = metadata.get("annotations", {})
        require(annotations.get("meta.helm.sh/release-name") == self.release and
                annotations.get("meta.helm.sh/release-namespace") == self.namespace,
                f"{workload} is outside the selected Helm release")
        retention = owner["spec"].get("persistentVolumeClaimRetentionPolicy", {})
        require(all(retention.get(key, "Retain") == "Retain" for key in ("whenDeleted", "whenScaled")),
                f"{workload} deletes its OpenSearch claim on removal or scale-down")
        pod = self.obj("pod", pod_name)
        require(any(ref.get("uid") == metadata["uid"] and ref.get("controller") is True
                    for ref in pod["metadata"].get("ownerReferences", [])), f"{pod_name} is outside the selected rollout")
        spec = pod["spec"]
        container = named(spec.get("initContainers" if primary else "containers", []), SEARCH)
        mounts = [m for m in container.get("volumeMounts", []) if m["mountPath"] == DATA]
        require(len(mounts) == 1 and not mounts[0].get("readOnly"), f"{pod_name} lacks a persistent search data mount")
        if primary:
            require(mounts[0].get("subPath") == "opensearch", "primary is not using its installed OpenSearch data directory")
        volume = named(spec["volumes"], mounts[0]["name"])
        claim = volume.get("persistentVolumeClaim", {}).get("claimName")
        require(claim == "data-" + pod_name, f"{pod_name} search data is not on its expected retained claim")
        pvc = self.obj("pvc", claim)
        require(pvc["status"].get("phase") == "Bound" and pvc["spec"].get("volumeName"), f"{claim} is not Bound")
        statuses = pod["status"]["initContainerStatuses" if primary else "containerStatuses"]
        status = named(statuses, SEARCH)
        require(status.get("ready") and status.get("imageID"), f"{pod_name} search container is not ready")
        info = self.api(pod_name, "")
        require(info.get("name") == pod_name, f"{pod_name} is reporting another node's identity")
        return dict(uuid=cluster_id(info), claim=(pvc["metadata"]["uid"], pvc["spec"]["volumeName"]),
                    host=spec["nodeName"], ip=pod["status"]["podIP"], image=status["imageID"],
                    profile=security_profile(pod, container))

    def inspect(self, *, require_two=False, original=None, require_replica=False):
        primary = self.node(self.primary, True)
        if original:
            for key in ("uuid", "claim", "host", "image", "profile"):
                require(primary[key] == original[key], f"primary OpenSearch {key} changed across the rollout")
        two = self.obj("statefulset", self.data_set, optional=True) is not None
        require(not require_two or two, "missing second OpenSearch StatefulSet")
        pods = [self.primary, self.data] if two else [self.primary]
        if two:
            replica = self.node(self.data, False)
            for key in ("uuid", "host", "image"):
                require(replica[key] == primary[key], f"OpenSearch node {key} differs from the primary")
            require(not primary["profile"] or replica["profile"] == primary["profile"],
                    "second OpenSearch node did not inherit the installed AppArmor profile")
            require(all(a != b for a, b in zip(primary["claim"], replica["claim"])),
                    "the two data nodes are sharing a claim or volume")
        views = []
        for pod in pods:
            health = self.api(pod, "_cluster/health")
            require(health.get("number_of_nodes") == len(pods) and health.get("number_of_data_nodes") == len(pods)
                    and health.get("status") in (("green",) if two else ("yellow", "green")),
                    f"{pod} cluster health does not match the expected topology")
            members = self.api(pod, "_nodes?filter_path=nodes.*.name,nodes.*.roles")["nodes"]
            identities = {member["name"]: (identifier, set(member["roles"])) for identifier, member in members.items()}
            require(len(members) == len(pods) and set(identities) == set(pods), "OpenSearch membership differs between Pods")
            require({"cluster_manager", "data"} <= identities[self.primary][1], "primary lacks its original manager/data roles")
            if two:
                require(identities[self.data][1] == {"data"}, "second OpenSearch node must have only the data role")
                local = self.api(pod, "_nodes/_local/http,transport?filter_path=nodes.*.http.bound_address,nodes.*.transport.bound_address")["nodes"]
                member = local[identities[pod][0]]
                http = member["http"]["bound_address"]
                transport = member["transport"]["bound_address"]
                pod_ip = (primary if pod == self.primary else replica)["ip"]
                require(http and all(address(item, 9200).is_loopback for item in http),
                        f"{pod} HTTP listener is exposed outside loopback")
                require(transport and all(address(item, 9300) == ipaddress.ip_address(pod_ip) for item in transport),
                        f"{pod} transport listener is outside the declared Pod IP")
            views.append(identities)
        require(all(view == views[0] for view in views), "Pods report different OpenSearch node identities or roles")
        primary["id"] = views[0][self.primary][0]
        if original:
            require(primary["id"] == original["id"], "primary OpenSearch node ID changed across the rollout")
        shards = self.api(self.primary, "_cat/shards/zasp-*?format=json&h=index,shard,prirep,state,node")
        count = product_shards(shards, set(pods), replicated=two, require_replica=require_replica)
        print(f"OpenSearch {VERSION} cluster {primary['uuid']}: {len(pods)} data node(s), {count} product primary shard(s)"
              + (" with started replicas on separate volumes." if two else " on its original claim."), flush=True)
        return primary, two


def expand(site, original, preview):
    # Import PyYAML only when comparing private rendered manifests; status uses only the standard library.
    import yaml
    from kubernetes_search_plan import canonical_digest, verify_plan

    def revision():
        record = json.loads(command(site.helm + ["status", site.release, "-o", "json"]))
        require(record.get("name") == site.release and record.get("namespace") == site.namespace and
                record.get("info", {}).get("status") == "deployed", "expected a deployed Helm release")
        return record["version"]

    require(site.obj("pvc", "data-" + site.data, optional=True) is None,
            "a retained data-node claim already exists; inspect its ownership and stored cluster UUID before reuse")
    before = revision()
    node = site.obj("node", original["host"])
    hostname = node["metadata"]["labels"]["kubernetes.io/hostname"]
    desired = {"enabled": True, "nodeHostname": hostname}
    if original["profile"]:
        desired["appArmorProfile"] = original["profile"]
    values = json.dumps({"opensearch": {"dataNode": desired}}).encode()
    current = command(site.helm + ["get", "manifest", site.release, "--revision", str(before)]).decode()
    args = site.helm + ["upgrade", site.release, str(site.chart), "--reset-then-reuse-values",
                        "--no-hooks", "-f", "-", "--timeout", "30m", "--output", "json"]
    proposal = json.loads(command(args + ["--dry-run=server"], data=values, timeout=150))
    require(proposal.get("version") == before + 1, "release revision changed during planning")
    candidate = proposal["manifest"]
    # Comparison failures contain only safe identifiers, never Helm values or Secret material.
    try:
        verify_plan(current, candidate, release=site.release, namespace=site.namespace, hostname=hostname)
        digest = canonical_digest(candidate)
    except (ValueError, yaml.YAMLError):
        raise Refused("the chart changes resources outside the approved OpenSearch expansion; use the installed site's chart") from None
    print(f"Helm revision {before} verified for an OpenSearch-only upgrade on {hostname}.", flush=True)
    if preview:
        return
    require(revision() == before, "release revision changed before upgrade")
    # Helm 3 runs this verifier on the bytes it will actually submit, even if chart files change after planning.
    guard = str(Path(__file__).with_name("kubernetes_search_plan.py"))
    command(args + ["--wait", "--post-renderer", guard, "--post-renderer-args", digest], data=values, timeout=1850)
    # Helm waits for both workloads; OpenSearch can still be allocating replica shards.
    for attempt in range(31):
        try:
            site.inspect(require_two=True, original=original)
            return
        except Refused:
            if attempt == 30:
                raise
            time.sleep(4)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("status", "upgrade"))
    parser.add_argument("--context", required=True)
    parser.add_argument("--namespace", required=True)
    parser.add_argument("--release", required=True)
    parser.add_argument("--chart", type=Path)
    parser.add_argument("--preview", action="store_true")
    parser.add_argument("--dedicated", action="store_true", help="move embedded search to its dedicated StatefulSet")
    args = parser.parse_args()
    require(args.context and not args.context.startswith("-"), "an explicit Kubernetes context is required")
    site = Site(args)
    if args.dedicated:
        require(args.action == "upgrade", "--dedicated applies only to upgrade")
        from kubernetes_dedicated_search import migrate
        migrate(site, args.context, args.preview)
        return
    data_set = site.obj("statefulset", site.data_set, optional=True)
    if data_set:
        slots = data_set["spec"]["template"]["spec"]["containers"]
        if any(c["name"] == "search-tls" for c in slots):
            from kubernetes_dedicated_search import prepared_status, steady_status
            application = site.obj("statefulset", site.release)["spec"]["template"]["spec"]["initContainers"]
            if any(c["name"] == "search-client" for c in application):
                steady_status(site)
            else:
                prepared_status(site)
                require(args.action == "status", "resume with zasp upgrade opensearch --dedicated")
            return
    primary, two = site.inspect(require_replica=args.action == "upgrade")
    if args.action == "upgrade" and not two:
        require(args.chart and args.chart.is_dir(), "provide the installed site's reviewed chart with the data-node changes")
        expand(site, primary, args.preview)


if __name__ == "__main__":
    # The imported checks must share the same typed refusal as the CLI.
    sys.modules.setdefault("kubernetes_opensearch", sys.modules[__name__])
    try:
        main()
    except ImportError:
        sys.exit("OpenSearch expansion requires Python 3 and PyYAML")
    except (ValueError, KeyError, TypeError, OSError) as exc:
        sys.exit(str(exc) if isinstance(exc, Refused) else "Invalid OpenSearch, Helm or Kubernetes response")
