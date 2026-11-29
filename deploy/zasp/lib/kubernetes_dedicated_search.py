"""Guard the two-stage Helm move of the embedded search node to its existing peer StatefulSet."""
import base64
import contextlib
import fcntl
import json
import os
import stat
import sys
import tempfile
import time
from pathlib import Path
from urllib.parse import urlencode

from kubernetes_opensearch import Refused, command, named, require
from kubernetes_search_evidence import (capture_baseline, index_inventory, read_membership,
                                        verify_evacuation, verify_membership)
from kubernetes_search_tls import operator_directory


ALLOCATION = "cluster.routing.allocation.exclude._id"
LIB = Path(__file__).resolve().parent


def release_record(site):
    record = json.loads(command(site.helm + ["status", site.release, "-o", "json"]))
    require(record["name"] == site.release and record["namespace"] == site.namespace and
            record["info"]["status"] == "deployed", "expected a deployed Helm release")
    mode = (record.get("config") or {}).get("opensearch", {}).get("mode", "embedded")
    require(mode in ("embedded", "prepare", "dedicated"), "unknown installed search mode")
    return record, mode


def member_request(site, pod):
    def request(method, path, body=None):
        args = site.kube + ["exec", "-i", pod, "-c", "opensearch", "--", "curl", "-fsS", "--noproxy", "*",
                            "--max-time", "70", "-X", method]
        data = None
        if body is not None:
            args.extend(["-H", "Content-Type: application/json", "--data-binary", "@-"])
            data = json.dumps(body).encode()
        raw = command(args + ["http://127.0.0.1:9200/" + path], data=data, timeout=75)
        if not raw.strip() and method in ("POST", "DELETE") and path.startswith("_cluster/voting_config_exclusions?"):
            # The voting endpoint can return HTTP 200 with an empty response body.
            return {}
        return json.loads(raw)
    return request


def wait_for(check, description, seconds=300):
    end = time.monotonic() + seconds
    while True:
        try:
            return check()
        except Refused as e:
            if time.monotonic() >= end:
                raise Refused(f"{description}: {e}") from None
            time.sleep(3)


def search_path(site, cluster_uid):
    override = os.environ.get("ZASP_KUBE_SEARCH_STATE_DIR")
    if override:
        directory = Path(override)
    else:
        home = Path(os.environ.get("XDG_STATE_HOME", Path.home() / ".local/state"))
        directory = home / "zasp/search" / cluster_uid / site.namespace / site.release
    require(directory.is_absolute(), "provide an absolute private search state directory")
    return operator_directory(directory)


def protected(path, directory=False):
    info = path.lstat()
    kind = stat.S_ISDIR if directory else stat.S_ISREG
    require(kind(info.st_mode) and info.st_uid == os.geteuid() and not info.st_mode & 0o077 and
            (directory or info.st_nlink == 1), "migration state has unsafe type, ownership or permissions")


@contextlib.contextmanager
def state_lock(directory):
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    protected(directory, directory=True)
    fd = os.open(directory / "migration.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "r+b") as lock:
        protected(directory / "migration.lock")
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise Refused("another search migration is running") from None
        yield


def write_receipt(path, record):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as out:
        try:
            out.write(json.dumps(record, sort_keys=True, separators=(",", ":")).encode())
            out.flush()
            os.fsync(out.fileno())
            os.replace(out.name, path)
        finally:
            Path(out.name).unlink(missing_ok=True)
    directory = os.open(path.parent, os.O_RDONLY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def pin_node(site, pod_name, primary=False):
    pod = site.obj("pod", pod_name)
    require(any(c["type"] == "Ready" and c["status"] == "True" for c in pod["status"]["conditions"]) and
            not pod["metadata"].get("deletionTimestamp"), f"{pod_name} is not Ready")
    member = site.node(pod_name, primary)
    return {"claim": list(member["claim"]), "image": member["image"], "profile": member["profile"],
            "host": member["host"], "uuid": member["uuid"]}


def pods_for(site):
    return [site.data, site.data_set + "-1"]


def verify_pins(site, receipt, old_present):
    data = {name: pin_node(site, name) for name in pods_for(site)}
    before = receipt["pins"]
    for name, info in data.items():
        if name in before:
            require(info == before[name], f"{name} identity, storage or configuration changed")
        for key in ("host", "uuid", "image", "profile"):
            require(info[key] == before[site.primary][key], f"{name} differs from the original node's {key}")
    claims = [*data.values(), before[site.primary]]
    require(all(len({p["claim"][n] for p in claims}) == 3 for n in (0, 1)),
            "OpenSearch nodes do not have distinct persistent claims and volumes")
    require(app_claim(site) == before[site.primary]["claim"], "the original application claim or PV changed")
    if old_present:
        require(site.obj("pod", site.primary)["metadata"]["uid"] == receipt["application_pod_uid"] and
                pin_node(site, site.primary, True) == before[site.primary],
                "preparation replaced the application Pod or changed its storage")
    else:
        verify_app_layout(site)
    return data


def verify_app_layout(site):
    owner = site.obj("statefulset", site.release)
    pod = site.obj("pod", site.primary)
    require(any(ref.get("uid") == owner["metadata"]["uid"] and ref.get("controller") is True for ref in
                pod["metadata"].get("ownerReferences", [])) and not pod["metadata"].get("deletionTimestamp") and
            any(c["type"] == "Ready" and c["status"] == "True" for c in pod["status"]["conditions"]),
            "application Pod is not Ready or belongs to another StatefulSet")
    for spec in (owner["spec"]["template"]["spec"], pod["spec"]):
        all_containers = spec.get("initContainers", []) + spec["containers"]
        require(not any(c["name"] == "opensearch" or any(m["mountPath"] == "/usr/share/opensearch/data" for
                    m in c.get("volumeMounts", [])) for c in all_containers) and
                named(spec["initContainers"], "search-client")["restartPolicy"] == "Always",
                "the application still contains OpenSearch or lacks its local search client")


def app_claim(site):
    name = "data-" + site.primary
    claim = site.obj("pvc", name)
    require(claim["status"]["phase"] == "Bound", "the application data claim is not Bound")
    return [claim["metadata"]["uid"], claim["spec"]["volumeName"]]


def app_search(site, uuid, indices, *, tls):
    # These are the chart's web roles. Require one running container and execute a fixed Node program.
    pod = site.obj("pod", site.primary)
    roles = [c["name"] for c in pod["spec"]["containers"] if c["name"] in ("front", "web")]
    require(len(roles) == 1 and named(pod["status"]["containerStatuses"], roles[0]).get("ready"),
            "expected one Ready application web container for the search check")
    product = sorted(name for name in indices if name.startswith("zasp-"))
    require(product, "there are no product indexes for the application search check")
    options = {"indices": product, "uuid": uuid, "nodes": pods_for(site)}
    if tls:
        secret = site.obj("secret", site.release + "-opensearch-client-tls")
        options.update(host=f"{site.release}-opensearch-client.{site.namespace}.svc",
                       ca=base64.b64decode(secret["data"]["ca.crt"], validate=True).decode(),
                       pem=base64.b64decode(secret["data"]["tls.pem"], validate=True).decode())
    code = (LIB / "kubernetes_search_probe.mjs").read_text()
    args = site.kube + ["exec", "-i", site.primary, "-c", roles[0], "--", "env", "-i",
                        "/usr/local/bin/node", "--input-type=module", "-e", code]
    require(command(args, data=json.dumps(options).encode(), timeout=max(40, 15 * len(product))).strip() == b"ok",
            "application search failed against the dedicated nodes")


def pki(site, ctx, action, directory):
    command([sys.executable, str(LIB / "kubernetes_search_tls.py"), action, "--context", ctx,
             "--namespace", site.namespace, "--release", site.release, "--state-dir", str(directory)], timeout=100)


def helm_phase(site, stage, apply, before_apply=None):
    from kubernetes_search_plan import canonical_digest
    from kubernetes_dedicated_search_plan import verify_plan

    record, current = release_record(site)
    require((current, stage) in (("embedded", "prepare"), ("prepare", "dedicated")), "unexpected Helm mode transition")
    values = json.dumps({"opensearch": {"mode": stage}}).encode()
    require(site.chart and site.chart.is_dir(), "provide the reviewed site chart for the dedicated migration")
    args = site.helm + ["upgrade", site.release, str(site.chart), "--reuse-values", "--no-hooks", "-f", "-",
                        "--timeout", "30m", "--output", "json"]
    proposal = json.loads(command(args + ["--dry-run=server"], data=values, timeout=150))
    require(proposal["version"] == record["version"] + 1, "Helm revision changed during preparation")
    try:
        verify_plan(record["manifest"], proposal["manifest"], release=site.release, namespace=site.namespace, stage=stage)
        digest = canonical_digest(proposal["manifest"])
    except ValueError:
        raise Refused("site chart changes exceed the expected search migration phase") from None
    print(f"Verified {stage} Helm plan against deployed revision {record['version']}.", flush=True)
    if not apply:
        return
    if before_apply is not None:
        before_apply()
    require(release_record(site)[0]["version"] == record["version"], "release changed after preview")
    command(args + ["--wait", "--post-renderer", str(LIB / "kubernetes_search_plan.py"),
                    "--post-renderer-args", digest], data=values, timeout=1850)
    installed, actual = release_record(site)
    require(actual == stage and installed["version"] == proposal["version"] and
            canonical_digest(installed["manifest"]) == digest, "installed release differs from the reviewed Helm phase")


def allocation(request, old):
    settings = request("GET", "_cluster/settings?flat_settings=true")
    prefix = "cluster.routing.allocation.exclude."
    transient = {k for k in settings["transient"] if k.startswith(prefix)}
    persistent = {k:v for k,v in settings["persistent"].items() if k.startswith(prefix)}
    require(not transient and persistent in ({}, {ALLOCATION: old}), "unrelated search allocation exclusions require review")
    return bool(persistent)


def voting(view, baseline):
    allowed = {"node_name": baseline["old_name"], "node_id": baseline["members"][baseline["old_name"]]}
    require(view["exclusions"] in ([], [allowed]), "unrelated cluster voting exclusions require review")
    return bool(view["exclusions"])


def drain(site, baseline):
    dedicated = pods_for(site)
    names = {*dedicated, site.primary}
    source = member_request(site, dedicated[0])
    old_id = baseline["members"][site.primary]

    def joined():
        view = verify_membership(source, baseline, names)
        require(all({"data", "cluster_manager"} <= set(view["members"][name]["roles"]) for name in names),
                "all three members must have the manager and data roles during preparation")
        if not voting(view, baseline):
            ids = {v["id"] for v in view["members"].values()}
            require(set(view["committed"]) == set(view["accepted"]) == ids,
                    "waiting for all three stable voters before removing the embedded voter")
        return view
    view = wait_for(joined, "joining dedicated managers")
    if not allocation(source, old_id):
        require(source("PUT", "_cluster/settings", {"persistent": {ALLOCATION: old_id}}).get("acknowledged") is True,
                "OpenSearch did not acknowledge the allocation exclusion")

    def evacuated():
        inventory = index_inventory(source, names, dedicated)
        require(all(inventory.get(name) == old for name, old in baseline["indices"].items()), "original index identity changed")
    wait_for(evacuated, "evacuating all primary shards and replicas", seconds=1200)
    if not voting(view, baseline):
        params = urlencode({"node_ids": old_id, "timeout": "60s"})
        source("POST", "_cluster/voting_config_exclusions?" + params)
    wait_for(lambda: verify_evacuation(source, baseline, dedicated, old_present=True), "dedicated manager election")


def finish_checks(site, receipt, *, old_present):
    verify_pins(site, receipt, old_present)
    baseline = receipt["baseline"]
    peers = pods_for(site)
    results = [verify_evacuation(member_request(site, pod), baseline, peers, old_present=old_present) for pod in peers]
    require(results[0] == results[1], "peer identities or verified shard counts disagree")
    app_search(site, baseline["uuid"], baseline["indices"], tls=old_present)
    if old_present:
        old_id = baseline["members"][site.primary]
        require(all(allocation(member_request(site, name), old_id) for name in peers),
                "the embedded node became eligible to receive shards again")
    print(f"OpenSearch green. Verified {results[0]['primaries']} primaries and replicas on separate dedicated volumes, "
          f"{results[0]['verified_records']} saved records, and application search.", flush=True)


def clear_exclusions(site, baseline):
    peers = pods_for(site)
    source = member_request(site, peers[0])
    view = verify_membership(source, baseline, peers)
    old = baseline["members"][site.primary]
    has_voting = voting(view, baseline)
    has_allocation = allocation(source, old)
    if has_voting:
        source("DELETE", "_cluster/voting_config_exclusions?wait_for_removal=true")
    if has_allocation:
        require(source("PUT", "_cluster/settings", {"persistent": {ALLOCATION: None}}).get("acknowledged") is True,
                "OpenSearch did not acknowledge allocation cleanup")
    require(not allocation(source, old) and not voting(verify_membership(source, baseline, peers), baseline),
            "migration exclusions remain in the cluster")


def prepared_status(site):
    peers = pods_for(site)
    names = {site.primary, *peers}
    pins = [pin_node(site, name, name == site.primary) for name in names]
    require(all(len({pin["claim"][n] for pin in pins}) == 3 for n in (0, 1)), "search nodes share storage")
    view = read_membership(member_request(site, peers[0]))
    require(set(view["members"]) == names and all({"cluster_manager", "data"} <= set(m["roles"])
            for m in view["members"].values()), "search preparation has not finished joining both dedicated nodes")
    health = member_request(site, peers[0])("GET", "_cluster/health")
    require(health["status"] == "green", "search is not green during preparation")
    print(f"Embedded OpenSearch remains installed. {health['active_primary_shards']} primary shards are active "
          f"in cluster {view['uuid']}. Use zasp upgrade opensearch --dedicated to finish.")


def steady_status(site):
    peers = pods_for(site)
    pinned = [pin_node(site, name) for name in peers]
    require(all(pinned[0]["claim"][i] != pinned[1]["claim"][i] for i in (0, 1)), "dedicated nodes share storage")
    require(all(pinned[0][k] == pinned[1][k] for k in ("uuid", "host", "image", "profile")), "dedicated node mismatch")
    verify_app_layout(site)
    observations = []
    for pod in peers:
        source = member_request(site, pod)
        view = read_membership(source)
        members = view["members"]
        require(view["local"] == pod and set(members) == set(peers) and
                all({"data","cluster_manager"} <= set(m["roles"]) for m in members.values()),
                "unexpected dedicated node identity or roles")
        voters = set(view["accepted"])
        require(voters == set(view["committed"]) and view["manager"] in voters and
                voters <= {m["id"] for m in members.values()} and not view["exclusions"],
                "invalid dedicated manager or voting configuration")
        indices = index_inventory(source, peers, peers)
        observations.append((view["uuid"], members, view["manager"], indices))
    require(observations[0] == observations[1], "dedicated peers disagree on cluster or shards")
    uuid, _, _, indices = observations[0]
    app_search(site, uuid, indices, tls=False)
    print(f"OpenSearch {uuid} is green on 2 dedicated Pods. "
          f"{sum(i['shards'] for i in indices.values())} primary shards and their replicas are started; application search passed.")


def migrate(site, context, preview):
    cluster = site.obj("namespace", "kube-system")["metadata"]["uid"]
    require(isinstance(cluster, str) and bool(cluster), "missing Kubernetes cluster UID")
    target = [cluster, site.namespace, site.release, site.obj("statefulset", site.release)["metadata"]["uid"]]
    directory = search_path(site, cluster)
    receipt_path = directory / "migration.json"
    with (contextlib.nullcontext() if preview else state_lock(directory)):
        _, mode = release_record(site)
        receipt = None
        if receipt_path.exists():
            protected(directory, directory=True)
            protected(receipt_path)
            receipt = json.loads(receipt_path.read_text())
            require(receipt["version"] == 1 and receipt["target"] == target,
                    "saved migration proof belongs to another cluster or release")
        if mode == "dedicated" and (receipt is None or receipt.get("complete")):
            steady_status(site)
            return
        if not receipt:
            require(mode == "embedded", "restore the migration fingerprint file before resuming preparation")
            site.inspect(require_two=True)
            expected = os.environ.get("ZASP_KUBE_SEARCH_EXPECTED_PRIMARIES")
            require(expected is None or (expected.isascii() and expected.isdecimal() and int(expected) > 0),
                    "ZASP_KUBE_SEARCH_EXPECTED_PRIMARIES must be a positive integer")
            baseline = capture_baseline(member_request(site, site.primary), site.primary,
                                        expected_primaries=int(expected) if expected else None)
            require(set(baseline["members"]) == {site.primary, site.data}, "initial OpenSearch members differ from this release")
            receipt = {"version": 1, "target": target, "baseline": baseline,
                       "application_pod_uid": site.obj("pod", site.primary)["metadata"]["uid"],
                       "pins": {site.primary: pin_node(site, site.primary, True), site.data: pin_node(site, site.data)}}
            if not preview:
                write_receipt(receipt_path, receipt)
        baseline = receipt["baseline"]
        pki(site, context, "preview" if preview else "ensure", directory)
        if mode == "embedded":
            require(receipt["application_pod_uid"] == site.obj("pod", site.primary)["metadata"]["uid"],
                    "original application Pod changed after baseline capture")
            require(site.obj("pvc", "data-" + pods_for(site)[1], optional=True) is None,
                    "unexpected retained ordinal-one claim; inspect its ownership and data before preparing")
            helm_phase(site, "prepare", not preview)
            if preview:
                print("Removal will be planned after the dedicated peers hold all shards, elect a manager and pass search.")
                return
            mode = "prepare"
        if mode == "prepare":
            pins = wait_for(lambda: verify_pins(site, receipt, True), "waiting for both dedicated storage mounts")
            if preview:
                helm_phase(site, "dedicated", False)
                return
            # Enroll the new ordinal once. Retries must find the same persistent node ID.
            peers = pods_for(site)
            joined = wait_for(lambda: verify_membership(member_request(site, peers[0]), baseline, {site.primary, *peers}),
                              "waiting for both dedicated nodes to join the original cluster")
            baseline["members"][peers[1]] = joined["members"][peers[1]]["id"]
            receipt["pins"].update(pins)
            write_receipt(receipt_path, receipt)
            drain(site, baseline)
            helm_phase(site, "dedicated", True, before_apply=lambda: finish_checks(site, receipt, old_present=True))
        elif preview:
            finish_checks(site, receipt, old_present=False)
            return
        wait_for(lambda: finish_checks(site, receipt, old_present=False), "verifying final placement")
        clear_exclusions(site, baseline)
        steady_status(site)
        receipt["complete"] = True
        write_receipt(receipt_path, receipt)
