"""Gracefully reload dedicated OpenSearch TLS relays after Kubernetes projects the new leaves."""

import argparse
import base64
import binascii
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import ssl
import stat
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from kubernetes_search_tls import CERT, Kubectl, operator_directory, require, run


# Only HAProxy receives a signal. Old workers may drain existing connections.
WORKERS = """test "$(cat /proc/1/comm)" = haproxy || exit 1
awk '$1=="Name:"{n=$2}$1=="State:"{state=$2}$1=="Pid:"{p=$2}
     $1=="PPid:" && $2==1 && n=="haproxy" && state!="Z"{print p}' /proc/[0-9]*/status
"""
PROJECTIONS = ["sha256sum", "/tls/ca.crt", "/tls/tls.pem"]

# Read the certificate before the server rejects an unauthenticated client. The
# real application query through the loopback proxy separately exercises mTLS.
SEARCH_PROOF = r"""
const tls = require('node:tls'), http = require('node:http'), fs = require('node:fs');
const proof = JSON.parse(fs.readFileSync(0, 'utf8'));
function peer(ip) {
  return new Promise((resolve, reject) => {
    const socket = tls.connect({host: ip, port: 9443, servername: proof.server,
      ca: proof.ca, minVersion: 'TLSv1.3', rejectUnauthorized: true}, () => {
      const actual = socket.getPeerCertificate().fingerprint256;
      socket.destroy();
      actual && actual.replaceAll(':', '').toLowerCase() === proof.fingerprint ? resolve() : reject();
    });
    socket.setTimeout(6000, () => socket.destroy(new Error('timeout')));
    socket.on('error', reject);
  });
}
function search(path) {
  return new Promise((resolve, reject) => {
    const request = http.get({host: '127.0.0.1', port: 9200, path, agent: false}, res => {
      let body = '';
      res.on('data', data => { body += data; if(body.length > 100000) request.destroy(new Error('size')); });
      res.on('end', () => {
        if(res.statusCode !== 200) return reject();
        try { resolve(JSON.parse(body)); } catch { reject(); }
      });
    });
    request.setTimeout(8000, () => request.destroy(new Error('timeout')));
    request.on('error', reject);
  });
}
(async () => {
  await Promise.all(proof.peers.map(peer));
  const health = await search('/_cluster/health?wait_for_status=green&timeout=5s');
  if(health.status !== 'green' || health.timed_out || health.active_primary_shards < 1 ||
     health.unassigned_shards !== 0) throw Error('health');
  const result = await search('/zasp-inventory-v1/_search?size=0&track_total_hits=false&_source=false');
  if(result.timed_out || result._shards.failed !== 0 || result.hits.hits.length !== 0) throw Error('search');
})().catch(() => { process.exitCode = 1; });
"""


def wait_for(read, ready, message, seconds):
    deadline = time.monotonic() + seconds
    while True:
        value = read()
        if ready(value):
            return value
        require(time.monotonic() < deadline, message)
        time.sleep(2)


def leaf(kube, release, role):
    data = kube.secret(f"{release}-opensearch-{role}-tls")["data"]
    ca, bundle = [base64.b64decode(data[key], validate=True) for key in ("ca.crt", "tls.pem")]
    cert = CERT.match(bundle)
    require(cert is not None, "Missing TLS leaf certificate.")
    public_leaf = ssl.PEM_cert_to_DER_cert(cert.group().decode().strip())
    return ([hashlib.sha256(value).hexdigest() for value in (ca, bundle)],
            hashlib.sha256(public_leaf).hexdigest(), ca.decode())


def fields(kube, kind, name, paths):
    query = '{"|"}'.join(paths)
    values = kube.call(["get", kind, name, "-o", "jsonpath=" + query]).decode().split("|")
    require(len(values) == len(paths), "Unexpected Kubernetes projection.")
    return values


def owner(kube, name, release, namespace):
    uid, scale, rel, ns = fields(kube, "sts", name, [
        "{.metadata.uid}", "{.spec.replicas}", r"{.metadata.annotations.meta\.helm\.sh/release-name}",
        r"{.metadata.annotations.meta\.helm\.sh/release-namespace}"])
    require(uid and (rel, ns) == (release, namespace), "StatefulSet ownership differs from the enrolled release.")
    return uid, int(scale)


def pod(kube, name, container, owner_uid):
    controller = "{.metadata.ownerReferences[?(@.controller==true)].uid}"
    def selected(field):
        return "".join('{.status.' + typ + '[?(@.name=="' + container + '")].' + field + '}'
                       for typ in ("initContainerStatuses", "containerStatuses"))
    uid, deleted, parent, phase, ready, addr, identity, running, status = fields(kube, "pod", name, [
        "{.metadata.uid}", "{.metadata.deletionTimestamp}", controller, "{.status.phase}",
        '{.status.conditions[?(@.type=="Ready")].status}', "{.status.podIP}",
        selected("containerID"), selected("state.running.startedAt"), selected("ready")])
    require(parent == owner_uid and not deleted and phase == "Running" and ready == "True",
            "Wait for the enrolled StatefulSet Pods to become Ready before reloading their certificates.")
    require(uid and running and status == "true" and re.fullmatch(r"[a-z0-9-]+://[a-f0-9]{64}", identity),
            "The expected HAProxy container is not Ready.")
    return {"pod": uid, "container": identity, "ip": str(ipaddress.ip_address(addr))}


def exec_in(kube, name, container, args, data=None):
    return kube.call(["exec", *(["-i"] if data is not None else []), name, "-c", container, "--", *args], data)


def worker_pids(kube, name, container):
    pids = exec_in(kube, name, container, ["sh", "-ec", WORKERS]).decode().split()
    require(all(pid.isdecimal() and int(pid) > 1 for pid in pids), "Unexpected relay process identity.")
    return set(pids)


def read_stamp(path):
    if not path.exists():
        return {}
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as f:
        mode = os.fstat(f.fileno())
        require(stat.S_ISREG(mode.st_mode) and mode.st_uid == os.geteuid() and not mode.st_mode & 0o077
                and mode.st_size <= 8192, "Invalid reload receipt permissions.")
        return json.load(f)


def reload(kube, release, namespace, directory):
    peer = release + "-opensearch-data"
    app = release + "-0"
    targets = [(peer + "-" + str(i), "search-tls", peer, "server") for i in range(2)]
    targets.append((app, "search-client", release, "client"))
    owners = {n: owner(kube, n, release, namespace) for n in (release, peer)}
    scales = [owners[n][1] for n in (release, peer)]
    if scales == [0, 0]:
        return "Release stopped. Kubernetes will project the current TLS identities on startup."
    require(scales == [1, 2], "Expected a running dedicated two-node OpenSearch installation.")
    replicas = {name: pod(kube, name, container, owners[sts][0]) for name, container, sts, _ in targets}
    leaves = {role: leaf(kube, release, role) for role in ("server", "client")}
    previous = read_stamp(directory / "relay-reload.json")
    expected = {name: {"container": replicas[name]["container"], "leaf": leaves[role][1]}
                for name, _, _, role in targets}
    for name, container, _, role in targets:
        if previous.get(name) == expected[name]:
            continue

        def mounted():
            rows = exec_in(kube, name, container, PROJECTIONS).decode().splitlines()
            return [row.split()[0] for row in rows]

        wait_for(mounted, lambda digests: digests == leaves[role][0],
                 "Kubelet has not projected the requested relay Secret.", 240)
        before = worker_pids(kube, name, container)
        require(before, "Cannot identify a running HAProxy worker.")
        exec_in(kube, name, container, ["sh", "-ec", 'test "$(cat /proc/1/comm)" = haproxy && kill -USR2 1'])
        wait_for(lambda: worker_pids(kube, name, container), lambda now: now - before,
                 "HAProxy did not start a new worker with its projected certificate.", 20)

    check = {"peers": [replicas[name]["ip"] for name, _, _, role in targets if role == "server"],
             "server": f"{release}-opensearch-client.{namespace}.svc", "ca": leaves["server"][2],
             "fingerprint": leaves["server"][1]}
    exec_in(kube, app, "front", ["node", "-e", SEARCH_PROOF], json.dumps(check).encode())
    require(all(replicas[name] == pod(kube, name, ct, owners[sts][0]) for name, ct, sts, _ in targets) and
            all(leaves[r] == leaf(kube, release, r) for r in leaves),
            "A relay or Secret changed during verification. Retry the renewal check.")
    if previous != expected:
        with tempfile.NamedTemporaryFile(mode="w", dir=directory, delete=False) as temp:
            try:
                json.dump(expected, temp)
                temp.flush()
                os.fsync(temp.fileno())
                os.replace(temp.name, directory / "relay-reload.json")
            finally:
                Path(temp.name).unlink(missing_ok=True)
    return "Both serving certificates and application search verified."


def main():
    args = argparse.ArgumentParser(description=__doc__)
    for name in ("context", "namespace", "release", "state-dir"):
        args.add_argument("--" + name, required=True)
    site = args.parse_args()
    os.umask(0o077)
    try:
        directory = operator_directory(site.state_dir)
        kube = Kubectl(site.context, site.namespace)
        run("check", site.context, site.namespace, site.release, directory, kube)
        fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            print(reload(kube, site.release, site.namespace, directory))
        finally:
            os.close(fd)
    except (ValueError, KeyError, IndexError, OSError, subprocess.SubprocessError, binascii.Error):
        print("Relay certificate refresh or read-only search verification failed. Check Pod readiness and retry.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
