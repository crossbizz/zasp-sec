#!/usr/bin/env python3
"""Plan, apply or roll back a public service-account issuer on a single K3s server."""

import argparse
import base64
import fcntl
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import time

CONFIG = Path("/etc/rancher/k3s")
DROP_IN = "zz-zasp-issuer.yaml"
INTERNAL = "https://kubernetes.default.svc.cluster.local"
AUDIENCE = "sts.amazonaws.com"
KUBECTL = ("kubectl", "--kubeconfig=/etc/rancher/k3s/k3s.yaml", "--request-timeout=10s")
ENV = {"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "HOME": "/root"}


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def command(*args, data=None, timeout=30):
    # Never echo service configuration, TokenRequest replies, or raw error bodies.
    try:
        result = subprocess.run(args, env=ENV, input=data, capture_output=True, check=True,
                                timeout=timeout, text=True)
    except (OSError, subprocess.SubprocessError):
        raise RuntimeError(f"{args[0]} invocation failed, check local service health and permissions") from None
    return result.stdout.strip()


def kube(*args, data=None):
    return command(*KUBECTL, *args, data=data)


def get(path):
    return json.loads(kube("get", "--raw", path))


def drop_in(issuer, rollback=False):
    label = r"[a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?"
    require(re.fullmatch(rf"https://(?:{label}\.)+[a-z]{{2,63}}", issuer) and len(issuer) <= 255
            and not issuer.endswith((".local", ".internal", ".localhost")),
            "Use a dedicated public HTTPS DNS origin without a path, port or trailing slash")
    # K3s preserves repeated flags in order. Kubernetes signs with the first
    # issuer and accepts both. Leave the existing Kubernetes audiences alone.
    primary, previous = (INTERNAL, issuer) if rollback else (issuer, INTERNAL)
    return ("# Managed by Zasp K3s issuer configuration\n"
            "kube-apiserver-arg+:\n"
            f"  - service-account-issuer={primary}\n"
            f"  - service-account-issuer={previous}\n"
            + ("" if rollback else f"  - service-account-jwks-uri={issuer}/openid/v1/jwks\n"))


def host_config(root):
    service = command("systemctl", "show", "k3s.service", "--property=ExecStart", "--value")
    pid = command("systemctl", "show", "k3s.service", "--property=MainPID", "--value")
    require(pid.isdecimal() and int(pid) > 1 and service, "Expected the active k3s.service")
    env_names = {field.split(b"=", 1)[0] for field in Path(f"/proc/{pid}/environ").read_bytes().split(b"\0")}
    require(not re.search(r"(?:^|\s)(?:--config|-c)(?:=|\s)", service)
            and not env_names.intersection({b"K3S_CONFIG_FILE", b"K3S_KUBE_APISERVER_ARG"}),
            "Nonstandard service configuration requires an operator review")
    directory = root / "config.yaml.d"
    require(not directory.is_symlink(), "Unexpected config drop-in directory link")
    sources = [service]
    for path in [root / "config.yaml", *sorted(directory.glob("*"))]:
        if path.suffix.lower() not in (".yaml", ".yml") or path.name == DROP_IN:
            continue
        if path == root / "config.yaml" and not path.exists():
            continue
        require(path.is_file() and not path.is_symlink(), "Review non-regular K3s config file")
        contents = path.read_text()
        require(path.name < DROP_IN or "kube-apiserver-arg" not in contents,
                "A later drop-in can override the issuer")
        sources.append(contents)
    require(not any(re.search(r"service-account-(?:issuer|jwks-uri)|api-audiences", s) for s in sources),
            "Existing issuer or API audience overrides require a manual migration")


def cluster(uid):
    require(get("/api/v1/namespaces/kube-system")["metadata"]["uid"] == uid, "Unexpected cluster UID")
    nodes = get("/api/v1/nodes")["items"]
    require(len(nodes) == 1 and "node-role.kubernetes.io/control-plane" in nodes[0]["metadata"]["labels"],
            "This installer supports a single VPS control plane only")
    require("+k3s" in get("/version")["gitVersion"], "Expected a K3s API server")
    require(kube("get", "--raw", "/readyz") == "ok", "K3s API is not ready")
    return get("/.well-known/openid-configuration")


def token(aws=False):
    return kube("create", "token", "default", "--namespace=default", "--duration=15m",
                *([f"--audience={AUDIENCE}"] if aws else []))


def authenticated(jwt, sts=False):
    spec = {"token": jwt}
    if sts:
        spec["audiences"] = [AUDIENCE]
    payload = {"apiVersion": "authentication.k8s.io/v1", "kind": "TokenReview", "spec": spec}
    result = kube("create", "--raw", "/apis/authentication.k8s.io/v1/tokenreviews", "-f", "-",
                  data=json.dumps(payload))
    status = json.loads(result)["status"]
    if status.get("authenticated"):
        require(status["user"]["username"] == "system:serviceaccount:default:default",
                "Unexpected token subject")
        return True
    return False


def verify(discovery, expected, old):
    require(discovery["issuer"] == expected, "Unexpected active issuer")
    if expected != INTERNAL:
        require(discovery["jwks_uri"] == expected + "/openid/v1/jwks", "Unexpected JWKS URL")
    require(authenticated(old) and authenticated(token()), "Kubernetes client token continuity failed")
    projected = token(aws=True)
    require(authenticated(projected, sts=True) and not authenticated(projected),
            "AWS token audience isolation failed")
    header, claims, _ = projected.split(".")
    key_id = json.loads(base64.urlsafe_b64decode(header + "==="))["kid"]
    payload = json.loads(base64.urlsafe_b64decode(claims + "==="))
    require(payload["iss"] == expected and payload["aud"] == [AUDIENCE] and
            key_id in {key["kid"] for key in get("/openid/v1/jwks")["keys"]},
            "The projected token issuer, audience or signing key differs from discovery")


def restart(uid):
    command("systemctl", "restart", "k3s.service", timeout=180)
    deadline = time.monotonic() + 150
    while True:
        try:
            return cluster(uid)
        except (RuntimeError, ValueError):
            if time.monotonic() >= deadline:
                raise RuntimeError("K3s did not become ready on the expected cluster") from None
            time.sleep(3)


def write(path, value):
    if value is None:
        path.unlink()
        return
    path.parent.mkdir(mode=0o700, exist_ok=True)
    with tempfile.NamedTemporaryFile("w", dir=path.parent, delete=False) as staged:
        staged.write(value)
        staged.flush()
        os.fsync(staged.fileno())
    os.replace(staged.name, path)


def configure(action, issuer, uid, root=CONFIG):
    desired, reverse = drop_in(issuer), drop_in(issuer, True)
    path = root / "config.yaml.d" / DROP_IN
    host_config(root)
    require(not path.is_symlink(), "Unexpected configuration link")
    original = None
    if path.exists():
        info = path.stat()
        require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid() and not info.st_mode & 0o022,
                "Unsafe managed drop-in")
        original = path.read_text()
        require(original in (desired, reverse), "Refusing to replace a foreign drop-in or rotate a custom issuer")
    discovery = cluster(uid)
    previous = issuer if original == desired else INTERNAL
    old = token()
    verify(discovery, previous, old)
    if action == "plan":
        print(f"Verified cluster, token audiences and current issuer {previous}. Proposed drop-in:")
        print(desired, end="")
        return
    rollback = action == "rollback"
    target, expected = (reverse, INTERNAL) if rollback else (desired, issuer)
    if expected == previous:
        print("Issuer and token checks passed. No restart needed.")
        return
    write(path, target)
    try:
        verify(restart(uid), expected, old)
    except (Exception, KeyboardInterrupt):
        # A failed restart must not strand the server on a bad new config.
        write(path, original)
        verify(restart(uid), previous, old)
        raise RuntimeError("Activation failed. Restored and verified the previous K3s configuration.") from None
    print(f"Verified {expected}, previous client token, signing key and STS audience isolation.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["plan", "apply", "rollback"])
    parser.add_argument("--issuer", required=True)
    parser.add_argument("--cluster-uid", required=True)
    args = parser.parse_args()
    require(os.geteuid() == 0, "Run on the K3s server as root")
    with open("/run/zasp-k3s-issuer.lock", "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        configure(args.action, args.issuer, args.cluster_uid)


if __name__ == "__main__":
    try:
        main()
    except RuntimeError as exc:
        sys.exit(str(exc))
    except (ValueError, KeyError, TypeError, OSError):
        sys.exit("Could not verify server state. Check service health and the managed drop-in before retrying.")
