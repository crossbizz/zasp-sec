"""Issue and renew the two OpenSearch relay identities with a site-owned CA."""

import argparse
import base64
import binascii
import fcntl
import json
import os
from pathlib import Path
import re
import secrets
import stat
import subprocess
import sys
import tempfile
import uuid


NAMESPACE = re.compile(r"[a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?")
OWNER = "zasp-search-tls"
GENERATION = "zasp.dev/search-tls-generation"
CA_LIFETIME = 3650
LEAF_LIFETIME = 365
RENEW_BEFORE = 30 * 86400


def pem_block(label):
    boundary = re.escape(label) + b"-----"
    return re.compile(b"-----BEGIN " + boundary + rb"\s+[A-Za-z0-9+/=\s]+-----END " + boundary + rb"\s*")


CERT = pem_block(b"CERTIFICATE")
KEY = pem_block(b"PRIVATE KEY")


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


class Kubectl:
    def __init__(self, context, namespace):
        self.command = ["kubectl", "--context", context, "--namespace", namespace, "--request-timeout=20s"]

    def call(self, args, body=None):
        result = subprocess.run([*self.command, *args], input=body, capture_output=True, timeout=40)
        # Kubernetes validation errors can include the rejected Secret.
        require(result.returncode == 0, "Kubernetes request failed (" + args[0] + "). Check context, access, and resource version.")
        return result.stdout

    def uid(self, name):
        return self.call(["get", "namespace", name, "-o", "jsonpath={.metadata.uid}"]).decode()

    def secret(self, name):
        raw = self.call(["get", "secret", name, "--ignore-not-found", "-o", "json"])
        return json.loads(raw) if raw.strip() else None

    def write(self, doc, replace=False):
        self.call(["replace" if replace else "create", "-f", "-", "-o", "name"], json.dumps(doc).encode())


def openssl(*args, data=None, check=True):
    result = subprocess.run(["openssl", *map(str, args)], input=data, capture_output=True, timeout=20)
    if check:
        require(result.returncode == 0, "OpenSSL could not validate or issue the expected " + args[0] + " object.")
    return result


def new_key():
    return openssl("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256").stdout


def write_key(path, key):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(key)


def public_keys_match(cert, key):
    return openssl("x509", "-pubkey", "-noout", data=cert).stdout == openssl("pkey", "-pubout", data=key).stdout


def write_state(directory, state):
    with tempfile.NamedTemporaryFile(dir=directory, prefix=".new-issuer-", delete=False) as f:
        tmp = Path(f.name)
        try:
            f.write(json.dumps(state, sort_keys=True).encode())
            f.flush()
            os.fsync(f.fileno())
            os.replace(tmp, directory / "issuer.json")
            fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        finally:
            tmp.unlink(missing_ok=True)


def read_state(directory, binding):
    path = directory / "issuer.json"
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(f.fileno())
        require(stat.S_ISREG(st.st_mode) and st.st_uid == os.geteuid() and not st.st_mode & 0o077
                and st.st_nlink == 1 and st.st_size <= 16384, "Unsafe operator issuer file.")
        state = json.load(f)
    require(state.get("binding") == binding and type(state.get("generation")) is int and state["generation"] >= 1,
            "Operator issuer belongs to a different cluster, namespace, release, or format.")
    return state


def make_issuer(tmp, binding):
    key = new_key()
    path = tmp / "issuer.key"
    write_key(path, key)
    cn = "zasp-search-" + secrets.token_hex(10)
    cert = openssl("req", "-new", "-x509", "-sha256", "-key", path, "-days", str(CA_LIFETIME),
                   "-subj", "/CN=" + cn, "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
                   "-addext", "keyUsage=critical,keyCertSign,cRLSign",
                   "-addext", "subjectKeyIdentifier=hash").stdout
    return {"binding": binding, "generation": 1, "ca_cert": cert.decode(), "ca_key": key.decode()}


def stage_issuer(tmp, state):
    cert = state["ca_cert"].encode()
    key = state["ca_key"].encode()
    require(CERT.fullmatch(cert) and KEY.fullmatch(key) and public_keys_match(cert, key), "Invalid operator issuer.")
    (tmp / "issuer.crt").write_bytes(cert)
    openssl("verify", "-x509_strict", "-check_ss_sig", "-trusted", tmp / "issuer.crt", tmp / "issuer.crt")
    return cert


def make_leaf(tmp, role, cn, dns):
    require(openssl("x509", "-checkend", str((LEAF_LIFETIME + 1) * 86400), "-noout",
                    "-in", tmp / "issuer.crt", check=False).returncode == 0,
            "Site CA expires before the next leaf lifetime. Schedule a CA rollover first.")
    key = new_key()
    path = tmp / "leaf.key"
    write_key(path, key)
    csr = openssl("req", "-new", "-sha256", "-key", path, "-subj", "/CN=" + cn).stdout
    extensions = "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
    extensions += f"extendedKeyUsage={role}Auth\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n"
    if role == "server":
        extensions += "subjectAltName=DNS:" + dns + "\n"
    ext = tmp / "extensions"
    ext.write_text(extensions)
    cert = openssl("x509", "-req", "-sha256", "-days", str(LEAF_LIFETIME), "-CA", tmp / "issuer.crt",
                   "-CAkey", tmp / "issuer.key", "-set_serial", "0x" + uuid.uuid4().hex, "-extfile", ext, data=csr).stdout
    return cert + key


def inspect_leaf(tmp, doc, ca, name, role, namespace, release):
    meta = doc["metadata"]
    require(meta.get("name") == name and meta.get("namespace") == namespace and
            meta.get("labels", {}).get("app.kubernetes.io/managed-by") == OWNER and
            meta.get("labels", {}).get("app.kubernetes.io/instance") == release and
            not meta.get("ownerReferences") and not meta.get("deletionTimestamp") and
            doc.get("type") == "Opaque" and set(doc.get("data", {})) == {"ca.crt", "tls.pem"},
            "Unexpected Secret ownership or schema for " + name)
    secret = {k: base64.b64decode(v, validate=True) for k, v in doc["data"].items()}
    bundle = secret["tls.pem"]
    leaf = CERT.match(bundle)
    require(secret["ca.crt"] == ca and leaf and KEY.fullmatch(bundle[leaf.end():]),
            "Unexpected CA or leaf key data for " + name)
    cert = leaf.group()
    require(public_keys_match(cert, bundle[leaf.end():]), "Mismatched leaf key for " + name)
    path = tmp / (role + ".crt")
    path.write_bytes(cert)
    cn = release + "-opensearch-" + role
    subject = openssl("x509", "-noout", "-subject", "-nameopt", "RFC2253", data=cert).stdout.strip()
    require(subject == ("subject=CN=" + cn).encode(), "Unexpected certificate subject for " + name)
    dns = release + "-opensearch-client." + namespace + ".svc"
    eku = "TLS Web Client Authentication" if role == "client" else "TLS Web Server Authentication"
    require(openssl("x509", "-noout", "-ext", "extendedKeyUsage", data=cert).stdout.splitlines()[-1].strip()
            == eku.encode(), "Unexpected TLS purpose for " + name)
    require(openssl("x509", "-noout", "-ext", "basicConstraints", data=cert).stdout.splitlines()[-1].strip()
            == b"CA:FALSE", "A leaf may not act as a CA.")
    if role == "server":
        require(openssl("x509", "-noout", "-ext", "subjectAltName", data=cert).stdout.splitlines()[-1].strip()
                == ("DNS:" + dns).encode(), "Unexpected server DNS identity.")
    verify = ["verify", "-x509_strict", "-trusted", tmp / "issuer.crt", "-purpose", "ssl" + role]
    openssl(*verify, "-no_check_time", path)
    due = openssl("x509", "-checkend", str(RENEW_BEFORE), "-noout", "-in", path, check=False).returncode != 0
    if not due:
        openssl(*verify, path)
    return due


def make_document(old, name, generation, ca, bundle, namespace, release):
    if old:
        require(old["metadata"].get("resourceVersion"), "Missing resource version for " + name)
    metadata = dict(old["metadata"]) if old else {
        "name": name, "namespace": namespace,
        "labels": {"app.kubernetes.io/managed-by": OWNER, "app.kubernetes.io/instance": release}}
    metadata.pop("managedFields", None)
    metadata["annotations"] = {**metadata.get("annotations", {}), GENERATION: str(generation)}
    return {"apiVersion": "v1", "kind": "Secret", "type": "Opaque", "metadata": metadata,
            "data": {"ca.crt": base64.b64encode(ca).decode(), "tls.pem": base64.b64encode(bundle).decode()}}


def reconcile(action, kube, directory, binding):
    namespace, release = binding["namespace"], binding["release"]
    names = {role: release + "-opensearch-" + role + "-tls" for role in ("client", "server")}
    docs = {role: kube.secret(name) for role, name in names.items()}
    state = read_state(directory, binding) if directory.exists() else None
    if state is None:
        require(not any(docs.values()), "The cluster has relay Secrets but the corresponding operator issuer is missing.")
        if action == "preview":
            return "Would create the site issuer and both TLS identities."
        require(action == "ensure", "Run ensure first to initialize the site TLS identities.")
    version = openssl("version").stdout
    require(re.match(rb"OpenSSL (?:[3-9]|[1-9][0-9]+)\.", version),
            "OpenSSL 3 or newer is required. On macOS, put Homebrew openssl@3/bin on PATH.")
    with tempfile.TemporaryDirectory(prefix="zasp-search-tls-") as sandbox:
        tmp = Path(sandbox)
        if state is None:
            state = make_issuer(tmp, binding)
            write_state(directory, state)
        ca = stage_issuer(tmp, state)
        generation = state["generation"]
        updates, due = [], []
        for role, doc in docs.items():
            if not doc:
                updates.append(role)
                continue
            if inspect_leaf(tmp, doc, ca, names[role], role, namespace, release):
                due.append(role)
            marker = doc["metadata"].get("annotations", {}).get(GENERATION, "")
            require(re.fullmatch(r"[1-9][0-9]*", marker) and int(marker) <= generation,
                    "Unexpected rotation generation on " + names[role])
            if int(marker) < generation:
                updates.append(role)
        if action == "check":
            require(not updates and not due, "One or more search TLS identities need provisioning or renewal.")
            return "Both search TLS identities verified."
        if action == "preview":
            return "Would reconcile search TLS identities." if updates or due else "Both search TLS identities verified."
        if not updates and (action == "renew" or due):
            generation += 1
            state["generation"] = generation
            write_state(directory, state)
            updates = list(names)
        if updates or due:
            write_key(tmp / "issuer.key", state["ca_key"].encode())
        for role in dict.fromkeys(updates + due):
            bundle = make_leaf(tmp, role, release + "-opensearch-" + role, release + "-opensearch-client." + namespace + ".svc")
            doc = make_document(docs[role], names[role], generation, ca, bundle, namespace, release)
            require(not inspect_leaf(tmp, doc, ca, names[role], role, namespace, release), "Issued leaf expires too soon.")
            kube.write(doc, replace=docs[role] is not None)
        return ("Search TLS identities updated. Wait for the relay certificate reload."
                if updates or due else "Both search TLS identities verified.")


def operator_directory(path):
    directory = Path(path)
    require(directory.is_absolute() and not directory.is_symlink(),
            "An absolute, operator-owned TLS state directory is required.")
    directory = directory.resolve(strict=False)
    for parent in directory.parents:
        try:
            st = parent.stat()
        except FileNotFoundError:
            continue
        sticky_root = st.st_uid == 0 and st.st_mode & stat.S_ISVTX
        require(stat.S_ISDIR(st.st_mode) and st.st_uid in (0, os.geteuid()) and
                (not st.st_mode & 0o022 or sticky_root), "TLS state path crosses an untrusted directory.")
    return directory


def run(action, context, namespace, release, state_dir=None, kube=None):
    require(action in ("preview", "ensure", "check", "renew", "renew-if-due"), "Invalid TLS action.")
    require(context and NAMESPACE.fullmatch(namespace) and NAMESPACE.fullmatch(release) and len(release) <= 45,
            "Invalid release, namespace, or Kubernetes context.")
    kube = kube or Kubectl(context, namespace)
    cluster_uid, namespace_uid = kube.uid("kube-system"), kube.uid(namespace)
    require(all(str(uuid.UUID(v)) == v for v in (cluster_uid, namespace_uid)), "Invalid Kubernetes cluster or namespace UID.")
    binding = {"format": 1, "cluster_uid": cluster_uid, "namespace_uid": namespace_uid, "namespace": namespace, "release": release}
    directory = operator_directory(state_dir or os.environ.get("ZASP_KUBE_SEARCH_STATE_DIR") or
                     Path(os.environ.get("XDG_STATE_HOME", Path.home() / ".local/state")) /
                     "zasp" / "search" / cluster_uid / namespace / release)
    if action == "ensure":
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    if not directory.exists():
        return reconcile(action, kube, directory, binding)
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        st = os.fstat(fd)
        require(st.st_uid == os.geteuid() and not st.st_mode & 0o077, "TLS operator directory must be private to its owner (0700).")
        fcntl.flock(fd, fcntl.LOCK_SH if action in ("preview", "check") else fcntl.LOCK_EX)
        return reconcile(action, kube, directory, binding)
    finally:
        os.close(fd)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["preview", "ensure", "check", "renew", "renew-if-due"])
    for name in ("context", "namespace", "release"):
        parser.add_argument("--" + name, required=True)
    parser.add_argument("--state-dir")
    args = parser.parse_args()
    os.umask(0o077)
    try:
        print(run(args.action, args.context, args.namespace, args.release, args.state_dir))
    except (ValueError, KeyError, IndexError, OSError, subprocess.SubprocessError, binascii.Error) as error:
        # JSON errors and subprocess timeout strings can carry caller-controlled text.
        print(str(error) if type(error) is ValueError else "Could not read or verify the site TLS state.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
