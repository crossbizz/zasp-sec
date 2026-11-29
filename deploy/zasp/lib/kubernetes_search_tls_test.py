"""Exercise OpenSearch certificate provisioning without a live Kubernetes cluster."""

import base64
import contextlib
import copy
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import kubernetes_search_tls as tls


RELEASE = "search-site"
NAMESPACE = "observability"
CLIENT = f"{RELEASE}-opensearch-client-tls"
SERVER = f"{RELEASE}-opensearch-server-tls"
DNS = f"{RELEASE}-opensearch-client.{NAMESPACE}.svc"
OPENSSL = shutil.which("openssl")
OPENSSL3 = OPENSSL and re.match(rb"OpenSSL (?:[3-9]|[1-9][0-9]+)\.",
                                subprocess.check_output([OPENSSL, "version"]))
REFUSED = (ValueError, RuntimeError)


class SecretStore:
    """Model the API server's base64 encoding and resourceVersion precondition."""

    def __init__(self):
        self.uids = {
            "kube-system": "7a5e41a9-7599-4ad1-938c-a6fc51e9655f",
            NAMESPACE: "75f9cc39-d843-4e30-b3ab-a362ff125712",
        }
        self.objects = {}
        self.writes = []
        self.generation = 0
        self.fail_write = None

    def uid(self, namespace):
        return self.uids[namespace]

    def secret(self, name):
        if name not in (CLIENT, SERVER):
            raise AssertionError("Unexpected Secret read")
        return copy.deepcopy(self.objects.get(name))

    def write(self, doc, replace=False):
        doc = copy.deepcopy(doc)
        meta = doc["metadata"]
        name = meta["name"]
        if name not in (CLIENT, SERVER) or meta.get("namespace") != NAMESPACE:
            raise AssertionError("Unexpected Secret target")
        if self.fail_write == len(self.writes):
            raise RuntimeError("simulated API failure")
        old = self.objects.get(name)
        if (old is not None) != replace:
            raise RuntimeError("Conflict")
        if old and old["metadata"]["resourceVersion"] != meta.get("resourceVersion"):
            raise RuntimeError("Stale resourceVersion")
        self.generation += 1
        meta["resourceVersion"] = str(self.generation)
        data = doc.setdefault("data", {})
        for key, value in doc.pop("stringData", {}).items():
            data[key] = base64.b64encode(value.encode()).decode()
        self.objects[name] = doc
        self.writes.append(name)


@unittest.skipUnless(OPENSSL3, "OpenSSL 3 is required for issuing relay certificates")
class SearchTLS(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.work = Path(self.tmp.name)
        self.state = self.work / "site-state"
        self.kube = SecretStore()

    def action(self, verb):
        return tls.run(verb, "test-context", NAMESPACE, RELEASE, self.state, self.kube)

    def snapshot(self):
        # Keeping credential bytes out of unittest's diff matters when a check fails.
        return {name: hashlib.sha256(json.dumps(doc["data"], sort_keys=True).encode()).hexdigest()
                for name, doc in self.kube.objects.items()}

    def pem(self, name, key):
        return base64.b64decode(self.kube.objects[name]["data"][key], validate=True)

    def verify(self, name, purpose, *opts):
        trust = self.work / "ca.pem"
        trust.write_bytes(self.pem(name, "ca.crt"))
        cert = self.work / "leaf.crt"
        crt = re.search(rb"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", self.pem(name, "tls.pem"), re.S)
        self.assertIsNotNone(crt)
        cert.write_bytes(crt[0] + b"\n")
        result = subprocess.run([OPENSSL, "verify", "-purpose", purpose, "-CAfile", str(trust),
                                 *opts, str(cert)], capture_output=True)
        return result.returncode == 0

    def test_preview_does_not_write_and_ensure_is_idempotent(self):
        self.action("preview")
        self.assertFalse(self.kube.writes)
        self.assertFalse(self.state.exists())
        self.action("ensure")
        originals = self.snapshot()
        self.assertCountEqual(self.kube.writes, [CLIENT, SERVER])
        self.assertEqual(stat.S_IMODE((self.state / "issuer.json").stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(self.state.stat().st_mode), 0o700)
        for verb in ("preview", "ensure", "check", "renew-if-due"):
            self.action(verb)
        self.assertEqual(self.snapshot(), originals)
        self.assertEqual(len(self.kube.writes), 2)

    def test_each_leaf_only_validates_for_its_intended_role_and_name(self):
        self.action("ensure")
        self.assertEqual(self.pem(CLIENT, "ca.crt"), self.pem(SERVER, "ca.crt"))
        for name in (CLIENT, SERVER):
            self.assertEqual(set(self.kube.objects[name]["data"]), {"ca.crt", "tls.pem"})
            self.assertNotIn(b"PRIVATE KEY", self.pem(name, "ca.crt"))
            self.assertTrue(b"PRIVATE KEY" in self.pem(name, "tls.pem"))
        self.assertTrue(self.verify(SERVER, "sslserver", "-verify_hostname", DNS))
        self.assertFalse(self.verify(SERVER, "sslclient"))
        self.assertFalse(self.verify(SERVER, "sslserver", "-verify_hostname", "unrelated.invalid"))
        self.assertTrue(self.verify(CLIENT, "sslclient"))
        self.assertFalse(self.verify(CLIENT, "sslserver"))

    def test_issued_pairs_complete_mutual_tls_and_refuse_anonymous_client(self):
        self.action("ensure")
        server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server.verify_mode = ssl.CERT_REQUIRED
        trusted = self.pem(SERVER, "ca.crt").decode()
        server.load_verify_locations(cadata=trusted)
        for attach_certificate in (True, False):
            client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            client.load_verify_locations(cadata=trusted)
            for name, ctx in ((SERVER, server), (CLIENT, client)):
                if name == CLIENT and not attach_certificate:
                    continue
                pem_file = self.work / name
                pem_file.write_bytes(self.pem(name, "tls.pem"))
                ctx.load_cert_chain(str(pem_file))
            left, right = socket.socketpair()
            left.settimeout(3)
            right.settimeout(3)
            received = []

            def accept():
                with left:
                    try:
                        with server.wrap_socket(left, server_side=True) as stream:
                            received.append(stream.recv(5))
                            stream.sendall(b"ready")
                    except ssl.SSLError:
                        received.append("rejected")

            worker = threading.Thread(target=accept)
            worker.start()
            try:
                with right:
                    try:
                        with client.wrap_socket(right, server_hostname=DNS) as stream:
                            stream.sendall(b"probe")
                            self.assertEqual(b"ready", stream.recv(5))
                    except (ssl.SSLError, BrokenPipeError, ConnectionResetError):
                        self.assertFalse(attach_certificate, "A valid client certificate was rejected")
            finally:
                worker.join(timeout=4)
            self.assertFalse(worker.is_alive())
            self.assertEqual(received, [b"probe"] if attach_certificate else ["rejected"])

    def test_renew_replaces_both_leaves_and_preserves_existing_trust(self):
        self.action("ensure")
        old = self.snapshot()
        ca = self.pem(CLIENT, "ca.crt")
        self.action("renew")
        self.assertCountEqual(self.kube.writes[2:], [CLIENT, SERVER])
        for name, digest in self.snapshot().items():
            self.assertNotEqual(digest, old[name])
            self.assertEqual(self.pem(name, "ca.crt"), ca)
        self.action("check")

    def test_renew_if_due_rotates_when_one_real_certificate_nears_expiry(self):
        issue = tls.make_leaf

        def provision(tmp, role, cn, dns):
            days = 1 if role == "client" else 365
            with patch.object(tls, "LEAF_LIFETIME", days):
                return issue(tmp, role, cn, dns)

        with patch.object(tls, "make_leaf", provision), patch.object(tls, "RENEW_BEFORE", 0):
            self.action("ensure")

        def outlasts_30_days(name):
            result = subprocess.run([OPENSSL, "x509", "-noout", "-checkend", str(30 * 86400)],
                                    input=self.pem(name, "tls.pem"), capture_output=True)
            return result.returncode == 0

        self.assertFalse(outlasts_30_days(CLIENT))
        self.assertTrue(outlasts_30_days(SERVER))
        original_ca = self.pem(CLIENT, "ca.crt")
        self.action("renew-if-due")
        self.assertTrue(outlasts_30_days(CLIENT))
        self.assertTrue(outlasts_30_days(SERVER))
        self.assertEqual(original_ca, self.pem(CLIENT, "ca.crt"))
        self.assertCountEqual(self.kube.writes[2:], [CLIENT, SERVER])
        self.action("renew-if-due")
        self.assertEqual(len(self.kube.writes), 4)
        self.action("check")

    def test_unsafe_issuer_file_or_parent_directory_stops_renewal(self):
        self.action("ensure")
        issuer = self.state / "issuer.json"
        for target, unsafe_mode in ((issuer, 0o644), (self.state, 0o750), (self.work, 0o777)):
            with self.subTest(target=target.name):
                mode = stat.S_IMODE(target.stat().st_mode)
                target.chmod(unsafe_mode)
                try:
                    with self.assertRaises(REFUSED):
                        self.action("renew")
                finally:
                    target.chmod(mode)
        self.assertEqual(len(self.kube.writes), 2)
        self.action("check")

    def test_partial_first_issuance_and_partial_renewal_are_recoverable(self):
        self.kube.fail_write = 1
        with self.assertRaises(REFUSED):
            self.action("ensure")
        partial = self.snapshot()
        self.assertEqual(len(partial), 1)
        self.kube.fail_write = None
        self.action("ensure")
        for name, digest in partial.items():
            self.assertEqual(self.snapshot()[name], digest)
        self.action("check")
        self.kube.fail_write = len(self.kube.writes) + 1
        with self.assertRaises(REFUSED):
            self.action("renew")
        self.kube.fail_write = None
        # Both generations remain usable on the wire while the operator reports
        # the incomplete rotation and retries its one remaining update.
        self.assertTrue(self.verify(SERVER, "sslserver", "-verify_hostname", DNS))
        self.assertTrue(self.verify(CLIENT, "sslclient"))
        with self.assertRaises(REFUSED):
            self.action("check")
        pending = len(self.kube.writes)
        self.action("renew")
        self.assertEqual(len(self.kube.writes), pending + 1)
        self.action("check")

    def test_rejects_foreign_issuer_wrong_purpose_and_wrong_cluster(self):
        self.action("ensure")
        correct = self.kube.secret(SERVER)
        self.kube.objects[SERVER]["data"]["tls.pem"] = self.kube.secret(CLIENT)["data"]["tls.pem"]
        for verb in ("check", "ensure", "renew"):
            with self.subTest(verb=verb), self.assertRaises(REFUSED):
                self.action(verb)
        self.assertEqual(len(self.kube.writes), 2)

        foreign = SecretStore()
        tls.run("ensure", "test-context", NAMESPACE, RELEASE, self.work / "foreign", foreign)
        self.kube.objects[SERVER] = copy.deepcopy(correct)
        self.kube.objects[SERVER]["data"] = foreign.secret(SERVER)["data"]
        with self.assertRaises(REFUSED):
            self.action("ensure")
        self.kube.objects[SERVER] = correct
        self.kube.uids["kube-system"] = "320a7163-1c55-4d10-ad39-767e4aa4956a"
        with self.assertRaises(REFUSED):
            self.action("ensure")
        self.assertEqual(len(self.kube.writes), 2)

    def test_cannot_reissue_over_existing_secrets_when_local_ca_is_missing(self):
        self.action("ensure")
        self.state = self.work / "other-state"
        with self.assertRaises(REFUSED):
            self.action("ensure")
        self.assertEqual(len(self.kube.writes), 2)

    def test_generated_private_material_is_absent_from_argv_and_output(self):
        argv = []
        popen = subprocess.Popen

        def record(command, *args, **kwargs):
            argv.extend(os.fsdecode(item) for item in command)
            return popen(command, *args, **kwargs)

        output = io.StringIO()
        with patch.object(subprocess, "Popen", side_effect=record), \
             contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
            output.write(str(self.action("ensure")))
            output.write(str(self.action("renew")))
        self.assertTrue(argv, "Expected local OpenSSL invocations")
        wire = output.getvalue() + "\n" + "\n".join(argv)
        self.assertNotIn("PRIVATE KEY-----", wire)
        for name in (CLIENT, SERVER):
            blob = self.kube.objects[name]["data"]["tls.pem"]
            self.assertFalse(blob in wire, "A command or diagnostic contains a Secret value")
            key = self.pem(name, "tls.pem").decode().split("PRIVATE KEY-----\n", 1)[1].splitlines()[0]
            self.assertFalse(key in wire, "A command or diagnostic contains private key bytes")


class KubectlTransport(unittest.TestCase):
    def test_writes_only_on_stdin_and_suppresses_credential_bearing_errors(self):
        marker = "fixture-sensitive-content"
        encoded = base64.b64encode(marker.encode()).decode()
        doc = {"apiVersion": "v1", "kind": "Secret", "type": "Opaque",
               "metadata": {"name": CLIENT, "namespace": NAMESPACE},
               "data": {"tls.pem": encoded}}
        with tempfile.TemporaryDirectory() as directory:
            binary = Path(directory) / "kubectl"
            binary.write_text("#!" + sys.executable + "\n" +
                "import json, os, sys\n"
                "obj = json.load(sys.stdin)\n"
                "with open(os.environ['TRACE'], 'w') as h:\n"
                "    json.dump({'args': sys.argv, 'has_pem': 'tls.pem' in obj['data']}, h)\n"
                "if os.environ.get('FAIL') == '1':\n"
                "    print(obj['data']['tls.pem'], file=sys.stderr)\n"
                "    sys.exit(1)\n"
                "print(json.dumps(obj))\n")
            binary.chmod(0o700)
            trace = Path(directory) / "trace.json"
            with patch.dict(os.environ, {"TRACE": str(trace), "PATH": directory + os.pathsep + os.environ["PATH"]}):
                kube = tls.Kubectl("test-context", NAMESPACE)
                output = io.StringIO()
                with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
                    kube.write(doc)
                    observed = json.loads(trace.read_text())
                    self.assertTrue(observed["has_pem"])
                    self.assertIn("create", observed["args"])
                    self.assertIn("-", observed["args"])
                    self.assertFalse(any(encoded in arg or marker in arg for arg in observed["args"]))
                    with patch.dict(os.environ, {"FAIL": "1"}), self.assertRaises(REFUSED) as refused:
                        kube.write(doc, replace=True)
                self.assertFalse(encoded in str(refused.exception) + output.getvalue(),
                                 "kubectl error handling disclosed Secret input")


if __name__ == "__main__":
    unittest.main()
