"""Verify relay renewal with disposable credentials and projected Kubernetes responses."""

import base64
import http.server
import json
from pathlib import Path
import shutil
import socketserver
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import kubernetes_search_tls as tls
import kubernetes_search_tls_reload as relay
from kubernetes_search_tls_test import DNS, NAMESPACE, OPENSSL3, RELEASE, SERVER, SecretStore


class RunningSite(SecretStore):
    def __init__(self):
        super().__init__()
        self.signals = []
        self.stopped = False
        self.peer_ok = True
        self.checks = 0

    def call(self, args, body=None):
        if args[:2] == ["get", "sts"]:
            replicas = 0 if self.stopped else (1 if args[2] == RELEASE else 2)
            return f"uid-{args[2]}|{replicas}|{RELEASE}|{NAMESPACE}".encode()
        if args[:2] == ["get", "pod"]:
            pod = args[2]
            self.assert_projection(args)
            sts = pod[:-2]
            return f"uid-{pod}||uid-{sts}|Running|True|127.0.0.1|containerd://{'a' * 64}|now|true".encode()
        if args[0] != "exec":
            raise AssertionError("Unexpected Kubernetes operation")
        if args[1] == "-i":
            if not self.peer_ok:
                raise ValueError("Search proof failed")
            if b"PRIVATE KEY" in body:
                raise AssertionError("Private material in application proof")
            self.checks += 1
            return b""
        pod = args[1]
        command = args[args.index("--") + 1:]
        if command == relay.PROJECTIONS:
            role = "client" if pod == RELEASE + "-0" else "server"
            return "\n".join(f"{digest}  /tls/fixture" for digest in relay.leaf(self, RELEASE, role)[0]).encode()
        if command == ["sh", "-ec", relay.WORKERS]:
            return str(7 + self.signals.count(pod)).encode()
        if command[-1].endswith("kill -USR2 1"):
            self.signals.append(pod)
            return b""
        raise AssertionError("Unexpected container command")

    @staticmethod
    def assert_projection(args):
        if "jsonpath=" not in args[-1] or ".spec" in args[-1]:
            raise AssertionError("Expected restricted Pod projection")


@unittest.skipUnless(OPENSSL3, "OpenSSL 3 required")
class ReloadTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.state = Path(tmp.name) / "state"
        self.site = RunningSite()
        tls.run("ensure", "local", NAMESPACE, RELEASE, self.state, self.site)

    def refresh(self):
        return relay.reload(self.site, RELEASE, NAMESPACE, self.state)

    def test_repeat_proof_and_real_rotation(self):
        self.refresh()
        self.refresh()
        self.assertEqual(len(self.site.signals), 3)
        self.assertEqual(self.site.checks, 2)
        tls.run("renew", "local", NAMESPACE, RELEASE, self.state, self.site)
        self.refresh()
        self.assertEqual(len(self.site.signals), 6)
        self.site.stopped = True
        self.assertIn("stopped", self.refresh())
        self.assertEqual(len(self.site.signals), 6)

    def test_failed_proof_has_no_receipt(self):
        self.site.peer_ok = False
        with self.assertRaisesRegex(ValueError, "Search proof failed"):
            self.refresh()
        self.assertFalse((self.state / "relay-reload.json").exists())
        self.site.peer_ok = True
        self.refresh()
        self.assertTrue((self.state / "relay-reload.json").exists())

    @unittest.skipUnless(ssl.HAS_TLSv1_3 and shutil.which("node"), "TLS 1.3 and Node required")
    def test_tls13_peer_proof_without_client_key_and_search_gates(self):
        info = self.site.secret(SERVER)["data"]
        ca = base64.b64decode(info["ca.crt"])
        combined = self.state / "fixture.pem"
        combined.write_bytes(base64.b64decode(info["tls.pem"]))
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.load_cert_chain(combined)
        ctx.load_verify_locations(cadata=ca.decode())

        class SecurePeer(socketserver.BaseRequestHandler):
            def handle(self):
                try:
                    with ctx.wrap_socket(self.request, server_side=True):
                        pass
                except ssl.SSLError:
                    pass  # The health process reads the server leaf without sending a client key.

        class Loopback(http.server.BaseHTTPRequestHandler):
            green = True

            def do_GET(self):
                if self.path.startswith("/_cluster/health?"):
                    obj = {"status": "green" if self.green else "yellow", "active_primary_shards": 7,
                           "unassigned_shards": 0}
                elif self.path == "/zasp-inventory-v1/_search?size=0&track_total_hits=false&_source=false":
                    obj = {"timed_out": False, "_shards": {"failed": 0}, "hits": {"hits": []}}
                else:
                    self.send_error(404)
                    return
                self.send_response(200)
                self.end_headers()
                self.wfile.write(json.dumps(obj).encode())

            def log_message(self, *args):
                pass

        with socketserver.ThreadingTCPServer(("127.0.0.1", 0), SecurePeer) as peer, \
             http.server.ThreadingHTTPServer(("127.0.0.1", 0), Loopback) as local:
            for srv in [peer, local]:
                threading.Thread(target=srv.serve_forever, daemon=True).start()
            js = relay.SEARCH_PROOF.replace("port: 9443", f"port: {peer.server_address[1]}").replace(
                "port: 9200", f"port: {local.server_address[1]}")
            proof = {"peers": ["127.0.0.1", "127.0.0.1"], "server": DNS,
                     "ca": ca.decode(), "fingerprint": relay.leaf(self.site, RELEASE, "server")[1]}

            def result(**changes):
                return subprocess.run(["node", "-e", js], input=json.dumps({**proof, **changes}).encode(),
                                      capture_output=True, timeout=15).returncode

            try:
                self.assertEqual(result(), 0)
                self.assertNotEqual(result(fingerprint="0" * 64), 0)
                self.assertNotEqual(result(server="wrong.example.invalid"), 0)
                Loopback.green = False
                self.assertNotEqual(result(), 0)
            finally:
                local.shutdown()
                peer.shutdown()


if __name__ == "__main__":
    unittest.main()
