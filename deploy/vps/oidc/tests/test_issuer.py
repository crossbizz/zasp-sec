import base64
import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import yaml

CHART = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("oidc_renderer", CHART / "render.py")
renderer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(renderer)
HOST = "identity.example.org"
ISSUER = "https://" + HOST
DISCOVERY = {"issuer": ISSUER, "jwks_uri": ISSUER + renderer.JWKS, "response_types_supported": ["id_token"],
             "subject_types_supported": ["public"], "id_token_signing_alg_values_supported": ["ES256", "RS256"]}


def field(value, length=32):
    return base64.urlsafe_b64encode(bytes([value]) * length).decode().rstrip("=")


RSA = {"use": "sig", "alg": "RS256", "kid": field(1), "kty": "RSA", "e": "AQAB", "n": field(255, 256)}
EC = {"use": "sig", "alg": "ES256", "kid": field(2), "kty": "EC", "crv": "P-256", "x": field(3), "y": field(4)}
VALUES = {"host": HOST, "tlsSecret": "oidc-tls", "keys": [RSA, EC]}


def template(**overrides):
    return subprocess.run(["helm", "template", "zasp-oidc", str(CHART), "-n", "zasp-oidc", "-f", "-"],
                          input=json.dumps(VALUES | overrides), capture_output=True, text=True)


def resources(**overrides):
    result = template(**overrides)
    if result.returncode:
        raise AssertionError(result.stderr)
    return {obj["kind"]: obj for obj in yaml.safe_load_all(result.stdout)}


class Issuer(unittest.TestCase):
    def test_binding_and_exact_public_documents(self):
        calls = []

        def kubectl(args, **kwargs):
            calls.append(args)
            self.assertEqual(args[:5], ["kubectl", "--context", "site", "--request-timeout=15s", "get"])
            result = {"jsonpath={.metadata.uid}": "uid", "--raw=" + renderer.DISCOVERY: json.dumps(DISCOVERY),
                      "--raw=" + renderer.JWKS: json.dumps({"keys": [EC, RSA]})}
            return subprocess.CompletedProcess(args, 0, result[args[-1]].encode())

        argv = ["render.py", "--context", "site", "--cluster-uid", "uid", "--issuer", ISSUER, "--tls-secret", "oidc-tls"]
        with patch.object(subprocess, "run", kubectl), contextlib.redirect_stdout(io.StringIO()) as output:
            with self.assertRaisesRegex(ValueError, "UID mismatch"):
                renderer.read_cluster("site", "wrong", ISSUER)
            self.assertEqual(len(calls), 1)
            with patch.object(sys, "argv", argv):
                renderer.main()
            self.assertEqual(json.loads(output.getvalue()), VALUES)
            with patch.object(sys, "argv", argv + ["--verify"]):
                with patch.object(renderer, "read_https", side_effect=[DISCOVERY, {"keys": [RSA, EC]}]) as reads:
                    renderer.main()
                    self.assertEqual([call.args for call in reads.call_args_list],
                                     [(HOST, renderer.DISCOVERY), (HOST, renderer.JWKS)])
                with patch.object(renderer, "read_https", side_effect=[DISCOVERY, {"keys": [RSA, EC | {"x": field(5)}]}]), \
                        contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                    renderer.main()

    def test_rejects_unexpected_or_private_data(self):
        for changes in ({"issuer": "https://other.example.org"}, {"jwks_uri": ISSUER + "/other"},
                        {"id_token_signing_alg_values_supported": ["RS256"]}, {"extra": "ignored"}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                renderer.validate(ISSUER, DISCOVERY | changes, {"keys": [RSA, EC]})
        for keys in ([], [RSA | {"d": "private"}, EC], [RSA, EC | {"kid": RSA["kid"]}],
                     [RSA | {"e": "AA"}, EC], [RSA, EC | {"x": "!"}], [RSA, EC | {"kty": "oct"}]):
            with self.assertRaises(ValueError):
                renderer.validate(ISSUER, DISCOVERY, {"keys": keys})
            self.assertNotEqual(template(keys=keys).returncode, 0)
        with self.assertRaises(ValueError):
            renderer.parse(b'{"keys": [], "keys": []}')
        for changes in ({"host": "example.org/path"}, {"host": "localhost"}, {"host": "issuer.cluster.local"}, {"tlsSecret": ""},
                        {"image": "nginx:latest"}, {"controllerPodLabels": None}, {"extra": "private"}):
            self.assertNotEqual(template(**changes).returncode, 0)

    def test_exact_tls_routes_and_isolated_immutable_rollout(self):
        release = resources()
        self.assertEqual(set(release), {"ConfigMap", "Service", "Deployment", "NetworkPolicy", "Ingress"})
        conf = release["ConfigMap"]
        self.assertEqual(json.loads(conf["data"]["discovery.json"]), DISCOVERY)
        self.assertEqual(json.loads(conf["data"]["jwks.json"]), {"keys": VALUES["keys"]})
        self.assertTrue(conf["immutable"])
        pod = release["Deployment"]["spec"]["template"]["spec"]
        self.assertFalse(pod["automountServiceAccountToken"])
        self.assertEqual(pod["volumes"][0]["configMap"]["name"], conf["metadata"]["name"])
        self.assertTrue(pod["containers"][0]["securityContext"]["readOnlyRootFilesystem"])
        self.assertEqual(release["NetworkPolicy"]["spec"]["egress"], [])
        self.assertEqual(release["Service"]["spec"]["type"], "ClusterIP")
        ingress = release["Ingress"]["spec"]
        self.assertEqual(ingress["tls"], [{"hosts": [HOST], "secretName": "oidc-tls"}])
        self.assertEqual(ingress["rules"][0]["host"], HOST)
        paths = ingress["rules"][0]["http"]["paths"]
        self.assertEqual([(item["pathType"], item["path"]) for item in paths],
                         [("Exact", renderer.DISCOVERY), ("Exact", renderer.JWKS)])
        rotated = resources(keys=[EC])
        self.assertNotEqual(rotated["ConfigMap"]["metadata"]["name"], conf["metadata"]["name"])
        self.assertNotEqual(rotated["Deployment"]["spec"]["template"]["spec"], pod)

    @unittest.skipUnless(os.environ.get("ZASP_TEST_OIDC_NGINX") == "1", "set ZASP_TEST_OIDC_NGINX=1 for Docker")
    def test_pinned_image(self):
        release = resources()
        server = release["Deployment"]["spec"]["template"]["spec"]["containers"][0]
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            directory.chmod(0o755)
            for name, data in release["ConfigMap"]["data"].items():
                path = directory / name
                path.write_text(data)
                path.chmod(0o444)
            container = subprocess.check_output([
                "docker", "run", "--detach", "--rm", "--network=none", "--read-only", "--user=101:101",
                "--cap-drop=ALL", "--security-opt=no-new-privileges", "--tmpfs=/tmp:size=8m", "-v", tmp + ":/run/oidc:ro",
                "--entrypoint", server["command"][0], server["image"], *server["command"][1:]], text=True).strip()
            try:
                def request(path):
                    return subprocess.check_output(["docker", "exec", container, "curl", "--retry-connrefused",
                                                    "--retry", "3", "-sS", "-w", "\\n%{http_code} %{content_type}",
                                                    "http://127.0.0.1:8080" + path], text=True).rsplit("\n", 1)
                for path, value in [(renderer.DISCOVERY, DISCOVERY), (renderer.JWKS, {"keys": VALUES["keys"]})]:
                    body, status = request(path)
                    self.assertEqual(status, "200 application/json")
                    self.assertEqual(json.loads(body), value)
                for path in ("/", "/nginx.conf", "/api/v1/namespaces", renderer.JWKS + "/"):
                    self.assertTrue(request(path)[1].startswith("404 "))
            finally:
                subprocess.run(["docker", "stop", "-t", "3", container], check=True, stdout=subprocess.DEVNULL)


if __name__ == "__main__":
    unittest.main()
