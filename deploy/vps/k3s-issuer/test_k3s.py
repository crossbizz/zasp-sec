"""Exercise issuer continuity on an isolated K3s API server, without a host network or an agent."""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch
import uuid

import configure as server


IMAGE = "rancher/k3s@sha256:634920385dc89133d80060b3a3b2b547e734d711ef8c050e6b5c6341800d53fd"
ISSUER = "https://identity.example.org"
CHART = Path(__file__).resolve().parents[1] / "oidc"


@unittest.skipUnless(os.getenv("ZASP_TEST_K3S_ISSUER") == "1", "requires Docker and Helm")
class K3sTest(unittest.TestCase):
    def test_restart_rollback_and_public_manifest(self):
        name = "zasp-oidc-" + uuid.uuid4().hex[:10]
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        root = Path(work.name)
        subprocess.run(["docker", "run", "-d", "--network=none", "--name", name,
                        "--mount", f"type=bind,src={root},dst=/etc/rancher/k3s", IMAGE, "server",
                        "--disable-agent", "--disable=traefik,local-storage,metrics-server,servicelb,coredns",
                        "--advertise-address=127.0.0.1", "--node-ip=127.0.0.1", "--bind-address=127.0.0.1"],
                       check=True, timeout=180)
        self.addCleanup(subprocess.run, ["docker", "rm", "--force", "--volumes", name], timeout=45)
        kubectl = ("docker", "exec", "-i", name, *server.KUBECTL)
        wrapper = root / "kubectl"
        wrapper.write_text(f'#!/bin/sh\nexec docker exec {name} kubectl "$@"\n')
        wrapper.chmod(0o700)
        env = dict(os.environ, PATH=str(root) + os.pathsep + os.environ["PATH"])

        # This API-only fixture has no kubelet, systemd or Node resource.
        original_get, command = server.get, server.command

        def get(path):
            if path == "/api/v1/nodes":
                return {"items": [{"metadata": {"labels": {"node-role.kubernetes.io/control-plane": "true"}}}]}
            return original_get(path)

        def run(*args, **kw):
            if args == ("systemctl", "restart", "k3s.service"):
                return command("docker", "restart", "--timeout=10", name, timeout=60)
            return command(*args, **kw)

        with patch.object(server, "KUBECTL", kubectl), patch.object(server, "ENV", None), \
                patch.object(server, "get", get), patch.object(server, "host_config"), \
                patch.object(server, "command", run):
            deadline = time.monotonic() + 90
            while True:
                try:
                    server.kube("get", "--raw", "/readyz")
                    server.kube("get", "serviceaccount", "default", "-n", "default")
                    break
                except RuntimeError:
                    if time.monotonic() >= deadline:
                        self.fail("K3s was not ready in time")
                    time.sleep(2)
            uid = get("/api/v1/namespaces/kube-system")["metadata"]["uid"]
            server.configure("plan", ISSUER, uid, root)
            self.assertFalse((root / "config.yaml.d" / server.DROP_IN).exists())
            server.configure("apply", ISSUER, uid, root)
            with patch.object(server, "restart", side_effect=AssertionError("unnecessary restart")):
                server.configure("apply", ISSUER, uid, root)
            values = subprocess.check_output([sys.executable, CHART / "render.py", "--context", "default",
                                              "--cluster-uid", uid, "--issuer", ISSUER,
                                              "--tls-secret", "zasp-oidc-tls"], env=env, timeout=60)
            self.assertTrue(json.loads(values)["keys"])
            manifest = subprocess.check_output(["helm", "template", "zasp-oidc", CHART, "-n", "zasp-oidc",
                                                "-f", "-"], input=values, timeout=30)
            server.kube("create", "namespace", "zasp-oidc")
            server.kube("apply", "--dry-run=server", "-n", "zasp-oidc", "-f", "-", data=manifest.decode())
            server.configure("rollback", ISSUER, uid, root)
