import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import call, patch

import configure as server


ISSUER = "https://identity.example.org"


class ServerTests(unittest.TestCase):
    def test_managed_dropin(self):
        self.assertEqual(server.drop_in(ISSUER).splitlines()[1:], [
            "kube-apiserver-arg+:",
            "  - service-account-issuer=" + ISSUER,
            "  - service-account-issuer=" + server.INTERNAL,
            "  - service-account-jwks-uri=" + ISSUER + "/openid/v1/jwks",
        ])
        self.assertNotIn("api-audiences", server.drop_in(ISSUER))
        self.assertNotIn("jwks-uri", server.drop_in(ISSUER, True))
        for name in ("http://example.org", "https://name", "https://admin@identity.example.org",
                     "https://127.0.0.1", "https://kubernetes.default.svc.cluster.local",
                     ISSUER + "/other", ISSUER + "\napi-audiences: wrong", ISSUER + ":6443"):
            with self.subTest(name=name), self.assertRaises(RuntimeError):
                server.drop_in(name)

    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        self.path = self.root / "config.yaml.d" / server.DROP_IN
        self.path.parent.mkdir()
        self.args = ("apply", ISSUER, "cluster", self.root)

    def test_existing_settings(self):
        with patch.object(server, "command", side_effect=["server", str(os.getpid())] * 3):
            server.host_config(self.root)
            (self.root / "config.yaml").write_text("kube-apiserver-arg: [api-audiences=sts.amazonaws.com]")
            with self.assertRaisesRegex(RuntimeError, "manual migration"):
                server.host_config(self.root)
            (self.root / "config.yaml").write_text("write-kubeconfig-mode: '0600'")
            (self.path.parent / "zzz.yaml").write_text("kube-apiserver-arg: [another=flag]")
            with self.assertRaisesRegex(RuntimeError, "later drop-in"):
                server.host_config(self.root)

    @patch.object(server, "host_config")
    def test_foreign_configuration_never_replaced(self, _):
        self.path.write_text("operator: true")
        with self.assertRaisesRegex(RuntimeError, "foreign"):
            server.configure(*self.args)
        self.assertEqual(self.path.read_text(), "operator: true")

    @patch.object(server, "host_config")
    @patch.object(server, "get")
    def test_wrong_cluster_or_ha_refused(self, get, _):
        get.return_value = {"metadata": {"uid": "another-cluster"}}
        with self.assertRaisesRegex(RuntimeError, "UID"):
            server.configure(*self.args)
        get.side_effect = [{"metadata": {"uid": "cluster"}}, {"items": [{}, {}]}]
        with self.assertRaisesRegex(RuntimeError, "single VPS"):
            server.configure(*self.args)
        self.assertFalse(self.path.exists())

    @patch.object(server, "host_config")
    @patch.object(server, "cluster")
    @patch.object(server, "token", return_value="temporary")
    @patch.object(server, "verify")
    @patch.object(server, "restart")
    def test_failed_restart_restores_original_and_checks_it(self, restart, verify, *_):
        for previous in (None, server.drop_in(ISSUER, True)):
            restart.reset_mock()
            restart.side_effect = [RuntimeError("failed"), {"issuer": server.INTERNAL}]
            if previous:
                self.path.write_text(previous)
            with self.assertRaisesRegex(RuntimeError, "Restored and verified"):
                server.configure(*self.args)
            self.assertEqual(self.path.read_text() if self.path.exists() else None, previous)
            self.assertEqual(restart.call_args_list, [call("cluster")] * 2)
            verify.assert_called_with({"issuer": server.INTERNAL}, server.INTERNAL, "temporary")

    @patch.object(server, "token")
    @patch.object(server, "authenticated", return_value=True)
    def test_refuses_sts_tokens_accepted_by_api(self, *_):
        with self.assertRaisesRegex(RuntimeError, "audience isolation"):
            server.verify({"issuer": server.INTERNAL}, server.INTERNAL, "before")
