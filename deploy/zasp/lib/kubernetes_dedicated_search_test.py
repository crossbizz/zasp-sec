"""Exercise the operator's removal decision across Helm, OpenSearch, the app and its saved receipt."""
import base64
import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import kubernetes_dedicated_search as migration
from kubernetes_opensearch import Refused
from kubernetes_search_evidence import capture_baseline
from kubernetes_search_evidence_test import Cluster, FIRST, OLD, PEERS, SECOND, UUID
from kubernetes_search_plan import canonical_digest


class OperatorFixture:
    release = namespace = "zasp"
    primary, data, data_set = OLD, FIRST, "zasp-opensearch-data"
    helm, kube = ["helm"], ["kubectl"]
    manifest = "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: fixture}\n"

    def __init__(self, directory):
        self.chart = directory
        self.mode, self.revision = "prepare", 11
        self.cluster = Cluster()
        self.baseline = capture_baseline(self.cluster.request, OLD, expected_primaries=7)
        self.cluster.relocate()
        self.filter = {migration.ALLOCATION: "old"}
        self.commands = []
        self.mutations = []
        self.after_preview = lambda: None
        self.app_ok = True
        self.app_roles = ["front"]
        self.inspect = Mock()
        self.fixture_key = "test-only-identity-string"
        self.claims = {name: ["uid-" + name, "vol-" + name] for name in [OLD, *PEERS]}

    def obj(self, kind, name, optional=False):
        if kind == "namespace":
            return {"metadata": {"uid": "kube-uid"}}
        if kind == "pvc":
            if self.mode == "embedded" and name == "data-" + SECOND and optional:
                return None
            uid, volume = self.claims[name.removeprefix("data-")]
            return {"metadata": {"uid": uid}, "spec": {"volumeName": volume}, "status": {"phase": "Bound"}}
        if kind in ("statefulset", "pod"):
            role = "search-client" if self.mode == "dedicated" else "opensearch"
            spec = {"initContainers": [{"name": role, "restartPolicy": "Always"}],
                    "containers": [{"name": c} for c in self.app_roles]}
            if kind == "statefulset":
                return {"metadata": {"uid": "app-set"}, "spec": {"template": {"spec": spec}}}
            return {"metadata": {"uid": name + "-uid", "ownerReferences": [{"uid": "app-set", "controller": True}]},
                    "spec": spec,
                    "status": {"conditions": [{"type": "Ready", "status": "True"}],
                               "containerStatuses": [{"name": c, "ready": True} for c in self.app_roles]}}
        if kind == "secret" and name == "zasp-opensearch-client-tls":
            return {"data": {"ca.crt": base64.b64encode(b"test-only-ca").decode(),
                             "tls.pem": base64.b64encode(self.fixture_key.encode()).decode()}}
        raise AssertionError((kind, name))

    def node(self, name, primary=False):
        return {"claim": self.claims[name], "image": "same-image", "profile": None, "host": "same-host", "uuid": UUID}

    def receipt(self):
        return {"version": 1, "target": ["kube-uid", "zasp", "zasp", "app-set"], "application_pod_uid": OLD + "-uid",
                "baseline": self.baseline, "pins": {p: migration.pin_node(self, p, p == OLD) for p in (OLD, FIRST)}}

    def request(self, site, name):
        def call(method, path, body=None):
            self.cluster.local = name
            if path.startswith("_cluster/settings"):
                if method == "PUT":
                    self.mutations.append(("allocation", body))
                    self.filter = {k: v for k, v in body["persistent"].items() if v is not None}
                    return {"acknowledged": True}
                return {"persistent": self.filter, "transient": {}}
            if method == "DELETE" and path.startswith("_cluster/voting_config_exclusions"):
                self.mutations.append(("voting", path))
                self.cluster.excluded = []
                return {}
            return self.cluster.request(method, path, body)
        return call

    def command(self, args, **kwargs):
        if args[:2] == ["helm", "status"]:
            return json.dumps({"name": self.release, "namespace": self.namespace, "info": {"status": "deployed"},
                               "config": {"opensearch": {"mode": self.mode}}, "version": self.revision,
                               "manifest": self.manifest}).encode()
        if args[:2] == ["kubectl", "exec"]:
            self.commands.append(("app", args, json.loads(kwargs["data"])))
            return b"ok\n" if self.app_ok else b"failed\n"
        if args[:2] == ["helm", "upgrade"]:
            mode = json.loads(kwargs["data"])["opensearch"]["mode"]
            if "--dry-run=server" in args:
                self.commands.append(("preview", mode))
                proposal = {"manifest": self.manifest, "version": self.revision + 1}
                self.after_preview()
                return json.dumps(proposal).encode()
            self.commands.append(("apply", mode, args))
            self.mode = mode
            self.revision += 1
            if mode == "dedicated":
                del self.cluster.members[OLD]
            return b"{}"
        raise AssertionError(args[:2])


class OperatorGates(unittest.TestCase):
    def setUp(self):
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.directory = Path(self.stack.enter_context(tempfile.TemporaryDirectory())).resolve()
        self.path = self.directory / "migration.json"
        self.site = OperatorFixture(self.directory)
        self.stack.enter_context(patch.dict(os.environ, {"ZASP_KUBE_SEARCH_STATE_DIR": str(self.directory)}))
        self.stack.enter_context(patch.object(migration, "command", self.site.command))
        self.stack.enter_context(patch.object(migration, "member_request", self.site.request))
        self.pki = self.stack.enter_context(patch.object(migration, "pki"))
        self.plan = self.stack.enter_context(patch("kubernetes_dedicated_search_plan.verify_plan"))
        self.stack.enter_context(patch.object(migration, "wait_for", lambda check, description, seconds=300: check()))
        self.stack.enter_context(contextlib.redirect_stdout(io.StringIO()))

    def run_upgrade(self, *, preview=False):
        migration.migrate(self.site, "fixture", preview)

    def applied(self):
        return [entry for entry in self.site.commands if entry[0] == "apply"]

    def test_saved_prepare_resumes_then_checks_final_layout_and_application(self):
        migration.write_receipt(self.path, self.site.receipt())
        self.run_upgrade()
        apply, = self.applied()
        self.assertEqual(apply[1], "dedicated")
        self.assertEqual(apply[2][apply[2].index("--post-renderer-args") + 1], canonical_digest(self.site.manifest))
        before, after, steady = [c for c in self.site.commands if c[0] == "app"]
        self.assertLess(self.site.commands.index(before), self.site.commands.index(apply))
        self.assertGreater(self.site.commands.index(after), self.site.commands.index(apply))
        self.assertEqual(before[1][before[1].index("-c") + 1], "front")
        self.assertEqual(before[2]["pem"], self.site.fixture_key)
        self.assertNotIn(self.site.fixture_key, " ".join(before[1]))
        self.assertNotIn("pem", after[2])
        self.assertNotIn("pem", steady[2])
        self.assertTrue(json.loads(self.path.read_text())["complete"])
        self.assertEqual(len(self.site.mutations), 2)
        self.run_upgrade()
        migration.clear_exclusions(self.site, self.site.baseline)
        self.assertEqual(len(self.applied()), 1)
        self.assertEqual(len(self.site.mutations), 2)

    def test_lost_receipt_refuses_to_relearn_the_preparation_baseline(self):
        with patch.object(migration, "capture_baseline") as capture, self.assertRaisesRegex(Refused, "fingerprint"):
            self.run_upgrade()
        capture.assert_not_called()
        self.assertFalse(self.path.exists())
        self.assertFalse(self.site.commands)

    def test_preview_leaves_state_files_and_cluster_untouched(self):
        self.site.mode = "embedded"
        self.site.cluster = Cluster()
        self.run_upgrade(preview=True)
        self.assertEqual(list(self.directory.iterdir()), [])
        self.assertEqual(self.site.commands, [("preview", "prepare")])
        self.assertFalse(self.site.mutations)
        self.pki.assert_called_once_with(self.site, "fixture", "preview", self.directory)

    def test_refuses_changed_membership_shards_docs_storage_app_and_helm_at_last_gate(self):
        def replace_pvc(site):
            site.claims[SECOND] = ["replacement-uid", "replacement-vol"]
        def clear_filter(site):
            site.filter = {}
        changes = {
            "election": lambda s: s.cluster.accepted.append("unknown"),
            "shard": lambda s: setattr(s.cluster, "started", False),
            "document": lambda s: s.cluster.values[".system-0"].pop(),
            "storage": replace_pvc,
            "app-auth": lambda s: setattr(s, "app_ok", False),
            "ambiguous-app": lambda s: s.app_roles.append("web"),
            "helm-revision": lambda s: setattr(s, "revision", s.revision + 1),
            "allocation-guard": clear_filter,
        }
        for reason, change in changes.items():
            with self.subTest(reason=reason):
                site = OperatorFixture(self.directory)
                migration.write_receipt(self.path, site.receipt())
                site.after_preview = lambda: change(site)
                with patch.object(migration, "command", site.command), patch.object(migration, "member_request", site.request):
                    with self.assertRaises(Refused):
                        migration.migrate(site, "fixture", False)
                self.assertIn(("preview", "dedicated"), site.commands)
                self.assertEqual(site.mode, "prepare")
                self.assertIn(OLD, site.cluster.members)
                self.assertFalse(any(c[0] == "apply" for c in site.commands))
                self.assertFalse(json.loads(self.path.read_text()).get("complete"))

    def test_chart_plan_refusal_keeps_old_node(self):
        migration.write_receipt(self.path, self.site.receipt())
        self.plan.side_effect = ValueError("unapproved chart diff")
        with self.assertRaisesRegex(Refused, "chart changes"):
            self.run_upgrade()
        self.assertFalse(self.applied())
        self.assertIn(OLD, self.site.cluster.members)

    def test_cleanup_checks_for_unrelated_allocation_filters_before_writing(self):
        del self.site.cluster.members[OLD]
        self.site.filter = {"cluster.routing.allocation.exclude.rack": "unrelated"}
        with self.assertRaisesRegex(Refused, "unrelated"):
            migration.clear_exclusions(self.site, self.site.baseline)
        self.assertFalse(self.site.mutations)


class MemberRequests(unittest.TestCase):
    def test_empty_voting_response_requires_a_successful_voting_request(self):
        call = migration.member_request(OperatorFixture, FIRST)
        with patch.object(migration, "command", return_value=b""):
            self.assertEqual(call("POST", "_cluster/voting_config_exclusions?node_ids=old"), {})
            self.assertEqual(call("DELETE", "_cluster/voting_config_exclusions?wait_for_removal=true"), {})
            with self.assertRaises(json.JSONDecodeError):
                call("GET", "_cluster/health")


if __name__ == "__main__":
    unittest.main()
