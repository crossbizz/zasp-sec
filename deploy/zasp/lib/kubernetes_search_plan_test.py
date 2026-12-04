import copy
import json
from pathlib import Path
import subprocess
import unittest

from kubernetes_search_plan import canonical_digest, documents, verify_plan


HERE = Path(__file__).resolve().parent
CHART = HERE.parents[1] / "kubernetes" / "zasp"
TRACE = HERE / "kubernetes_search_plan.py"
RELEASE = "dev"
NAMESPACE = "search"
HOST = "node-1"
DATA = RELEASE + "-opensearch-data"
SEED = RELEASE + "-opensearch-seed"


def stream(objects):
    return "\n---\n".join(json.dumps(obj) for obj in objects)


class OpenSearchPlanTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        options = ["helm", "template", RELEASE, str(CHART), "--namespace", NAMESPACE, "--is-upgrade", "--set",
                   "database.provider=postgres,"
                   "images.api=fixture/api,images.web=fixture/web,images.worker=fixture/worker,"
                   "publicOrigin=https://fixture.example.test,secrets.existingSecret=test-inputs"]
        # Keep a Secret in both manifests to check that unrelated private data is immutable.
        secret = {"kind": "Secret", "apiVersion": "v1", "metadata": {"name": "private"},
                  "data": {"key": "PRIVATE_TEST_MARKER"}}
        def render(extra):
            return subprocess.run(options + extra, check=True, capture_output=True, text=True).stdout + "\n---\n" + json.dumps(secret)
        cls.current = render([])
        cls.candidate = render(["--set", "opensearch.dataNode.enabled=true,opensearch.dataNode.nodeHostname=" + HOST])
        cls.resources = documents(cls.candidate, NAMESPACE)

    def verify(self, candidate):
        verify_plan(self.current, candidate, release=RELEASE, namespace=NAMESPACE, hostname=HOST)

    def test_real_chart_uses_only_approved_delta(self):
        self.verify(self.candidate)
        reversed_stream = stream(reversed(self.resources.values()))
        self.verify(reversed_stream)
        self.assertEqual(canonical_digest(self.candidate), canonical_digest(reversed_stream))

    def test_peer_inherits_effective_primary_apparmor_confinement(self):
        local = {"type": "Localhost", "localhostProfile": "site-search"}
        default = {"type": "RuntimeDefault"}
        for pod_profile, legacy, container_profile, peer_profile, allowed in [
            (None, None, None, None, True), (None, None, None, default, False),
            (default, None, None, default, True), (local, None, None, None, False),
            (local, None, None, default, False), (default, None, local, local, True),
            (default, "localhost/site-search", None, local, True),
            (default, "localhost/site-search", None, default, False),
            (None, "runtime/default", local, local, False),
            (None, None, {"type": "Unconfined"}, {"type": "Unconfined"}, False),
        ]:
            with self.subTest(pod=pod_profile, legacy=legacy, container=container_profile, peer=peer_profile):
                current, candidate = documents(self.current, NAMESPACE), copy.deepcopy(self.resources)
                for objects in (current, candidate):
                    template = objects["StatefulSet", NAMESPACE, RELEASE]["spec"]["template"]
                    pod = template["spec"]
                    search = next(c for c in pod["initContainers"] if c["name"] == "opensearch")
                    if pod_profile:
                        pod["securityContext"]["appArmorProfile"] = pod_profile
                    if container_profile:
                        search.setdefault("securityContext", {})["appArmorProfile"] = container_profile
                    if legacy:
                        key = "container.apparmor.security.beta.kubernetes.io/opensearch"
                        template["metadata"].setdefault("annotations", {})[key] = legacy
                peer = candidate["StatefulSet", NAMESPACE, DATA]["spec"]["template"]["spec"]["securityContext"]
                peer.pop("appArmorProfile", None)
                if peer_profile:
                    peer["appArmorProfile"] = peer_profile
                args = [stream(objects.values()) for objects in (current, candidate)]
                if allowed:
                    verify_plan(*args, release=RELEASE, namespace=NAMESPACE, hostname=HOST)
                else:
                    with self.assertRaises(ValueError):
                        verify_plan(*args, release=RELEASE, namespace=NAMESPACE, hostname=HOST)

    def test_refuses_drift_without_printing_private_values(self):
        def set_field(obj, path, value):
            for step in path[:-1]:
                obj = obj[step]
            obj[path[-1]] = value
        pod = ["spec", "template", "spec"]
        for kind, name, path, value in [
            ("Secret", "private", ["data", "key"], "CHANGED_TEST_MARKER"),
            ("StatefulSet", RELEASE, pod + ["containers", 0, "image"], "unapproved"),
            ("StatefulSet", RELEASE, pod + ["nodeSelector", "kubernetes.io/hostname"], "other-node"),
            ("StatefulSet", DATA, pod + ["containers", 0, "image"], "unapproved"),
            ("StatefulSet", DATA, pod + ["containers", 0, "command"], ["/bin/sh"]),
            ("StatefulSet", DATA, pod + ["affinity"], {}),
            ("StatefulSet", DATA, ["spec", "persistentVolumeClaimRetentionPolicy"], {"whenDeleted": "Delete"}),
            ("Service", SEED, ["spec", "type"], "NodePort"),
            ("NetworkPolicy", DATA, ["spec", "egress"], [{}]),
            ("NetworkPolicy", SEED, ["spec", "ingress"], [{}]),
        ]:
            with self.subTest(kind=kind, name=name, field=path):
                objects = copy.deepcopy(self.resources)
                set_field(objects[kind, NAMESPACE, name], path, value)
                with self.assertRaisesRegex(ValueError, "^OpenSearch manifest preflight refused the release$"):
                    self.verify(stream(objects.values()))
        objects = self.resources.copy()
        del objects["Service", NAMESPACE, DATA]
        with self.assertRaises(ValueError):
            self.verify(stream(objects.values()))

    def test_post_renderer_emits_exact_input_only_if_digest_matches(self):
        good = self.candidate.encode()
        digest = canonical_digest(good)
        result = subprocess.run([TRACE, digest], input=good, capture_output=True)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout, good)
        for rejected in (good.replace(b"PRIVATE_TEST_MARKER", b"CHANGED_TEST_MARKER"), b"key: [PRIVATE_TEST_MARKER",
                         good + b"\n---\nkind: ConfigMap\nkind: Secret\nmetadata: {name: dupe}\n"):
            result = subprocess.run([TRACE, digest], input=rejected, capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(result.stdout, b"")
            self.assertNotIn(b"TEST_MARKER", result.stderr)
