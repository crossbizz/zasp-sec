"""Exercise the dedicated OpenSearch migration guard with rendered site manifests."""
import copy
import json
from pathlib import Path
import subprocess
import unittest

from kubernetes_dedicated_search_plan import verify_plan
from kubernetes_search_plan import documents


CHART = Path(__file__).resolve().parents[2] / "kubernetes" / "zasp"
RELEASE = "fixture"
NAMESPACE = "search-site"
DATA = RELEASE + "-opensearch-data"
APP_SET = ("StatefulSet", NAMESPACE, RELEASE)
SEARCH_SET = ("StatefulSet", NAMESPACE, DATA)
PRIVATE = ("Secret", NAMESPACE, "site-owned")
PRIVATE_MARKER = "PRIVATE_SITE_TEST_MARKER"


def stream(objects):
    return "\n---\n".join(json.dumps(obj) for obj in objects.values())


def render(stage):
    values = {
        "images": {"api": "fixture/api", "web": "fixture/web", "worker": "fixture/worker"},
        "publicOrigin": "https://fixture.example.test",
        "secrets": {"existingSecret": "site-inputs"},
        "database": {"provider": "postgres"},
        "nodeSelector": {"site": "first"},
        "persistence": {"storageClassName": "site-storage"},
        "volumePermissions": {"enabled": True},
        "opensearch": {"dataNode": {"enabled": True, "nodeHostname": "search-node"}},
    }
    if stage:
        values["opensearch"]["mode"] = stage
    cmd = ["helm", "template", RELEASE, str(CHART), "--namespace", NAMESPACE,
           "--is-upgrade", "--kube-version", "1.35.0", "-f", "-"]
    manifest = subprocess.run(cmd, input=json.dumps(values), check=True, capture_output=True, text=True).stdout
    objects = documents(manifest, NAMESPACE)
    # Model an installed site chart containing an extra, unrelated Pod-template setting.
    template = objects[APP_SET]["spec"]["template"]
    template["metadata"].setdefault("annotations", {})["fixture.example/site"] = "retain-me"
    objects[PRIVATE] = {"apiVersion": "v1", "kind": "Secret", "metadata": {"name": PRIVATE[-1]},
                        "stringData": {"site-key": PRIVATE_MARKER}}
    return objects


class DedicatedSearchPlanTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.baseline = render(None)
        cls.prepared = render("prepare")
        cls.dedicated = render("dedicated")

    def verify(self, current, candidate, stage):
        return verify_plan(stream(current), stream(candidate), release=RELEASE, namespace=NAMESPACE, stage=stage)

    def assert_refused(self, current, candidate, stage):
        with self.assertRaises(ValueError) as caught:
            self.verify(current, candidate, stage)
        self.assertNotIn(PRIVATE_MARKER, str(caught.exception))

    def test_real_site_renders_pass(self):
        self.verify(self.baseline, self.prepared, "prepare")
        self.verify(self.prepared, self.dedicated, "dedicated")

    def test_rejects_relay_checksum_and_existing_application_checksum_changes(self):
        for current, candidate, stage, owner, key in [
            (self.baseline, self.prepared, "prepare", SEARCH_SET, "zasp.io/search-tls-checksum"),
            (self.prepared, self.dedicated, "dedicated", APP_SET, "zasp.io/search-client-checksum"),
            (self.prepared, self.dedicated, "dedicated", APP_SET, "zasp.io/config-checksum"),
        ]:
            with self.subTest(stage=stage, key=key):
                proposed = copy.deepcopy(candidate)
                annotations = proposed[owner]["spec"]["template"]["metadata"]["annotations"]
                self.assertRegex(annotations[key], r"^[0-9a-f]{64}$")
                annotations[key] = "0" * 64
                self.assert_refused(current, proposed, stage)

    def test_prepare_cannot_change_app_pod(self):
        proposed = copy.deepcopy(self.prepared)
        pod = proposed[APP_SET]["spec"]["template"]["spec"]
        pod["initContainers"] = [c for c in pod["initContainers"] if c["name"] != "opensearch"]
        self.assert_refused(self.baseline, proposed, "prepare")

    def test_removing_embedded_search_cannot_modify_the_application(self):
        for field, value in (("image", "fixture/other:web"), ("command", ["other-command"])):
            with self.subTest(field=field):
                proposed = copy.deepcopy(self.dedicated)
                containers = proposed[APP_SET]["spec"]["template"]["spec"]["containers"]
                next(c for c in containers if c["name"] == "front")[field] = value
                self.assert_refused(self.prepared, proposed, "dedicated")

    def test_site_data_claims_and_auth_remain_intact(self):
        for current, candidate, stage in [(self.baseline, self.prepared, "prepare"),
                                          (self.prepared, self.dedicated, "dedicated")]:
            for key, path, replacement in [
                (PRIVATE, ("stringData", "site-key"), PRIVATE_MARKER + "_changed"),
                (SEARCH_SET, ("spec", "volumeClaimTemplates", 0, "spec", "storageClassName"), "other-storage"),
                (SEARCH_SET, ("spec", "template", "spec", "automountServiceAccountToken"), True),
                (("NetworkPolicy", NAMESPACE, DATA), ("spec", "ingress"), [{}]),
                (("Service", NAMESPACE, DATA), ("spec", "type"), "NodePort"),
                (("Service", NAMESPACE, RELEASE + "-opensearch-client"), ("spec", "type"), "LoadBalancer"),
            ]:
                with self.subTest(stage=stage, key=key, path=path):
                    proposed = copy.deepcopy(candidate)
                    item = proposed[key]
                    for part in path[:-1]:
                        item = item[part]
                    item[path[-1]] = replacement
                    self.assert_refused(current, proposed, stage)

    def test_tls_helpers_cannot_change_their_identity_or_destination(self):
        for current, candidate, stage, owner, name in [
            (self.baseline, self.prepared, "prepare", SEARCH_SET, "search-tls"),
            (self.prepared, self.dedicated, "dedicated", APP_SET, "search-client"),
        ]:
            for field, value in (("image", "fixture/other:tls"), ("args", ["forward", "https://unexpected.invalid"])):
                with self.subTest(stage=stage, field=field):
                    proposed = copy.deepcopy(candidate)
                    pod = proposed[owner]["spec"]["template"]["spec"]
                    containers = pod["containers"] + pod.get("initContainers", [])
                    next(container for container in containers if container["name"] == name)[field] = value
                    self.assert_refused(current, proposed, stage)

    def test_cannot_change_the_trusted_proxy_routes_or_drop_client_authentication(self):
        for key, old, new in [("client.cfg", RELEASE + "-opensearch-client", "other-host"),
                              ("server.cfg", "verify required", "verify none")]:
            with self.subTest(key=key):
                proposed = copy.deepcopy(self.prepared)
                data = proposed["ConfigMap", NAMESPACE, RELEASE + "-opensearch-proxy"]["data"]
                self.assertIn(old, data[key])
                data[key] = data[key].replace(old, new)
                self.assert_refused(self.baseline, proposed, "prepare")

    def test_client_and_server_cannot_mount_an_unapproved_tls_secret(self):
        for current, candidate, stage, owner, role in [
            (self.baseline, self.prepared, "prepare", SEARCH_SET, "server"),
            (self.prepared, self.dedicated, "dedicated", APP_SET, "client"),
        ]:
            with self.subTest(role=role):
                proposed = copy.deepcopy(candidate)
                pod = proposed[owner]["spec"]["template"]["spec"]
                expected = RELEASE + "-opensearch-" + role + "-tls"
                secret = next(v["secret"] for v in pod["volumes"] if v.get("secret", {}).get("secretName") == expected)
                secret["secretName"] = "other-certificate"
                self.assert_refused(current, proposed, stage)

    def test_unknown_objects_and_removals_are_rejected(self):
        key = ("ConfigMap", NAMESPACE, "unrelated")
        for remove in (True, False):
            with self.subTest(remove=remove):
                proposed = copy.deepcopy(self.prepared)
                if remove:
                    del proposed[PRIVATE]
                else:
                    proposed[key] = {"apiVersion": "v1", "kind": key[0], "metadata": {"name": key[-1]}}
                self.assert_refused(self.baseline, proposed, "prepare")

    def test_cannot_skip_preparation_or_apply_prepare_as_final(self):
        self.assert_refused(self.baseline, self.dedicated, "dedicated")
        self.assert_refused(self.baseline, self.prepared, "dedicated")
