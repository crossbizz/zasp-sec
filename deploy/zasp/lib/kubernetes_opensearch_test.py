import contextlib
import io
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
from kubernetes_opensearch import Refused, Site, cluster_id, product_shards, security_profile

PRIMARY = "zasp-0"
DATA = "zasp-opensearch-data-0"
UUID = "uZf0ejd3S7az0C1NtR5JHA"
INDEX = "zasp-runtime-events-v1"


def shards():
    return [{"index": INDEX, "shard": "0", "node": node, "prirep": role, "state": "STARTED"}
            for node, role in ((PRIMARY, "p"), (DATA, "r"))]


class Topology(unittest.TestCase):
    def setUp(self):
        self.site = Site(SimpleNamespace(release="zasp", namespace="zasp", chart=None, context="fixture"))
        self.site.obj = Mock(return_value={"metadata": {"name": "zasp-opensearch-data"}})
        self.members = {"old": {"name": PRIMARY, "roles": ["cluster_manager", "data", "ingest"]},
                        "new": {"name": DATA, "roles": ["data"]}}
        self.observations = {
            PRIMARY: dict(uuid=UUID, claim=("old-uid", "pv1"), image="sha", host="same", ip="10.0.0.1", profile=None),
            DATA: dict(uuid=UUID, claim=("new-uid", "pv2"), image="sha", host="same", ip="10.0.0.2", profile=None)}
        self.site.node = lambda pod, _: self.observations[pod].copy()
        self.two = True
        self.http = "127.0.0.1:9200"

    def api(self, pod, path):
        if path == "_cluster/health":
            return {"status": "green", "number_of_nodes": 2 if self.two else 1, "number_of_data_nodes": 2 if self.two else 1}
        if path.startswith("_nodes/_local"):
            key = "old" if pod == PRIMARY else "new"
            return {"nodes": {key: {"http": {"bound_address": [self.http]}, "transport": {"bound_address": [
                self.observations[pod]["ip"] + ":9300"]}}}}
        if path.startswith("_nodes"):
            return {"nodes": self.members}
        if path.startswith("_cat/shards/zasp-*?"):
            return shards()
        raise AssertionError(path)

    def verify(self, **kwargs):
        self.site.api = self.api
        with contextlib.redirect_stdout(io.StringIO()):
            return self.site.inspect(**kwargs)

    def test_committed_original_uuid_only(self):
        for value in ("_na_", None, "", "docker-cluster"):
            with self.subTest(value=value), self.assertRaises(Refused):
                cluster_id({"cluster_uuid": value, "version": {"number": "3.8.0"}})

    def test_exact_real_two_node_view(self):
        original, two = self.verify()
        self.assertTrue(two)
        self.assertEqual(original["id"], "old")
        with self.assertRaisesRegex(Refused, "node ID changed"):
            self.verify(original={**original, "id": "unexpected"})

    def test_refuses_split_clusters_and_duplicate_storage(self):
        for key, value in (("uuid", "hgl667kcR3mzAdDzgJtlXQ"), ("claim", ("other", "pv1")), ("host", "another")):
            old = self.observations[DATA][key]
            with self.subTest(key=key), self.assertRaises(Refused):
                self.observations[DATA][key] = value
                self.verify()
            self.observations[DATA][key] = old
        self.two = False
        with self.assertRaisesRegex(Refused, "cluster health"):
            self.verify()

    def test_refuses_exposed_http_and_second_manager(self):
        self.http = "0.0.0.0:9200"
        with self.assertRaisesRegex(Refused, "HTTP"):
            self.verify()
        self.http = "127.0.0.1:9200"
        self.members["new"]["roles"].append("cluster_manager")
        with self.assertRaisesRegex(Refused, "data role"):
            self.verify()

    def test_requires_copies_on_different_nodes(self):
        rows = shards()
        for broken in (rows[:1], [rows[0], {**rows[1], "node": PRIMARY}],
                       [rows[0], {**rows[1], "state": "UNASSIGNED"}], []):
            with self.subTest(rows=broken), self.assertRaises(Refused):
                product_shards(broken, {PRIMARY, DATA}, replicated=True)
        with self.assertRaisesRegex(Refused, "configured replica"):
            product_shards(rows[:1], {PRIMARY}, replicated=False, require_replica=True)


class PrimaryStorage(unittest.TestCase):
    def test_refuses_ephemeral_primary_before_contacting_search(self):
        site = Site(SimpleNamespace(release="zasp", namespace="zasp", chart=None, context="fixture"))
        workload = {"metadata": {"uid": "owner", "annotations": {"meta.helm.sh/release-name": "zasp",
                    "meta.helm.sh/release-namespace": "zasp"}}, "spec": {}}
        pod = {"metadata": {"ownerReferences": [{"uid": "owner", "controller": True}]},
               "spec": {"initContainers": [{"name": "opensearch", "volumeMounts": []}]}}
        site.obj = Mock(side_effect=[workload, pod])
        site.api = Mock()
        with self.assertRaisesRegex(Refused, "persistent search data mount"):
            site.node(PRIMARY, True)
        site.api.assert_not_called()


class AppArmor(unittest.TestCase):
    def test_keeps_operator_localhost_profile_with_legacy_annotation(self):
        key = "container.apparmor.security.beta.kubernetes.io/opensearch"
        pod = {"metadata": {"annotations": {key: "localhost/site"}}, "spec": {"securityContext": {}}}
        self.assertEqual(security_profile(pod, {}), {"type": "Localhost", "localhostProfile": "site"})
        with self.assertRaisesRegex(Refused, "conflicting"):
            security_profile(pod, {"securityContext": {"appArmorProfile": {"type": "RuntimeDefault"}}})
