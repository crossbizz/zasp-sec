import copy
import json
import unittest

from kubernetes_opensearch import Refused
from kubernetes_search_evidence import (COORDINATION, INDEX_SETTINGS, NODE_LIST, SAP_LOG_TYPES, SHARDS, capture_baseline,
                                       verify_evacuation)


OLD = "zasp-0"
FIRST, SECOND = "zasp-opensearch-data-0", "zasp-opensearch-data-1"
PEERS = (FIRST, SECOND)
UUID = "C" * 22


class Cluster:
    def __init__(self):
        self.local = OLD
        self.members = {OLD: "old", FIRST: "first"}
        self.holders = (OLD, FIRST)
        self.voters = ["old"]
        self.accepted = self.voters
        self.excluded = []
        self.names = [".system-0"] + ["zasp-data-" + str(i) for i in range(6)]
        self.uuids = {name: str(i) * 22 for i, name in enumerate(self.names)}
        self.values = {name: [{"message": "sensitive " + name}, {"item": 2}] for name in self.names}
        self.cursors = {}
        self.started = True
        self.wrong_search_shard = False

    def relocate(self):
        self.local = FIRST
        self.members[SECOND] = "second"
        self.holders = PEERS
        self.voters = ["first"]
        self.accepted = self.voters
        self.excluded = [{"node_id": "old", "node_name": OLD}]

    def page(self, index, start):
        rows = self.values[index]
        return {"_scroll_id": index, "timed_out": False,
                "_shards": {"successful": int(not self.wrong_search_shard), "failed": 0, "total": 1},
                "hits": {"total": {"relation": "eq", "value": len(rows)},
                         "hits": [{"_index": index, "_id": "secret-id-" + str(i), "_source": rows[i],
                                   "fields": {"_routing": ["secret-route"]}} for i in range(start, min(start + 1, len(rows)))]}}

    def request(self, method, path, body=None):
        if path == "":
            return {"name": self.local, "cluster_uuid": UUID, "version": {"number": "3.8.0"}}
        if path == NODE_LIST:
            return {"nodes": {v: {"name": k, "roles": ["data", "cluster_manager"]} for k, v in self.members.items()}}
        if path == COORDINATION:
            return {"cluster_uuid": UUID, "cluster_manager_node": self.voters[0], "metadata": {
                "cluster_coordination": {"last_accepted_config": self.accepted, "last_committed_config": self.voters,
                                         "voting_config_exclusions": self.excluded}}}
        if path == SHARDS:
            return [{"index": name, "shard": "0", "prirep": role, "node": node,
                     "state": "STARTED" if self.started else "RELOCATING"}
                    for name in self.names for role, node in zip(("p", "r"), self.holders)]
        if path == INDEX_SETTINGS:
            return {name: {"settings": {"index.number_of_shards": "1", "index.number_of_replicas": "1",
                                        "index.uuid": self.uuids[name]}} for name in self.names}
        if path == "_cluster/health?local=true":
            return {"timed_out": False, "status": "green", "active_primary_shards": len(self.names),
                    "active_shards": 2 * len(self.names), "number_of_nodes": len(self.members),
                    "number_of_data_nodes": len(self.members), "relocating_shards": 0,
                    "initializing_shards": 0, "unassigned_shards": 0}
        if "/_search?" in path:
            assert method == "GET" and path.endswith("_only_nodes%3A" + self.members[self.local])
            index = path.split("/", 1)[0]
            self.cursors[index] = 0
            return self.page(index, 0)
        if path == "_search/scroll" and method == "POST":
            index = body["scroll_id"]
            self.cursors[index] += 1
            return self.page(index, self.cursors[index])
        if path == "_search/scroll" and method == "DELETE":
            del self.cursors[body["scroll_id"][0]]
            return {"succeeded": True}
        raise AssertionError(path)


class EvacuationChecks(unittest.TestCase):
    def setUp(self):
        self.cluster = Cluster()
        self.baseline = capture_baseline(self.cluster.request, OLD, expected_primaries=7)
        self.cluster.relocate()

    def verify(self):
        return verify_evacuation(self.cluster.request, self.baseline, PEERS, old_present=OLD in self.cluster.members)

    def test_preserves_all_records_and_verifies_hidden_shards_on_each_dedicated_pod(self):
        self.assertNotIn("secret", json.dumps(self.baseline))
        self.assertNotIn("sensitive", json.dumps(self.baseline))
        self.cluster.values[".system-0"].append({"new": True})
        for name in PEERS:
            self.cluster.local = name
            evidence = self.verify()
            self.assertEqual((evidence["verified_records"], evidence["primaries"]), (14, 7))
        del self.cluster.members[OLD]
        self.cluster.excluded = []
        self.verify()
        self.assertFalse(self.cluster.cursors)

    def field_mapping(self, source=None, index=SAP_LOG_TYPES):
        cluster = Cluster()
        cluster.names[0] = index
        cluster.uuids[index] = cluster.uuids.pop(".system-0")
        cluster.values[index] = [source or {"raw_field": "sample", "schema_field": "timestamp",
                                             "log_types": ["windows", "linux", "network"],
                                             "extra": {"ordered": ["one", "two"]}}]
        self.cluster = cluster
        self.baseline = capture_baseline(cluster.request, OLD, expected_primaries=7)
        cluster.relocate()
        return cluster.values[index][0]

    def test_field_mapping_accepts_only_the_plugin_set_order_and_preserves_exact_hashes(self):
        row = self.field_mapping()
        exact = self.baseline["documents"][SAP_LOG_TYPES]
        self.assertEqual(set(self.baseline["sap_field_mapping_sha256"]), set(exact))
        row["log_types"].reverse()
        self.verify()
        for field, value in [("log_types", ["windows", "linux"]), ("log_types", ["windows", "linux", "linux"]),
                             ("log_types", ["windows", "linux", "mac"]), ("raw_field", "different"),
                             ("schema_field", "other"), ("extra", {"ordered": ["two", "one"]})]:
            with self.subTest(field=field, value=value):
                row = self.field_mapping()
                row["log_types"].reverse()
                row[field] = value
                with self.assertRaises(Refused):
                    self.verify()

    def test_wrong_index_malformed_set_and_legacy_receipt_keep_exact_comparison(self):
        for index, source in [(SAP_LOG_TYPES + "-other", {"raw_field": "sample", "log_types": ["a", "b"]}),
                              (SAP_LOG_TYPES, {"log_types": ["a", "b"]}),
                              (SAP_LOG_TYPES, {"raw_field": "sample", "log_types": ["a", "a", "b"]}),
                              (SAP_LOG_TYPES, {"raw_field": "sample", "log_types": ["a", None]})]:
            with self.subTest(index=index, source=source):
                row = self.field_mapping(source, index)
                self.assertEqual({}, self.baseline["sap_field_mapping_sha256"])
                self.verify()
                row["log_types"].reverse()
                with self.assertRaises(Refused):
                    self.verify()
        row = self.field_mapping()
        del self.baseline["sap_field_mapping_sha256"]
        self.verify()
        row["log_types"].reverse()
        with self.assertRaises(Refused):
            self.verify()

    def test_permutation_still_requires_original_document_id_and_routing(self):
        for change in ({"_id": "another"}, {"fields": {"_routing": ["another"]}}):
            with self.subTest(change=change):
                self.field_mapping()["log_types"].reverse()
                page = self.cluster.page
                def changed(index, start):
                    result = page(index, start)
                    if index == SAP_LOG_TYPES:
                        result["hits"]["hits"][0].update(change)
                    return result
                self.cluster.page = changed
                with self.assertRaises(Refused):
                    self.verify()

    def test_refuses_degraded_shards_lost_data_divergent_votes_and_replaced_nodes(self):
        original = self.cluster
        for reason, mutate in [
            ("unassigned", lambda c: setattr(c, "started", False)),
            ("embedded copy", lambda c: setattr(c, "holders", (FIRST, OLD))),
            ("manager", lambda c: setattr(c, "voters", ["old"])),
            ("unaccepted", lambda c: setattr(c, "accepted", ["second"])),
            ("third-party exclusion", lambda c: c.excluded.append({"node_id": "unexpected", "node_name": "other"})),
            ("new dedicated-0 identity", lambda c: c.members.update({FIRST: "changed"})),
            ("deleted record", lambda c: c.values[".system-0"].pop()),
            ("changed payload", lambda c: c.values[".system-0"][0].update(message="changed")),
            ("index recreated", lambda c: c.uuids.update({".system-0": "X" * 22})),
            ("hidden index removed", lambda c: c.names.pop(0)),
            ("incomplete search", lambda c: setattr(c, "wrong_search_shard", True)),
        ]:
            with self.subTest(reason=reason):
                self.cluster = copy.deepcopy(original)
                mutate(self.cluster)
                with self.assertRaises(Refused):
                    self.verify()
                self.assertFalse(self.cluster.cursors)


if __name__ == "__main__":
    unittest.main()
