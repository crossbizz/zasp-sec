"""Seed and verify the seven-shard search fixture in the disposable Helm drill."""
import argparse
import json
import re
import subprocess


EMBEDDED = "zasp-0"
PEERS = ("zasp-opensearch-data-0", "zasp-opensearch-data-1")
INDICES = (
    "zasp-runtime-events-v1", "zasp-runtime-sessions-v1", "zasp-runtime-sessions-v2",
    "zasp-inventory-v1", "zasp-drill-history-1", "zasp-drill-history-2", "zasp-drill-history-3",
)
INDEX_LIST = ",".join(INDICES)


def require(ok, message):
    if not ok:
        raise ValueError(message)


def kubectl(context, args, payload=None):
    return subprocess.check_output(
        ["kubectl", "--context", context, *args], input=payload, timeout=90
    )


def fixture_scope(context, stage):
    require(re.fullmatch(r"kind-zasp-search-drill-[a-z0-9-]+", context), "expected a disposable kind drill")
    fields = '{.current-context}{"\\n"}{.clusters[0].name}{"\\n"}{.clusters[0].cluster.server}'
    selected, cluster, server = kubectl(context, ["config", "view", "--minify", "-o", "jsonpath=" + fields]).decode().splitlines()
    require(selected == cluster == context
            and re.fullmatch(r"https://127\.0\.0\.1:[0-9]+", server), "expected the local kind API")
    resources = json.loads(kubectl(context, ["-n", "evaluation", "get", "sts,pod", "-o", "json"]))["items"]
    states = {r["metadata"]["name"]: r for r in resources if r["kind"] == "StatefulSet"}
    pods = {r["metadata"]["name"]: r for r in resources if r["kind"] == "Pod"}
    for member in (EMBEDDED, *PEERS[:1 if stage == "seed" else 2]):
        owner = states[member.rsplit("-", 1)[0]]["metadata"]
        data = pods[member]
        require(owner["annotations"]["meta.helm.sh/release-name"] == "zasp"
                and owner["annotations"]["meta.helm.sh/release-namespace"] == "evaluation"
                and any(r.get("controller") and r["uid"] == owner["uid"] for r in data["metadata"]["ownerReferences"]),
                f"{member} is outside the rehearsal Helm release")
        containers = data["spec"].get("initContainers", []) + data["spec"]["containers"]
        expected = member != EMBEDDED or stage in ("seed", "drained")
        require(any(c["name"] == "opensearch" for c in containers) == expected,
                f"{member} has unexpected OpenSearch container presence")


def request(context, pod, path, method="GET", body=None):
    curl = ["curl", "--noproxy", "*", "-fsS", "--max-time", "65", "-X", method]
    if body is not None:
        curl += ["-H", "Content-Type: application/json", "--data-binary", "@-"]
    curl.append("http://127.0.0.1:9200/" + path)
    stdin = ["-i"] if body is not None else []
    return json.loads(kubectl(context, ["-n", "evaluation", "exec", *stdin, pod, "-c", "opensearch", "--", *curl],
                              json.dumps(body).encode() if body is not None else None))


def marker(index):
    return {"retained": True} if index == INDICES[0] else {"retained": True, "ordinal": INDICES.index(index)}


def read_sentinels(query):
    response = query(INDEX_LIST + "/_search?allow_partial_search_results=false", "POST",
                     {"query": {"term": {"retained": True}}, "size": 8, "track_total_hits": True})
    shards, hits = response["_shards"], response["hits"]
    require(not response["timed_out"] and shards["successful"] == shards["total"] == 7 and shards["failed"] == 0,
            "not all seven index shards answered search")
    found = {(h["_index"], h["_id"]): h["_source"] for h in hits["hits"]}
    require(hits["total"] == {"value": 7, "relation": "eq"} and
            found == {(index, "sentinel"): marker(index) for index in INDICES}, "retained search results differ")


def seed(query):
    first = query(INDICES[0] + "/_doc/sentinel")
    require(first["found"] and first["_source"] == marker(INDICES[0]), "missing singleton's original sentinel")
    for index in INDICES[1:]:
        created = query(index, "PUT", {"settings": {"number_of_shards": 1, "number_of_replicas": 1}})
        require(created["acknowledged"], "fixture index creation failed")
        doc = query(index + "/_create/sentinel?refresh=true", "PUT", marker(index))
        require(doc["result"] == "created", "could not create a fixture sentinel")


def dedicated_shards(rows):
    placement = {index: {} for index in INDICES}
    for row in rows:
        require(row["node"] in PEERS and row["state"] == "STARTED", "a shard is inactive or outside dedicated Pods")
        if row["index"] in placement:
            copies = placement[row["index"]]
            require(row["shard"] == "0" and row["prirep"] in ("p", "r") and row["prirep"] not in copies,
                    "unexpected fixture shard or duplicate assignment")
            copies[row["prirep"]] = row["node"]
    require(all(set(copies) == {"p", "r"} and set(copies.values()) == set(PEERS) for copies in placement.values()),
            "not all seven fixture indices have both a primary and an independent replica")


def check(context, uuid, stage):
    fixture_scope(context, stage)
    for pod in (PEERS[:1] if stage == "seed" else PEERS):
        def query(path, method="GET", body=None):
            return request(context, pod, path, method, body)
        root = query("")
        require(root["name"] == pod and root["cluster_uuid"] == uuid, "node or cluster identity changed")
        if stage == "seed":
            seed(query)
        health = query("_cluster/health?wait_for_status=green&wait_for_no_relocating_shards=true&timeout=45s")
        require(not health["timed_out"] and health["status"] == "green" and health["active_primary_shards"] >= 7
                and health["initializing_shards"] == health["relocating_shards"] == health["unassigned_shards"] == 0,
                "the complete cluster is not steady and green")
        read_sentinels(query)
        if stage != "seed":
            nodes = query("_nodes?filter_path=nodes.*.name,nodes.*.roles")["nodes"]
            names = {node["name"] for node in nodes.values()}
            require(names == set(PEERS) | ({EMBEDDED} if stage == "drained" else set()), "wrong cluster membership")
            manager = query("_cluster/state/cluster_manager_node?local=true&filter_path=cluster_manager_node,master_node")
            require(nodes[manager.get("cluster_manager_node", manager.get("master_node"))]["name"] in PEERS,
                    "manager election has not moved to the dedicated StatefulSet")
            dedicated_shards(query("_cat/shards?format=json&h=index,shard,prirep,node,state"))
        if stage in ("final", "ready"):
            if stage == "final" and pod == PEERS[0]:
                result = query(INDICES[0] + "/_create/post-cutover?refresh=true", "PUT", {"after_cutover": True})
                require(result["result"] == "created", "post-cutover write did not create the fixture")
            hit = query(INDICES[0] + "/_search?allow_partial_search_results=false", "POST",
                        {"query": {"term": {"after_cutover": True}}})
            require(not hit["timed_out"] and hit["_shards"]["failed"] == 0 and hit["hits"]["total"]["value"] == 1
                    and hit["hits"]["hits"][0]["_id"] == "post-cutover"
                    and hit["hits"]["hits"][0]["_source"] == {"after_cutover": True}, "post-cutover search failed")
    print(json.dumps({"stage": stage, "cluster_uuid": uuid, "fixture_primaries": 7, "fixture_replicas": 7,
                      "retained_documents": 7, "health": "green"}))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage", choices=("seed", "drained", "final", "ready"))
    parser.add_argument("--context", required=True)
    parser.add_argument("--uuid", required=True)
    args = parser.parse_args()
    require(re.fullmatch(r"[A-Za-z0-9_-]{22}", args.uuid), "expected the original persistent cluster UUID")
    check(args.context, args.uuid, args.stage)
