"""Read-only OpenSearch checks for moving an existing cluster off the application Pod."""
import hashlib
import json
import re
from urllib.parse import quote

from kubernetes_opensearch import cluster_id, require


SAP_LOG_TYPES = ".opensearch-sap-log-types-config"
NODE_LIST = "_nodes?filter_path=nodes.*.name,nodes.*.roles"
COORDINATION = ("_cluster/state/cluster_manager_node,metadata?local=true&filter_path="
                "cluster_uuid,cluster_manager_node,metadata.cluster_coordination")
INDEX_SETTINGS = ("_all/_settings/index.uuid,index.number_of_shards,index.number_of_replicas,"
                  "index.auto_expand_replicas?expand_wildcards=all&flat_settings=true")
SHARDS = "_cat/shards?format=json&h=index,shard,prirep,state,node"


def read_membership(request):
    root = request("GET", "")
    uuid = cluster_id(root)
    nodes = request("GET", NODE_LIST)["nodes"]
    members = {node["name"]: {"id": node_id, "roles": node["roles"]} for node_id, node in nodes.items()}
    require(len(members) == len(nodes) and root["name"] in members,
            "unexpected local node or duplicate OpenSearch node name")
    state = request("GET", COORDINATION)
    require(state["cluster_uuid"] == uuid and state["cluster_manager_node"] in nodes,
            "could not establish the elected manager in the original cluster")
    config = state["metadata"]["cluster_coordination"]
    return {"uuid": uuid, "local": root["name"], "members": members, "manager": state["cluster_manager_node"],
            "accepted": sorted(config["last_accepted_config"]), "committed": sorted(config["last_committed_config"]),
            "exclusions": config["voting_config_exclusions"]}


def verify_membership(request, baseline, expected_names):
    view = read_membership(request)
    require(view["uuid"] == baseline["uuid"] and set(view["members"]) == set(expected_names),
            "cluster identity or membership changed")
    for name in set(baseline["members"]) & set(expected_names):
        require(view["members"][name]["id"] == baseline["members"][name], "a retained node changed its persistent ID")
    return view


def index_inventory(request, expected_nodes, data_holders):
    """Compare allocation with the configured shard count for every concrete index, including hidden ones."""
    settings = request("GET", INDEX_SETTINGS)
    indices = {}
    for name, record in settings.items():
        config = record["settings"]
        count = int(config["index.number_of_shards"])
        uuid = config["index.uuid"]
        require(isinstance(name, str) and name and name not in (".", "..") and
                not any(c in name for c in '/\\*?"<>|,:#') and not name.startswith(("-", "+", "_")) and
                bool(re.fullmatch(r"[A-Za-z0-9_-]{22}", uuid)) and count > 0,
                "invalid index identity or shard count")
        require(config["index.number_of_replicas"] == "1", "expected one replica per shard on two data Pods")
        indices[name] = {"uuid": uuid, "shards": count, "auto_expand": config.get("index.auto_expand_replicas")}
    require(indices and len({i["uuid"] for i in indices.values()}) == len(indices), "invalid index inventory")
    expected = {(name, str(shard)): {} for name, index in indices.items() for shard in range(index["shards"])}
    for row in request("GET", SHARDS):
        key = (row["index"], row["shard"])
        role = row["prirep"]
        require(key in expected and role in ("p", "r") and role not in expected[key] and row["state"] == "STARTED",
                "a shard is unassigned, relocating, duplicated or unexpected")
        expected[key][role] = row["node"]
    for copies in expected.values():
        require(set(copies) == {"p", "r"} and set(copies.values()) == set(data_holders),
                "a primary or replica is missing from the required data Pods")
    health = request("GET", "_cluster/health?local=true")
    require(health["timed_out"] is False and health["status"] == "green" and
            health["active_primary_shards"] == len(expected) and health["active_shards"] == 2 * len(expected) and
            health["number_of_data_nodes"] == len(expected_nodes) and health["number_of_nodes"] == len(expected_nodes)
            and all(health[k] == 0 for k in ("relocating_shards", "initializing_shards", "unassigned_shards")),
            "OpenSearch health does not match the full shard inventory")
    return indices


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()).hexdigest()


def field_mapping_digest(source):
    # Security Analytics 3.8 FieldMappingDoc emits its Set<String> directly as an array.
    # Only genuine, distinct strings in this root field may be reordered.
    types = source.get("log_types")
    if (isinstance(source.get("raw_field"), str) and isinstance(types, list) and len(types) > 1 and
            all(isinstance(value, str) for value in types) and len(set(types)) == len(types)):
        return digest({**source, "log_types": sorted(types)})
    return None


def fingerprints(request, index, node_id, field_mappings=None):
    """Search this node's own copies and retain hashes only. Each scroll has a consistent view."""
    path = (quote(index, safe="") + "/_search?scroll=1m&size=256&track_total_hits=true&sort=_doc&"
            "allow_partial_search_results=false&stored_fields=_routing&_source=true&preference=" +
            quote("_only_nodes:" + node_id, safe=""))
    page = request("GET", path)
    cursor = None
    hashes = {}
    try:
        total = page["hits"]["total"]
        require(total["relation"] == "eq" and isinstance(total["value"], int), "incomplete document count")
        while True:
            cursor = page["_scroll_id"]
            shards = page["_shards"]
            require(not page["timed_out"] and shards["failed"] == 0 and shards["successful"] == shards["total"]
                    and page["hits"]["total"] == total, "incomplete OpenSearch query")
            hits = page["hits"]["hits"]
            for hit in hits:
                require(hit["_index"] == index and isinstance(hit["_id"], str) and isinstance(hit["_source"], dict),
                        "search returned an unexpected document")
                routing = (hit.get("fields") or {}).get("_routing", [])
                require(isinstance(routing, list) and len(routing) <= 1 and
                        (not routing or hit.get("_routing", routing[0]) == routing[0]), "ambiguous document routing")
                identity = digest([index, hit["_id"], routing[0] if routing else hit.get("_routing")])
                require(identity not in hashes, "a document appeared twice in the same scroll")
                hashes[identity] = digest(hit["_source"])
                if field_mappings is not None and index == SAP_LOG_TYPES:
                    alternate = field_mapping_digest(hit["_source"])
                    if alternate is not None:
                        field_mappings[identity] = alternate
            if len(hashes) == total["value"]:
                break
            require(hits and len(hashes) < total["value"], "incomplete document search")
            page = request("POST", "_search/scroll", {"scroll": "1m", "scroll_id": cursor})
    finally:
        if cursor:
            request("DELETE", "_search/scroll", {"scroll_id": [cursor]})
    return hashes


def capture_baseline(request, old_name, expected_primaries=None):
    view = read_membership(request)
    members = {name: member["id"] for name, member in view["members"].items()}
    require(len(members) == 2 and old_name in members and view["local"] == old_name,
            "baseline must come from the embedded node of the healthy two-node cluster")
    indices = index_inventory(request, members, members)
    count = sum(index["shards"] for index in indices.values())
    require(expected_primaries is None or count == expected_primaries, "unexpected number of primary shards")
    field_mappings = {}
    documents = {name: fingerprints(request, name, members[old_name], field_mappings) for name in indices}
    require(read_membership(request) == view and index_inventory(request, members, members) == indices,
            "cluster membership or index inventory changed while recording the baseline")
    return {"uuid": view["uuid"], "old_name": old_name, "members": members, "indices": indices,
            "documents": documents, "sap_field_mapping_sha256": field_mappings}


def verify_evacuation(request, baseline, dedicated_names, *, old_present):
    dedicated = set(dedicated_names)
    old = baseline["old_name"]
    require(len(dedicated) == 2 and old not in dedicated, "expected two distinct dedicated nodes")
    members = dedicated | ({old} if old_present else set())
    view = verify_membership(request, baseline, members)
    require(view["local"] in dedicated, "evacuation evidence must come directly from a dedicated node")
    dedicated_ids = {view["members"][name]["id"] for name in dedicated}
    for name in dedicated:
        require({"cluster_manager", "data"} <= set(view["members"][name]["roles"]), "dedicated node lacks required roles")
    votes = view["committed"]
    require(view["accepted"] == votes and len(votes) == len(set(votes)) and
            view["manager"] in votes and set(votes) <= dedicated_ids,
            "manager or effective voting configuration still depends on the embedded node")
    allowed_exclusion = {"node_id": baseline["members"][old], "node_name": old}
    valid_exclusions = [[allowed_exclusion]] if old_present else [[], [allowed_exclusion]]
    require(view["exclusions"] in valid_exclusions, "unexpected voting exclusions")
    indices = index_inventory(request, members, dedicated)
    require(all(indices.get(name) == index for name, index in baseline["indices"].items())
            and baseline["indices"].keys() == baseline["documents"].keys(), "a saved index or its original settings changed")
    # Receipts produced before this field existed continue to require every original exact hash.
    saved_mappings = baseline.get("sap_field_mapping_sha256", {})
    require(isinstance(saved_mappings, dict) and saved_mappings.keys() <= baseline["documents"].get(SAP_LOG_TYPES, {}).keys()
            and all(isinstance(value, str) and re.fullmatch("[a-f0-9]{64}", value) for value in saved_mappings.values()),
            "invalid SAP field-mapping fingerprints")
    for name, saved in baseline["documents"].items():
        current_mappings = {}
        current = fingerprints(request, name, view["members"][view["local"]]["id"], current_mappings)
        for identity, exact_hash in saved.items():
            require(isinstance(exact_hash, str) and re.fullmatch("[a-f0-9]{64}", exact_hash),
                    "invalid stored document fingerprint")
            if identity in current and current[identity] == exact_hash:
                continue
            require(name == SAP_LOG_TYPES and identity in saved_mappings and
                    saved_mappings[identity] == current_mappings.get(identity),
                    "a previously recorded document is missing or has changed")
    require(read_membership(request) == view and index_inventory(request, members, dedicated) == indices,
            "cluster membership or allocation changed while reading saved records")
    return {"uuid": view["uuid"], "manager": view["manager"], "accepted": view["accepted"], "committed": votes,
            "members": {name: member["id"] for name, member in view["members"].items()},
            "primaries": sum(index["shards"] for index in indices.values()),
            "verified_records": sum(map(len, baseline["documents"].values()))}
