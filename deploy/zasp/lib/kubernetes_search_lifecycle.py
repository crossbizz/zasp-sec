#!/usr/bin/env python3
"""Keep application Helm operations on the installed OpenSearch topology."""
import json
import sys


def require(ok):
    if not ok:
        raise ValueError()


def settings(values, has_workload):
    search = dict((values or {}).get("opensearch") or {})
    mode = search.setdefault("mode", "embedded")
    require(mode in ("embedded", "prepare", "dedicated"))
    node = search.setdefault("dataNode", {})
    enabled = node.setdefault("enabled", False)
    require(isinstance(enabled, bool) and enabled == has_workload)
    require((not enabled or node.get("nodeHostname")) and (mode == "embedded" or enabled))
    return {"opensearch": search}


def check_render(manifest, release, namespace, mode):
    from kubernetes_search_plan import documents

    objects = documents(manifest, namespace)
    app = objects["StatefulSet", namespace, release]["spec"]
    data = objects["StatefulSet", namespace, release + "-opensearch-data"]["spec"]
    client = objects["Service", namespace, release + "-opensearch-client"]["spec"]
    require(data["serviceName"] == release + "-opensearch-data")
    require(data["replicas"] in (0, 2))
    require([c["metadata"]["name"] for c in data["volumeClaimTemplates"]] == ["data"])
    data_pod = data["template"]["spec"]
    search, = [c for c in data_pod["containers"] if c["name"] == "opensearch"]
    tls, = [c for c in data_pod["containers"] if c["name"] == "search-tls"]
    require(any(m["name"] == "search-tls" and m.get("readOnly") is True for m in tls["volumeMounts"]))
    require(any(v["name"] == "search-tls" and v["secret"]["secretName"] == release + "-opensearch-server-tls"
                for v in data_pod["volumes"]))
    require(any(m["name"] == "data" and m["mountPath"] == "/usr/share/opensearch/data"
                for m in search["volumeMounts"]))
    require(client.get("type", "ClusterIP") == "ClusterIP" and client["selector"] == data["selector"]["matchLabels"])
    require(not client.get("externalIPs") and not client.get("externalName"))
    port, = client["ports"]
    require(port["port"] == 9443 and port["targetPort"] == "search-tls" and port.get("protocol") == "TCP")
    containers = app["template"]["spec"].get("initContainers", []) + app["template"]["spec"]["containers"]
    names = [c["name"] for c in containers]
    if mode == "dedicated":
        require("opensearch" not in names)
        require(not any(m.get("mountPath") == "/usr/share/opensearch/data" for c in containers
                        for m in c.get("volumeMounts", [])))
    if data["replicas"]:
        require(names.count("opensearch") == (1 if mode == "prepare" else 0))
        require(mode == "prepare" or names.count("search-client") == 1)
    else:
        # Maintenance renders an idle toolbox and PostgreSQL with product processes stopped.
        require("api" not in names and "web" not in names)


def main():
    action, *args = sys.argv[1:]
    if action == "guard":
        release, namespace, mode = args
        require(mode in ("prepare", "dedicated"))
        manifest = sys.stdin.buffer.read()
        check_render(manifest, release, namespace, mode)
        sys.stdout.buffer.write(manifest)
        return
    values = json.load(sys.stdin)
    if action == "values":
        require(args in (["present"], ["absent"]))
        print(json.dumps(settings(values, args == ["present"]), separators=(",", ":")))
    elif action in ("mode", "replicas"):
        mode = values["opensearch"]["mode"]
        require(mode in ("embedded", "prepare", "dedicated"))
        print(mode if action == "mode" else (1 if mode == "embedded" else 2))
    else:
        raise ValueError()


if __name__ == "__main__":
    try:
        main()
    except ImportError:
        sys.exit("The dedicated OpenSearch render check requires Python 3 and PyYAML.")
    except (KeyError, TypeError, ValueError, AttributeError):
        sys.exit("OpenSearch topology differs from the installed release. Check the site chart and search StatefulSet.")
