"""Verify a site's Helm dry run against the search-only changes in the operator's chart."""
import copy
import hashlib
from functools import lru_cache
from pathlib import Path
import re
import subprocess

from kubernetes_search_plan import documents, encode, require


CHART = Path(__file__).resolve().parents[2] / "kubernetes" / "zasp"


def named(items, name):
    match, = [item for item in items if item["name"] == name]
    return match


@lru_cache(maxsize=6)
def _reference(release, namespace, public_values):
    # The operator's packaged chart is independent of the site chart passed to helm upgrade.
    result = subprocess.run(["helm", "template", release, str(CHART), "--namespace", namespace,
                             "--is-upgrade", "--kube-version", "1.32.0", "--values", "-"],
                            input=public_values, capture_output=True, timeout=30, check=False)
    require(result.returncode == 0)
    return documents(result.stdout, namespace)


def _reference_values(old, release, namespace):
    aux = old["StatefulSet", namespace, release + "-opensearch-data"]["spec"]
    pod = aux["template"]["spec"]
    search = named(pod["containers"], "opensearch")
    claim, = [template["spec"] for template in aux["volumeClaimTemplates"]
              if template["metadata"]["name"] == "data"]
    node = {"enabled": True, "nodeHostname": pod["nodeSelector"]["kubernetes.io/hostname"],
            "storageSize": claim["resources"]["requests"]["storage"], "resources": search["resources"]}
    if "appArmorProfile" in pod["securityContext"]:
        node["appArmorProfile"] = pod["securityContext"]["appArmorProfile"]
    # Use only the installed fields that affect the search auxiliaries. Release Secrets and
    # settings on unrelated app containers never enter the reference templates.
    # The bundled database lets Helm render without the site's database settings.
    return {"publicOrigin": "https://fixture.example.test", "secrets": {"existingSecret": "fixture-inputs"},
            "database": {"provider": "postgres"},
            "images": {"api": "fixture/api", "web": "fixture/web", "worker": "fixture/worker",
                       "opensearch": search["image"], "pullPolicy": search["imagePullPolicy"],
                       "pullSecrets": pod.get("imagePullSecrets", [])},
            "opensearch": {"dataNode": node}, "nodeSelector": pod["nodeSelector"],
            "tolerations": pod.get("tolerations", []),
            "persistence": {"storageClassName": claim.get("storageClassName", "")}}


def _application(previous, reference, client_config):
    expected = copy.deepcopy(previous)
    template = expected["spec"]["template"]
    annotations = template["metadata"].setdefault("annotations", {})
    annotation = "zasp.io/search-client-checksum"
    require(annotation not in annotations)
    annotations[annotation] = hashlib.sha256(client_config.encode()).hexdigest()
    pod = template["spec"]
    target = reference["spec"]["template"]["spec"]
    old = named(pod["initContainers"], "opensearch")
    require(not any(c["name"] == "search-client" for c in pod["initContainers"] + pod["containers"]))
    proxy = named(target["initContainers"], "search-client")
    pod["initContainers"][pod["initContainers"].index(old)] = proxy
    # The two new proxy volumes are prepended, preserving all site volumes in order.
    names = {mount["name"] for mount in proxy["volumeMounts"]}
    volumes = [v for v in target["volumes"] if v["name"] in names]
    require(len(volumes) == len(names) and not names.intersection(v["name"] for v in pod["volumes"]))
    pod["volumes"] = volumes + pod["volumes"]
    for container in pod["initContainers"]:
        if container["name"] == "volume-permissions":
            script, = container["args"]
            for line in ("mkdir -p /data/postgres /data/temporal /data/state /data/opensearch",
                         "chown 1000:1000 /data/temporal /data/opensearch"):
                require(script.splitlines().count(line) == 1)
                script = script.replace(line + "\n", line.removesuffix(" /data/opensearch") + "\n")
            require("/data/opensearch" not in script)
            container["args"] = [script]
    return expected


def verify_plan(current_manifest, candidate_manifest, *, release, namespace, stage):
    """Allow one embedded-to-prepare or prepare-to-dedicated transition with private overlays intact."""
    try:
        require(stage in ("prepare", "dedicated"))
        require(all(re.fullmatch(r"[a-z0-9](?:[-a-z0-9]*[a-z0-9])?", s) for s in (release, namespace)))
        old, proposed = (documents(manifest, namespace) for manifest in (current_manifest, candidate_manifest))
        values = _reference_values(old, release, namespace)
        refs = []
        for mode in (("embedded" if stage == "prepare" else "prepare"), stage):
            values["opensearch"]["mode"] = mode
            refs.append(_reference(release, namespace, encode(values)))
        before, after = refs
        app = ("StatefulSet", namespace, release)
        data = release + "-opensearch-data"
        seed = release + "-opensearch-seed"
        aux = {(kind, namespace, name) for kind in ("Service", "NetworkPolicy") for name in (data, seed)}
        aux.add(("StatefulSet", namespace, data))
        new = {("ConfigMap", namespace, release + "-opensearch-proxy"),
               ("Service", namespace, release + "-opensearch-client")}
        require(app in old and aux <= old.keys())
        pod = old[app]["spec"]["template"]["spec"]
        embedded = named(pod["initContainers"], "opensearch")
        require(embedded["restartPolicy"] == "Always" and embedded["image"] == values["images"]["opensearch"])
        mount = named(embedded["volumeMounts"], "data")
        require(mount["mountPath"] == "/usr/share/opensearch/data" and mount["subPath"] == "opensearch"
                and not mount.get("readOnly") and not mount.get("subPathExpr"))
        if stage == "prepare":
            require(not new.intersection(old) and proposed.keys() == old.keys() | new)
        else:
            require(new <= old.keys() and proposed.keys() == old.keys())

        for key in aux | new:
            # Keep any private metadata on existing objects. The spec and proxy
            # configuration must match the reviewed render on both sides.
            field = "data" if key[0] == "ConfigMap" else "spec"
            if key in old:
                require(encode(old[key][field]) == encode(before[key][field]))
                expected = dict(old[key], **{field: after[key][field]})
            else:
                expected = after[key]
            require(encode(proposed[key]) == encode(expected))
        for key, previous in old.items():
            if key in aux | new:
                continue
            expected = previous
            if key == app and stage == "dedicated":
                config = after["ConfigMap", namespace, release + "-opensearch-proxy"]["data"]["client.cfg"]
                expected = _application(previous, after[app], config)
            require(encode(proposed[key]) == encode(expected))
    except (KeyError, TypeError, ValueError, AttributeError, OSError, subprocess.SubprocessError, RecursionError):
        raise ValueError("Dedicated OpenSearch manifest preflight refused the release") from None
