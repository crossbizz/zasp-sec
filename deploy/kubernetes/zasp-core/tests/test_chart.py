"""Exercise the production core artifact through the same Helm input shape as CD."""

import json
from pathlib import Path
import subprocess
import unittest

import yaml


CHART = Path(__file__).resolve().parents[1]
ROOT = CHART.parents[2]
ROLES = ("api", "web", "event-ingest")
VALUES = {
    "installationID": "zasp-prod",
    "deploymentAdminExistingSecretName": "site-admin-console",
    "publicOrigin": "https://core.example.test",
    "releaseCommit": "a" * 40,
    "images": {
        role: f"registry.example.test/zasp/{role}@sha256:{str(i) * 64}"
        for i, role in enumerate(ROLES, start=1)
    },
}
INGRESS = {"enabled": True, "className": "private", "tlsSecretName": "core-tls"}


def render(values=VALUES, release="zasp-core", namespace="zasp"):
    return subprocess.run(
        ["helm", "template", release, str(CHART), "--namespace", namespace, "-f", "-"],
        input=json.dumps(values), capture_output=True, text=True, timeout=15, check=False,
    )


class CoreChart(unittest.TestCase):
    def test_rendered_ownership_with_and_without_tls_ingress(self):
        for ingress in (False, True):
            with self.subTest(ingress=ingress):
                values = dict(VALUES)
                if ingress:
                    values["ingress"] = INGRESS
                    values["imagePullSecret"] = "core-registry"
                    values["deploymentAdminExistingSecretName"] = "core-admin"
                result = render(values)
                self.assertEqual(result.returncode, 0, result.stderr)
                docs = list(yaml.safe_load_all(result.stdout))
                self.assertEqual(len(docs), 9 + int(ingress))
                self.assertTrue(all(d["metadata"]["namespace"] == "zasp" for d in docs))
                script = """
                    import { readFileSync } from 'node:fs';
                    import { validateCoreOwnership } from './scripts/release-security/core-ownership.mjs';
                    validateCoreOwnership({manifest: readFileSync(0, 'utf8'), liveResources: [],
                        clusterIngresses: [], namespace: 'zasp', release: 'zasp-core'});
                """
                subprocess.run(["node", "--input-type=module", "-e", script], input=result.stdout,
                               cwd=ROOT, text=True, timeout=15, check=True)
                deployments = {d["metadata"]["name"]: d for d in docs if d["kind"] == "Deployment"}
                for role in ROLES:
                    template = deployments[f"zasp-core-{role}"]["spec"]["template"]
                    self.assertEqual(template["metadata"]["annotations"]["zasp.ai/release-commit"], VALUES["releaseCommit"])
                    pod = template["spec"]
                    self.assertEqual(pod["imagePullSecrets"], [{"name": "core-registry" if ingress else "ghcr-pull"}])
                    container, = pod["containers"]
                    pin = VALUES["images"][role].replace("@", f":{VALUES['releaseCommit']}@")
                    self.assertEqual(container["image"], pin)
                    if role == "api":
                        self.assertEqual([init["image"] for init in pod["initContainers"]], [pin, pin])
                    env = {e["name"]: e for e in container["env"]}
                    self.assertEqual(len(env), len(container["env"]))
                    self.assertEqual(env["ZASP_RELEASE_SCOPE"]["value"], "core")
                    self.assertNotIn("envFrom", container)
                    if role == "event-ingest":
                        for key in ("ZASP_EVIDENCE_ENCRYPTION", "ZASP_RUNTIME_RAW_KMS_KEY_ARN"):
                            self.assertEqual(env[key]["valueFrom"]["secretKeyRef"],
                                             {"name": "zasp-core-event-ingest-runtime", "key": key, "optional": True})
                        for key in ("ZASP_AWS_REGION", "ZASP_RUNTIME_RAW_BUCKET", "ZASP_RUNTIME_RAW_BUCKET_OWNER"):
                            self.assertEqual(env[key]["valueFrom"]["secretKeyRef"],
                                             {"name": "zasp-core-event-ingest-runtime", "key": key})
                        peer_config = env.get("ZASP_EVENT_INGEST_PROXY_CIDRS")
                        if ingress:
                            self.assertEqual(peer_config["valueFrom"]["secretKeyRef"],
                                             {"name": "zasp-core-api-runtime", "key": "ZASP_TRUSTED_PROXY_CIDRS"})
                        else:
                            self.assertIsNone(peer_config)
                    if role == "api":
                        self.assertEqual(env["ZASP_NANGO_BASE_URL"]["value"], "https://nango.connectors.svc.cluster.local:8443")
                        self.assertEqual(env["ZASP_OPENSEARCH_AUTH_MODE"]["value"], "mtls")
                        self.assertEqual(env["ZASP_DEPLOYMENT_ADMIN_ID"]["value"], VALUES["installationID"])
                        self.assertEqual(env["ZASP_RUNTIME_SERVICES_ENABLED"]["value"], "true")
                        self.assertNotIn("ZASP_SECURITY_AGENT_ATTACK_LAB_WORKFLOW", env)
                        admin = next(v for v in pod["volumes"] if v["name"] == "admin")
                        self.assertEqual(admin["secret"]["secretName"], "core-admin" if ingress else VALUES["deploymentAdminExistingSecretName"])
                    if role != "web":
                        volumes = {v["name"]: v for v in pod["volumes"]}
                        token = volumes["web-identity"]["projected"]["sources"][0]["serviceAccountToken"]
                        self.assertEqual(token["audience"], "sts.amazonaws.com")
                    else:
                        self.assertNotIn("volumes", pod)

    def test_secret_and_token_modes_match_in_kubernetes_and_cd_yaml(self):
        result = render()
        self.assertEqual(result.returncode, 0, result.stderr)
        cd_parser = """
            import { readFileSync } from 'node:fs';
            import { releaseDocuments } from './scripts/release-security/production-cd.mjs';
            process.stdout.write(JSON.stringify(releaseDocuments(readFileSync(0, 'utf8'))));
        """
        cd_result = subprocess.run(["node", "--input-type=module", "-e", cd_parser], input=result.stdout,
                                   cwd=ROOT, capture_output=True, text=True, timeout=15, check=True)
        for parser, docs in (("PyYAML", yaml.safe_load_all(result.stdout)), ("CD", json.loads(cd_result.stdout))):
            with self.subTest(parser=parser):
                checked = set()
                for doc in docs:
                    if doc["kind"] != "Deployment":
                        continue
                    pod = doc["spec"]["template"]["spec"]
                    for volume in pod.get("volumes", []):
                        for kind in ("secret", "projected"):
                            if kind not in volume:
                                continue
                            source = volume[kind]
                            checked.add((doc["metadata"]["name"], volume["name"]))
                            self.assertEqual(source["defaultMode"], 0o440, volume["name"])
                            for item in source.get("items", []):
                                self.assertEqual(item.get("mode", source["defaultMode"]), 0o440, item["path"])
                self.assertIn(("zasp-core-api", "admin"), checked)
                self.assertIn(("zasp-core-event-ingest", "web-identity"), checked)

    def test_requires_explicit_existing_admin_secret(self):
        key = "deploymentAdminExistingSecretName"
        defaults = yaml.safe_load((CHART / "values.yaml").read_text())
        self.assertEqual(defaults[key], "")
        for value in (None, "", "invalid..name"):
            with self.subTest(value=value):
                settings = dict(VALUES)
                if value is None:
                    del settings[key]
                else:
                    settings[key] = value
                result = render(settings)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(key, result.stderr)

    def test_rejects_other_targets_images_and_workloads(self):
        for args in (
            {"release": "agentsec"}, {"release": "zasp"}, {"namespace": "staging"},
            {"values": {**VALUES, "images": {**VALUES["images"], "web": "example.test/web:latest"}}},
            {"values": {**VALUES, "images": {**VALUES["images"], "worker": VALUES["images"]["api"]}}},
            {"values": {**VALUES, "replicas": {"api": 0}}},
            {"values": {**VALUES, "releaseCommit": "main"}},
            {"values": {**VALUES, "publicOrigin": "http://public.example.test"}},
            {"values": {**VALUES, "ingress": {**INGRESS, "tlsSecretName": ""}}},
            {"values": {**VALUES, "extraEnv": {"ZASP_RELEASE_SCOPE": "full"}}},
        ):
            with self.subTest(args=args):
                self.assertNotEqual(render(**args).returncode, 0)
