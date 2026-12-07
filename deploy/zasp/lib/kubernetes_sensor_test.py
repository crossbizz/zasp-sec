"""Regression tests for the customer sensor installation boundary."""

import argparse
import base64
from email.message import Message
import io
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch
from urllib.error import HTTPError

import kubernetes_sensor as installer


def encoded(byte, length):
    return base64.urlsafe_b64encode(bytes([byte]) * length).rstrip(b"=").decode()


TEST_TOKEN = "zasp_sensor_v1." + encoded(1, 16) + "." + encoded(2, 32)
BINDING = "1" * 64
IMAGE = "example.test/sensor@sha256:" + "2" * 64


class SensorInstallTest(unittest.TestCase):
    def arguments(self, **overrides):
        values = dict(
            binding=BINDING, image=IMAGE, origin="https://app.example.test",
            namespace="zasp-sensor", context="approved-context",
            existing_secret=None, token_file=None, dry_run=False,
            intake_cidr=None, api_cidr=None, node_cidr=None,
        )
        values.update(overrides)
        return argparse.Namespace(**values)

    def test_secret_is_validated_and_passed_over_stdin(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "enrollment"
            path.write_text(TEST_TOKEN + "\n", encoding="ascii")
            args = self.arguments(token_file=path)
            with patch.object(installer, "run", side_effect=["", None]) as run:
                installer.prepare_secret(["kubectl"], args, namespace_exists=True)
            command = run.call_args.args[0]
            manifest = run.call_args.kwargs["manifest"]
            self.assertEqual(command[-3:], ["create", "-f", "-"])
            self.assertNotIn(TEST_TOKEN, command)
            self.assertEqual(manifest["stringData"], {"token": TEST_TOKEN})
            self.assertEqual(manifest["metadata"]["annotations"][installer.BINDING_ANNOTATION], BINDING)

            path.write_text(TEST_TOKEN + "invalid", encoding="ascii")
            with self.assertRaisesRegex(installer.InstallError, "invalid format"):
                installer.enrollment_token(path)

    def test_retry_reuses_the_same_enrollment_and_rejects_a_different_one(self):
        args = self.arguments()
        with patch.object(installer, "run", return_value=f"{installer.MANAGED_SECRET} {BINDING} present") as run:
            installer.prepare_secret(["kubectl"], args, namespace_exists=True)
            self.assertEqual(run.call_count, 1)
        with patch.object(installer, "run", return_value=f"{installer.MANAGED_SECRET} {'2' * 64} present"):
            with self.assertRaisesRegex(installer.InstallError, "different enrollment"):
                installer.prepare_secret(["kubectl"], args, namespace_exists=True)

    def test_secret_creation_serializes_stdin_and_hides_rejected_manifest(self):
        command = ["kubectl", "--context=approved-context", "-n", "zasp-sensor", "create", "-f", "-"]
        manifest = {"kind": "Secret", "stringData": {"token": TEST_TOKEN}}
        rejection = subprocess.CompletedProcess(command, 1, stderr=f"invalid manifest: {TEST_TOKEN}")
        with patch.object(installer.subprocess, "run", return_value=rejection) as run:
            with self.assertRaisesRegex(installer.InstallError, "^Kubernetes rejected the Secret creation\\.$"):
                installer.run(command, manifest=manifest)

        self.assertEqual(run.call_args.args, (command,))
        self.assertEqual(json.loads(run.call_args.kwargs["input"]), manifest)
        self.assertEqual(run.call_args.kwargs["stderr"], subprocess.PIPE)

    def test_network_values_include_kubernetes_service_and_backend(self):
        documents = [
            {"spec": {"clusterIPs": ["10.43.0.1"]}},
            {"items": [{"ports": [{"port": 6443}], "endpoints": [{"addresses": ["10.0.0.4"]}]}]},
            {"items": [{"status": {"addresses": [{"type": "InternalIP", "address": "10.0.0.7"}]}}]},
        ]
        with (
            patch.object(installer, "run", side_effect=[json.dumps(document) for document in documents]),
            patch.object(installer.socket, "getaddrinfo", return_value=[(2, 1, 6, "", ("192.0.2.3", 443))]),
        ):
            values = installer.cluster_values(self.arguments(), ["kubectl"], "app.example.test")
        self.assertEqual(values["network"], {
            "controlPlaneCIDRs": ["192.0.2.3/32"],
            "kubernetesAPICIDRs": ["10.0.0.4/32", "10.43.0.1/32"],
            "kubernetesAPIPorts": [443, 6443],
            "nodeCIDRs": ["10.0.0.7/32"],
        })

    def test_install_keeps_secret_out_of_helm_and_previews_do_not_mutate(self):
        with (
            patch.object(installer, "cluster_values", return_value={"sensorAgent": {"tokenSecretName": "zasp-sensor-token"}}),
            patch.object(installer, "run") as run,
            patch.object(installer, "check_intake") as check_intake,
            patch.object(installer, "check_tetragon_ownership") as check_tetragon,
            patch.object(installer, "check_namespace") as check_namespace,
            patch.object(installer, "prepare_secret") as prepare_secret,
        ):
            installer.install(self.arguments(dry_run=True))
            check_intake.assert_not_called()
            check_tetragon.assert_not_called()
            check_namespace.assert_not_called()
            prepare_secret.assert_not_called()
            self.assertEqual([call.args[0][1] for call in run.call_args_list], ["template", "template"])
            run.reset_mock()

            def assert_helm_values(command, **_):
                if command[2] == "zasp-sensor" or "zasp-sensor" in command[:4]:
                    values = Path(command[-1]).read_text(encoding="utf-8")
                    self.assertNotIn(TEST_TOKEN, values)

            run.side_effect = assert_helm_values
            installer.install(self.arguments())
            check_intake.assert_called_once_with("https://app.example.test")
            check_tetragon.assert_called_once()
            check_namespace.assert_called_once()
            prepare_secret.assert_called_once()
            self.assertEqual(
                [call.args[0][1] for call in run.call_args_list],
                ["template", "template", "upgrade", "upgrade"],
            )

    def test_rejects_unmanaged_tetragon(self):
        daemonset = {
            "metadata": {"name": "tetragon", "namespace": "kube-system"},
            "spec": {"template": {"spec": {"containers": [{"name": "tetragon"}]}}},
        }
        with patch.object(installer, "run", return_value=json.dumps({"items": [daemonset]})):
            with self.assertRaisesRegex(installer.InstallError, "already runs"):
                installer.check_tetragon_ownership(["kubectl"], "zasp-sensor")

    def test_intake_probe_rejects_web_application_fallback(self):
        def respond(request, **_):
            fallback = io.BytesIO(b"<html></html>")
            fallback.geturl = request.get_full_url
            fallback.status = 200
            fallback.headers = Message()
            fallback.headers["Content-Type"] = "text/html"
            return fallback

        with patch.object(installer, "urlopen", side_effect=respond):
            with self.assertRaisesRegex(installer.InstallError, "intake is unavailable"):
                installer.check_intake("https://app.example.test")

    def test_intake_probe_accepts_both_receiver_handlers(self):
        origin = "https://app.example.test"
        heartbeat = origin + "/internal/v1/sensor/heartbeat"
        events = origin + "/internal/v1/runtime/events"
        routes = {heartbeat: (404, "not_found"), events: (400, "runtime_event_rejected")}

        def respond(request, **_):
            self.assertEqual(request.get_method(), "GET")
            self.assertIsNone(request.get_header("Authorization"))
            url = request.get_full_url()
            status, code = routes[url]
            headers = Message()
            headers["Content-Type"] = "application/json"
            body = io.BytesIO(json.dumps({"code": code}).encode())
            raise HTTPError(url, status, "", headers, body)

        with patch.object(installer, "urlopen", side_effect=respond) as open_url:
            installer.check_intake(origin)

        self.assertEqual([call.args[0].get_full_url() for call in open_url.call_args_list], [heartbeat, events])

    def test_failed_intake_preflight_leaves_cluster_untouched(self):
        with (
            patch.object(installer, "cluster_values", return_value={}),
            patch.object(installer, "run") as run,
            patch.object(installer, "check_intake", side_effect=installer.InstallError("intake is unavailable")),
            patch.object(installer, "prepare_secret") as prepare_secret,
        ):
            with self.assertRaisesRegex(installer.InstallError, "intake is unavailable"):
                installer.install(self.arguments())

        prepare_secret.assert_not_called()
        self.assertEqual([call.args[0][1] for call in run.call_args_list], ["template", "template"])


if __name__ == "__main__":
    unittest.main()
