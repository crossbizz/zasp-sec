import json
import subprocess
import unittest
from unittest.mock import patch

import dashboard_smoke as smoke


class PostgresImageAcquisition(unittest.TestCase):
    def test_failed_primary_uses_verified_mirror_digest_in_the_ready_pod(self):
        primary, mirror = [repo + "@" + smoke.POSTGRES_DIGEST for repo in smoke.POSTGRES_REPOSITORIES]
        pulls, inspections, pods = [], [], []

        def run(*args, data=None, timeout=360):
            if "pull" in args:
                pulls.append(args[-1])
                if args[-1] == primary:
                    raise smoke.ProbeFailure("registry unavailable")
            if "inspecti" in args:
                inspections.append(args[-1])
                return json.dumps({"status": {"repoDigests": [mirror]}}).encode()
            if "apply" in args:
                applied = json.loads(data)
                if applied["kind"] == "Pod":
                    pods.append(applied)
            if "wait" in args:
                self.assertIn("--for=condition=Ready", args)
                self.assertIn("pod/postgres", args)
                raise RuntimeError("reached the PostgreSQL readiness check")
            return b""

        with patch.object(smoke.shutil, "which", return_value="installed"), patch.object(smoke, "command", side_effect=run), \
                patch.object(smoke, "checking"), patch.object(smoke, "job_failure"):
            with self.assertRaisesRegex(RuntimeError, "reached the PostgreSQL readiness check"):
                smoke.main()
        self.assertEqual(pulls, [primary, mirror])
        self.assertEqual(inspections, [mirror])
        self.assertEqual(len(pods), 1)
        container, = pods[0]["spec"]["containers"]
        self.assertEqual((container["image"], container["imagePullPolicy"]), (mirror, "Never"))
        self.assertEqual(container["readinessProbe"]["exec"]["command"], ["pg_isready", "-U", "nango"])

    def test_chart_preload_requests_the_chart_digest_and_requires_an_official_pin(self):
        digest = "sha256:" + "a" * 64
        repository = smoke.POSTGRES_REPOSITORIES[0]
        with patch.object(smoke, "preload_postgres", return_value=repository + "@" + digest) as preload:
            result = smoke.preload_chart_postgres("test", repository + ":18.3@" + digest)
            self.assertEqual(result, repository + "@" + digest)
            for invalid in (repository + ":18.3", repository + "@sha256:bad", "other/postgres@" + digest):
                with self.subTest(image=invalid), self.assertRaisesRegex(smoke.ProbeFailure, "pinned official"):
                    smoke.preload_chart_postgres("test", invalid)
            preload.assert_called_once_with("test", digest)

    def test_refuses_wrong_digest_or_repository(self):
        first, second = smoke.POSTGRES_REPOSITORIES
        for wrong in (first + "@sha256:" + "0" * 64, second + "@" + smoke.POSTGRES_DIGEST):
            with self.subTest(wrong=wrong), patch.object(smoke, "checking"), patch.object(smoke, "command", side_effect=[
                b"pulled", json.dumps({"status": {"repoDigests": [wrong]}}).encode(),
            ]):
                with self.assertRaisesRegex(smoke.ProbeFailure, "requested repository digest"):
                    smoke.preload_postgres("test")

    def test_both_registries_unavailable(self):
        with patch.object(smoke, "checking"), patch.object(smoke.time, "sleep") as sleep, patch.object(
            smoke, "command", side_effect=[smoke.ProbeFailure("pull failed"), subprocess.TimeoutExpired("pull", 70)] * 2,
        ) as run:
            with self.assertRaisesRegex(smoke.ProbeFailure, "two attempts each"):
                smoke.preload_postgres("test")
        sleep.assert_called_once_with(3)
        self.assertEqual(len(run.call_args_list), 4)
        for call, repository in zip(run.call_args_list, smoke.POSTGRES_REPOSITORIES * 2):
            self.assertEqual(call.args, ("docker", "exec", "test-control-plane", "crictl", "pull",
                                         "--pull-timeout=60s", repository + "@" + smoke.POSTGRES_DIGEST))
            self.assertEqual(call.kwargs["timeout"], 70)


if __name__ == "__main__":
    unittest.main()
