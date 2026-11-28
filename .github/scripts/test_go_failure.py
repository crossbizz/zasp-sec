import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from go_failure import summarize, write_artifact


class GoFailureTest(unittest.TestCase):
    def test_reports_test_and_source_location_without_its_values(self):
        lines = [
            json.dumps({"Action": "output", "Test": "TestConfiguration/case_1", "Output": "    config_test.go:19: secret-value"}),
            json.dumps({"Action": "fail", "Test": "TestConfiguration/case_1"}),
            json.dumps({"Action": "fail", "Test": "arbitrary data"}),
            json.dumps({"Action": "output", "Test": "TestSkipped", "Output": "    skipped_test.go:39: optional"}),
            json.dumps({"Action": "skip", "Test": "TestSkipped"}),
            "./worker/client.go:7:2: compiler details",
        ]
        self.assertEqual(summarize(lines), "TestConfiguration/case_1, config_test.go:19, client.go:7:2")

    def test_ignores_unrecognized_output(self):
        self.assertEqual(summarize(["stdout from a test", json.dumps({"Action": "pass"})]), "")

    def test_artifact_reports_only_failed_top_level_names_and_source_coordinates(self):
        events = [
            {"Action": "output", "Test": "TestPairing/private_email", "Output": "  ./sensor_test.go:42: account=private_email"},
            {"Action": "fail", "Test": "TestPairing/private_email"},
            {"Action": "fail", "Test": "TestPairing"},
            {"Action": "fail", "Test": "malformed data"},
            {"Action": "fail", "Test": 123},
            {"Action": "output", "Output": "./generated/config.go:9:2: private_value"},
            {"Action": "output", "Test": "TestPassed", "Output": " passed_test.go:7: private_value"},
        ]
        with TemporaryDirectory() as root:
            log = Path(root) / "run.log"
            report = Path(root) / "report"
            log.write_text("invalid JSON\n" + "\n".join(map(json.dumps, events)))
            label = write_artifact(report, [log, Path(root) / "absent"])
            self.assertEqual(report.read_text(), "TestPairing sensor_test.go:42\nbuild config.go:9\n")
            self.assertRegex(label, r"^[A-Za-z0-9_-]{1,190}$")
            self.assertNotIn("private", label)

    def test_artifact_reports_setup_failure_when_no_go_events_exist(self):
        with TemporaryDirectory() as root:
            report = Path(root) / "report"
            self.assertEqual(write_artifact(report, [Path(root) / "absent"]), "setup-or-unnamed-failure")
            self.assertEqual(report.read_text(), "setup-or-unnamed-failure\n")
