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

    def artifact(self, events):
        with TemporaryDirectory() as root:
            log = Path(root) / "events.jsonl"
            report = Path(root) / "report"
            log.write_text("\n".join(map(json.dumps, events)))
            label = write_artifact(report, [log])
            return report.read_text(), label

    def test_failed_subtest_location_precedes_parent_setup_and_teardown(self):
        parent = "TestSecurityAgentTriggerKeyPostgres"
        child = parent + "/soft-delete"
        events = [
            {"Test": parent, "Action": "output", "Output": "  setup_test.go:410: registered fingerprint"},
            {"Test": child, "Action": "output", "Output": "  security_agent_trigger_key_postgres_test.go:132: 404 private body"},
            {"Test": parent, "Action": "output", "Output": "  postgres_integration_test.go:1409: PostgreSQL teardown"},
            {"Test": child, "Action": "fail"},
            {"Test": parent, "Action": "fail"},
        ]
        report, label = self.artifact(events)
        self.assertEqual(report, parent + " security_agent_trigger_key_postgres_test.go:132 setup_test.go:410 postgres_integration_test.go:1409\n")
        self.assertEqual(label, parent + "-security_agent_trigger_key_postgres_test-go-132")

    def test_nested_and_interleaved_failures_exclude_passing_tests_and_other_packages(self):
        group = "TestScope/private-group"
        child = group + "/private-case"
        events = [
            {"Package": "a", "Test": group, "Action": "output", "Output": " setup.go:12: private"},
            {"Package": "a", "Test": child, "Action": "output", "Output": " inner_test.go:23: assertion"},
            {"Package": "b", "Test": child, "Action": "output", "Output": " other_test.go:34: fixture"},
            {"Package": "b", "Test": child, "Action": "pass"},
            {"Package": "a", "Test": group + "/skip", "Action": "output", "Output": " skip_test.go:1: skip"},
            {"Package": "a", "Test": group + "/skip", "Action": "skip"},
            {"Package": "a", "Test": "TestSibling/case", "Action": "output", "Output": " sibling_test.go:45: assertion"},
            {"Package": "a", "Test": "TestSibling/case", "Action": "fail"},
            {"Package": "a", "Test": group, "Action": "fail"},
            {"Package": "a", "Test": child, "Action": "fail"},
            {"Package": "a", "Test": "TestScope", "Action": "fail"},
        ]
        report, _ = self.artifact(events)
        self.assertEqual(report, "TestSibling sibling_test.go:45\nTestScope inner_test.go:23 setup.go:12\n")

    def test_label_fits_both_full_names_before_sharing_space_for_assertion_sites(self):
        first = "TestSecurityAgentExistingTestPublicComposedProofPostgres"
        second = "TestSecurityAgentTriggerKeyPostgres"
        first_sites = [
            "security_agent_existing_test_prepared_dispatch_postgres_test.go:436",
            "security_agent_test_client_postgres_test.go:140",
        ]
        second_site = "trigger_test.go:132"
        events = []
        for name, sites in [(first, first_sites), (second, [second_site])]:
            for site in sites:
                events.append({"Test": name + "/private-case", "Action": "output", "Output": f"  {site}: private value"})
            events.append({"Test": name + "/private-case", "Action": "fail"})
            events.append({"Test": name, "Action": "fail"})
        report, label = self.artifact(events)
        self.assertEqual(report, f"{first} {' '.join(first_sites)}\n{second} {second_site}\n")
        self.assertEqual(label, f"{first}-{second}-security_agent_existing_test_prepared_dispatch_postgres_test-go-436-trigger_test-go-132")
        self.assertLessEqual(len(label), 190)

    def test_label_skips_tokens_that_do_not_fit_and_keeps_three_complete_names(self):
        names = ["Test" + "A" * 130, "Test" + "B" * 90, "TestShort", "TestThird", "TestFourth"]
        events = [
            {"Test": names[0], "Action": "output", "Output": "  " + "x" * 100 + ".go:1: private"},
            {"Test": names[0], "Action": "output", "Output": "  short.go:12: private"},
            *[{"Test": name, "Action": "fail"} for name in names],
        ]
        report, label = self.artifact(events)
        self.assertEqual(label, names[0] + "-TestShort-TestThird-short-go-12")
        self.assertIn(names[1] + "\n", report)
        self.assertIn("TestFourth\n", report)

    def test_top_level_test_retains_bounded_distinct_locations_including_the_assertion(self):
        events = [
            {"Test": "TestSetup", "Action": "output", "Output": f" setup.go:{line}: fixture"}
            for line in range(1, 10)
        ]
        events += [
            {"Test": "TestSetup", "Action": "output", "Output": " assertion_test.go:23: private"},
            {"Test": "TestSetup", "Action": "output", "Output": " cleanup.go:4: cleanup"},
            {"Test": "TestSetup", "Action": "output", "Output": " cleanup.go:4: cleanup again"},
            {"Test": "TestSetup", "Action": "fail"},
        ]
        report, label = self.artifact(events)
        self.assertEqual(report, "TestSetup setup.go:6 setup.go:7 setup.go:8 setup.go:9 assertion_test.go:23 cleanup.go:4\n")
        self.assertIn("assertion_test-go-23", label)
