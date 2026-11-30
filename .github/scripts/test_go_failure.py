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

    def artifact(self, events, tracked_tests=()):
        with TemporaryDirectory() as root:
            log = Path(root) / "events.jsonl"
            report = Path(root) / "report"
            log.write_text("\n".join(map(json.dumps, events)))
            label = write_artifact(report, [log], tracked_tests)
            return report.read_text(), label

    def test_tracked_assertion_survives_noisy_logs_and_is_first_in_the_label(self):
        with TemporaryDirectory() as root:
            source = Path(root) / "widget_test.go"
            source.write_text('t.Errorf("private assertion")\n' + 't.Logf("private log")\n' * 8)
            events = [{"Test": "TestWidget", "Action": "output", "Output": f"  widget_test.go:{line}: private"}
                      for line in range(1, 10)]
            events.append({"Test": "TestWidget", "Action": "fail"})
            report, label = self.artifact(events, [source])
            self.assertEqual(label, "TestWidget-widget_test-go-1")
            self.assertEqual(report.split(), ["TestWidget", "widget_test.go:1",
                                               *[f"widget_test.go:{line}" for line in range(5, 10)]])

    def test_ambiguous_source_keeps_the_observed_order(self):
        with TemporaryDirectory() as root:
            paths = []
            for directory, call in [("first", "Fatal"), ("second", "Log")]:
                folder = Path(root) / directory
                folder.mkdir()
                source = folder / "shared_test.go"
                source.write_text(f't.{call}("private")\n')
                paths.append(source)
            events = [{"Test": "TestWidget", "Action": "output", "Output": f"  {file}:1: private"}
                      for file in ["helper.go", "shared_test.go"]]
            events.append({"Test": "TestWidget", "Action": "fail"})
            report, label = self.artifact(events, paths)
            self.assertEqual(report, "TestWidget helper.go:1 shared_test.go:1\n")
            self.assertEqual(label, "TestWidget-helper-go-1-shared_test-go-1")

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

    def test_go_alarm_without_individual_fail_events_reports_scoped_active_names(self):
        events = [
            {"Action": "start", "Package": "a"},
            {"Action": "run", "Package": "a", "Test": "TestPaused"},
            {"Action": "pause", "Package": "a", "Test": "TestPaused"},
            {"Action": "run", "Package": "b", "Test": "TestOther"},
            {"Action": "run", "Package": "a", "Test": "TestClock"},
            {"Action": "run", "Package": "a", "Test": "TestClock/private-account"},
            {"Action": "output", "Package": "a", "Test": "TestClock/private-account", "Output": "panic: test timed out after 1h15m0s\n"},
            {"Action": "output", "Package": "a", "Test": "TestClock/private-account", "Output": "\trunning tests:\n"},
            {"Action": "output", "Package": "a", "Test": "TestClock/private-account", "Output": "\t\tTestClock/private-account (5s)\n"},
            {"Action": "output", "Package": "a", "Test": "TestClock/private-account", "Output": "goroutine 8 [running]:\n"},
            {"Action": "output", "Package": "a", "Test": "TestClock/private-account", "Output": "testing.(*M).startAlarm.func1()\n"},
            {"Action": "fail", "Package": "a", "Elapsed": 4500.1},
            {"Action": "pass", "Package": "b", "Test": "TestOther"},
            {"Action": "pass", "Package": "b"},
        ]
        self.assertEqual(self.artifact(events), ("package-timeout TestClock\n", "package-timeout-TestClock"))

    def test_package_failure_and_truncated_stream_are_distinct_from_an_alarm(self):
        events = [
            {"Action": "run", "Test": "TestPassed"},
            {"Action": "output", "Test": "TestPassed", "Output": "panic: test timed out after 150ms\n"},
            {"Action": "pass", "Test": "TestPassed"},
            {"Action": "run", "Test": "TestExit"},
            {"Action": "output", "Test": "TestExit", "Output": "  duration 75m: child reported panic: test timed out after 75m0s\n"},
            {"Action": "output", "Test": "TestExit", "Output": "panic: test timed out after 75m0s\n"},
            {"Action": "run", "Test": "TestExit/private"},
        ]
        self.assertEqual(self.artifact(events), ("package-incomplete TestExit\n", "package-incomplete-TestExit"))
        self.assertEqual(self.artifact(events + [{"Action": "fail", "Elapsed": 4500}]),
                         ("package-failure TestExit\n", "package-failure-TestExit"))

    def test_other_panic_reports_no_message_parameters_or_arbitrary_timeout_duration(self):
        for output in ["panic: private-assertion [recovered, repanicked]\n",
                       "panic: test timed out after private-duration\n"]:
            with self.subTest(output=output):
                events = [
                    {"Action": "run", "Test": "TestPanic"},
                    {"Action": "run", "Test": "TestPanic/private"},
                    {"Action": "fail", "Test": "TestPanic/private"},
                    {"Action": "output", "Test": "TestPanic", "Output": output},
                    {"Action": "output", "Test": "TestPanic", "Output": "goroutine 2 [running]:\n"},
                    {"Action": "fail", "Test": "TestPanic"},
                    {"Action": "fail"},
                ]
                self.assertEqual(self.artifact(events), ("TestPanic\npackage-panic TestPanic\n", "package-panic-TestPanic"))

    def test_ordinary_failure_and_failed_build_keep_existing_diagnostics(self):
        events = [
            {"Action": "run", "Test": "TestAssertion"},
            {"Action": "fail", "Test": "TestAssertion"},
            {"Action": "fail"},
            {"Action": "start"},
            {"Action": "build-output", "Output": "./src/config.go:17:2: private compiler detail"},
            {"Action": "fail", "FailedBuild": "private-package"},
        ]
        self.assertEqual(self.artifact(events), ("TestAssertion\nbuild config.go:17\n", "TestAssertion-build-config-go-17"))

    def test_package_diagnostics_bound_the_number_of_records_and_identifiers(self):
        events = []
        for index in range(8):
            events.append({"Action": "start"})
            for active in range(5):
                events.append({"Action": "run", "Test": f"TestRun{index}_{active}"})
            events.append({"Action": "fail"})
        report, label = self.artifact(events)
        self.assertEqual(len(report.splitlines()), 6)
        for line in report.splitlines():
            self.assertEqual(len(line.split()), 4)
        self.assertEqual(label, "package-failure-TestRun0_0-TestRun0_1-TestRun0_2")
