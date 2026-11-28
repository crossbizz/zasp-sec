import json
import re
import subprocess
import sys
import unittest

import defensive_api_shards as shards


class DefensiveAPIShards(unittest.TestCase):
    def test_inventory_is_present_in_this_checkout(self):
        source = subprocess.check_output([
            "git", "grep", "-h", "-E", "^func Test", "--", "services/platform/apiserver/*_test.go",
        ], cwd=shards.ROOT, text=True)
        current = set(re.findall(r"^func (Test\w+)\(t \*testing\.T\)", source, re.M))
        manifest = shards.INVENTORY.read_text()
        expected = [name for i in range(8) for name in shards.selection(i, manifest)]
        self.assertEqual(len(set(expected)), sum(shards.COUNTS))
        self.assertFalse(set(expected) - current)

    def verify_historical_assignment(self):
        original = "5e2b8f02682f39c6d304b09a657be4e16dfe4b22"
        declarations = subprocess.check_output([
            "git", "grep", "-h", "-E", "^func Test", original, "--", "services/platform/apiserver/*_test.go",
        ], cwd=shards.ROOT, text=True)
        # Original go test -list expression from the durable-apiserver job.
        listed = re.compile(
            r"^(TestRuntime(Session|EnrollmentPairing|CandidateAuthority|CorrelationRouting|Sandbox|Precision)"
            r"|TestSensor|TestReconciliationLanePlan|TestReconciliationMaintenance"
            r"|TestConnectorAuthorizationPostgresReconciliationIndexes|Test.*SecurityAgent)"
        )
        original_names = sorted(
            name for name in re.findall(r"^func (Test\w+)\(t \*testing\.T\)", declarations, re.M) if listed.match(name)
        )
        self.assertEqual(len(original_names), 894)
        manifest = shards.INVENTORY.read_text()
        for index, count in enumerate(shards.COUNTS):
            with self.subTest(index=index):
                expected = [name for name in original_names[index::8] if shards.DEFENSIVE.fullmatch(name)]
                self.assertEqual(len(expected), count)
                self.assertEqual(shards.selection(index, manifest), expected)

    def test_receipt_requires_the_package_and_every_selected_top_level_test(self):
        cases = ["TestSensorOne", "TestRuntimeSessionTwo"]
        events = [
            {"Action": "pass", "Test": cases[0]},
            {"Action": "skip", "Test": cases[0] + "/private"},
            {"Action": "pass", "Test": cases[1] + "/private"},
            {"Action": "fail", "Test": "TestUnreviewed/secret", "Output": "private assertion"},
            {"Action": "pass"},
        ]
        lines = [json.dumps({"Package": shards.PACKAGE, **event}) for event in events]
        self.assertEqual(shards.result(lines, cases), (cases, True))
        self.assertEqual(shards.result([], cases), (sorted(cases), False))
        passed = [{"Package": shards.PACKAGE, "Test": name, "Action": "pass"} for name in cases]
        self.assertEqual(shards.result(map(json.dumps, passed + [{"Package": shards.PACKAGE, "Action": "pass"}]), cases), ([], True))

    def test_artifact_label_reports_observed_failure_before_unrun_cases(self):
        names = ["TestSensorA", "TestSensorB", "TestSensorC"]
        events = [json.dumps({"Package": shards.PACKAGE, "Action": "fail", "Test": "TestSensorB/private-value"})]
        missing, passed = shards.result(events, names)
        self.assertFalse(passed)
        self.assertEqual(missing, ["TestSensorB", "TestSensorA", "TestSensorC"])
        self.assertEqual(shards.failure_label(missing), "TestSensorB-TestSensorA")
        self.assertLessEqual(len(shards.failure_label(["TestSensor" + "A"*250])), 175)

    def test_manifest_refuses_duplicate_positions_and_unreviewed_families(self):
        manifest = shards.INVENTORY.read_text()
        for invalid in ["1 TestSensorDifferent", "7 TestOtherWorkflow", "900 TestSensorExtra"]:
            with self.assertRaises(ValueError):
                shards.selection(0, manifest + invalid + "\n")


if __name__ == "__main__":
    if sys.argv[1:] == ["--historical"]:
        suite = unittest.TestSuite([DefensiveAPIShards("verify_historical_assignment")])
        raise SystemExit(not unittest.TextTestRunner().run(suite).wasSuccessful())
    unittest.main()
