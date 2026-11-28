"""Run the reviewed defensive API tests assigned to one historical durable shard."""

import argparse
import json
import os
import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
INVENTORY = Path(__file__).with_name("defensive_api_inventory.txt")
PACKAGE = "github.com/zasp-ai/zasp-sec/services/platform/apiserver"
COUNTS = (20, 21, 21, 20, 20, 20, 20, 20)
DEFENSIVE = re.compile(
    r"Test(?:Runtime(?:Session|EnrollmentPairing|CandidateAuthority|CorrelationRouting|Sandbox|Precision)"
    r"|Sensor|Reconciliation(?:LanePlan|Maintenance)|ConnectorAuthorizationPostgresReconciliationIndexes)[A-Za-z0-9_]*"
)


def selection(shard, manifest):
    names = []
    positions = set()
    seen = set()
    for line in manifest.splitlines():
        if line.startswith("#"):
            continue
        ordinal, name = line.split()
        position = int(ordinal)
        if not 0 <= position < 894 or not DEFENSIVE.fullmatch(name) or position in positions or name in seen:
            raise ValueError("Invalid defensive API inventory")
        seen.add(name)
        positions.add(position)
        if position % 8 == shard:
            names.append(name)
    if len(names) != COUNTS[shard]:
        raise ValueError("Defensive API shard count changed")
    return names


def result(events, names):
    passed, failed, skipped = set(), [], []
    package_passed = False
    selected = set(names)
    for line in events:
        try:
            event = json.loads(line)
        except ValueError:
            continue
        if not isinstance(event, dict) or event.get("Package") != PACKAGE:
            continue
        case = event.get("Test", "").split("/", 1)[0]
        action = event.get("Action")
        if case in selected:
            if action == "fail" and case not in failed:
                failed.append(case)
            if action == "skip" and case not in skipped:
                skipped.append(case)
            if action == "pass" and event["Test"] == case:
                passed.add(case)
        elif not case and action == "pass":
            package_passed = True
    names = list(dict.fromkeys(failed + skipped + sorted(selected - passed)))
    return names, package_passed


def failure_label(names):
    # Inputs are names drawn from the checked-in inventory, never subtest parameters.
    return "-".join(names[:2])[:175] or "package"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("shard", type=int, choices=range(8))
    parser.add_argument("expected_count", type=int)
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    names = selection(args.shard, INVENTORY.read_text())
    if args.expected_count != len(names):
        parser.error("Advertised defensive API count differs from the inventory")
    pattern = "^(" + "|".join(names) + ")$"
    args.directory.mkdir(exist_ok=True, parents=True)
    # Only reviewed top-level identifiers are published. Raw events and compiler
    # output stay on the ephemeral runner, including output from nested fixtures.
    with (args.directory / "events.jsonl").open("w+") as stream:
        run = subprocess.run([
            "go", "test", "-C", str(ROOT / "services/platform"), "-race", "-count=1",
            "-timeout=50m", "-json", "-run", pattern, "./apiserver",
        ], stdout=stream, stderr=subprocess.STDOUT)
        stream.seek(0)
        missing, package_passed = result(stream, names)
    if run.returncode or missing or not package_passed:
        (args.directory / "failed-tests.txt").write_text("".join(name + "\n" for name in missing))
        if output := os.environ.get("GITHUB_OUTPUT"):
            with open(output, "a", encoding="utf-8") as github_output:
                github_output.write(f"failure_label={failure_label(missing)}\n")
        for name in missing:
            print(f"::error::{name}")
        return 1
    print(f"Defensive API shard {args.shard} passed all {len(names)} tests.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
