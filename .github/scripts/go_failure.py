"""Summarize failed Go tests for the Actions checks list without copying test data."""

import argparse
import json
import re
import sys
from collections import deque
from pathlib import Path


MAX_LOCATIONS = 6
LOCATION = re.compile(r"^\s*(?:[.\w/-]+/)?([A-Za-z0-9_]{1,252}\.go):([0-9]{1,8})(?::|\s)")


def summarize(lines):
    failures = []
    build_locations = []
    test_locations = {}
    for line in lines:
        try:
            event = json.loads(line)
        except ValueError:
            event = {}
        if not isinstance(event, dict):
            continue
        test = event.get("Test", "")
        if event.get("Action") == "fail" and re.fullmatch(r"Test[A-Za-z0-9_]+(?:/[A-Za-z0-9_.-]+)*", test):
            failures.append(test)
        output = event.get("Output", "") if event else line
        match = re.search(r"(?:^|\s)([\w./-]+\.go:\d+(?::\d+)?):", output)
        if match:
            location = match[1].rsplit("/", 1)[-1]
            if test:
                test_locations.setdefault(test, []).append(location)
            else:
                build_locations.append(location)
    locations = [loc for test in failures for loc in test_locations.get(test, [])]
    parts = list(dict.fromkeys(failures[:3] + (locations + build_locations)[:6]))
    return ", ".join(parts)[:208]


def write_artifact(destination, inputs):
    # Only Go identifiers and basenames with line numbers enter the artifact.
    # Subtest parameters and assertion text can contain request data.
    failures = {}
    build_location = None
    for source in inputs:
        if not source.is_file():
            continue
        active_locations = {}
        with source.open(encoding="utf-8", errors="replace") as stream:
            for line in stream:
                try:
                    event = json.loads(line)
                except ValueError:
                    continue
                if not isinstance(event, dict):
                    continue
                test = event.get("Test", "")
                package = event.get("Package", "")
                if not isinstance(test, str) or not isinstance(package, str):
                    continue
                name = test.partition("/")[0]
                if test and not re.fullmatch(r"Test[A-Za-z0-9_]{1,160}", name):
                    continue
                key = (package, test)
                action = event.get("Action")
                if action == "run":
                    active_locations.pop(key, None)
                output = event.get("Output")
                location = LOCATION.match(output) if isinstance(output, str) else None
                if location:
                    value = f"{location[1]}:{location[2]}"
                    if name:
                        recent = active_locations.setdefault(key, deque(maxlen=MAX_LOCATIONS))
                        if value not in recent:
                            recent.append(value)
                    elif build_location is None:
                        build_location = value
                if name and action in ("pass", "skip", "fail"):
                    recent = active_locations.pop(key, ())
                    if action == "fail":
                        # Parent tests also fail when a child fails. Their output often
                        # includes unrelated fixture setup and teardown locations.
                        ranked = failures.setdefault(name, {})
                        depth = test.count("/")
                        for value in recent:
                            ranked[value] = max(depth, ranked.get(value, 0))
                        failures[name] = dict(sorted(ranked.items(), key=lambda item: -item[1])[:MAX_LOCATIONS])
    records = []
    label_records = []
    for name, locations in failures.items():
        records.append(" ".join([name, *locations]))
        # Use the short Actions label for the deepest failing tests' sites.
        deepest = max(locations.values(), default=0)
        primary = [location for location, depth in locations.items() if depth == deepest]
        label_records.append(" ".join([name, *primary]))
    if build_location:
        records.append("build " + build_location)
        label_records.append("build " + build_location)
    destination.write_text("\n".join(records or ["setup-or-unnamed-failure"]) + "\n", encoding="utf-8")
    return re.sub(r"[^A-Za-z0-9_-]", "-", "-".join(label_records[:3]))[:190] or "setup-or-unnamed-failure"


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifact", type=Path)
    parser.add_argument("inputs", type=Path, nargs="*")
    args = parser.parse_args()
    if args.artifact is None:
        print("failure=" + summarize(sys.stdin))
    else:
        print("label=" + write_artifact(args.artifact, args.inputs))
