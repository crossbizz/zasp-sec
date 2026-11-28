"""Summarize failed Go tests for the Actions checks list without copying test data."""

import argparse
import json
import re
import sys
from pathlib import Path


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
    locations = {}
    build_location = None
    for source in inputs:
        if not source.is_file():
            continue
        with source.open(encoding="utf-8", errors="replace") as stream:
            for line in stream:
                try:
                    event = json.loads(line)
                except ValueError:
                    continue
                if not isinstance(event, dict):
                    continue
                test = event.get("Test", "")
                if not isinstance(test, str):
                    continue
                name = test.partition("/")[0]
                if name and not re.fullmatch(r"Test[A-Za-z0-9_]{1,160}", name):
                    continue
                if name and event.get("Action") == "fail":
                    failures.setdefault(name, None)
                output = event.get("Output")
                if not isinstance(output, str):
                    continue
                location = re.match(r"^\s*(?:[.\w/-]+/)?([A-Za-z0-9_]+\.go):(\d{1,8})(?::|\s)", output)
                if location:
                    value = f"{location[1]}:{location[2]}"
                    if name:
                        locations.setdefault(name, value)
                    elif build_location is None:
                        build_location = value
    records = [" ".join(filter(None, (name, locations.get(name)))) for name in failures]
    if build_location:
        records.append("build " + build_location)
    if not records:
        records.append("setup-or-unnamed-failure")
    destination.write_text("\n".join(records) + "\n", encoding="utf-8")
    return re.sub(r"[^A-Za-z0-9_-]", "-", "-".join(records[:3]))[:190]


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifact", type=Path)
    parser.add_argument("inputs", type=Path, nargs="*")
    args = parser.parse_args()
    if args.artifact is None:
        print("failure=" + summarize(sys.stdin))
    else:
        print("label=" + write_artifact(args.artifact, args.inputs))
