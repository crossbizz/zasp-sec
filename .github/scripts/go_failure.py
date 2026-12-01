"""Summarize failed Go tests for the Actions checks list without copying test data."""

import argparse
import json
import re
import subprocess
import sys
from functools import lru_cache
from itertools import chain, islice, zip_longest
from pathlib import Path


MAX_LOCATIONS = 6
MAX_LABEL_LENGTH = 190
MAX_PACKAGE_DIAGNOSTICS = 6
MAX_REPORTED_TESTS = 3
LOCATION = re.compile(r"^\s*(?:[.\w/-]+/)?([A-Za-z0-9_]{1,252}\.go):([0-9]{1,8})(?::|\s)")
TIMEOUT_PANIC = re.compile(r"panic: test timed out after (?:[0-9]+(?:\.[0-9]+)?(?:ns|µs|ms|s|m|h))+\r?\n?")
GOROUTINE_HEADER = re.compile(r"goroutine [0-9]+ \[[^\r\n\]]+\]:\r?\n?")
TEST_CALL = re.compile(rb"\s*t\.(Fatalf?|Errorf?|Logf?)\(")


def source_ranking(tracked_tests):
    # Go output often contains only a basename. Leave ambiguous filenames unranked.
    files = {}
    for path in tracked_tests:
        files[path.name] = None if path.name in files else path

    @lru_cache(maxsize=512)
    def rank(filename, number):
        path = files.get(filename)
        if not path or number < 1 or path.is_symlink():
            return 0
        try:
            with path.open("rb") as source:
                call = TEST_CALL.match(next(islice(source, number - 1, number), b""))
        except OSError:
            return 0
        if not call:
            return 0
        return -1 if call[1].startswith(b"Log") else 1

    return rank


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


class PackageRun:
    def __init__(self):
        self.active = {}
        self.had_failed_test = False
        self.panic = ()
        self.panic_test = ""
        self.panic_confirmed = False

    def observe(self, test, name, action, output):
        if name and test == name:
            if action in ("run", "cont"):
                self.active[name] = None
            elif action in ("pass", "skip", "fail", "pause"):
                self.active.pop(name, None)
        if name and action == "fail":
            self.had_failed_test = True
        if action == "output" and isinstance(output, str) and output.startswith("panic: "):
            reason = "package-timeout" if TIMEOUT_PANIC.fullmatch(output) else "package-panic"
            names = dict.fromkeys(chain([name] if name else [], islice(self.active, MAX_REPORTED_TESTS)))
            self.panic = (reason, *islice(names, MAX_REPORTED_TESTS))
            self.panic_test = test
            self.panic_confirmed = False
        elif self.panic and not self.panic_confirmed and test == self.panic_test and action == "output" and isinstance(output, str):
            # Tests can print panic headers. Confirm the corresponding Go runtime trace.
            if self.panic[0] == "package-timeout":
                self.panic_confirmed = output.rstrip("\r\n") == "testing.(*M).startAlarm.func1()"
            else:
                self.panic_confirmed = bool(GOROUTINE_HEADER.fullmatch(output))
        elif test and action in ("pass", "skip") and test == self.panic_test:
            # A passing test can print a panic-looking line as ordinary output.
            self.panic = ()

    def diagnostic(self, incomplete=False):
        if self.panic and self.panic_confirmed:
            return self.panic
        if self.active or (not incomplete and not self.had_failed_test):
            reason = "package-incomplete" if incomplete else "package-failure"
            return (reason, *islice(self.active, MAX_REPORTED_TESTS))
        return ()


def artifact_label(failures, build_location, diagnostics):
    parts = []
    location_groups = []

    def add(value):
        part = re.sub(r"[^A-Za-z0-9_-]", "-", value)
        if part in parts or len("-".join([*parts, part])) > MAX_LABEL_LENGTH:
            return False
        parts.append(part)
        return True

    for reason, *_ in diagnostics:
        add(reason)
    active = (name for _, *names in diagnostics for name in names)
    for name in chain(active, failures):
        if add(name):
            locations = failures.get(name, {})
            best = max(locations.values(), default=None)
            location_groups.append([site for site, rank in locations.items() if rank == best])
            if len(location_groups) == MAX_REPORTED_TESTS:
                break
    if build_location and len(location_groups) < MAX_REPORTED_TESTS:
        location_groups.append(["build " + build_location])

    # Give each named failure a turn before adding a second site for any of them.
    for sites in zip_longest(*location_groups):
        for site in sites:
            if site:
                add(site)
    return "-".join(parts) or ("build" if build_location else "setup-or-unnamed-failure")


def write_artifact(destination, inputs, tracked_tests=()):
    # Only Go identifiers and basenames with line numbers enter the artifact.
    # Subtest parameters and assertion text can contain request data.
    failures = {}
    diagnostics = {}
    build_location = None
    site_rank = source_ranking(tracked_tests)

    def record(diagnostic):
        if diagnostic and len(diagnostics) < MAX_PACKAGE_DIAGNOSTICS:
            diagnostics[diagnostic] = None

    for source in inputs:
        if not source.is_file():
            continue
        active_locations = {}
        packages = {}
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
                output = event.get("Output")
                if not test and action == "start" and package in packages:
                    record(packages.pop(package).diagnostic(incomplete=True))
                if package not in packages:
                    packages[package] = PackageRun()
                run = packages[package]
                run.observe(test, name, action, output)
                if not test and action in ("pass", "skip", "fail"):
                    if action == "fail" and not event.get("FailedBuild"):
                        record(run.diagnostic())
                    del packages[package]
                if action == "run":
                    active_locations.pop(key, None)
                location = LOCATION.match(output) if isinstance(output, str) else None
                if location:
                    value = f"{location[1]}:{location[2]}"
                    if name:
                        recent = active_locations.setdefault(key, {})
                        if value not in recent:
                            recent[value] = site_rank(location[1], int(location[2]))
                            if len(recent) > MAX_LOCATIONS:
                                del recent[min(recent, key=recent.get)]
                    elif build_location is None:
                        build_location = value
                if name and action in ("pass", "skip", "fail"):
                    recent = active_locations.pop(key, {})
                    if action == "fail":
                        # Parent tests also fail when a child fails. Their output often
                        # includes unrelated fixture setup and teardown locations.
                        ranked = failures.setdefault(name, {})
                        depth = test.count("/")
                        for value, priority in recent.items():
                            rank = (priority, depth)
                            ranked[value] = max(rank, ranked.get(value, rank))
                        failures[name] = dict(sorted(ranked.items(), key=lambda item: item[1], reverse=True)[:MAX_LOCATIONS])
        for run in packages.values():
            record(run.diagnostic(incomplete=True))
    records = []
    for name, locations in failures.items():
        records.append(" ".join([name, *locations]))
    if build_location:
        records.append("build " + build_location)
    records.extend(" ".join(diagnostic) for diagnostic in diagnostics)
    destination.write_text("\n".join(records or ["setup-or-unnamed-failure"]) + "\n", encoding="utf-8")
    return artifact_label(failures, build_location, diagnostics)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifact", type=Path)
    parser.add_argument("inputs", type=Path, nargs="*")
    args = parser.parse_args()
    if args.artifact is None:
        print("failure=" + summarize(sys.stdin))
    else:
        root = Path(__file__).resolve().parents[2]
        try:
            entries = subprocess.check_output(["git", "ls-files", "-z", "--", "*_test.go"], cwd=root, stderr=subprocess.DEVNULL)
        except (OSError, subprocess.CalledProcessError):
            entries = b""
        tracked = (root / name for name in entries.decode(errors="surrogateescape").split("\0") if name)
        print("label=" + write_artifact(args.artifact, args.inputs, tracked))
