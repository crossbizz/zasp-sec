"""Exercise the published image verifier against an in-memory container export."""

import io
import json
from pathlib import Path, PurePosixPath
import struct
import subprocess
import sys
import tarfile
import tempfile
import unittest


VERIFIER = Path(__file__).with_name("verify-site-worker-image.py")
SECURITY = "opt/zasp/security"
VENV = f"{SECURITY}/cartography"
PACKAGES = f"{VENV}/lib/python3.13/site-packages"
ELF = b"\x7fELF" + bytes(60)


def library(*, elf_type=3, machine=62, interpreter=False, pie=False):
    # A data-only ELF64 fixture with one loadable segment and a dynamic table.
    count = 3 if interpreter else 2
    dynamic_offset = 64 + count * 56
    size = dynamic_offset + 32
    ident = b"\x7fELF\x02\x01\x01" + bytes(9)
    header = struct.pack("<16sHHIQQQIHHHHHH", ident, elf_type, machine, 1, 0, 64, 0, 0,
                         64, 56, count, 0, 0, 0)
    load = struct.pack("<IIQQQQQQ", 1, 5, 0, 0, 0, size, size, 1)
    dynamic = struct.pack("<IIQQQQQQ", 2, 4, dynamic_offset, dynamic_offset, 0, 32, 32, 8)
    interp = struct.pack("<IIQQQQQQ", 3, 4, 0, 0, 0, 1, 1, 1) if interpreter else b""
    return header + load + dynamic + interp + struct.pack("<QQQQ", 0x6ffffffb, 0x08000000 if pie else 0, 0, 0)


def docker_config():
    return [{
        "Os": "linux", "Architecture": "amd64",
        "Config": {
            "User": "65532:65532", "WorkingDir": "/app", "Entrypoint": ["/app/agentsec-worker"],
            "Cmd": None, "Labels": {"io.zasp.worker.profile": "zasp-site-worker-v1"},
            "Healthcheck": {"Test": ["CMD", "/app/zasp-healthcheck", "http://127.0.0.1:8081/healthz"]},
        },
    }]


def member(name, body=b"", *, kind=tarfile.REGTYPE, mode=0o644, target=""):
    header = tarfile.TarInfo(name)
    header.type = kind
    header.linkname = target
    header.mode = mode
    header.size = len(body)
    return header, body


def wrapper(venv):
    return (
        f"#!/{SECURITY}/{venv}/bin/python\n"
        "import sys\n"
        "from security_worker.__main__ import cli\n"
        "if __name__ == '__main__':\n"
        "    if sys.argv[0].endswith('.exe'):\n"
        "        sys.argv[0] = sys.argv[0][:-4]\n"
        "    sys.exit(cli())\n"
    ).encode()


def add(entries, entry):
    info, _ = entry
    for parent in reversed(PurePosixPath(info.name).parents):
        if str(parent) != "." and str(parent) not in entries:
            entries[str(parent)] = member(str(parent), kind=tarfile.DIRTYPE, mode=0o755)
    entries[info.name] = entry


def rootfs():
    entries = {}

    def link(name, target):
        add(entries, member(name, kind=tarfile.SYMTYPE, mode=0o777, target=target))

    for binary in ("app/agentsec-worker", "app/zasp-healthcheck", "app/zasp-authorization-reconcile",
                   "usr/local/bin/python3.13"):
        add(entries, member(binary, ELF, mode=0o755))
    link("usr/local/bin/python3", "python3.13")
    link("usr/local/bin/python", "python3")
    for venv in ("cartography", "prowler"):
        base = f"{SECURITY}/{venv}"
        link(f"{base}/bin/python", "/usr/local/bin/python")
        link(f"{base}/bin/python3", "python")
        link(f"{base}/bin/python3.13", "python")
        add(entries, member(f"{base}/bin/security-worker", wrapper(venv), mode=0o755))
        for module in ("__main__", f"{venv}_aws"):
            add(entries, member(f"{base}/lib/python3.13/site-packages/security_worker/{module}.py", b"# fixture\n"))
    return entries


def tar_bytes(entries, extras=()):
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w", format=tarfile.PAX_FORMAT) as archive:
        for info, body in (*entries.values(), *extras):
            archive.addfile(info, io.BytesIO(body))
    return output.getvalue()


class WorkerImageTest(unittest.TestCase):
    def verify(self, config=None, entries=None, extras=(), *, success=False, export=None, error=None):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "image.json"
            path.write_text(json.dumps(docker_config() if config is None else config))
            result = subprocess.run(
                [sys.executable, str(VERIFIER), str(path)], cwd=tmp,
                input=tar_bytes(rootfs() if entries is None else entries, extras) if export is None else export,
                capture_output=True, timeout=10, check=False,
            )
        if success:
            self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))
        else:
            self.assertNotEqual(result.returncode, 0, "verifier accepted a modified image")
            self.assertIn(b"Worker image verification failed", result.stderr)
            if error:
                self.assertIn(error.encode(), result.stderr)

    def test_docker_and_skopeo_native_configuration(self):
        self.verify(success=True)
        skopeo = {"os": "linux", "architecture": "arm64", "config": docker_config()[0]["Config"]}
        del skopeo["config"]["Cmd"]
        self.verify(config=skopeo, success=True)

    def test_wrong_configuration_is_refused(self):
        for key, value in (
            ("User", "0:0"), ("User", "65532:0"), ("WorkingDir", "/tmp"), ("Volumes", {"/app": {}}),
            ("Entrypoint", ["/bin/sh"]), ("Cmd", ["unexpected"]),
            ("Healthcheck", {"Test": ["CMD-SHELL", "true"]}),
            ("Healthcheck", {"Test": ["CMD", "/app/agentsec-worker"]}), ("Labels", {}),
        ):
            with self.subTest(key=key, value=value):
                config = docker_config()
                config[0]["Config"][key] = value
                self.verify(config=config)
        self.verify(config=docker_config() * 2)

    def test_missing_replaced_or_extra_programs(self):
        for name in ("app/zasp-healthcheck", f"{VENV}/bin/python3", f"{PACKAGES}/security_worker/__main__.py"):
            with self.subTest(missing=name):
                entries = rootfs()
                del entries[name]
                self.verify(entries=entries)
        for replacement in (
            member("app/agentsec-worker", b"#!/bin/sh\n", mode=0o755),
            member("app/zasp-authorization-reconcile", kind=tarfile.LNKTYPE, target="app/agentsec-worker"),
            member(f"{VENV}/bin/python3", kind=tarfile.SYMTYPE, target="/bin/sh"),
            member(f"{VENV}/bin/security-worker", wrapper("cartography") + b"pass\n", mode=0o755),
            member(VENV, kind=tarfile.SYMTYPE, target="/tmp/other"),
        ):
            with self.subTest(replacement=replacement[0].name):
                entries = rootfs()
                entries[replacement[0].name] = replacement
                self.verify(entries=entries)
        for extra in ("app/extra-tool", "app/.other/tool", f"{VENV}/bin/extra",
                      f"{SECURITY}/other/bin/security-worker"):
            with self.subTest(extra=extra):
                entries = rootfs()
                add(entries, member(extra, ELF, mode=0o755))
                self.verify(entries=entries)

    def test_required_files_and_directories_are_immutable_to_the_runner(self):
        for name, attr, value in (
            ("app", "mode", 0o777), ("app/agentsec-worker", "uid", 65532),
            ("app/zasp-healthcheck", "mode", 0o4755),
            (f"{VENV}/bin", "mode", 0o775), (f"{VENV}/bin/python", "gid", 65532),
            (f"{PACKAGES}/security_worker/cartography_aws.py", "mode", 0o666),
        ):
            with self.subTest(name=name, attr=attr):
                entries = rootfs()
                setattr(entries[name][0], attr, value)
                self.verify(entries=entries)

    def test_removed_console_and_python_packages_stay_absent(self):
        for name in (
            f"{PACKAGES}/shodan/__init__.py", f"{PACKAGES}/Shodan-1.2.dist-info/METADATA",
            f"{PACKAGES}/kingfisher/__init__.py", f"{PACKAGES}/Kingfisher_bin-1.0.dist-info/METADATA",
            f"{PACKAGES}/cartography/__main__.py", f"{PACKAGES}/cartography/rules/cli.py",
            f"{PACKAGES}/cartography/rules/__pycache__/cli.cpython-313.pyc",
            f"{PACKAGES}/dulwich/diffstat.py", f"{PACKAGES}/markdown_it/cli/parse.py",
            f"{PACKAGES}/pagerduty/cli.py", f"{PACKAGES}/websocket/_wsdump.py",
            f"{PACKAGES}/examples/install-on-linode/make_stackscript.py",
            f"{SECURITY}/prowler/lib/python3.13/site-packages/prowler/__main__.py",
        ):
            with self.subTest(name=name):
                entries = rootfs()
                add(entries, member(name, b"# fixture\n"))
                self.verify(entries=entries)

    def test_nested_executables_and_launchers(self):
        for path, body, mode in (
            ("package/bin/unlisted", library(elf_type=2), 0o755),
            ("renamed.so", library(elf_type=2), 0o644),
            ("renamed.so", library(interpreter=True), 0o644),
            ("renamed.so", library(pie=True), 0o644),
            ("extension.so", library(), 0o755),
            ("renamed.so", library(machine=183), 0o644),
            ("truncated.so", library()[:120], 0o644),
            ("data.json", library(), 0o644),
            ("library.so", b"unexpected contents", 0o644),
            ("tool.dat", b"MZ" + bytes(64), 0o644),
            ("tool.dat", bytes.fromhex("cffaedfe") + bytes(32), 0o644),
            ("script.sh", b"#!/bin/sh\n", 0o644),
            ("package/bin/extra", b"#!/usr/bin/python3\n", 0o644),
            ("adapter.py", b"#!/usr/bin/python3\n", 0o755),
            ("data.json", b"{}", 0o755),
            ("security_worker/cartography_aws.py", library(), 0o644),
        ):
            with self.subTest(path=path, mode=mode):
                entries = rootfs()
                add(entries, member(f"{PACKAGES}/{path}", body, mode=mode))
                self.verify(entries=entries)

    def test_shared_libraries_and_imported_source(self):
        entries = rootfs()
        add(entries, member(f"{PACKAGES}/package/extension.abi3.so", library()))
        add(entries, member(f"{PACKAGES}/package.libs/libextension.so.1.2", library()))
        add(entries, member(f"{PACKAGES}/package/parser.py", b"#!/usr/bin/env python3\n"))
        self.verify(entries=entries, success=True)

    def test_ambiguous_tar_members(self):
        for name in ("app/zasp-healthcheck", "../outside", "usr/../../outside", "/absolute"):
            with self.subTest(name=name):
                self.verify(extras=[member(name, ELF, mode=0o755)])
        extended = member("usr/local/example", b"fixture")
        extended[0].pax_headers = {"comment": "x" * (1024 * 1024)}
        self.verify(extras=[extended], error="Oversized worker export metadata")
        longname = member("././@LongLink", b"usr/local/example\0", kind=tarfile.GNUTYPE_LONGNAME)
        self.verify(extras=[longname, extended], error="Oversized worker export metadata")
        alias = member("short", b"fixture")
        alias[0].pax_headers = {"path": "app/zasp-healthcheck"}
        self.verify(extras=[alias], error="Duplicate member")

    def test_tar_links_use_preceding_unprotected_regular_files(self):
        source = member("usr/local/example", b"fixture")
        link = member("usr/local/alias", kind=tarfile.LNKTYPE, target="usr/local/example")
        self.verify(extras=[source, link], success=True)
        self.verify(extras=[link, source], error="Unexpected hard-link target")
        for target in ("usr/local", "missing", "app/agentsec-worker", "usr/local/bin/python"):
            with self.subTest(target=target):
                self.verify(extras=[member("alias", kind=tarfile.LNKTYPE, target=target)],
                            error="Unexpected hard-link target")
        self.verify(extras=[source, member("alias", b"data", kind=tarfile.LNKTYPE, target=source[0].name)],
                    error="Unexpected data")
        long_path = "usr/local/" + "x" * 120
        self.verify(extras=[member(long_path), member("long-link", kind=tarfile.SYMTYPE, target=long_path)],
                    success=True)

    def test_refuses_bad_headers_and_incomplete_or_appended_exports(self):
        valid = tar_bytes(rootfs())
        with tarfile.open(fileobj=io.BytesIO(valid)) as archive:
            last = archive.getmembers()[-1]
            end = last.offset_data + ((last.size + 511) // 512) * 512
        for name, export in (
            ("missing terminator", valid[:end]),
            ("single zero block", valid[:end + 512]),
            ("invalid member header", valid[:end] + b"?" * 512 + bytes(1024)),
            ("second archive", valid + valid),
            ("partial padding", valid + bytes(511)),
        ):
            with self.subTest(name=name):
                self.verify(export=export)


if __name__ == "__main__":
    unittest.main()
