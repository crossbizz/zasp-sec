#!/usr/bin/env python3
"""Verify a stopped site worker's Docker export without extracting or running it."""
import argparse
import hashlib
import json
import re
import struct
import sys
import tarfile
from pathlib import PurePosixPath

MIB = 1024 * 1024
MAX_EXPORT = 16 * 1024 * MIB
SECURITY = "opt/zasp/security"
PROGRAMS = {"app/" + n for n in ("agentsec-worker", "zasp-authorization-reconcile", "zasp-healthcheck")}
PYTHON = "usr/local/bin/python3.13"
WRAPPER_SHA256 = {
    "cartography": "ad038c0abbb36938234497ae0907a7da166f73b89b5c136b0146f9ffeda5aeec",
    "prowler": "a8ba23154bc69d536243b96e71f8f12395c2c6d67f99b515f6a6d7967bb17af7",
}
LINKS = {"usr/local/bin/python": "python3", "usr/local/bin/python3": "python3.13"}
MODULES, WRAPPERS, OPTIONAL_LINKS = set(), {}, {}
for profile, digest in WRAPPER_SHA256.items():
    base = f"{SECURITY}/{profile}"
    prefix = base + "/bin/"
    LINKS.update({prefix + "python": "/usr/local/bin/python", prefix + "python3": "python",
                  prefix + "python3.13": "python"})
    OPTIONAL_LINKS[base + "/lib64"] = "lib"
    WRAPPERS[prefix + "security-worker"] = digest
    MODULES.update(f"{base}/lib/python3.13/site-packages/security_worker/{module}.py"
                   for module in ("__main__", profile + "_aws"))
FILES = PROGRAMS | {PYTHON} | set(LINKS) | MODULES | set(WRAPPERS)
DIRECTORIES = {str(p) for name in FILES for p in PurePosixPath(name).parents if str(p) != "."}
FORBIDDEN_MODULES = {
    "prowler/__main__", "cartography/__main__", "cartography/cli", "cartography/driftdetect/cli",
    "cartography/rules/cli", "dulwich/diffstat", "markdown_it/cli/parse", "pagerduty/cli",
    "websocket/_wsdump", "examples/install-on-linode/make_stackscript",
}
FORBIDDEN_PACKAGES = {"shodan", "kingfisher", "kingfisher-bin"}
SHARED_LIBRARY = re.compile(r"[^/]+\.so(?:\.[0-9]+)*\Z")
FOREIGN_BINARY = {bytes.fromhex(magic) for magic in (
    "feedface", "cefaedfe", "feedfacf", "cffaedfe", "cafebabe", "bebafeca", "cafebabf", "bfbafeca",
)}


def require(test, message):
    if not test:
        raise ValueError(message)


def unique_keys(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "Duplicate image config field")
        result[key] = value
    return result


def verify_config(filename):
    with open(filename, "rb") as src:
        raw = src.read(MIB + 1)
    require(len(raw) <= MIB, "Oversized image config")
    image = json.loads(raw, object_pairs_hook=unique_keys)
    if isinstance(image, list):
        require(len(image) == 1 and isinstance(image[0], dict), "Expected one docker image inspect record")
        system, arch, config = (image[0].get(k) for k in ("Os", "Architecture", "Config"))
    else:
        require(isinstance(image, dict), "Expected a native image config")
        system, arch, config = (image.get(k) for k in ("os", "architecture", "config"))
    require(system == "linux" and arch in ("amd64", "arm64") and isinstance(config, dict),
            "Expected a Linux site worker image config")
    require(config.get("User") == "65532:65532" and config.get("WorkingDir") == "/app" and
            config.get("Entrypoint") == ["/app/agentsec-worker"] and config.get("Cmd") in (None, []) and
            config.get("Volumes") in (None, {}), "Unexpected worker user, workdir, command or volume")
    labels = config.get("Labels")
    require(isinstance(labels, dict) and labels.get("io.zasp.worker.profile") == "zasp-site-worker-v1",
            "Missing site worker profile label")
    health = config.get("Healthcheck")
    require(isinstance(health, dict) and health.get("Test") ==
            ["CMD", "/app/zasp-healthcheck", "http://127.0.0.1:8081/healthz"], "Unexpected worker health check")
    return {"amd64": 62, "arm64": 183}[arch]


class ExportInfo(tarfile.TarInfo):
    # Sparse file maps can be large even when their initial PAX header is small.
    def _proc_gnusparse_10(self, *args):
        raise ValueError("Sparse worker export member")

    _proc_gnusparse_00 = _proc_gnusparse_01 = _proc_gnusparse_10

    @classmethod
    def fromtarfile(cls, archive):
        # TarFile.next() otherwise treats an invalid header after a valid member as EOF.
        try:
            return super().fromtarfile(archive)
        except tarfile.EOFHeaderError:
            raise
        except tarfile.HeaderError as err:
            raise ValueError("Malformed worker export header") from err

    def _proc_member(self, archive):
        # This dispatch sees each physical header, including nested PAX/GNU metadata,
        # before tarfile allocates its body. Some Python versions bypass frombuf().
        if self.type in (tarfile.XHDTYPE, tarfile.XGLTYPE, tarfile.SOLARIS_XHDTYPE,
                         tarfile.GNUTYPE_LONGNAME, tarfile.GNUTYPE_LONGLINK):
            require(0 <= self.size <= 64 * 1024, "Oversized worker export metadata")
        require(self.type not in (tarfile.GNUTYPE_SPARSE, tarfile.XGLTYPE) and 0 <= self.size <= 1024 * MIB,
                "Unsupported or oversized worker export member")
        if self.islnk() or self.issym() or self.isdir():
            require(self.size == 0, "Unexpected data in worker export link or directory")
        return super()._proc_member(archive)


class BoundedStream:
    def __init__(self, source):
        self.source, self.count = source, 0

    def read(self, size):
        require(0 <= size <= MIB, "Unbounded archive read")
        data = self.source.read(size)
        self.count += len(data)
        require(self.count <= MAX_EXPORT, "Worker export exceeds size limit")
        return data


def safe_name(raw):
    name = raw[2:] if raw.startswith("./") else raw
    if raw in (".", "./"):
        return "."
    require(len(name) <= 4096 and all(part not in ("", ".", "..") for part in name.split("/")) and
            "\\" not in name and all(ord(c) >= 32 and ord(c) != 127 for c in name), "Unsafe worker export member path")
    return name


def check_symlink(name, target):
    require(target and len(target) <= 4096 and "\\" not in target and
            all(ord(c) >= 32 and ord(c) != 127 for c in target), "Unsafe worker export symlink")
    depth = 0 if target.startswith("/") else name.count("/")
    for part in target.split("/"):
        if part == "..":
            depth -= 1
            require(depth >= 0, "Worker export symlink escapes the root")
        elif part not in ("", "."):
            depth += 1


def forbidden_module(name):
    # Upstream command modules can also be invoked directly from bytecode.
    rel = name.lower().replace("/dist-packages/", "/site-packages/").partition("/site-packages/")
    if not rel[1]:
        return False
    parts = rel[2].split("/")
    package = parts[0].replace("_", "-")
    if any(package == banned or package.startswith((banned + ".", banned + "-")) for banned in FORBIDDEN_PACKAGES):
        return True
    if any(rel[2].startswith(module + "/") for module in FORBIDDEN_MODULES):
        return True
    if not parts[-1].endswith((".py", ".pyc", ".pyo")):
        return False
    if len(parts) > 1 and parts[-2] == "__pycache__":
        del parts[-2]
    parts[-1] = parts[-1].split(".", 1)[0]
    return "/".join(parts) in FORBIDDEN_MODULES or (len(parts) == 1 and parts[0] in FORBIDDEN_PACKAGES)


def verify_shared_library(stream, header, item, name, machine):
    # A native wheel may contain loadable extensions with nonzero entry addresses.
    # ELF type, interpreter and dynamic flags distinguish ordinary libraries from PIE binaries.
    error = "Unexpected native inventory executable or malformed shared library: " + name
    require(len(header) == 64 and header[:7] == b"\x7fELF\x02\x01\x01", error)
    kind, arch, version = struct.unpack_from("<HHI", header, 16)
    phoff = struct.unpack_from("<Q", header, 32)[0]
    ehsize, phsize, count = struct.unpack_from("<HHH", header, 52)
    table_end = phoff + count * phsize
    require((kind, arch, version, ehsize, phsize) == (3, machine, 1, 64, 56) and
            0 < count <= 256 and 64 <= phoff and table_end <= min(item.size, 64 * 1024), error)
    stream.read(phoff - 64)
    headers = stream.read(count * phsize)
    require(len(headers) == count * phsize, error)
    loaded, dynamic = False, None
    for segment, flags, offset, _, _, size, memsize, _ in struct.iter_unpack("<IIQQQQQQ", headers):
        require(segment != 3 and offset + size <= item.size, error)  # PT_INTERP is for executables.
        if segment == 1:  # PT_LOAD
            require(size <= memsize, error)
            loaded = loaded or bool(size and flags & 1)
        if segment == 2:  # PT_DYNAMIC
            require(dynamic is None and table_end <= offset and 0 < size <= 64 * 1024 and size % 16 == 0, error)
            dynamic = (offset, size)
    require(loaded and dynamic is not None, error)
    # The input is a forward-only Docker export. Skip large library segments in bounded reads.
    remaining = dynamic[0] - table_end
    while remaining:
        chunk = stream.read(min(MIB, remaining))
        require(chunk, error)
        remaining -= len(chunk)
    entries = stream.read(dynamic[1])
    require(len(entries) == dynamic[1], error)
    for tag, value in struct.iter_unpack("<QQ", entries):
        if tag == 0:  # DT_NULL
            return
        require(tag != 0x6ffffffb or not value & 0x08000000, error)  # DT_FLAGS_1 / DF_1_PIE
    raise ValueError(error)


def verify_inventory_file(archive, item, name, machine):
    relative = name[len(SECURITY) + 1:].split("/", 1)[-1]
    require(not item.mode & 0o111, "Unexpected executable permissions in inventory dependencies: " + name)
    require("bin" not in relative.split("/") and not name.lower().endswith((".sh", ".bat", ".cmd", ".ps1", ".exe")),
            "Unexpected inventory launcher: " + name)
    stream = archive.extractfile(item)
    header = stream.read(64)
    if SHARED_LIBRARY.fullmatch(name.rsplit("/", 1)[-1]):
        require(relative.startswith("lib/python3.13/site-packages/"), "Unexpected library location: " + name)
        verify_shared_library(stream, header, item, name, machine)
        return
    require(header[:4] not in FOREIGN_BINARY and
            not header.startswith((b"MZ", b"\x7fELF")), "Unexpected executable in inventory dependencies: " + name)
    if header.startswith(b"#!"):
        require(name.endswith(".py") and re.fullmatch(
            rb"#!\s*(?:/[^\s]+/python[0-9.]*|/usr/bin/env\s+python[0-9.]*)(?:\s+-\w+)?",
            header.split(b"\n", 1)[0].rstrip(b"\r")), "Unexpected inventory script: " + name)


def verify_member(archive, item, name, machine):
    require(not item.sparse and 0 <= item.size <= 1024 * MIB, "Unsupported or oversized archive content")
    require(not forbidden_module(name), "Prohibited Python library or command module in worker export")
    in_app = name == "app" or name.startswith("app/")
    in_security = name == SECURITY or name.startswith(SECURITY + "/")
    if not (in_app or in_security or name in FILES or name in DIRECTORIES):
        return
    require(item.uid == 0 and item.gid == 0 and (item.issym() or item.mode & 0o6022 == 0),
            "Worker path has unsafe ownership or permissions: " + name)
    require(not any(attribute in key for key in item.pax_headers for attribute in
                    ("security.capability", "system.posix_acl_")), "Unexpected capability or ACL: " + name)
    if name in DIRECTORIES:
        require(item.isdir() and item.size == 0 and item.mode & 0o001, "Expected traversable worker directory: " + name)
        return
    if name in LINKS or name in OPTIONAL_LINKS:
        require(item.issym() and item.size == 0 and item.linkname == LINKS.get(name, OPTIONAL_LINKS.get(name)),
                "Unexpected worker link: " + name)
        return
    if name in FILES:
        require(item.type in (tarfile.REGTYPE, tarfile.AREGTYPE) and item.size > 0 and item.mode & 0o004,
                "Expected readable regular worker file: " + name)
        if name in MODULES:
            verify_inventory_file(archive, item, name, machine)
            return
        require(item.mode & 0o001, "Expected executable worker file: " + name)
        stream = archive.extractfile(item)
        if name in WRAPPERS:
            require(item.size <= 1024 and hashlib.sha256(stream.read()).hexdigest() == WRAPPERS[name],
                    "Unexpected inventory launcher contents: " + name)
        else:
            # The separate ELF verifier checks all three Go executables' build provenance.
            require(stream.read(4) == b"\x7fELF", "Expected ELF worker artifact: " + name)
        return
    if in_app:
        raise ValueError("Unexpected /app entry: " + name)
    if in_security:
        components = name[len(SECURITY) + 1:].split("/")
        require(components[0] in WRAPPER_SHA256 and components[1:2] != ["bin"], "Unexpected inventory tool: " + name)
        require(item.isdir() or item.type in (tarfile.REGTYPE, tarfile.AREGTYPE),
                "Unexpected special file in inventory environment: " + name)
        if item.isfile():
            verify_inventory_file(archive, item, name, machine)


def verify_export(source, machine):
    stream = BoundedStream(source)
    # Docker emits hard links to preceding regular files. Keep a flag for paths
    # that can be a hard-link target without exposing a protected worker file.
    seen, path_bytes = {}, 0
    parents, dirs = set(), set()
    with tarfile.open(fileobj=stream, mode="r|", bufsize=256 * 1024, tarinfo=ExportInfo) as archive:
        while True:
            item = archive.next()
            if item is None:
                break
            name = safe_name(item.name)
            path_bytes += len(name.encode("utf-8", "surrogateescape"))
            require(name not in seen and len(seen) < 500_000 and path_bytes <= 96 * MIB,
                    "Duplicate member or oversized worker file inventory")
            if item.islnk() or item.issym() or item.isdir():
                require(item.size == 0, "Unexpected data in worker export link or directory")
            if item.islnk():
                target = safe_name(item.linkname)
                require(seen.get(target), "Unexpected hard-link target in worker export")
            elif item.issym():
                check_symlink(name, item.linkname)
            if name == ".":
                require(item.isdir(), "Expected directory at the root of the export")
            if name.startswith(SECURITY + "/"):
                parents.add(name.rpartition("/")[0])
            if item.isdir() and (name == SECURITY or name.startswith(SECURITY + "/")):
                dirs.add(name)
            verify_member(archive, item, name, machine)
            seen[name] = (item.type in (tarfile.REGTYPE, tarfile.AREGTYPE) or item.islnk()) and (
                name not in FILES and not name.startswith(("app/", SECURITY + "/")))
            archive.members.clear()
        # A docker export is one uncompressed tar. Do not accept a second archive
        # or a truncated stream after the last inspected member.
        require(archive.fileobj.read(512) == bytes(512), "Incomplete worker export terminator")
        while True:
            padding = archive.fileobj.read(256 * 1024)
            if not padding:
                break
            require(not any(padding), "Unexpected trailing worker export data")
        require(archive.fileobj.tell() % tarfile.BLOCKSIZE == 0, "Partial trailing worker export block")
    missing = (FILES | DIRECTORIES) - seen.keys()
    require(not missing, "Missing worker export paths: " + ", ".join(sorted(missing)))
    require(parents <= dirs, "Inventory content lacks a real containing directory")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image_config", help="docker image inspect JSON or skopeo inspect --config JSON; read docker export on stdin")
    args = parser.parse_args()
    try:
        machine = verify_config(args.image_config)
        verify_export(sys.stdin.buffer, machine)
    except (ValueError, OSError, tarfile.TarError, RecursionError) as err:
        parser.exit(1, f"Worker image verification failed: {err}\n")
    print("Verified worker image configuration, executables and passive inventory launchers.")


if __name__ == "__main__":
    main()
