"""Prepare the two pinned AWS snapshot adapters for the site worker image."""

from importlib import metadata
from itertools import chain
import json
from pathlib import Path
import shutil
import stat
import subprocess
import sys


ROOT = Path("/opt/zasp/security")
LAUNCHERS = {"python", "python3", "python3.13", "security-worker"}
# These upstream SDKs and dashboards are for other providers or commands.
# The snapshot adapters retain the AWS SDK for identity attestation.
UNUSED = {
    "cloudflare", "crowdstrike-falconpy", "dash", "google-api-python-client",
    "kingfisher-bin", "kubernetes", "linode-api4", "numpy", "oci", "okta", "pandas", "plotly",
    "scaleway", "setuptools", "shodan", "wheel",
}
UNUSED_PREFIX = ("alibabacloud-", "azure-", "huaweicloudsdk", "msgraph-", "oracle-cloud-")
UNUSED_COMMANDS = ("dulwich/diffstat.py", "markdown_it/cli/parse.py", "pagerduty/cli.py", "websocket/_wsdump.py")

# Shared models and policy helpers imported by the three pinned Prowler checks.
PROWLER_FILES = """
config/config.py exceptions/exceptions.py lib/check/compliance_models.py
lib/check/external_tool_providers.py lib/check/models.py lib/check/tool_wrapper.py
lib/check/utils.py lib/logger.py lib/mutelist/mutelist.py lib/outputs/common.py
lib/outputs/utils.py lib/utils/utils.py providers/aws/aws_provider.py
providers/aws/config.py providers/aws/config/check_types.json providers/aws/models.py
providers/aws/exceptions/exceptions.py providers/aws/lib/arn/arn.py
providers/aws/lib/arn/models.py providers/aws/lib/mutelist/mutelist.py
providers/aws/lib/organizations/organizations.py providers/aws/services/iam/lib/policy.py
providers/common/builtin.py providers/common/models.py providers/common/provider.py
""".split()
CHECKS = {
    "iam": ("iam_role_administratoraccess_policy", "iam_role_cross_service_confused_deputy_prevention"),
    "ec2": ("ec2_instance_imdsv2_enabled",),
}


def verify_snapshot(name):
    sys.path.insert(0, "/tmp/zasp-inventory-tests")
    if name == "cartography":
        from test_cartography_aws import request_document
        from security_worker import cartography_aws

        result = cartography_aws.transform(request_document(), cartography_aws.load_runtime_api())
        if len(result["roles"]) != 2 or len(result["policies"]) != 1:
            raise SystemExit("The real Cartography IAM snapshot failed.")
    else:
        from test_prowler_aws import request_document
        from security_worker import prowler_aws

        source = request_document()["source"]
        api = prowler_aws.load_runtime_api()
        expected = tuple(chain.from_iterable(CHECKS.values()))
        if api.version != "5.39.1" or tuple(prowler_aws.CHECKS) != expected:
            raise SystemExit("The approved Prowler checks changed.")
        for check in expected:
            source["roles"][0]["IsServiceRole"] = check == "iam_role_cross_service_confused_deputy_prevention"
            reports = api.execute(check, source)
            if len(reports) != 1 or prowler_aws._finding(check, reports[0], source)["check_id"] != check:
                raise SystemExit(f"The real {check} snapshot failed.")
    print(f"{name} snapshot verified.")


def remove(path):
    if path.is_dir() and not path.is_symlink():
        shutil.rmtree(path)
    else:
        path.unlink()


def scope_prowler(package):
    keep = {package / file for file in PROWLER_FILES}
    for service, checks in CHECKS.items():
        for check in checks:
            folder = package / "providers/aws/services" / service / check
            keep.update((folder / (check + ".py"), folder / (check + ".metadata.json")))
    if not all(path.is_file() for path in keep):
        raise SystemExit("The pinned Prowler AWS check layout changed.")
    for file in tuple(keep):
        for directory in (file.parent, *file.parent.parents):
            keep.add(directory / "__init__.py")
            if directory == package:
                break
    return keep


def scope_cartography(python, package):
    # The pinned IAM module imports its transform helpers and schema classes at
    # module load. Capture that closure without creating any cloud client.
    probe = """
import json, sys
from security_worker.cartography_aws import load_runtime_api
api = load_runtime_api()
assert api.version == '0.139.1'
print(json.dumps([m.__file__ for n, m in sys.modules.items()
                  if (n == 'cartography' or n.startswith('cartography.'))
                  and getattr(m, '__file__', None)]))
"""
    files = subprocess.check_output([python, "-Ic", probe], text=True)
    keep = {Path(path) for path in json.loads(files)}
    if package / "intel/aws/iam.py" not in keep or any(not path.is_relative_to(package) for path in keep):
        raise SystemExit("The pinned Cartography IAM adapter layout changed.")
    return keep


def scope_adapter(name):
    env = ROOT / name
    commands = env / "bin"
    python = commands / "python"
    libraries = env / "lib/python3.13/site-packages"
    package = libraries / name
    unused = []
    for wheel in metadata.distributions(path=[str(libraries)]):
        distribution = wheel.metadata["Name"]
        key = distribution.lower().replace("_", "-")
        if key in UNUSED or key.startswith(UNUSED_PREFIX):
            unused.append(distribution)
    if unused:
        subprocess.run([python, "-Im", "pip", "--disable-pip-version-check", "uninstall", "--yes", *sorted(unused)], check=True)
    subprocess.run([python, "-Im", "pip", "--disable-pip-version-check", "uninstall", "--yes", "pip"], check=True)
    keep = scope_cartography(python, package) if name == "cartography" else scope_prowler(package)
    for path in sorted(package.rglob("*"), reverse=True):
        if path.is_symlink() or not path.is_dir():
            if path not in keep:
                path.unlink()
        elif not any(path.iterdir()):
            path.rmdir()
    # Wheels can contain their own test programs, shell hooks and launchers
    # outside bin/. The runtime needs importable libraries and data here.
    for command in UNUSED_COMMANDS:
        (libraries / command).unlink(missing_ok=True)
    for path in sorted(libraries.rglob("*"), reverse=True):
        if path.is_dir() and not path.is_symlink():
            if path.name in {"tests", "SelfTest"} or path == libraries / "argcomplete/scripts":
                shutil.rmtree(path)
        elif path.is_file() and not path.is_symlink() and path.stat().st_mode & 0o111:
            path.chmod(stat.S_IMODE(path.stat().st_mode) & ~0o111)
    for command in commands.iterdir():
        if command.name not in LAUNCHERS:
            remove(command)
    if {entry.name for entry in commands.iterdir()} != LAUNCHERS:
        raise SystemExit(f"Incomplete {name} snapshot adapter.")
    subprocess.run([commands / "security-worker", "health"], check=True)
    subprocess.run([python, "-I", __file__, "--verify-snapshot", name], check=True)
    subprocess.run(
        [python, "-Ic", "from importlib.util import find_spec; import sys; "
         "sys.exit(any(find_spec(n) is not None for n in sys.argv[1:]))",
         "kingfisher", "pip", "shodan", name + ".__main__"],
        check=True,
    )


def main():
    if sys.version_info[:2] != (3, 13):
        raise SystemExit("Expected the pinned Python 3.13 inventory build image.")
    for name in ("cartography", "prowler"):
        scope_adapter(name)
    for cache in ROOT.rglob("__pycache__"):
        if cache.is_dir() and not cache.is_symlink():
            shutil.rmtree(cache)
    for path in chain((ROOT,), ROOT.rglob("*")):
        mode = path.lstat().st_mode
        if not stat.S_ISLNK(mode) and mode & 0o6022:
            path.chmod(stat.S_IMODE(mode) & ~0o6022)


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--verify-snapshot" and sys.argv[2] in ("cartography", "prowler"):
        verify_snapshot(sys.argv[2])
    elif len(sys.argv) == 1:
        main()
    else:
        raise SystemExit("Unexpected inventory build arguments.")
