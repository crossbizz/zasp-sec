"""Install the Zasp sensor in an enrolled Kubernetes cluster."""

import argparse
import base64
import binascii
import getpass
import ipaddress
import json
from pathlib import Path
import re
import socket
import subprocess
import sys
import tempfile
from urllib.parse import urlsplit
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


ROOT = Path(__file__).resolve().parents[3]
CHARTS = ROOT / "deploy" / "staging"
RELEASE_IMAGE = ROOT / "sensor-image.txt"
MANAGED_SECRET = "zasp-sensor-token"
BINDING_ANNOTATION = "zasp.dev/sensor-enrollment"
PRIVILEGED = "pod-security.kubernetes.io/enforce"
NAME = re.compile(r"[a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?")
BINDING = re.compile(r"[0-9a-f]{64}")
IMAGE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/-]*@sha256:[0-9a-f]{64}")
TOKEN = re.compile(r"zasp_sensor_v1\.([A-Za-z0-9_-]{22})\.([A-Za-z0-9_-]{43})")
DEFAULT_ORIGIN = "https://app.zasp.dev"


class InstallError(Exception):
    pass


def valid_origin(value):
    try:
        url = urlsplit(value)
        if url.scheme == "https" and url.hostname and url.netloc == url.hostname and not (
            url.path or url.query or url.fragment
        ) and value == f"https://{url.hostname}":
            return url.hostname
    except ValueError:
        pass
    raise InstallError("Use an HTTPS origin with no port or path for --origin.")


def enrollment_token(token_file):
    if token_file:
        with token_file.open(encoding="ascii") as source:
            value = source.read(84)
        value = value.removesuffix("\r\n") if value.endswith("\r\n") else value.removesuffix("\n")
    else:
        if not sys.stdin.isatty():
            raise InstallError("Provide --token-file for an unattended install.")
        value = getpass.getpass("Zasp sensor enrollment token: ")
    match = TOKEN.fullmatch(value)
    if match is None:
        raise InstallError("The enrollment token has an invalid format.")
    for encoded, expected_size in zip(match.groups(), (16, 32)):
        try:
            decoded = base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4))
        except binascii.Error:
            raise InstallError("The enrollment token has an invalid format.") from None
        if len(decoded) != expected_size or not any(decoded) or (
            base64.urlsafe_b64encode(decoded).rstrip(b"=").decode() != encoded
        ):
            raise InstallError("The enrollment token has an invalid format.")
    return value


def run(command, *, capture=False, manifest=None):
    result = subprocess.run(
        command,
        input=json.dumps(manifest) if manifest is not None else None,
        stdout=subprocess.PIPE if capture else None,
        stderr=subprocess.PIPE if manifest is not None else None,
        text=True,
    )
    if result.returncode:
        if manifest is not None:
            # API validation errors can echo submitted data.
            raise InstallError(f"Kubernetes rejected the {manifest['kind']} creation.")
        raise InstallError(f"{command[0]} failed with exit status {result.returncode}.")
    return result.stdout.strip() if capture else None


def networks(addresses):
    return sorted({str(ipaddress.ip_network(address, strict=False)) for address in addresses})


def cluster_values(args, kubectl, hostname):
    service = json.loads(run(kubectl + ["-n", "default", "get", "service", "kubernetes", "-o", "json"], capture=True))
    slices = json.loads(run(kubectl + [
        "-n", "default", "get", "endpointslices", "-l", "kubernetes.io/service-name=kubernetes", "-o", "json",
    ], capture=True))
    nodes = json.loads(run(kubectl + ["get", "nodes", "-l", "kubernetes.io/os=linux", "-o", "json"], capture=True))
    addresses = [
        address["address"] for node in nodes["items"] for address in node["status"]["addresses"]
        if address["type"] == "InternalIP"
    ]
    if not addresses:
        raise InstallError("The cluster has no Linux node with an internal IP.")
    api_addresses = [
        address for item in slices["items"] for endpoint in item["endpoints"] for address in endpoint["addresses"]
    ]
    api_ports = sorted({443, *(
        port["port"] for item in slices["items"] for port in item["ports"]
        if port.get("port") and port.get("protocol", "TCP") == "TCP"
    )})
    intake = args.intake_cidr or [
        entry[4][0] for entry in socket.getaddrinfo(hostname, 443, type=socket.SOCK_STREAM)
    ]
    api = args.api_cidr or service["spec"]["clusterIPs"] + api_addresses
    return {
        "global": {"productImages": {"sensorAgent": args.image}},
        "sensorAgent": {
            "controlPlaneURL": args.origin,
            "enrollmentBinding": args.binding,
            "tokenSecretName": args.existing_secret or MANAGED_SECRET,
        },
        "network": {
            "controlPlaneCIDRs": networks(intake),
            "kubernetesAPICIDRs": networks(api),
            "kubernetesAPIPorts": api_ports,
            "nodeCIDRs": networks(args.node_cidr or addresses),
        },
    }


def check_namespace(kubectl, namespace):
    existing = run(kubectl + [
        "get", "namespace", namespace, "--ignore-not-found",
        "-o", f'go-template={{{{.metadata.name}}}} {{{{index .metadata.labels "{PRIVILEGED}"}}}}',
    ], capture=True)
    if existing in {f"{namespace} baseline", f"{namespace} restricted"}:
        raise InstallError("Choose a dedicated namespace for the sensor that admits privileged Tetragon pods.")
    return bool(existing)


def check_tetragon_ownership(kubectl, namespace):
    daemonsets = json.loads(run(kubectl + ["get", "daemonsets", "-A", "-o", "json"], capture=True))
    for daemonset in daemonsets["items"]:
        metadata = daemonset["metadata"]
        containers = daemonset["spec"]["template"]["spec"]["containers"]
        is_tetragon = metadata.get("labels", {}).get("app.kubernetes.io/name") == "tetragon" or any(
            container["name"] == "tetragon" for container in containers
        )
        annotations = metadata.get("annotations", {})
        owned = (
            metadata["namespace"] == namespace
            and annotations.get("meta.helm.sh/release-name") == "zasp-tetragon"
            and annotations.get("meta.helm.sh/release-namespace") == namespace
        )
        if is_tetragon and not owned:
            raise InstallError(
                f"Tetragon already runs as {metadata['namespace']}/{metadata['name']}. "
                "Review the existing installation before sharing its node socket."
            )


def check_intake(origin):
    # Read-only method probes identify the real intake handlers without
    # enrolling anything or reporting a heartbeat on behalf of the sensor.
    for path, status, code in (
        ("/internal/v1/sensor/heartbeat", 404, "not_found"),
        ("/internal/v1/runtime/events", 400, "runtime_event_rejected"),
    ):
        url = origin + path
        try:
            response = urlopen(Request(url, headers={"User-Agent": "Zasp-Sensor-Installer/1"}), timeout=8)
        except HTTPError as error:
            response = error
        except URLError:
            raise InstallError(f"Could not reach the Zasp intake at {url}.") from None
        with response:
            if response.geturl() == url and response.status == status and (
                response.headers.get_content_type() == "application/json"
            ):
                try:
                    error_body = json.loads(response.read(2048))
                except ValueError:
                    pass
                else:
                    if isinstance(error_body, dict) and error_body.get("code") == code:
                        continue
            raise InstallError(f"Zasp intake is unavailable at {url} (HTTP {response.status}).")


def prepare_secret(kubectl, args, *, namespace_exists):
    command = kubectl + ["-n", args.namespace]
    name = args.existing_secret or MANAGED_SECRET
    existing = run(command + [
        "get", "secret", name, "--ignore-not-found", "-o",
        f'go-template={{{{.metadata.name}}}} {{{{index .metadata.annotations "{BINDING_ANNOTATION}"}}}} '
        '{{if index .data "token"}}present{{end}}',
    ], capture=True) if namespace_exists else ""
    if existing:
        if not existing.endswith(" present"):
            raise InstallError(f"The Secret {name} has no token entry.")
        if args.existing_secret is None and existing != f"{name} {args.binding} present":
            raise InstallError(f"The managed Secret {name} belongs to a different enrollment.")
        print(f"Using the saved enrollment token in Secret {name}.", flush=True)
        return
    if args.existing_secret:
        raise InstallError(f"The Secret {name} does not exist in namespace {args.namespace}.")
    token = enrollment_token(args.token_file)
    if not namespace_exists:
        run(kubectl + ["create", "-f", "-"], manifest={
            "apiVersion": "v1", "kind": "Namespace",
            "metadata": {"name": args.namespace, "labels": {PRIVILEGED: "privileged"}},
        })
    run(command + ["create", "-f", "-"], manifest={
        "apiVersion": "v1", "kind": "Secret", "type": "Opaque",
        "metadata": {
            "name": name, "namespace": args.namespace,
            "annotations": {BINDING_ANNOTATION: args.binding},
        },
        "stringData": {"token": token},
    })


def install(args):
    hostname = valid_origin(args.origin)
    secret = args.existing_secret
    if not NAME.fullmatch(args.namespace) or (
        secret and (len(secret) > 253 or any(not NAME.fullmatch(part) for part in secret.split(".")))
    ):
        raise InstallError("Namespace and Secret names must be lowercase Kubernetes names.")
    if not BINDING.fullmatch(args.binding):
        raise InstallError("Use the enrollment binding shown in Zasp (64 lowercase hexadecimal characters).")
    if args.image is None and RELEASE_IMAGE.is_file():
        args.image = RELEASE_IMAGE.read_text(encoding="ascii").strip()
    if not args.image or not IMAGE.fullmatch(args.image):
        raise InstallError("Use the installer bundle or pass --image with an immutable SHA-256 digest.")
    explicit_context = args.context is not None
    if not explicit_context:
        args.context = run(["kubectl", "config", "current-context"], capture=True)
    if not args.context:
        raise InstallError("Set or pass a Kubernetes context.")
    kubectl = ["kubectl", f"--context={args.context}"]
    values = cluster_values(args, kubectl, hostname)
    print(f"Kubernetes context {args.context}, namespace {args.namespace}, intake {args.origin}", flush=True)
    charts = [
        ("zasp-tetragon", CHARTS / "tetragon", ["--set-string", r"tetragon.nodeSelector.kubernetes\.io/os=linux"]),
        ("zasp-sensor", CHARTS / "product", ["-f", str(CHARTS / "product" / "values-sensor-only.yaml")]),
    ]
    with tempfile.TemporaryDirectory(prefix="zasp-sensor-") as scratch:
        values_file = Path(scratch) / "values.json"
        values_file.write_text(json.dumps(values), encoding="utf-8")
        for release, chart, options in charts:
            extra = ["-f", str(values_file)] if release == "zasp-sensor" else []
            run(["helm", "template", release, str(chart), "-n", args.namespace] + options + extra, capture=True)
        if args.dry_run:
            print("Both charts render for this cluster.")
            return
        if not explicit_context:
            if not sys.stdin.isatty():
                raise InstallError("Pass --context explicitly for an unattended install.")
            if input(f"Install the sensor on {args.context}? [y/N] ").strip().lower() not in {"y", "yes"}:
                raise InstallError("Installation cancelled before any cluster changes.")
        check_intake(args.origin)
        check_tetragon_ownership(kubectl, args.namespace)
        namespace_exists = check_namespace(kubectl, args.namespace)
        prepare_secret(kubectl, args, namespace_exists=namespace_exists)
        for release, chart, options in charts:
            extra = ["-f", str(values_file)] if release == "zasp-sensor" else []
            run(["helm", "upgrade", "--install", release, str(chart),
                 f"--kube-context={args.context}", "-n", args.namespace, "--wait", "--atomic", "--timeout", "10m"]
                + options + extra)
    print("Both DaemonSets are ready. Check Sensors in Zasp for the heartbeat and event rate.")


def main():
    parser = argparse.ArgumentParser(prog="zasp sensor")
    install_parser = parser.add_subparsers(dest="command", required=True).add_parser("install")
    install_parser.add_argument("--binding", required=True)
    install_parser.add_argument("--image", help="Override the bundled sensor image with an immutable digest")
    install_parser.add_argument("--origin", default=DEFAULT_ORIGIN)
    install_parser.add_argument("--context")
    install_parser.add_argument("--namespace", default="zasp-sensor")
    credentials = install_parser.add_mutually_exclusive_group()
    credentials.add_argument("--existing-secret")
    credentials.add_argument("--token-file", type=Path)
    install_parser.add_argument("--intake-cidr", action="append", help="Override resolved intake addresses; repeat as needed")
    install_parser.add_argument("--api-cidr", action="append", help="Override detected Kubernetes API addresses")
    install_parser.add_argument("--node-cidr", action="append", help="Override detected Linux node addresses")
    install_parser.add_argument("--dry-run", action="store_true")
    try:
        install(parser.parse_args())
    except (InstallError, OSError, ValueError, KeyError, EOFError) as error:
        print(f"Sensor install: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
