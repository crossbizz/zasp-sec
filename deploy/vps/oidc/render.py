"""Render or verify the public service-account discovery documents of one K3s cluster."""

import argparse
import base64
import http.client
import json
import re
import ssl
import subprocess

DISCOVERY = "/.well-known/openid-configuration"
JWKS = "/openid/v1/jwks"
LABEL = r"[a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?"
MAX_DOCUMENT = 256 * 1024
CURVES = {"ES256": ("P-256", 32), "ES384": ("P-384", 48), "ES512": ("P-521", 66)}


def parse(data):
    def unique(fields):
        if len(fields) != len(dict(fields)):
            raise ValueError("duplicate JSON property")
        return dict(fields)

    if len(data) > MAX_DOCUMENT:
        raise ValueError("issuer document exceeds size limit")
    return json.loads(data, object_pairs_hook=unique)


def decode(value):
    if not isinstance(value, str) or not re.fullmatch("[A-Za-z0-9_-]+", value):
        raise ValueError("expected base64url public key field")
    raw = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    if base64.urlsafe_b64encode(raw).decode().rstrip("=") != value:
        raise ValueError("non-canonical public key field")
    return raw


def check_public_key(key):
    # Kubernetes generates a base64url SHA-256 key ID and publishes only public
    # parameters. Reject extra fields, including JWK private or symmetric keys.
    common = {"use", "kid", "kty", "alg"}
    if not isinstance(key, dict) or key.get("use") != "sig" or len(decode(key.get("kid"))) != 32:
        raise ValueError("expected K3s public signing key")
    if key.get("kty") == "RSA" and key.get("alg") == "RS256" and set(key) == common | {"n", "e"}:
        bits = int.from_bytes(decode(key["n"]), "big").bit_length()
        if bits in (2048, 3072, 4096, 8192) and key["e"] == "AQAB":
            return
    if key.get("kty") == "EC" and set(key) == common | {"crv", "x", "y"}:
        curve, size = CURVES.get(str(key["alg"]), (None, 0))
        if size and key["crv"] == curve and len(decode(key["x"])) == len(decode(key["y"])) == size:
            return
    raise ValueError("unsupported public key shape or unexpected signing key fields")


def validate(issuer, discovery, jwks):
    if not isinstance(jwks, dict) or set(jwks) != {"keys"} or not isinstance(jwks["keys"], list):
        raise ValueError("expected K3s public JWKS")
    keys = jwks["keys"]
    if not 1 <= len(keys) <= 100:
        raise ValueError("expected between one and 100 signing keys")
    for key in keys:
        check_public_key(key)
    if len({key["kid"] for key in keys}) != len(keys):
        raise ValueError("duplicate K3s signing key ID")
    if discovery != {
        "issuer": issuer,
        "jwks_uri": issuer + JWKS,
        "response_types_supported": ["id_token"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": sorted({key["alg"] for key in keys}),
    }:
        raise ValueError("K3s discovery metadata differs from the requested issuer or signing key set")
    return sorted(keys, key=lambda key: key["kid"])


def read_cluster(context, cluster_uid, issuer):
    def get(*args):
        result = subprocess.run(["kubectl", "--context", context, "--request-timeout=15s", "get", *args],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30, check=True)
        return result.stdout

    uid = get("namespace", "kube-system", "-o", "jsonpath={.metadata.uid}").decode()
    if not cluster_uid or uid != cluster_uid:
        raise ValueError("kube-system UID mismatch")
    discovery = parse(get("--raw=" + DISCOVERY))
    jwks = parse(get("--raw=" + JWKS))
    return validate(issuer, discovery, jwks)


def read_https(host, path):
    # No redirects, proxies, bearer tokens or custom trust bypasses.
    connection = http.client.HTTPSConnection(host, timeout=15, context=ssl.create_default_context())
    try:
        connection.request("GET", path)
        response = connection.getresponse()
        if response.status != 200 or response.headers.get_content_type() != "application/json":
            raise ValueError("public endpoint failed the HTTPS status or JSON content type check")
        return parse(response.read(MAX_DOCUMENT + 1))
    finally:
        connection.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--context", required=True, help="explicit kubectl context")
    parser.add_argument("--cluster-uid", required=True, help="expected kube-system namespace UID")
    parser.add_argument("--issuer", required=True, help="HTTPS origin on a dedicated DNS name")
    parser.add_argument("--tls-secret", required=True, help="existing TLS secret name in the issuer namespace")
    parser.add_argument("--verify", action="store_true", help="compare public HTTPS responses with the cluster")
    args = parser.parse_args()
    if not args.context.strip() or not re.fullmatch(LABEL, args.tls_secret):
        parser.error("supply a context and a DNS label for the TLS secret")
    if (not re.fullmatch(rf"https://(?:{LABEL}\.)+[a-z]{{2,63}}", args.issuer) or len(args.issuer) > 255
            or args.issuer.endswith((".local", ".internal", ".localhost"))):
        parser.error("issuer must be a public HTTPS DNS origin without a port, path or trailing slash")
    host = args.issuer.removeprefix("https://")
    try:
        keys = read_cluster(args.context, args.cluster_uid, args.issuer)
        if args.verify:
            public = validate(args.issuer, read_https(host, DISCOVERY), read_https(host, JWKS))
            if public != keys:
                raise ValueError("public JWKS differs from the selected K3s cluster")
            print("Public discovery and signing keys match the selected K3s cluster.")
        else:
            print(json.dumps({"host": host, "tlsSecret": args.tls_secret, "keys": keys}, indent=2))
    except ValueError as error:
        parser.error(str(error))
    except (OSError, http.client.HTTPException, subprocess.SubprocessError):
        parser.error("could not fetch issuer data, check kubectl, the cluster binding and public TLS")


if __name__ == "__main__":
    main()
