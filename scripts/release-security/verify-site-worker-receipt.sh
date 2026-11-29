#!/usr/bin/env bash
set -euo pipefail
umask 077

fail() { printf 'Site worker verification failed: %s\n' "$1" >&2; exit 1; }

repo=crossbizz/zasp-sec
source_url="https://github.com/$repo"
image="ghcr.io/$repo-site-worker"
recipe=deploy/production/site-worker.Dockerfile
profile=zasp-site-worker-v1
predicate_type="$source_url/attestations/site-worker/v1"
[[ "$GITHUB_REPOSITORY" == "$repo" && "$GITHUB_REF" == refs/heads/main ]] || fail 'expected the public main branch'
[[ "$GITHUB_SHA" =~ ^[0-9a-f]{40}$ ]] || fail 'invalid source commit'
digest="$ZASP_GHCR_WORKER_DIGEST"
[[ "$digest" =~ ^sha256:[0-9a-f]{64}$ ]] || fail 'invalid image digest'
[[ "$TARGET_PLATFORM" == linux/amd64 || "$TARGET_PLATFORM" == linux/arm64 ]] || fail 'unsupported platform'
: "${GH_TOKEN:?missing GitHub token}" "${GITHUB_ACTOR:?missing GitHub actor}"

sha256() { sha256sum "$1" | cut -d ' ' -f 1; }
recipe_sha=$(sha256 "$recipe")
scratch=$(mktemp -d "$RUNNER_TEMP/zasp-worker-receipt.XXXXXXXX")
trap 'rm -rf "$scratch"' EXIT
export DOCKER_CONFIG="$scratch/docker"
mkdir -m 700 "$DOCKER_CONFIG"
printf '%s' "$GH_TOKEN" | docker login ghcr.io --username "$GITHUB_ACTOR" --password-stdin
auth=(--authfile "$DOCKER_CONFIG/config.json")

# Only the initial lookup uses a tag. Every subsequent read uses the digest.
document_limit=$((4 * 1024 * 1024))
skopeo inspect "${auth[@]}" --raw "docker://$image:$GITHUB_SHA" | head -c "$((document_limit + 1))" > "$scratch/manifest"
[[ $(wc -c < "$scratch/manifest") -le $document_limit ]] || fail 'manifest exceeds 4 MiB'
[[ "sha256:$(sha256 "$scratch/manifest")" == "$digest" ]] || fail 'commit tag points to a different manifest'
config_descriptor=$(jq -ers --argjson limit "$document_limit" '
  def descriptor($max):
    type == "object" and (has("urls") or has("data") | not) and
    (.digest | type == "string" and length == 71 and test("^sha256:[0-9a-f]{64}$")) and
    (.size | type == "number" and . > 0 and . <= $max and . == floor);
  def config_type:
    . == "application/vnd.oci.image.config.v1+json" or . == "application/vnd.docker.container.image.v1+json";
  # GHCR permits up to 10 GB per layer.
  def layer_type:
    . == "application/vnd.oci.image.layer.v1.tar" or . == "application/vnd.oci.image.layer.v1.tar+gzip" or
    . == "application/vnd.oci.image.layer.v1.tar+zstd" or . == "application/vnd.docker.image.rootfs.diff.tar.gzip";
  select(length == 1) | .[0] | select(
    .schemaVersion == 2 and (has("manifests") or has("artifactType") or has("subject") | not) and
    (.mediaType == "application/vnd.oci.image.manifest.v1+json" or
     .mediaType == "application/vnd.docker.distribution.manifest.v2+json") and
    (.config | descriptor($limit) and (.mediaType | config_type)) and
    (.layers | type == "array" and length > 0 and all(.[]; descriptor(10000000000) and (.mediaType | layer_type))))
  | [.config.digest, .config.size] | @tsv
' "$scratch/manifest") || fail 'expected a single image manifest with local config and layer descriptors'
read -r config_digest config_size <<< "$config_descriptor"
skopeo inspect "${auth[@]}" --raw --config "docker://$image@$digest" | head -c "$((config_size + 1))" > "$scratch/config"
[[ $(wc -c < "$scratch/config") -eq $config_size ]] || fail 'configuration size differs from manifest'
[[ "sha256:$(sha256 "$scratch/config")" == "$config_digest" ]] || fail 'manifest and configuration digest differ'
jq -es --arg platform "$TARGET_PLATFORM" --arg source "$source_url" --arg sha "$GITHUB_SHA" \
  --arg profile "$profile" --arg recipe "$recipe_sha" '
  select(length == 1) | .[0] | (.os + "/" + .architecture) == $platform and
  (.config.Labels |
    .["org.opencontainers.image.source"] == $source and
    .["org.opencontainers.image.revision"] == $sha and
    .["io.zasp.worker.profile"] == $profile and
    .["io.zasp.worker.recipe.sha256"] == $recipe)
' "$scratch/config" >/dev/null || fail 'platform, revision, profile or recipe label mismatch'

# Read bundles from GitHub. The exact workflow certificate and source commit apply
# to every statement gh returns in verificationResult.
gh attestation verify "oci://$image@$digest" --hostname github.com --repo "$repo" \
  --cert-identity "$source_url/.github/workflows/production-cd.yml@refs/heads/main" \
  --cert-oidc-issuer https://token.actions.githubusercontent.com --deny-self-hosted-runners \
  --source-ref refs/heads/main --source-digest "$GITHUB_SHA" --signer-digest "$GITHUB_SHA" \
  --predicate-type "$predicate_type" --format json > "$scratch/verified.json"
jq -e --arg image "$image" --arg digest "${digest#sha256:}" --arg type "$predicate_type" \
  --arg sha "$GITHUB_SHA" --arg recipe "$recipe" --arg recipe_sha "$recipe_sha" \
  --arg profile "$profile" --arg platform "$TARGET_PLATFORM" '
  type == "array" and any(.[].verificationResult.statement;
    ._type == "https://in-toto.io/Statement/v1" and .predicateType == $type and
    any(.subject[]?; .name == $image and .digest.sha256 == $digest) and
    .predicate == {profile: $profile, dockerfile: $recipe, target: "runtime",
      recipe_sha256: $recipe_sha, source_sha: $sha, platform: $platform})
' "$scratch/verified.json" >/dev/null || fail 'no signed statement matches the released image and build recipe'
printf 'Verified %s@%s at commit %s.\n' "$image" "$digest" "$GITHUB_SHA"
