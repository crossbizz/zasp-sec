#!/usr/bin/env bash
set -euo pipefail
umask 077

[[ "$GITHUB_REPOSITORY" == crossbizz/zasp-sec && "$GITHUB_REF" == refs/heads/main ]]
[[ "$GITHUB_SHA" =~ ^[0-9a-f]{40}$ ]]
[[ "$TARGET_PLATFORM" == linux/amd64 || "$TARGET_PLATFORM" == linux/arm64 ]]

image=ghcr.io/crossbizz/zasp-sec-site-worker
source_url=https://github.com/crossbizz/zasp-sec
profile=zasp-site-worker-v1
recipe_file=deploy/production/site-worker.Dockerfile
recipe=$(sha256sum "$recipe_file" | cut -d' ' -f1)
[[ "$recipe" =~ ^[0-9a-f]{64}$ ]]
tag="$image:$GITHUB_SHA"

scratch=$(mktemp -d "$RUNNER_TEMP/zasp-site-stage.XXXXXXXX")
builder=''
local_tag=''
cleanup() {
  if [[ -n "$local_tag" ]]; then docker image rm "$local_tag" >/dev/null || true; fi
  if [[ -n "$builder" ]]; then docker buildx rm "$builder" >/dev/null || true; fi
  rm -rf -- "$scratch"
}
trap cleanup EXIT
export DOCKER_CONFIG="$scratch/docker"
mkdir -m 700 "$DOCKER_CONFIG"
printf '%s' "$GH_TOKEN" | docker login ghcr.io --username "$GITHUB_ACTOR" --password-stdin
auth=(--authfile "$DOCKER_CONFIG/config.json")

built=false
if ! skopeo inspect "${auth[@]}" --raw "docker://$tag" >"$scratch/manifest" 2>"$scratch/error"; then
  if ! grep -Eiq 'manifest unknown|name unknown' "$scratch/error"; then
    # GHCR may deny a pull-scope token before the first package version exists.
    if ! grep -Eiq 'unauthorized|denied|forbidden' "$scratch/error" ||
       [[ "$(curl --silent --show-error --output /dev/null --write-out '%{http_code}' \
         --header "Authorization: Bearer $GH_TOKEN" \
         'https://api.github.com/users/crossbizz/packages/container/zasp-sec-site-worker')" != 404 ]]; then
      cat "$scratch/error" >&2
      exit 1
    fi
  fi
  builder=$(docker buildx create --driver docker-container)
  [[ -n "$builder" ]]
  archive="$scratch/site-worker.oci.tar"
  docker buildx build --builder "$builder" --platform "$TARGET_PLATFORM" \
    --file "$recipe_file" --target runtime --build-arg "VERSION=$GITHUB_SHA" \
    --provenance=false --sbom=false \
    --label "org.opencontainers.image.source=$source_url" \
    --label "org.opencontainers.image.revision=$GITHUB_SHA" \
    --label "io.zasp.worker.recipe.sha256=$recipe" \
    --output "type=oci,dest=$archive" .
  # Free this builder's intermediate layers before Skopeo extracts the archive.
  docker buildx rm "$builder" >/dev/null
  builder=''
  image_ref="oci-archive:$archive"
  skopeo inspect --raw "$image_ref" >"$scratch/manifest"
  built=true
fi

# A single platform manifest corresponds to a single GHCR version during retention.
jq -e '
  .schemaVersion == 2 and
  (.mediaType == "application/vnd.oci.image.manifest.v1+json" or
   .mediaType == "application/vnd.docker.distribution.manifest.v2+json") and
  (has("manifests") | not) and (.layers | type == "array" and length > 0) and
  (.config.digest | test("^sha256:[0-9a-f]{64}$"))
' "$scratch/manifest" >/dev/null
digest=$(skopeo manifest-digest "$scratch/manifest")
[[ "$digest" =~ ^sha256:[0-9a-f]{64}$ ]]
if [[ "$built" == false ]]; then image_ref="docker://$image@$digest"; fi
skopeo inspect "${auth[@]}" --config "$image_ref" | \
  jq -e --arg source "$source_url" --arg sha "$GITHUB_SHA" --arg platform "$TARGET_PLATFORM" \
    --arg profile "$profile" --arg recipe "$recipe" '
    (.os + "/" + .architecture) == $platform and
    .config.Labels["org.opencontainers.image.source"] == $source and
    .config.Labels["org.opencontainers.image.revision"] == $sha and
    .config.Labels["io.zasp.worker.profile"] == $profile and
    .config.Labels["io.zasp.worker.recipe.sha256"] == $recipe' >/dev/null

if [[ "$built" == true ]]; then
  local_tag="zasp-site-worker-stage:${scratch##*.}"
  skopeo copy "$image_ref" "docker-daemon:$local_tag"
  image_id=$(docker image inspect --format '{{.Id}}' "$local_tag")
  bash "$(dirname -- "${BASH_SOURCE[0]}")/verify-stopped-site-worker.sh" "$image_id" "$GITHUB_SHA"
  timeout 60s docker run --rm --pull never --network none --read-only --cap-drop=ALL \
    --security-opt=no-new-privileges --user 65532:65532 --pids-limit 64 --no-healthcheck \
    --entrypoint /app/agentsec-worker "$image_id" --site-worker-profile >"$scratch/profile"
  printf '%s\n' "$profile" | cmp -s - "$scratch/profile"
  mv -- "$archive" "$RUNNER_TEMP/zasp-site-worker.oci.tar"
fi

printf 'worker=%s\nbuilt=%s\nrecipe=%s\n' "$digest" "$built" "$recipe" >> "$GITHUB_OUTPUT"
