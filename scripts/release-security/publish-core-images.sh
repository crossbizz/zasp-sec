#!/usr/bin/env bash
set -euo pipefail

[[ "$GITHUB_REPOSITORY" == crossbizz/zasp-sec && "$GITHUB_REF" == refs/heads/main ]]
[[ "$GITHUB_SHA" =~ ^[0-9a-f]{40}$ ]]
[[ "$TARGET_PLATFORM" == linux/amd64 || "$TARGET_PLATFORM" == linux/arm64 ]]

scratch=$(mktemp -d "$RUNNER_TEMP/zasp-ghcr.XXXXXXXX")
trap 'rm -rf "$scratch"' EXIT
export DOCKER_CONFIG="$scratch/docker"
mkdir -m 700 "$DOCKER_CONFIG"
printf '%s' "$GH_TOKEN" | docker login ghcr.io --username "$GITHUB_ACTOR" --password-stdin

source_url="https://github.com/$GITHUB_REPOSITORY"
for role in web api; do
  image="ghcr.io/$GITHUB_REPOSITORY"
  if [[ "$role" != web ]]; then image+="-$role"; fi
  tag="$image:$GITHUB_SHA"
  auth=(--authfile "$DOCKER_CONFIG/config.json")
  if ! skopeo inspect "${auth[@]}" --raw "docker://$tag" >"$scratch/manifest" 2>"$scratch/error"; then
    if ! grep -Eiq 'manifest unknown|name unknown' "$scratch/error"; then
      # A package that has never been pushed can deny a pull-scope token.
      if ! grep -Eiq 'unauthorized|denied|forbidden' "$scratch/error" ||
         [[ "$(curl --silent --show-error --output /dev/null --write-out '%{http_code}' \
           --header "Authorization: Bearer $GH_TOKEN" \
           "https://api.github.com/users/$GITHUB_REPOSITORY_OWNER/packages/container/${image##*/}")" != 404 ]]; then
        cat "$scratch/error" >&2
        exit 1
      fi
    fi
    # Give each build its own cache so the next image has the runner's disk available.
    (
      builder=$(docker buildx create --driver docker-container)
      [[ -n "$builder" ]]
      trap 'docker buildx rm "$builder" >/dev/null || exit 1' EXIT
      docker buildx build --builder "$builder" --platform "$TARGET_PLATFORM" \
        --provenance=false --sbom=false --build-arg "VERSION=$GITHUB_SHA" \
        --label "org.opencontainers.image.source=$source_url" \
        --label "org.opencontainers.image.revision=$GITHUB_SHA" \
        --file "deploy/production/$role.Dockerfile" --tag "$tag" --push .
    )
    skopeo inspect "${auth[@]}" --raw "docker://$tag" >"$scratch/manifest"
  fi

  # GHCR counts index children and attestations as versions during retention.
  jq -e '.schemaVersion == 2 and (.layers | type == "array") and (.config.digest | type == "string")' \
    "$scratch/manifest" >/dev/null
  digest=$(skopeo manifest-digest "$scratch/manifest")
  [[ "$digest" =~ ^sha256:[0-9a-f]{64}$ ]]
  skopeo inspect "${auth[@]}" --config "docker://$image@$digest" | \
    jq -e --arg source "$source_url" --arg sha "$GITHUB_SHA" --arg platform "$TARGET_PLATFORM" '
      (.os + "/" + .architecture) == $platform and
      .config.Labels["org.opencontainers.image.source"] == $source and
      .config.Labels["org.opencontainers.image.revision"] == $sha' >/dev/null
  printf '%s=%s\n' "$role" "$digest" >> "$GITHUB_OUTPUT"
  printf 'Published or reused %s@%s.\n' "$tag" "$digest" >> "$GITHUB_STEP_SUMMARY"
done
