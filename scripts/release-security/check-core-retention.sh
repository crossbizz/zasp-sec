#!/usr/bin/env bash
set -euo pipefail

defer_cleanup() {
  printf 'Deferred GHCR cleanup. %s\n' "$1" >> "$GITHUB_STEP_SUMMARY"
  printf 'eligible=false\n' >> "$GITHUB_OUTPUT"
  exit 0
}

main_sha=$(gh api "repos/$GITHUB_REPOSITORY/git/ref/heads/main" --jq .object.sha)
if [[ ! "$main_sha" =~ ^[0-9a-f]{40}$ ]]; then
  echo 'Could not verify the main branch commit on GitHub.' >&2
  exit 1
fi
if [[ "$main_sha" != "$GITHUB_SHA" ]]; then
  defer_cleanup "A newer commit is on main."
fi

# Mirror delete-package-versions v5's order, including its version-ID tiebreak.
# The workflow holds the same package-writer lock as the publisher.
for role in web api event-ingest; do
  package=${GITHUB_REPOSITORY##*/}
  case "$role" in
    web) digest=$ZASP_GHCR_WEB_DIGEST ;;
    api) package+=-api; digest=$ZASP_GHCR_API_DIGEST ;;
    event-ingest) package+=-event-ingest; digest=$ZASP_GHCR_INGEST_DIGEST ;;
  esac
  [[ "$digest" =~ ^sha256:[0-9a-f]{64}$ ]]
  eligible=$(gh api --paginate --slurp "users/$GITHUB_REPOSITORY_OWNER/packages/container/$package/versions?per_page=100" |
    jq -er --arg digest "$digest" --arg sha "$GITHUB_SHA" '
      add | sort_by(.created_at, .id) | reverse |
      if (any(.[]; .name == $digest and (.metadata.container.tags | index($sha) != null)) | not)
      then error("Could not verify deployed package version")
      elif any(.[:5][]; .name == $digest) then "yes" else "no" end')
  if [[ "$eligible" != yes ]]; then
    defer_cleanup "The deployed $package digest falls outside its newest five versions."
  fi
done
printf 'eligible=true\n' >> "$GITHUB_OUTPUT"
