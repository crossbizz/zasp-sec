#!/usr/bin/env bash
set -euo pipefail
umask 077

if [[ $# != 2 || ! $1 =~ ^sha256:[0-9a-f]{64}$ || ! $2 =~ ^[0-9a-f]{40}$ ]]; then
  echo 'Expected an immutable local Docker image ID and its full Git commit SHA.' >&2
  exit 2
fi
image_id=$1
expected_commit=$2
validators=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../../deploy/production" && pwd -P)
scratch=$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/zasp-site-inspect.XXXXXXXX")
cleanup() {
  local result=$? container_id
  if [[ -s "$scratch/cid" ]]; then
    container_id=$(<"$scratch/cid")
    if [[ "$container_id" =~ ^[0-9a-f]{64}$ ]]; then
      docker rm -v "$container_id" >/dev/null || result=1
    else
      result=1
    fi
  fi
  rm -rf -- "$scratch" || result=1
  exit "$result"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

docker image inspect "$image_id" > "$scratch/image-config.json"
docker create --cidfile "$scratch/cid" --pull never --network none "$image_id" >/dev/null
container_id=$(<"$scratch/cid")
[[ "$container_id" =~ ^[0-9a-f]{64}$ ]]
docker export "$container_id" | python3 "$validators/verify-site-worker-image.py" "$scratch/image-config.json"
for program in agentsec-worker zasp-authorization-reconcile zasp-healthcheck; do
  docker cp "$container_id:/app/$program" "$scratch/$program"
  [[ -f "$scratch/$program" && ! -L "$scratch/$program" ]]
  chmod 0400 "$scratch/$program"
done
EXPECTED_SITE_WORKER_COMMIT="$expected_commit" sh "$validators/verify-site-worker.sh" "$scratch/agentsec-worker" \
  "$scratch/zasp-authorization-reconcile" "$scratch/zasp-healthcheck"
