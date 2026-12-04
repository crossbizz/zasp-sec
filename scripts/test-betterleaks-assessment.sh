#!/usr/bin/env bash
set -euo pipefail

repository=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
tools=$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/zasp-assessment-tools.XXXXXXXX")
trap 'rm -rf -- "$tools"' EXIT

module=github.com/betterleaks/betterleaks
version=v1.10.1
sum=h1:w7AL/I3ygUzxoPTvTniTtMMWDAnZRTrIiBebc/L+E2o=

GOBIN="$tools" CGO_ENABLED=0 GOTOOLCHAIN=local GOPROXY=https://proxy.golang.org GOSUMDB=sum.golang.org \
  GOPRIVATE='' GONOPROXY='' GONOSUMDB='' go install -trimpath -buildvcs=false "$module@$version"
expected=$(printf '\tmod\t%s\t%s\t%s' "$module" "$version" "$sum")
go version -m "$tools/betterleaks" > "$tools/build-information"
grep -Fxq -- "$expected" "$tools/build-information"

ZASP_BETTERLEAKS_TEST_BINARY="$tools/betterleaks" go test -C "$repository/services/platform" \
  -count=1 -timeout=1m -v -run '^TestBetterleaksTR06' ./connectors/githubdiscovery
