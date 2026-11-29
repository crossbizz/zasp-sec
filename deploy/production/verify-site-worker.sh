#!/bin/sh
set -eu

if [ "$#" -ne 3 ]; then
  echo 'usage: verify-site-worker.sh <worker ELF> <reconciler ELF> <healthcheck ELF>' >&2
  exit 2
fi
tools_dir=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
# Run the reader on the build host. The candidate itself is never executed.
unset GOOS GOARCH GOFLAGS
exec go run "$tools_dir/verify-site-worker.go" "$tools_dir/site-worker-scope.txt" "$@"
