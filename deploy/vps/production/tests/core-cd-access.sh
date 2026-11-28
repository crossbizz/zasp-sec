#!/usr/bin/env bash
# Exercise the core CD identity and Helm storage on a disposable Kubernetes API.
set -euo pipefail
umask 077

root=$(cd -- "$(dirname -- "$0")/../../../.." && pwd)
cd "$root"
scratch=$(mktemp -d)
cluster="core-cd-$(basename "$scratch" | tr '[:upper:].' '[:lower:]-')"
export KUBECONFIG="$scratch/kubeconfig"
export HELM_DRIVER=configmap
phase=cluster-start
cleanup() {
  local status=$1 source_line=$2 failure
  if (( status != 0 )); then
    failure="${phase}-L${source_line}"
    printf '::error title=Core admission::%s\n' "$failure" >&2
    if [[ -n ${GITHUB_OUTPUT:-} ]]; then printf 'failure=%s\n' "$failure" >> "$GITHUB_OUTPUT"; fi
    if [[ -n ${RUNNER_TEMP:-} ]]; then printf '%s\n' "$failure" > "$RUNNER_TEMP/core-admission-failure.txt"; fi
  fi
  kind delete cluster --name "$cluster" --kubeconfig "$KUBECONFIG" || true
  rm -rf -- "$scratch"
}
trap 'cleanup "$?" "$LINENO"' EXIT
node_image=kindest/node:v1.35.5@sha256:ce977ae6d65918d0b58a5f8b5e940429c2ce42fa3a5619ec2bbc60b949c0ac95
kind create cluster --name "$cluster" --kubeconfig "$KUBECONFIG" --image "$node_image" --wait 120s
context="kind-$cluster"
sa=system:serviceaccount:zasp:zasp-core-cd
kube=(kubectl --kubeconfig "$KUBECONFIG" --context "$context")
core=("${kube[@]}" --as "$sa" -n zasp)
release=(helm --kubeconfig "$KUBECONFIG" --kube-context "$context" --kube-as-user "$sa" --namespace zasp)

phase=install-policy
"${kube[@]}" create namespace zasp
"${kube[@]}" apply -f deploy/vps/production/core-cd-rbac.yaml
"${kube[@]}" get validatingadmissionpolicy zasp-core-cd-isolation -o json > "$scratch/policy.json"
"${kube[@]}" get validatingadmissionpolicybinding zasp-core-cd-isolation -o json > "$scratch/binding.json"
node --input-type=module - "$scratch" <<'JS'
import { readFileSync } from 'node:fs';
import { validateCoreAdmission } from './scripts/release-security/core-ownership.mjs';
const load = n => JSON.parse(readFileSync(process.argv[2]+'/'+n+'.json','utf8'));
validateCoreAdmission({policy:load('policy'),binding:load('binding')});
JS

denied_by_policy() {
  if "$@" > "$scratch/response" 2>&1; then
    return 1
  fi
  grep -Fq 'zasp-core-cd-isolation' "$scratch/response" && grep -Fq 'denied request' "$scratch/response"
}
phase=check-activation
# New policies propagate asynchronously to the apiserver admission plugin.
for _ in {1..30}; do
  if denied_by_policy "${core[@]}" create configmap foreign --from-literal=test=1 --dry-run=server; then break; fi
  sleep 1
done
if ! denied_by_policy "${core[@]}" create configmap foreign --from-literal=test=1 --dry-run=server; then
  cat "$scratch/response" >&2
  echo 'The core CD identity could bypass the admission policy, or the denial came from another gate.' >&2
  exit 1
fi

phase=render-chart
# The real chart should be admitted after its site-specific bindings are present.
# Use server dry-runs: this tests Kubernetes defaulting without starting a Pod.
digest=$(printf '1%.0s' {1..64})
commit=$(printf 'a%.0s' {1..40})
helm template zasp-core deploy/kubernetes/zasp-core -n zasp \
  --set-string installationID=fixture-prod,publicOrigin=https://core.example.test,releaseCommit="$commit" \
  --set-string deploymentAdminExistingSecretName=fixture-admin \
  --set ingress.enabled=true --set-string ingress.className=fixture,ingress.tlsSecretName=fixture-tls \
  --set-string images.web="example.invalid/web@sha256:$digest",images.api="example.invalid/api@sha256:$digest",images.event-ingest="example.invalid/event-ingest@sha256:$digest" > "$scratch/core.yaml"
node deploy/vps/production/tests/core-admission-fixtures.mjs "$scratch"
"${kube[@]}" annotate namespace zasp zasp.io/core-web-repository=example.invalid/web zasp.io/core-api-repository=example.invalid/api \
  zasp.io/core-event-ingest-repository=example.invalid/event-ingest
phase=require-admin-binding
if ! denied_by_policy "${core[@]}" create --dry-run=server -f "$scratch/api.json"; then
  cat "$scratch/response" >&2
  echo 'The API Deployment must require a namespace-approved administrator Secret.' >&2
  exit 1
fi
phase=allow-render
"${kube[@]}" annotate namespace zasp zasp.io/core-admin-secret=fixture-admin zasp.io/core-ingress=core.example.test/fixture-tls
mkdir "$scratch/defaulted"
for resource in "$scratch"/valid/*.json; do
  "${core[@]}" create --dry-run=server -f "$resource" -o json > "$scratch/defaulted/$(basename "$resource")"
done
phase=live-defaults
node --input-type=module - "$scratch" <<'JS'
import {readFileSync,readdirSync} from 'node:fs';
import path from 'node:path';
import {validateCoreOwnership} from './scripts/release-security/core-ownership.mjs';
const folder = process.argv[2], rendered = readFileSync(path.join(folder,'core.yaml'),'utf8');
const directory = path.join(folder,'defaulted');
const live = readdirSync(directory).map(file => {
  const doc = JSON.parse(readFileSync(path.join(directory,file),'utf8'));
  // This dry-run has no persisted objects. Use fixture UIDs if the server omits them.
  doc.metadata.uid ??= 'example-' + file;
  return doc;
});
validateCoreOwnership({namespace:'zasp',release:'zasp-core',manifest:rendered,previousManifest:rendered,
  liveResources:live,clusterIngresses:live.filter(resource => resource.kind === 'Ingress')});
JS
for invalid in "$scratch"/denied-*.json; do
  fixture=$(basename "$invalid" .json)
  [[ $fixture =~ ^denied-[a-z-]{1,40}$ ]]
  phase=$fixture
  if ! denied_by_policy "${core[@]}" create --dry-run=server -f "$invalid"; then
    cat "$scratch/response" >&2
    echo "Admission failed to enforce the boundary in $(basename "$invalid")." >&2
    exit 1
  fi
done

phase=prepare-release
mkdir -p "$scratch/chart/templates"
cat > "$scratch/chart/Chart.yaml" <<'YAML'
apiVersion: v2
name: zasp-core
version: 0.1.0
YAML
cat > "$scratch/chart/templates/identity.yaml" <<'YAML'
apiVersion: v1
kind: ServiceAccount
metadata:
  name: zasp-core-web
  labels: {app.kubernetes.io/instance: zasp-core, test-revision: "{{ .Release.Revision }}"}
automountServiceAccountToken: false
YAML
phase=install-release
"${release[@]}" install zasp-core "$scratch/chart"
phase=upgrade-release
"${release[@]}" upgrade zasp-core "$scratch/chart"
test "$("${core[@]}" get sa zasp-core-web -o go-template='{{index .metadata.labels "test-revision"}}')" = 2
test "$("${core[@]}" get configmap sh.helm.release.v1.zasp-core.v2 -o go-template='{{index .metadata.labels "owner"}}')" = helm
phase=protect-foreign
"${kube[@]}" -n zasp create sa zasp-core-api
for verb in label delete; do
  if [[ $verb = label ]]; then
    args=(label serviceaccount zasp-core-api app.kubernetes.io/managed-by=Helm --dry-run=server)
  else
    args=(delete serviceaccount zasp-core-api --dry-run=server)
  fi
  if ! denied_by_policy "${core[@]}" "${args[@]}"; then
    cat "$scratch/response" >&2
    echo "Admission failed to protect the existing ServiceAccount on $verb." >&2
    exit 1
  fi
done
phase=rbac-scope
if "${core[@]}" auth can-i list secrets || "${core[@]}" auth can-i create jobs || "${kube[@]}" --as "$sa" -n connectors auth can-i create services; then
  echo 'The core CD identity has unexpected RBAC access.' >&2
  exit 1
fi
phase=uninstall-release
"${release[@]}" uninstall zasp-core
"${core[@]}" get serviceaccount zasp-core-api -o name
test -z "$("${core[@]}" get serviceaccount zasp-core-web --ignore-not-found -o name)"
