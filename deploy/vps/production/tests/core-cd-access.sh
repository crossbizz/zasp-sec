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
cleanup() {
  kind delete cluster --name "$cluster" --kubeconfig "$KUBECONFIG" || true
  rm -rf -- "$scratch"
}
trap cleanup EXIT
node_image=kindest/node:v1.35.5@sha256:ce977ae6d65918d0b58a5f8b5e940429c2ce42fa3a5619ec2bbc60b949c0ac95
kind create cluster --name "$cluster" --kubeconfig "$KUBECONFIG" --image "$node_image" --wait 120s
context="kind-$cluster"
sa=system:serviceaccount:zasp:zasp-core-cd
kube=(kubectl --kubeconfig "$KUBECONFIG" --context "$context")
core=("${kube[@]}" --as "$sa" -n zasp)
release=(helm --kubeconfig "$KUBECONFIG" --kube-context "$context" --kube-as-user "$sa" --namespace zasp)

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
  labels: {app.kubernetes.io/instance: zasp-core}
  annotations: {test-revision: "{{ .Release.Revision }}"}
automountServiceAccountToken: false
YAML
"${release[@]}" install zasp-core "$scratch/chart"
"${release[@]}" upgrade zasp-core "$scratch/chart"
test "$("${core[@]}" get sa zasp-core-web -o go-template='{{index .metadata.annotations "test-revision"}}')" = 2
test "$("${core[@]}" get configmap sh.helm.release.v1.zasp-core.v2 -o go-template='{{index .metadata.labels "owner"}}')" = helm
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
if "${core[@]}" auth can-i list secrets || "${core[@]}" auth can-i create jobs || "${kube[@]}" --as "$sa" -n connectors auth can-i create services; then
  echo 'The core CD identity has unexpected RBAC access.' >&2
  exit 1
fi
"${release[@]}" uninstall zasp-core
"${core[@]}" get serviceaccount zasp-core-api -o name
test -z "$("${core[@]}" get serviceaccount zasp-core-web --ignore-not-found -o name)"
