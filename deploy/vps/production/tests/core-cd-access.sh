#!/usr/bin/env bash
# Exercise the core CD identity and Helm storage on a disposable Kubernetes API.
set -Eeuo pipefail
umask 077

root=$(cd -- "$(dirname -- "$0")/../../../.." && pwd)
cd "$root"
scratch=$(mktemp -d)
cluster="core-cd-$(basename "$scratch" | tr '[:upper:].' '[:lower:]-')"
export KUBECONFIG="$scratch/kubeconfig"
export HELM_DRIVER=configmap
phase=cluster-start
phase_line=$LINENO
failure_line=
failure_detail=
trap 'failure_line=$LINENO' ERR
cleanup() {
  local status=$1 source_line=$2 failure
  if (( status != 0 )); then
    failure="${phase}${failure_detail:+-${failure_detail}}-L${failure_line:-${phase_line:-${source_line}}}"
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

policy_diagnostic() {
  python3 - "$1" <<'PYERROR'
import pathlib, re, sys
with pathlib.Path(sys.argv[1]).open(errors="replace") as stream:
    msg = stream.read(100000)
fields = re.findall(r"spec[.](variables|validations)\[([0-9]{1,3})\][.]expression", msg)
location = re.search(r"<input>:([0-9]{1,4}):([0-9]{1,4}):", msg)
families = [
    ("type-mismatch", "expected type"), ("type-overload", "no matching overload"), ("unbound", "undeclared reference"),
    ("syntax", "Syntax error"), ("missing-field", "undefined field"), ("cost", "cost"),
    ("invalid-type", "must evaluate to"), ("compilation", "compilation failed"),
    ("schema", "unknown field"), ("forbidden", "forbidden")]
family = next((k for k, needle in families if needle in msg), "kubernetes")
field = "-".join(fields[0]) if fields else "validation"
print("-".join([field, family] + (list(location.groups()) if location else [])))
PYERROR
}

phase=create-namespace
"${kube[@]}" create namespace zasp
phase=apply-policy
if ! "${kube[@]}" apply -f deploy/vps/production/core-cd-rbac.yaml 2> "$scratch/policy-error"; then
  failure_line=$LINENO
  failure_detail=$(policy_diagnostic "$scratch/policy-error")
  cat "$scratch/policy-error" >&2
  exit 1
fi
phase=read-policy
"${kube[@]}" get validatingadmissionpolicy zasp-core-cd-isolation -o json > "$scratch/policy.json"
phase=read-binding
"${kube[@]}" get validatingadmissionpolicybinding zasp-core-cd-isolation -o json > "$scratch/binding.json"
phase=compare-policy
node --input-type=module - "$scratch" <<'JS'
import { readFileSync } from 'node:fs';
import { validateCoreAdmission } from './scripts/release-security/core-ownership.mjs';
const load = n => JSON.parse(readFileSync(process.argv[2]+'/'+n+'.json','utf8'));
validateCoreAdmission({policy:load('policy'),binding:load('binding')});
JS

# Confirm the pinned Kubernetes compiler rejects the pre-fix selector declaration.
# This exercises native policy creation with the same restrictions as production.
phase=reject-untyped-selector
node --input-type=module - "$scratch" <<'JS'
import {readFileSync,writeFileSync} from 'node:fs';
import path from 'node:path';
const dir = process.argv[2], policy = JSON.parse(readFileSync(path.join(dir,'policy.json'),'utf8'));
const component = policy.spec.variables.find(variable => variable.name === 'component');
component.expression = "object.metadata.labels['app.kubernetes.io/component']";
writeFileSync(path.join(dir,'untyped-selector.json'),JSON.stringify({
  apiVersion:policy.apiVersion,kind:policy.kind,metadata:{name:'zasp-core-untyped-selector-fixture'},spec:policy.spec,
}));
JS
if "${kube[@]}" create --dry-run=server -f "$scratch/untyped-selector.json" > "$scratch/type-error" 2>&1; then
  failure_line=$LINENO
  echo 'The pinned admission compiler unexpectedly accepted the untyped selector.' >&2
  exit 1
fi
type_diagnostic=$(policy_diagnostic "$scratch/type-error")
if [[ ! $type_diagnostic =~ ^variables-[0-9]+-type-mismatch(-|$) ]]; then
  failure_detail=$type_diagnostic
  failure_line=$LINENO
  cat "$scratch/type-error" >&2
  exit 1
fi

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
  failure_line=$LINENO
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
  failure_line=$LINENO
  cat "$scratch/response" >&2
  echo 'The API Deployment must require a namespace-approved administrator Secret.' >&2
  exit 1
fi
phase=allow-render
"${kube[@]}" annotate namespace zasp zasp.io/core-admin-secret=fixture-admin zasp.io/core-ingress=core.example.test/fixture-tls
mkdir "$scratch/defaulted"
for resource in "$scratch"/valid/*.json; do
  subject=$(basename "$resource" .json)
  [[ $subject =~ ^(Deployment|Service|ServiceAccount|Ingress)-zasp-core(-web|-api|-event-ingest)?$ ]]
  phase=allow-$subject
  # Namespace annotations reach the admission cache asynchronously. A persistent
  # denial still fails with the resource name and the policy's fixed rule category.
  admitted=false
  for _ in {1..5}; do
    if "${core[@]}" create --dry-run=server -f "$resource" -o json > "$scratch/defaulted/$(basename "$resource")" 2> "$scratch/response"; then
      admitted=true
      break
    fi
    if ! grep -Fq 'zasp-core-cd-isolation' "$scratch/response"; then break; fi
    sleep 1
  done
  if [[ $admitted != true ]]; then
    failure_line=$LINENO
    case "$(head -c 100000 "$scratch/response")" in
      *'must reference only'*|*'may reference only'*) failure_detail=credential-reference ;;
      *'own restricted pod identity'*) failure_detail=pod-identity ;;
      *'select and label exactly'*) failure_detail=traffic-selector ;;
      *'host, TLS Secret'*) failure_detail=ingress-binding ;;
      *'denied request'*) failure_detail=admission-denial ;;
      *) failure_detail=kubernetes ;;
    esac
    cat "$scratch/response" >&2
    exit 1
  fi
done
# Earlier Helm revisions store repository@digest references. Verify all three
# Deployments can still roll back before checking the new tagged release.
for resource in "$scratch"/legacy/*.json; do
  phase=allow-legacy-$(basename "$resource" .json)
  "${core[@]}" create --dry-run=server -f "$resource" -o name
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
    failure_line=$LINENO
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
    failure_line=$LINENO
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
