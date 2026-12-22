#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
if [[ $# -gt 1 || ( $# == 1 && $1 != --evaluation-only ) ]]; then
  echo "Usage: $0 [--evaluation-only]" >&2
  exit 2
fi

root=$(cd -- "$(dirname -- "$0")/../../../.." && pwd)
scratch=$(mktemp -d)
cluster="zasp-search-drill-$(basename "$scratch" | tr '[:upper:].' '[:lower:]-')"
broker_host=opensearch.opensearch.svc.cluster.local
forward_pid=''
created=false
phase='create-kind-cluster'
detail=''
failed_line=''
cleanup() {
  local result=$?
  if (( result != 0 )); then
    if [[ $phase == install-search || $phase == upgrade-search ]]; then
      "${kube[@]}" -n opensearch get pod,pvc,job --ignore-not-found >&2 || true
      for workload in statefulset/opensearch job/opensearch-security-init; do
        "${kube[@]}" -n opensearch logs "$workload" --tail=45 >> "$scratch/server-log" 2>&1 || true
      done
      cat "$scratch/server-log" >&2
      # Publish only recognized exception names or Kubernetes waiting reasons.
      detail=$(grep -Eo '[[:alnum:].]+(Exception|Error)' "$scratch/server-log" | tail -1 || true)
      if [[ -z $detail ]]; then
        detail=$("${kube[@]}" -n opensearch get pods -o jsonpath='{.items[*].status.containerStatuses[*].state.waiting.reason}' || true)
      fi
    fi
    if [[ $phase == evaluation-* ]]; then
      "${kube[@]}" -n evaluation get pod,pvc >&2 || true
      "${kube[@]}" -n evaluation get events --field-selector type=Warning --sort-by=.lastTimestamp | tail -12 >&2 || true
      for pod in zasp-0 zasp-opensearch-data-0 zasp-opensearch-data-1; do
        "${kube[@]}" -n evaluation logs "$pod" -c opensearch --tail=25 >&2 || true
      done
    fi
    local failure="$phase${failed_line:+ acceptance.sh:$failed_line}${detail:+ $detail}"
    if [[ -n ${GITHUB_OUTPUT:-} ]]; then printf 'failure=%s\n' "$failure" >> "$GITHUB_OUTPUT"; fi
    printf '::error title=OpenSearch acceptance::%s\n' "$failure" >&2
  fi
  if [[ -n $forward_pid ]]; then kill "$forward_pid" 2>/dev/null || true; fi
  if [[ $created == true ]]; then kind delete cluster --name "$cluster" >/dev/null || true; fi
  rm -rf -- "$scratch"
  return "$result"
}
trap cleanup EXIT
trap 'failed_line=${failed_line:-$LINENO}' ERR
if [[ $(helm version --template '{{.Version}}') != v3.* ]]; then
  echo 'The OpenSearch upgrade uses the Helm 3 executable post-renderer.' >&2
  exit 1
fi
if ! python3 -c 'import yaml' 2>/dev/null; then
  if ! /usr/bin/python3 -c 'import yaml' 2>/dev/null; then
    echo 'Install PyYAML for Python 3 to verify the rendered upgrade.' >&2
    exit 1
  fi
  mkdir "$scratch/bin"
  ln -s /usr/bin/python3 "$scratch/bin/python3"
  export PATH="$scratch/bin:$PATH"
fi
export KUBECONFIG="$scratch/kubeconfig"
created=true
kind create cluster --name "$cluster" --kubeconfig "$KUBECONFIG" --wait 120s
ctx="kind-$cluster"
kube=(kubectl --context "$ctx")
if [[ ${1:-} != --evaluation-only ]]; then
phase=create-namespace
"${kube[@]}" create namespace opensearch
phase=issue-certificates
openssl req -new -newkey rsa:3072 -x509 -nodes -sha256 -days 2 -subj /CN=Temporary-Search-CA \
  -keyout "$scratch/ca.key" -out "$scratch/ca.crt" >/dev/null 2>&1

issue() {
  local cn=$1 usages=$2
  openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$scratch/$cn.key" >/dev/null 2>&1
  openssl req -new -key "$scratch/$cn.key" -subj "/CN=$cn" -out "$scratch/$cn.csr"
  cat > "$scratch/$cn.ext" <<EXT
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=$usages
EXT
  if [[ $cn == opensearch-node ]]; then
    echo "subjectAltName=DNS:$broker_host,DNS:opensearch-0.opensearch-headless.opensearch.svc.cluster.local" >> "$scratch/$cn.ext"
  fi
  openssl x509 -req -days 2 -sha256 -in "$scratch/$cn.csr" -CA "$scratch/ca.crt" -CAkey "$scratch/ca.key" \
    -CAcreateserial -extfile "$scratch/$cn.ext" -out "$scratch/$cn.crt" >/dev/null 2>&1
}
issue opensearch-node serverAuth,clientAuth
for cn in opensearch-security-admin zasp-search-schema zasp-search-inventory zasp-search-runtime zasp-search-api; do
  issue "$cn" clientAuth
done
phase=create-server-secrets
for item in node:opensearch-node security-admin:opensearch-security-admin; do
  cn=${item#*:}
  "${kube[@]}" -n opensearch create secret generic "opensearch-${item%%:*}-tls" \
    --from-file=ca.crt="$scratch/ca.crt" --from-file=tls.crt="$scratch/$cn.crt" --from-file=tls.key="$scratch/$cn.key"
done
phase=install-search
helm --kube-context "$ctx" install opensearch "$root/deploy/vps/opensearch" --namespace opensearch --timeout 10m --wait
phase=verify-persistent-volume
claim_uid=$("${kube[@]}" -n opensearch get pvc data-opensearch-0 -o jsonpath='{.metadata.uid}')
pod_uid=$("${kube[@]}" -n opensearch get pod opensearch-0 -o jsonpath='{.metadata.uid}')
[[ -n $claim_uid && -n $pod_uid ]]
open_tunnel() {
  "${kube[@]}" -n opensearch port-forward --address=127.0.0.1 service/opensearch :9200 >"$scratch/forward" 2>&1 &
  forward_pid=$!
  for _ in {1..100}; do
    if ! kill -0 "$forward_pid" 2>/dev/null; then cat "$scratch/forward" >&2; return 1; fi
    if grep -q 'Forwarding from 127.0.0.1:' "$scratch/forward"; then break; fi
    sleep .1
  done
  port=$(sed -n 's/.*127\.0\.0\.1:\([0-9]*\) ->.*/\1/p' "$scratch/forward" | head -1)
  [[ -n $port ]]
  endpoint="https://$broker_host:$port"
  tls=(curl -sS --max-time 20 --noproxy '*' --resolve "$broker_host:$port:127.0.0.1" --cacert "$scratch/ca.crt")
}
phase=open-private-tunnel
open_tunnel
request() {
  local expected=$1 cert=$2 method=$3 path=$4
  shift 4
  phase="$cert-$method-${path%%\?*}"
  detail=''
  local code media_type=application/json
  if [[ ${path%%\?*} == */_bulk ]]; then media_type=application/x-ndjson; fi
  code=$("${tls[@]}" --cert "$scratch/zasp-search-$cert.crt" --key "$scratch/zasp-search-$cert.key" \
    -X "$method" -H "Content-Type: $media_type" -o "$scratch/response" -w '%{http_code}' "$endpoint/$path" "$@")
  if [[ $code != "$expected" ]]; then
    detail="expected-$expected-actual-$code"
    local forbidden
    forbidden=$(sed -nE 's/.*no permissions for \[([A-Za-z0-9:_/.-]+)\].*/\1/p' "$scratch/response")
    [[ -z $forbidden ]] || detail="$detail $forbidden"
    echo "Expected HTTP $expected, got $code ($cert $method $path)." >&2
    cat "$scratch/response" >&2
    exit 1
  fi
}
request 200 schema PUT zasp-runtime-events-v1 -d '{"settings":{"number_of_replicas":0},"mappings":{"properties":{"fixture":{"type":"keyword"}}}}'
request 200 schema PUT zasp-inventory-v1 -d '{"settings":{"number_of_replicas":0},"mappings":{"properties":{"fixture":{"type":"keyword"}}}}'
request 201 schema PUT 'zasp-runtime-events-v1/_doc/schema-marker?op_type=create&refresh=wait_for' -d '{"fixture":"schema"}'
request 200 schema GET 'zasp-runtime-events-v1/_mapping'
request 201 runtime PUT 'zasp-runtime-events-v1/_doc/event?refresh=true' -d '{"fixture":"runtime"}'
request 200 api GET 'zasp-runtime-events-v1/_doc/event'
grep -q '"fixture":"runtime"' "$scratch/response"
request 201 inventory PUT 'zasp-inventory-v1/_doc/entry' -d '{"fixture":"inventory"}'
request 200 runtime POST 'zasp-runtime-events-v1/_bulk?refresh=wait_for&timeout=10s' \
  --data-binary $'{"create":{"_index":"zasp-runtime-events-v1","_id":"second"}}\n{"fixture":"bulk"}\n'
grep -q '"errors":false' "$scratch/response"
request 200 runtime POST 'zasp-runtime-events-v1/_mget' -d '{"ids":["second"]}'
grep -q '"fixture":"bulk"' "$scratch/response"
request 200 api POST 'zasp-runtime-events-v1/_search' -d '{"query":{"term":{"fixture":"runtime"}}}'
grep -q '"fixture":"runtime"' "$scratch/response"
request 403 schema PUT 'zasp-unrelated-v1' -d '{}'
request 403 api PUT 'zasp-runtime-events-v1/_doc/forbidden' -d '{}'
request 403 inventory PUT 'zasp-runtime-events-v1/_doc/forbidden' -d '{}'
request 403 runtime PUT 'zasp-inventory-v1/_doc/forbidden' -d '{}'
# REQUIRE rejects the TLS exchange itself, before any HTTP authentication.
phase=reject-missing-certificate
detail=''
if "${tls[@]}" -o /dev/null "$endpoint/"; then echo 'TLS accepted a client without a certificate' >&2; exit 1; fi

# Force an actual pod replacement through the same release, then authenticate again.
phase=upgrade-search
detail=''
kill "$forward_pid"
wait "$forward_pid" || true
forward_pid=''
helm --kube-context "$ctx" upgrade opensearch "$root/deploy/vps/opensearch" --namespace opensearch --wait --timeout 6m \
  --set-string 'javaOpts=-Xms1g -Xmx1g -Djava.net.preferIPv4Stack=true'
phase=verify-restored-index
[[ $claim_uid == "$("${kube[@]}" -n opensearch get pvc data-opensearch-0 -o jsonpath='{.metadata.uid}')" ]]
[[ $pod_uid != "$("${kube[@]}" -n opensearch get pod opensearch-0 -o jsonpath='{.metadata.uid}')" ]]
open_tunnel
request 200 api GET 'zasp-runtime-events-v1/_doc/second'
grep -q '"fixture":"bulk"' "$scratch/response"
request 403 api PUT 'zasp-runtime-events-v1/_doc/forbidden' -d '{}'

fi

# Run the chart's actual OpenSearch and TLS containers. Replace the unrelated
# application processes with idle clients using the same Pod network and policy.
phase='evaluation-install'
chart="$scratch/evaluation-chart"
cp -R "$root/deploy/kubernetes/zasp" "$chart"
{
  printf '{{- define "drill.primary" -}}\n'
  cat "$chart/templates/statefulset.yaml"
  printf '\n{{- end -}}\n'
} > "$chart/templates/_drill.tpl"
cat > "$chart/templates/statefulset.yaml" <<'TPL'
{{- $state := include "drill.primary" . | fromYaml -}}
{{- $spec := $state.spec.template.spec -}}
{{- $search := dict -}}
{{- range $container := $spec.initContainers }}{{ if has $container.name (list "opensearch" "search-client") }}{{ $search = $container }}{{ end }}{{ end -}}
{{- $mounted := dict -}}
{{- range $mount := $search.volumeMounts }}{{ $_ := set $mounted $mount.name true }}{{ end -}}
{{- if not (and $search $state.spec.volumeClaimTemplates) }}{{ fail "missing search process or existing app data claim" }}{{ end -}}
{{- if and (eq $search.name "opensearch") (not (hasKey $mounted "data")) }}{{ fail "embedded search requires its data claim" }}{{ end -}}
{{- $volumes := list -}}
{{- range $volume := $spec.volumes }}{{ if hasKey $mounted $volume.name }}{{ $volumes = append $volumes $volume }}{{ end }}{{ end -}}
{{- $_ := set $spec "volumes" $volumes -}}
{{- $_ := set $spec "initContainers" (list $search) -}}
{{- $hold := list "sh" "-c" "trap 'exit 0' TERM; sleep infinity & wait" -}}
{{- $clients := list -}}
{{- range $name, $image := dict "hold" .Values.images.opensearch "web" .Values.images.web "toolbox" .Values.images.api -}}
{{- $clients = append $clients (dict "name" $name "image" $image "command" $hold) -}}
{{- end -}}
{{- $_ := set $spec "containers" $clients -}}
{{ $state | toYaml }}
TPL

"${kube[@]}" create namespace evaluation
evaluation=("${kube[@]}" -n evaluation)
node=$("${kube[@]}" get node -o json | jq -er 'select(.items | length == 1) | .items[0].metadata.labels["kubernetes.io/hostname"]')
node_debian='node:22.23.1-bookworm-slim@sha256:6c74791e557ce11fc957704f6d4fe134a7bc8d6f5ca4403205b2966bd488f6b3'
node_alpine='node:22.23.1-alpine@sha256:16e22a550f3863206a3f701448c45f7912c6896a62de43add43bb9c86130c3e2'
values=(--set-string "publicOrigin=https://zasp.example.test,secrets.existingSecret=unused,images.api=$node_alpine,images.worker=unused,images.web=$node_debian"
        --set-string 'database.provider=postgres'
        --set 'persistence.enabled=true,networkPolicy.enabled=true' --set-string persistence.size=2Gi)
if [[ ${1:-} != --evaluation-only ]]; then
  # In the combined drill, reuse the exact 3.8.0 image already on the kind node.
  image=$("${kube[@]}" -n opensearch get statefulset opensearch -o jsonpath='{.spec.template.spec.containers[0].image}')
  values+=(--set-string "images.opensearch=$image")
fi
expanded=(--set opensearch.dataNode.enabled=true --set-string "opensearch.dataNode.nodeHostname=$node")
if helm template zasp "$chart" -n evaluation "${values[@]}" "${expanded[@]}" > /dev/null 2> "$scratch/fresh-refusal"; then
  echo 'A fresh cluster must bootstrap its persistent singleton first.' >&2
  exit 1
fi
grep -Fq "upgrading a PVC-backed singleton" "$scratch/fresh-refusal"
release=(helm --kube-context "$ctx" -n evaluation)
"${release[@]}" install zasp "$chart" "${values[@]}" --wait --timeout 4m
primary='zasp-0'
secondary='zasp-opensearch-data-0'
index='zasp-runtime-events-v1'
search() {
  local pod=$1 path=$2
  shift 2
  "${evaluation[@]}" exec "$pod" -c opensearch -- curl -fsS --max-time 65 "http://127.0.0.1:9200/$path" "$@"
}
claim() {
  "${evaluation[@]}" get pvc "$1" -o json | jq -ec '
    select(.status.phase == "Bound" and .spec.volumeName != null) | [.metadata.uid, .spec.volumeName]'
}
uid() { "${evaluation[@]}" get pod "$1" -o jsonpath='{.metadata.uid}'; }
node_id() { search "$1" '_nodes/_local' | jq -er '.nodes | keys | select(length == 1) | .[0]'; }
health() {
  local count=$1 status=$2
  search "$primary" "_cluster/health/$index?wait_for_nodes=$count&wait_for_status=$status&timeout=55s" |
    jq -e --argjson nodes "$count" --arg status "$status" '
      .timed_out == false and .number_of_nodes == $nodes and .status == $status and
      .active_primary_shards == 1 and .active_shards == $nodes' >/dev/null
}
retained() { search "$1" "$index/_doc/sentinel" | jq -e '.found and ._source.retained == true' >/dev/null; }

phase='evaluation-seed-singleton'
old_claim=$(claim data-zasp-0)
old_pod=$(uid "$primary")
old_node=$(node_id "$primary")
cluster_uuid=$(search "$primary" '' | jq -er '.cluster_uuid | select(length > 0 and . != "_na_")')
search "$primary" "$index" -X PUT -H 'Content-Type: application/json' \
  -d '{"settings":{"number_of_shards":1,"number_of_replicas":1}}' | jq -e '.acknowledged' >/dev/null
search "$primary" "$index/_doc/sentinel?refresh=true" -X PUT -H 'Content-Type: application/json' \
  -d '{"retained":true}' | jq -e '.result == "created"' >/dev/null
health 1 yellow

phase='evaluation-adopt-singleton'
operator=(python3 "$root/deploy/zasp/lib/kubernetes_opensearch.py")
site=(--context "$ctx" --namespace evaluation --release zasp)
"${operator[@]}" upgrade --preview "${site[@]}" --chart "$chart"
"${operator[@]}" upgrade "${site[@]}" --chart "$chart"
health 2 green
[[ $(uid "$primary") != "$old_pod" && $(claim data-zasp-0) == "$old_claim" && $(node_id "$primary") == "$old_node" ]]
secondary_claim=$(claim data-zasp-opensearch-data-0)
secondary_id=$(node_id "$secondary")
secondary_uid=$(uid "$secondary")
jq -ne --argjson p "$old_claim" --argjson s "$secondary_claim" '$p[0] != $s[0] and $p[1] != $s[1]' >/dev/null
[[ $secondary_id != "$old_node" ]]
for pod in "$primary" "$secondary"; do
  [[ $(search "$pod" '' | jq -er .cluster_uuid) == "$cluster_uuid" ]]
  retained "$pod"
  search "$pod" '_nodes/_local/http' | jq -e '
    .nodes[] | .http.bound_address | length == 1 and .[0] == "127.0.0.1:9200"' >/dev/null
done
search "$secondary" '_nodes/_local' | jq -e '.nodes[].roles == ["data"]' >/dev/null
search "$primary" "_cat/shards/$index?format=json&h=state,prirep,node" | jq -e '
  length == 2 and all(.[]; .state == "STARTED") and (map(.prirep) | sort == ["p","r"]) and (map(.node) | unique | length == 2)' >/dev/null

phase='evaluation-transport-policy'
peer_ips=()
for pod in "$primary" "$secondary"; do peer_ips+=("$("${evaluation[@]}" get pod "$pod" -o jsonpath='{.status.podIP}')"); done
image=$("${evaluation[@]}" get pod "$primary" -o jsonpath='{.spec.initContainers[?(@.name=="opensearch")].image}')
"${evaluation[@]}" run search-policy-check --image="$image" --restart=Never \
  --overrides='{"spec":{"automountServiceAccountToken":false,"securityContext":{"runAsNonRoot":true,"runAsUser":1000}}}' \
  --command -- sleep infinity
"${evaluation[@]}" wait pod/search-policy-check --for=condition=Ready --timeout=60s
tcp_check() {
  local pod=$1 container=$2 peer_ip=$3 expected=$4
  "${evaluation[@]}" exec -i "$pod" -c "$container" -- bash -s -- "$peer_ip" "$expected" <<'CHECK'
timeout 3 bash -c 'true > "/dev/tcp/$1/9300"' _ "$1"
result=$?
if [[ $2 == allowed ]]; then
  [[ $result == 0 ]]
else
  [[ $result == 124 || $result == 1 ]]
fi
CHECK
}
for ip in "${peer_ips[@]}"; do
  trusted="$primary"
  [[ $ip != "${peer_ips[0]}" ]] || trusted="$secondary"
  tcp_check "$trusted" opensearch "$ip" allowed
  tcp_check search-policy-check search-policy-check "$ip" denied
done

phase='evaluation-data-node-outage'
"${evaluation[@]}" scale statefulset/zasp-opensearch-data --replicas=0
"${evaluation[@]}" wait --for=delete "pod/$secondary" --timeout=150s
health 1 yellow
retained "$primary"
[[ $(claim data-zasp-opensearch-data-0) == "$secondary_claim" ]]
"${evaluation[@]}" scale statefulset/zasp-opensearch-data --replicas=1
"${evaluation[@]}" rollout status statefulset/zasp-opensearch-data --timeout=3m
health 2 green
[[ $(uid "$secondary") != "$secondary_uid" && $(node_id "$secondary") == "$secondary_id" ]]
[[ $(claim data-zasp-opensearch-data-0) == "$secondary_claim" && $(claim data-zasp-0) == "$old_claim" ]]
retained "$secondary"
# The sentinel index can be green while system-index replicas are still recovering.
search "$primary" '_cluster/health?wait_for_nodes=2&wait_for_status=green&wait_for_no_initializing_shards=true&wait_for_no_relocating_shards=true&timeout=55s' |
  jq -e '
    .timed_out == false and .status == "green" and
    .number_of_nodes == 2 and .number_of_data_nodes == 2 and
    .initializing_shards == 0 and .relocating_shards == 0 and .unassigned_shards == 0' >/dev/null
"${operator[@]}" status "${site[@]}"

phase='evaluation-seed-seven-shards'
fixtures="$root/deploy/vps/opensearch/tests"
check=(python3 "$fixtures/dedicated_fixture.py")
identity=(--context "$ctx" --uuid="$cluster_uuid")
"${check[@]}" seed "${identity[@]}"

# Use the public operator entry point with a fresh, disposable site identity.
export ZASP_KUBE_CONTEXT="$ctx" ZASP_KUBE_NAMESPACE=evaluation ZASP_KUBE_RELEASE=zasp
export ZASP_KUBE_OPENSEARCH_CHART="$chart" ZASP_KUBE_SEARCH_STATE_DIR="$scratch/pki"
zasp=("$root/zasp" --config "$scratch/zasp.env" --profile kubernetes)
printf 'ZASP_PROFILE=kubernetes\n' > "$scratch/zasp.env"
phase='evaluation-preview-dedicated'
before=$(uid "$primary")
"${zasp[@]}" upgrade opensearch --dedicated --preview
[[ $(uid "$primary") == "$before" ]]

# At the exact removal boundary, run an independent read-only audit while the
# embedded container is still present. Forward Helm's original stdin unchanged.
mkdir "$scratch/observer"
export DRILL_HELM DRILL_VERIFIER="$fixtures/dedicated_fixture.py" DRILL_CONTEXT="$ctx"
export DRILL_UUID="$cluster_uuid" DRILL_CHECK="$scratch/verified-before-removal"
DRILL_HELM=$(command -v helm)
cat > "$scratch/observer/helm" <<'PY'
#!/usr/bin/env python3
import json
import os
import subprocess
import sys
from pathlib import Path

args = sys.argv[1:]
helm = os.environ["DRILL_HELM"]
if "upgrade" not in args or any(arg.startswith("--dry-run") for arg in args):
    os.execv(helm, [helm, *args])
payload = sys.stdin.buffer.read()
if json.loads(payload)["opensearch"]["mode"] == "dedicated":
    subprocess.run([sys.executable, os.environ["DRILL_VERIFIER"], "drained", "--context",
                    os.environ["DRILL_CONTEXT"], "--uuid=" + os.environ["DRILL_UUID"]], check=True)
    Path(os.environ["DRILL_CHECK"]).touch(exist_ok=False)
sys.exit(subprocess.run([helm, *args], input=payload).returncode)
PY
chmod 0700 "$scratch/observer/helm"
phase='evaluation-detach-embedded-search'
PATH="$scratch/observer:$PATH" "${zasp[@]}" upgrade opensearch --dedicated
phase='evaluation-verify-dedicated-storage'
[[ -f $DRILL_CHECK ]]
new_primary_uid=$(uid "$primary")
[[ -n $new_primary_uid && $new_primary_uid != "$before" ]]
[[ $(claim data-zasp-0) == "$old_claim" ]]
[[ $(claim data-zasp-opensearch-data-0) == "$secondary_claim" ]]
[[ $(node_id "$secondary") == "$secondary_id" ]]
peer1='zasp-opensearch-data-1'
peer1_claim=$(claim data-"$peer1")
jq -ne --argjson a "$old_claim" --argjson b "$secondary_claim" --argjson c "$peer1_claim" \
  '([$a[0],$b[0],$c[0]] | unique | length) == 3 and ([$a[1],$b[1],$c[1]] | unique | length) == 3' >/dev/null
phase='evaluation-verify-dedicated-index'
"${check[@]}" final "${identity[@]}"
phase='evaluation-verify-dedicated-status'
"${zasp[@]}" status opensearch
client_checks() {
  # Only the public CA is needed for the TLS-negative case.
  "${evaluation[@]}" exec zasp-0 -c search-client -- cat /tls/ca.crt |
    bash "$fixtures/dedicated_client_checks.sh" "$ctx" evaluation
}
phase='evaluation-verify-dedicated-clients'
client_checks

# A changed application image must replace only the application Pod. The
# already-loaded second Node image has a different platform manifest digest.
phase='evaluation-app-only-upgrade'
search_state() {
  "${evaluation[@]}" get statefulset zasp-opensearch-data -o json | jq -ec \
    '[.metadata.uid,.metadata.generation,.status.currentRevision,.status.updateRevision]'
  for pod in "$secondary" "$peer1"; do uid "$pod"; claim "data-$pod"; done
}
stable=$(search_state)
before=$(uid "$primary")
web_id() { "${evaluation[@]}" get pod "$primary" -o jsonpath='{.status.containerStatuses[?(@.name=="web")].imageID}'; }
old_web=$(web_id)
"${release[@]}" upgrade zasp "$chart" --reuse-values --set-string "images.web=$node_alpine" --wait --timeout 4m
[[ -n $old_web && $(web_id) != "$old_web" && $(uid "$primary") != "$before" && $(search_state) == "$stable" ]]
"${check[@]}" ready "${identity[@]}"
client_checks

phase='evaluation-cold-start-dedicated'
peer1_id=$(node_id "$peer1")
"${zasp[@]}" stop
for pod in "$primary" "$secondary" "$peer1"; do
  "${evaluation[@]}" wait --for=delete "pod/$pod" --timeout=150s
done
"${zasp[@]}" start
"${evaluation[@]}" rollout status statefulset/zasp-opensearch-data --timeout=4m
"${evaluation[@]}" rollout status statefulset/zasp --timeout=4m
[[ $(claim data-zasp-0) == "$old_claim" && $(claim "data-$secondary") == "$secondary_claim" ]]
[[ $(claim "data-$peer1") == "$peer1_claim" && $(node_id "$secondary") == "$secondary_id" && $(node_id "$peer1") == "$peer1_id" ]]
"${check[@]}" ready "${identity[@]}"
"${zasp[@]}" status opensearch
client_checks
