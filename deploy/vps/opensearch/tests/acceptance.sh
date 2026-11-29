#!/usr/bin/env bash
set -euo pipefail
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
      for pod in zasp-0 zasp-opensearch-data-0; do
        "${kube[@]}" -n evaluation logs "$pod" -c opensearch --tail=25 >&2 || true
      done
    fi
    if [[ -n ${GITHUB_OUTPUT:-} ]]; then printf 'failure=%s %s\n' "$phase" "$detail" >> "$GITHUB_OUTPUT"; fi
    printf '::error title=OpenSearch acceptance::%s %s\n' "$phase" "$detail" >&2
  fi
  if [[ -n $forward_pid ]]; then kill "$forward_pid" 2>/dev/null || true; fi
  if [[ $created == true ]]; then kind delete cluster --name "$cluster" >/dev/null || true; fi
  rm -rf -- "$scratch"
  return "$result"
}
trap cleanup EXIT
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
  detail="expected-$expected-actual-$code"
  if [[ $code != "$expected" ]]; then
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

# Install the evaluation chart through Helm and keep its OpenSearch manifests.
# In the primary Pod, run only the chart's search sidecar and an idle container.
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
{{- range $container := $spec.initContainers }}{{ if eq $container.name "opensearch" }}{{ $search = $container }}{{ end }}{{ end -}}
{{- $mounted := dict -}}
{{- range $mount := $search.volumeMounts }}{{ $_ := set $mounted $mount.name true }}{{ end -}}
{{- if not (and $search (hasKey $mounted "data") $state.spec.volumeClaimTemplates) }}{{ fail "search requires its data claim" }}{{ end -}}
{{- $volumes := list -}}
{{- range $volume := $spec.volumes }}{{ if hasKey $mounted $volume.name }}{{ $volumes = append $volumes $volume }}{{ end }}{{ end -}}
{{- $_ := set $spec "volumes" $volumes -}}
{{- $_ := set $spec "initContainers" (list $search) -}}
{{- $hold := list "sh" "-c" "trap 'exit 0' TERM; sleep infinity & wait" -}}
{{- $_ := set $spec "containers" (list (dict "name" "hold" "image" $search.image "command" $hold)) -}}
{{ $state | toYaml }}
TPL

"${kube[@]}" create namespace evaluation
evaluation=("${kube[@]}" -n evaluation)
node=$("${kube[@]}" get node -o json | jq -er 'select(.items | length == 1) | .items[0].metadata.labels["kubernetes.io/hostname"]')
values=(--set-string 'publicOrigin=https://zasp.example.test,secrets.existingSecret=unused,images.api=unused,images.worker=unused,images.web=unused'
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
primary=zasp-0
secondary=zasp-opensearch-data-0
index=zasp-runtime-events-v1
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
  --command -- sleep 160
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
"${operator[@]}" status "${site[@]}"
