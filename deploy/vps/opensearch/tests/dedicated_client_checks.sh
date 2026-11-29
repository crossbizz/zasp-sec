#!/usr/bin/env bash
# Supply the disposable search CA certificate on stdin. No client key is used by this test.
set -euo pipefail
if [[ $# != 2 || ! $1 =~ ^kind-zasp-search-drill-[a-z0-9-]+$ || $2 != evaluation ]]; then
  echo "Usage: $0 kind-zasp-search-drill-CONTEXT evaluation < drill-ca.crt" >&2
  exit 2
fi
ctx=$1
kube=(kubectl --context "$ctx")
server=$("${kube[@]}" config view --minify -o jsonpath='{.clusters[0].cluster.server}')
[[ $server =~ ^https://127\.0\.0\.1:[0-9]+$ ]]
fixture=("${kube[@]}" -n evaluation)
peers=(zasp-opensearch-data-0 zasp-opensearch-data-1)
service=zasp-opensearch-client
host=$service.evaluation.svc
scratch=$(mktemp -d)
trap 'rm -f -- "$scratch/missing-cert-result" "$scratch/missing-cert-error"; rmdir -- "$scratch"' EXIT

for state in zasp zasp-opensearch-data; do
  "${fixture[@]}" get statefulset "$state" -o json | jq -e '
    .metadata.annotations["meta.helm.sh/release-name"] == "zasp"
    and .metadata.annotations["meta.helm.sh/release-namespace"] == "evaluation"' >/dev/null
done

# Exercise the URL the application uses. The local client proxy supplies its own mTLS identity.
"${fixture[@]}" exec zasp-0 -c hold -- curl --noproxy '*' --fail --silent --show-error --max-time 10 \
  -H 'Content-Type: application/json' --data '{"query":{"ids":{"values":["sentinel"]}},"size":1}' \
  'http://127.0.0.1:9200/zasp-runtime-events-v1/_search?allow_partial_search_results=false' |
  jq -e '.timed_out == false and ._shards.failed == 0 and ._shards.successful == 1
    and .hits.total == {"value":1,"relation":"eq"} and .hits.hits[0]._source == {"retained":true}' >/dev/null

# Pin the same CA and server hostname, then omit the client certificate. A TCP timeout,
# self-signed server, or generic TLS failure cannot satisfy this assertion.
if "${fixture[@]}" exec -i zasp-0 -c hold -- curl --noproxy '*' --tlsv1.3 --tls-max 1.3 \
  --cacert /dev/stdin --silent --show-error --connect-timeout 5 --max-time 10 \
  -o /dev/null --write-out '%{ssl_verify_result} %{http_code}\n' \
  "https://$host:9443/" >"$scratch/missing-cert-result" 2>"$scratch/missing-cert-error"; then
  echo 'Search accepted a TLS client without a certificate.' >&2
  exit 1
fi
if ! grep -Fqx '0 000' "$scratch/missing-cert-result" ||
   ! grep -Eiq '(alert certificate required|peer did not return a certificate)' "$scratch/missing-cert-error"; then
  echo 'Direct TLS request did not receive the expected missing-client-certificate alert.' >&2
  exit 1
fi

# Only the proxy should mount the volume holding its dedicated search identity.
for pod in zasp-0 "${peers[@]}"; do
  proxy=search-tls
  [[ $pod != zasp-0 ]] || proxy=search-client
  "${fixture[@]}" get pod "$pod" -o json | jq -e --arg proxy "$proxy" '
    (.spec.initContainers + .spec.containers) as $containers |
    [$containers[] | select(.name == $proxy) | .volumeMounts[] | select(.mountPath == "/tls") | .name] as $tls |
    ($tls | length) == 1 and
    ([$containers[] | select(any(.volumeMounts[]?; .name == $tls[0])) | .name] == [$proxy])' >/dev/null
done

tcp_check() {
  local pod=$1 container=$2 ip=$3 port=$4 expected=$5
  "${fixture[@]}" exec -i "$pod" -c "$container" -- bash -s -- "$ip" "$port" "$expected" <<'CHECK'
set -u
if timeout 3 bash -c 'true > "/dev/tcp/$1/$2"' _ "$1" "$2" 2>/dev/null; then
  [[ $3 == open ]]
else
  status=$?
  [[ $3 == blocked && ( $status == 124 || $status == 1 ) ]]
fi
CHECK
}
service_ip=$("${fixture[@]}" get service "$service" -o jsonpath='{.spec.clusterIP}')
[[ -n $service_ip && $service_ip != None ]]
tcp_check search-policy-check search-policy-check "$service_ip" 9443 blocked
for i in 0 1; do
  ip=$("${fixture[@]}" get pod "${peers[$i]}" -o jsonpath='{.status.podIP}')
  [[ -n $ip ]]
  tcp_check "${peers[$((1-i))]}" opensearch "$ip" 9300 open
  tcp_check search-policy-check search-policy-check "$ip" 9300 blocked
done
echo 'Application search passed, the server required a client certificate, and network policy blocked the unrelated Pod.'
