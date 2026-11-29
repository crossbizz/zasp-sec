# Renew certificates for the dedicated OpenSearch Pods

The Hostinger timer checks the two leaf certificates daily. When either has 30 days left, the site CA issues the next pair. The issuing CA is valid for 10 years and stays in the root-owned operator state directory. Plan its trust-anchor rollover while at least one year remains, so it can still sign a full leaf lifetime. The unit uses the installed K3s credentials in context `default` and targets Helm release `zasp` in namespace `zasp`.

Install this timer on the VPS after the dedicated search migration. Run as root from a reviewed checkout. The migration must already have issued the identities using `--state-dir /var/lib/zasp-opensearch-tls`.

```bash
set -eu
test -s /var/lib/zasp-opensearch-tls/issuer.json
install -d -o root -g root -m 0700 /usr/local/libexec/zasp-opensearch-tls
install -o root -g root -m 0600 \
  deploy/zasp/lib/kubernetes_search_tls.py deploy/zasp/lib/kubernetes_search_tls_reload.py \
  /usr/local/libexec/zasp-opensearch-tls/
install -o root -g root -m 0644 deploy/vps/opensearch/tls/zasp-search-tls-renew.{service,timer} /etc/systemd/system/
systemctl daemon-reload
systemctl start zasp-search-tls-renew.service
systemctl enable --now zasp-search-tls-renew.timer
systemctl list-timers zasp-search-tls-renew.timer
```

On a changed certificate or replacement relay, the service waits for kubelet to project the expected certificate and key. It signals only the HAProxy master processes and checks the new workers. The check verifies the server leaf presented by each OpenSearch Pod and reads cluster health and the inventory index through the application's loopback relay. The receipt in the operator directory prevents repeated signals on the next check. With the application and both search Pods stopped, Kubernetes picks up the current certificates when the release starts again.

To renew healthy leaves early, run these commands as root on the enrolled host. The second command waits for the projections and verifies real search.

```bash
KUBECONFIG=/etc/rancher/k3s/k3s.yaml /usr/bin/python3 -IB \
  /usr/local/libexec/zasp-opensearch-tls/kubernetes_search_tls.py renew \
  --context default --namespace zasp --release zasp --state-dir /var/lib/zasp-opensearch-tls
systemctl start zasp-search-tls-renew.service
systemctl status zasp-search-tls-renew.service --no-pager
```

An incomplete refresh can be retried with `systemctl start zasp-search-tls-renew.service` once all three Pods are Ready. The signing and reload helpers stay root-owned. The systemd unit reads the existing K3s administrator kubeconfig for Secret replacement and the fixed Pod checks. The GitHub runners have no access to the CA or these files.
