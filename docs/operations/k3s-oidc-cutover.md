# Move the VPS to AWS workload identity

Use this procedure for the single-server K3s VPS with the `agentsec` production chart. The existing `zasp` evaluation StatefulSet embeds LocalStack alongside other services. The image-only installer preserves that chart. The OIDC release, AWS resources, signed product release and traffic cutover are separate operations. An image update alone will leave the evaluation stack in place.

## 1. Prepare the site

* Reserve a **dedicated** public HTTPS hostname for this cluster. Point DNS to the site's Traefik ingress on port 443. Keep the Kubernetes API, SSH and the service-account signing key private. Restrict who can change the DNS, ingress, TLS Secret, publisher Deployment, ConfigMaps and service-account token grants. Control of this hostname or its public key set gives control of the AWS trust relationship.
* From the approved administration workstation, confirm the context and `kube-system` UID against the installation inventory. Use a current verified checkout. Prepare namespace `zasp-oidc` and provision a publicly trusted certificate as a Kubernetes TLS Secret there using the site's certificate manager. Confirm Traefik's namespace and pod labels. The chart defaults to `kube-system` and `app.kubernetes.io/name=traefik`.
* Schedule a maintenance window for the K3s restart. Check console access, take and rehearse a datastore backup, and preserve the original server configuration. Inventory data in the old stack **before any restart**. LocalStack data can disappear on a pod restart. Stop new submissions and drain or account for outstanding work, including retries and dead letters. Preserve object data, checksums, version references, connector records and encryption keys in protected backups. Confirm independent PostgreSQL, OpenFGA, OpenSearch, Temporal, Neo4j, Nango and OpenBao services are ready for the product release.
* Inventory clients that verify the Kubernetes issuer directly. Update any external validators, including OpenBao Kubernetes auth if it pins the original issuer. Account for their token lifetimes. Keep a verified recovery route to these services.

Use Bash with the values from the site inventory. Keep the same `issuer` through all steps. The DNS name below is an example.

```bash
set -euo pipefail
umask 077
issuer=https://identity.example.org
ctx="${ZASP_VPS_KUBE_CONTEXT:?}"
uid="${ZASP_VPS_CLUSTER_UID:?}"
tls_secret=zasp-oidc-tls
test "$(kubectl --context "$ctx" get ns kube-system -o jsonpath='{.metadata.uid}')" = "$uid"
kubectl --context "$ctx" -n zasp-oidc get secret "$tls_secret" -o jsonpath='{.type}{"\n"}'
kubectl --context "$ctx" -n kube-system get pods -l app.kubernetes.io/name=traefik
```

## 2. Change the service-account issuer on the K3s server

Use the verified administrative connection and a reviewed copy of [configure.py](../../deploy/vps/k3s-issuer/configure.py). Supply the same issuer and inventory UID on the server. The tool requires Python 3.9+, standard systemd `k3s.service`, `kubectl`, `/etc/rancher/k3s/k3s.yaml`, and a single control-plane node. Its plan requests short-lived test tokens, performs TokenReviews, prints no tokens, and leaves server configuration unchanged. Custom issuers, audience overrides, alternate config files and HA clusters need their own reviewed migration.

```bash
script=deploy/vps/k3s-issuer/configure.py
sudo python3 -I "$script" plan --issuer "$issuer" --cluster-uid "$uid"
# After reviewing the plan, during the maintenance window
sudo python3 -I "$script" apply --issuer "$issuer" --cluster-uid "$uid"
```

The tool writes only `/etc/rancher/k3s/config.yaml.d/zz-zasp-issuer.yaml` and restarts K3s when needed. It preserves the original internal issuer for verification, keeps the existing Kubernetes audiences, and tests both a previous Kubernetes token and a fresh one. It checks the STS token's issuer, public key ID and audience, including rejection at the Kubernetes API's own audience. On failed activation it attempts to restore the previous file and verify recovery. A repeated apply verifies the current state without restarting K3s.

## 3. Publish the two public documents with Helm

Run from the workstation. Store the generated public values outside the checkout. Use the same release name and namespace on every upgrade. If ingress settings differ, pass reviewed Helm overrides for `ingressClass`, `controllerNamespace` and `controllerPodLabels`.

```bash
work=$(mktemp -d)
publisher=deploy/vps/oidc
binding=(--context "$ctx" --cluster-uid "$uid" --issuer "$issuer" --tls-secret "$tls_secret")
python3 "$publisher/render.py" "${binding[@]}" > "$work/oidc.json"
helm --kube-context "$ctx" upgrade --install zasp-oidc "$publisher" \
  --namespace zasp-oidc -f "$work/oidc.json" --wait --timeout 5m
python3 "$publisher/render.py" "${binding[@]}" --verify
```

The unauthenticated addresses are `/.well-known/openid-configuration` and `/openid/v1/jwks`. Verification requires HTTPS, valid public trust, no redirect, JSON and exact agreement with the selected cluster. Repeat verification from outside the site. Do not expose the service-account token endpoint or proxy the Kubernetes API. Keep the IAM provider unregistered until these checks succeed.

For key rotation, publish all old and new public verification keys before signing tokens with the replacement. Re-render, upgrade and verify, then allow AWS and other validators' caches to refresh. Retain the old keys until outstanding tokens expire. The chart serves a snapshot, so repeat these steps on every key change.

## 4. Provision AWS

Follow [AWS provisioning and verification](k3s-aws-provisioning.md) from an authenticated AWS CLI v2 operator session. The CloudFormation template can create the IAM OIDC provider, workload roles, buckets and queues in one reviewed change set. Use the exact same dedicated issuer URL, region, account ID and cluster name on future updates. Do not put AWS access keys in Helm, GitHub, OpenBao or the VPS.

Use the generated values as one input to the site's **private** `production-values.yaml`. Keep the site's independent OpenBao, TLS, database, network, application and other dependency settings. Review old KMS pins for historical reads. Never overwrite the complete values with the AWS subset. Keep the signed values order from [the release procedure](release-advisories.md#build-the-private-evidence-bundle). The VPS overlay selects `global.awsIdentity: k3s-oidc`. Kubernetes rotates each projected token with audience `sts.amazonaws.com`. The SDK reads the file directly, without an EKS webhook.

## 5. Switch workloads and retire LocalStack

1. Prepare [OpenBao KV, CSI and Transit](openbao-workload-projection.md), regional HTTPS egress to STS, S3 and SQS, and the production database upgrade. Verify [the exact IAM subject for each enabled workload](k3s-aws-identity.md#check-one-workload). Limit Pod creation and the `serviceaccounts/token` subresource in `zasp` to trusted operators. Run the AWS metadata verifier and the VPS doctor. Resolve all failed checks.
2. Pause automatic updates of the old image-only installation. Keep the verified backup and independent recovery path. Prevent concurrent old and new writers. Migrate retained data and reconcile every new object version with its stored reference and digest. S3 assigns its own version IDs. Reconcile outstanding jobs through the durable outbox and check that no message is lost or processed twice. Do not blindly replay jobs or clear old queues.
3. Install the [signed production release](release-advisories.md#enroll-the-installation) with independent evidence and an initial private traffic path. The release name is `agentsec` in namespace `zasp`. Check live readiness, a real discovery request, a sensor batch through all stages, signed receipts, DLQ depth and recovery. Verify AWS access under the workload roles. Keep the old stack fenced during validation. Rehearse returning traffic and reconciling writes before the public switch.
4. Switch ingress only after the new services pass. Confirm sign-in, session bootstrap and a customer-authorized discovery canary. Enroll the signed product deployment process for subsequent updates. Retire the **old evaluation release** only after checking its other consumers and stored data. Removing its LocalStack container in isolation will break the old startup and credential flows. Do not delete the shared namespace, persistent volumes, backups or retained keys. Keep automatic image-only CD disabled for the retired chart.
5. Verify the active namespace has product pods and no emulator image, endpoint override or static AWS credentials in the pod specs. Also review referenced configuration sources and check that no controller can restart the old stack. This check prints only a boolean.

```bash
kubectl --context "$ctx" -n zasp get pods -o json | jq -e '
  [.items[] | select(.status.phase == "Running" or .status.phase == "Pending") | .spec] as $pods |
  any($pods[]; .serviceAccountName == "zasp-discovery-worker") and
  any($pods[]; .serviceAccountName == "zasp-runtime-ingest") and
  all($pods[] | (.containers + (.initContainers // []) + (.ephemeralContainers // []))[];
    ((.name + " " + .image) | test("localstack"; "i") | not) and
    all(.env[]?; (.name | test("^(AWS_ENDPOINT_URL(_.*)?|AWS_ACCESS_KEY_ID|AWS_SECRET_ACCESS_KEY|AWS_SESSION_TOKEN|ZASP_LOCAL_(AWS|CLOUD)_ENDPOINT)$") | not)))'
```

## Recovery

Stop new work, preserve any new AWS object versions and reconcile the durable outbox before restoring an earlier deployment. Keep IAM trust, old keys and public discovery available for workloads that still use them. To restore the internal issuer after moving AWS workloads off this path, run the following on the same K3s server during a maintenance window.

```bash
sudo python3 -I "$script" rollback --issuer "$issuer" --cluster-uid "$uid"
```

Rollback uses the original internal issuer for new tokens and keeps the public issuer as a secondary verifier for already-issued tokens. Review token lifetimes before removing that secondary issuer. Never reuse the domain for another cluster while IAM trusts it.
