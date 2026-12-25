# k3s workload identity for AWS-backed workers

For the single-server VPS, use the [issuer installation and LocalStack cutover](k3s-oidc-cutover.md) and [AWS CloudFormation procedure](k3s-aws-provisioning.md).

The production workers and event ingestion service call regional STS with a rotating Kubernetes service-account token. The k3s preflight tests the same role, session name, audience and token path before an operator starts a worker. It can check each identity separately. It does not start jobs or access customer accounts.

| Worker | Production Kubernetes service account | AWS role | Application inputs |
| --- | --- | --- | --- |
| Discovery | `zasp-discovery-worker` | `<cluster>-discovery-worker` | `ZASP_DISCOVERY_ROLE_ARN`, `ZASP_DISCOVERY_WEB_IDENTITY_TOKEN_FILE` |
| Recovery backup | `zasp-recovery-backup` | `<cluster>-recovery-backup` | `ZASP_RECOVERY_ROLE_ARN`, `ZASP_RECOVERY_WEB_IDENTITY_TOKEN_FILE` |
| Recovery restore | `zasp-recovery-restore` | `<cluster>-recovery-restore` | `ZASP_RECOVERY_ROLE_ARN`, `ZASP_RECOVERY_WEB_IDENTITY_TOKEN_FILE` |

The production product release uses the `zasp` namespace. Use its exact namespace in the IAM subject, Job and VPS doctor configuration. A legacy installation with a different namespace can set `ZASP_VPS_APP_NAMESPACE` explicitly for its preflights. Identically named service accounts in different namespaces have distinct identities.

## Storage and queue roles

Supply the account, region, versioned bucket names, queue URLs and IAM role ARNs in the private `production-values.yaml` used to build the signed product release. Match the service account names in `serviceAccounts` to the subjects below. The cluster supplies rotating workload tokens. Keep AWS access keys out of the values file, repository, application environment and chat.

The renderer accepts each of these workload names. Most service accounts follow `zasp-<workload>` and most roles follow `<cluster>-<workload>`. The [renderer](../../deploy/vps/aws-identity/render.py) supplies exceptions such as `agentsec-api` and the two projection initializers. Repeat the check for each enabled workload. If a site customizes either name, use the actual subject and role when preparing and verifying its trust policy.

| Workload names | AWS access |
| --- | --- |
| `runtime-ingest` | Write and verify raw S3 versions |
| `runtime-archive`, `runtime-index`, `runtime-correlation`, `runtime-projection` | Read pinned versions and use the corresponding receipt prefix. Session search shares the index role. |
| `runtime-complete` | Read projection receipts |
| `runtime-outbox`, `runtime-coordinator` | Publish and consume runtime jobs respectively |
| `outbox-publisher` | Publish discovery jobs with role `<cluster>-outbox` |
| `recovery-backup-outbox`, `recovery-restore-outbox` | Publish each recovery operation to its own queue |
| `red-team-outbox`, `red-team-worker`, `attack-lab-outbox`, `attack-lab-controller` | Use their own job queues and operation-specific permissions |
| `audit-export-outbox`, `audit-export-worker` | Use roles `<cluster>-audit-export-publisher` and `<cluster>-audit-export-writer` respectively when audit export is enabled |

Give queue clients `sqs:GetQueueAttributes` on their queue and its DLQ. Grant send and consume operations only on the work queue to the respective role. Preserve historical KMS access as described in [evidence encryption](evidence-encryption.md) and [runtime archive reuse](runtime-archive-cache.md).

## Establish the issuer

On a dedicated pilot cluster, configure the k3s API server to issue projected service-account tokens with an operator-owned HTTPS issuer. Set `service-account-issuer` and, for externally published keys, `service-account-jwks-uri` through the k3s server's `kube-apiserver-arg` option. Use the matching configuration on every server. Preserve the Kubernetes API's own audiences and never add `sts.amazonaws.com` to those accepted audiences. Validate the effective issuer on the cluster before trusting it in IAM. Existing clusters need an issuer-rotation plan for tokens already issued to their workloads. [K3s server configuration](https://docs.k3s.io/cli/server) · [Kubernetes service-account issuer discovery](https://kubernetes.io/docs/tasks/configure-pod-container/configure-service-account/#service-account-issuer-discovery)

Publish only the issuer's public discovery document and its public JWKS over verified HTTPS, reachable by AWS. You can retrieve the authoritative documents over the private API with `kubectl get --raw /.well-known/openid-configuration` and `kubectl get --raw /openid/v1/jwks`. Confirm the public document's `issuer` exactly matches the configured issuer and its `jwks_uri` points to the correct public keys. Protect publishing authority. Publish new keys before use and retain old public keys while outstanding tokens can still be valid. Keep signing keys and the cluster administration endpoint private. In the infrastructure AWS account register an IAM OIDC provider for that issuer and the audience `sts.amazonaws.com`. [AWS OIDC provider configuration](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_providers_create_oidc.html)

## Check one workload

The renderer requires only Python 3.9 or newer. Run it from the repository root with identifiers from the installation. For the preflight, obtain and verify an official AWS CLI v2 image digest for your CPU architecture from the Amazon ECR public registry.

```bash
identity=deploy/vps/aws-identity/render.py
issuer=https://identity.example.org
account=123456789012
cluster=zasp-prod
workload=discovery-worker
region=us-east-1
namespace=zasp
# Set AWS_CLI_IMAGE to the verified public.ecr.aws/aws-cli/aws-cli@sha256:... reference.

python3 "$identity" trust --namespace "$namespace" --workload "$workload" --cluster "$cluster" \
  --account "$account" --issuer "$issuer" > "$workload.trust-statement.json"

python3 "$identity" preflight --namespace "$namespace" --workload "$workload" --cluster "$cluster" \
  --account "$account" --issuer "$issuer" --region "$region" \
  --image "$AWS_CLI_IMAGE" > "$workload.preflight.json"
```

Review the trust statement and add it only to the associated infrastructure role. It binds the exact IAM issuer, audience and service-account subject. Keep any EKS trust still in use. The trust statement grants no data-plane permissions. Keep separate resource policies for discovery, backup and restore. In the cluster, restrict who can deploy Pods or request tokens for these privileged service accounts. A principal who can run arbitrary Pods as one of these service accounts can use its workload role. [AWS STS web identity](https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRoleWithWebIdentity.html)

The manifest contains a service account and a short-lived Job in the selected application namespace. Add `--existing-service-account` to the preflight command for an existing Helm-managed account. This creates only the Job. For a fresh standalone probe, use `kubectl create` to avoid overwriting an existing account and remove only the temporary probe resources before the first Helm install. The Job disables the default Kubernetes API token, requests one STS-only token and mounts it read-only. It exchanges that file for a 15-minute session with a deny-all session policy and checks the returned identity fields. It uses a verified regional STS HTTPS endpoint and filters credentials out of stdout. For an authorized cluster check:

```bash
kubectl create --dry-run=server -f "$workload.preflight.json"
kubectl create -f "$workload.preflight.json"
kubectl -n "$namespace" wait --for=condition=complete --timeout=150s "job/zasp-$workload-identity-check"
kubectl -n "$namespace" logs "job/zasp-$workload-identity-check"
```

Success prints `AWS verified the workload identity.` Check the Job status and logs for a failed probe. Check public discovery/JWKS reachability, role trust, token audience, and regional STS egress. For another attempt, rerun after the finished Job is removed. Repeat separately with `workload=recovery-backup` and `workload=recovery-restore`.

## Using the tested boundary

In the corresponding worker Pod use the same service account and projected volume. Set the worker's role ARN from the table, `ZASP_AWS_REGION` to the chosen region, and its web identity token file to `/var/run/secrets/eks.amazonaws.com/serviceaccount/token`. The path is fixed in the worker and works with a normal k3s projected volume. Mount the directory as in the probe so kubelet rotation remains visible. Do not use a `subPath` mount, copy the token into an environment variable, add static AWS keys, or set local AWS endpoint overrides. The worker independently exercises its existing AWS resource, identity and tenant authorization checks. Customer discovery continues to use the customer integration’s separately authorized role and external ID.

**Verification scope.** Local tests run the actual shell probe against a deterministic STS command fixture, including wrong issuer, subject, audience and role, and inspect the emitted trust and Pod specifications. The check has to pass against the installation's IAM and k3s to establish a live identity. It does not verify queue delivery, recovery signing, data permissions or backups. The complete pilot still requires credential delivery, database and index services, TLS, storage, queue configuration, and all required worker health checks.

To withdraw trust, remove only the new k3s statement for the affected role after workloads have moved and account for previously issued STS session lifetimes. Keep the old infrastructure and recovery keys while required for retained data.
