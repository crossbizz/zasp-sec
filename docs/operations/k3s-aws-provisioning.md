# Provision S3 and SQS for a K3s VPS

Use this stack for a new production `agentsec` release in namespace `zasp` with self-hosted OpenBao, OpenSearch and Neo4j. It creates the IAM OIDC provider, roles, buckets and queues in a single commercial AWS account. It does not create an EKS cluster, VPC, KMS keys, access keys or AWS Secrets Manager secrets.

**Before giving AWS trust to the issuer**, complete the [K3s issuer setup](k3s-oidc-cutover.md). Verify the public discovery document and public signing keys against the intended cluster. Protect DNS, the TLS certificate, publication of the keys, service-account token requests and permission to create Pods. Anyone able to replace the issuer's public keys can impersonate workloads. Keep the Kubernetes API private.

## 1. Select the account, region and issuer

Use a trusted operator workstation, Bash, Python 3.9+, AWS CLI v2 and a temporary administrative session scoped to this installation. Use an AWS IAM Identity Center profile or equivalent. Leave AWS access keys out of the VPS, the chart, the repository and GitHub. Run from the repository root. Replace the examples with the approved values. Use the public HTTPS issuer without a trailing slash.

```bash
set -euo pipefail
umask 077
export AWS_PROFILE=zasp-production AWS_PAGER="" AWS_IGNORE_CONFIGURED_ENDPOINT_URLS=true
aws sso login --profile "$AWS_PROFILE"
account=123456789012
region=us-east-1
cluster=zasp-prod
issuer=https://identity.example.org
stack="$cluster-k3s-storage"
dir=deploy/vps/aws-identity/aws
out=$(mktemp -d)
args=(--account "$account" --region "$region" --cluster "$cluster" --issuer "$issuer")
aws --region "$region" sts get-caller-identity
```

The region and account must match the production installation. Use a dedicated account and region if another installation uses any of the fixed queue names below. For an issuer already registered with IAM, inspect its owner and configuration first. To reuse it, run `args+=(--existing-provider)` before the next step and keep this choice for all future updates. Only use this flag for a provider owned outside this stack.

## 2. Check for conflicts and review the proposed resources

```bash
python3 "$dir/check_new.py" "${args[@]}"
python3 "$dir/render_stack.py" template "${args[@]}" > "$out/stack.json"
python3 "$dir/render_stack.py" values "${args[@]}" > "$out/aws-values.json"
python3 "$dir/render_stack.py" doctor "${args[@]}" > "$out/aws-doctor.env"
aws --region "$region" cloudformation validate-template --template-body "file://$out/stack.json"
python3 -m json.tool "$out/stack.json" > "$out/stack-review.json"
printf 'Review files in %s\n' "$out"
```

`check_new.py` uses read-only STS, IAM, S3 and SQS inventory calls for a first install. It stops on account drift, issuer registration mismatch or an existing role, queue or bucket in this account. If it finds existing resources, reconcile their ownership, data and configuration before proceeding. S3 names are globally unique. If another account owns a generated name, choose a different cluster prefix for this new stack.

The template creates three versioned buckets named `zasp-<cluster>-<account>-<region>-{evidence,runtime,red-team}`. All use Bucket owner enforced ownership, all four public-access blocks, SSE-S3 and policies requiring TLS and explicit AES256 writes. Retained versions consume storage until a reviewed retention policy removes them. Enable an AWS Budget for the account and check storage, transfer and request costs.

The stack also creates these standard SSE-SQS queues and a separate `-dlq` for each. Work messages are retained for four days and dead letters for 14 days. Each DLQ accepts redrive only from its paired source. The names, visibility and delivery limits match the application contract.

| Work queue | Visibility | Maximum receives | Publisher | Consumer |
| --- | ---: | ---: | --- | --- |
| `agentsec-discovery-jobs` | 30 s | 5 | outbox-publisher | discovery-worker |
| `agentsec-runtime-events` | 120 s | 5 | runtime-outbox | runtime-coordinator |
| `agentsec-recovery-backup-jobs` | 30 s | 100 | recovery-backup-outbox | recovery-backup |
| `agentsec-recovery-restore-jobs` | 30 s | 100 | recovery-restore-outbox | recovery-restore |
| `agentsec-red-team-tests` | 900 s | 5 | red-team-outbox | red-team-worker |
| `agentsec-audit-exports` | 300 s | 20 | inactive | inactive |

Audit queue metadata is required by the VPS doctor. The stack leaves legacy export jobs and Attack Lab disabled. It omits unused background and test queues. Recovery roles and queues are provisioned in advance. Activating recovery still needs the [OpenBao recovery configuration](openbao-workload-projection.md), canary, and other site inputs.

All 24 roles are bound to one exact `system:serviceaccount:zasp:<name>` and audience `sts.amazonaws.com` on the selected issuer. The [role map](../../deploy/vps/aws-identity/aws/render_stack.py) uses the same names as the [STS preflight](../../deploy/vps/aws-identity/render.py).

- Seventeen worker identities have scoped queue or bucket permissions. Publishers can send and consumers can receive, change visibility and acknowledge. Both can inspect their queue and DLQ. Only ingest writes raw sensor objects. Processing roles read pinned versions and write only the scoped artifacts they need. The restore worker writes validation evidence.
- Six identity-only roles cover the API connector, graph and search clients and initializers, and red-team adapter. They have no data-plane permissions. Customer discovery requires separately authorized customer roles, external IDs and explicit `sts:AssumeRole` grants on the API connector and discovery roles. Never add a wildcard customer grant.
- The `zasp-vps-doctor` service account can read bucket and queue metadata. It cannot read objects or messages.

## 3. Create and inspect the AWS change set

Use the account that owns the installation. The provisioning session needs CloudFormation permissions and authority to manage the IAM, S3 and SQS resources in the reviewed template. Keep those administrative grants separate from the 24 workload identities.

```bash
change=$(aws --region "$region" cloudformation create-change-set \
  --stack-name "$stack" --change-set-name "review-$(date -u +%Y%m%d%H%M%S)" \
  --change-set-type CREATE --capabilities CAPABILITY_NAMED_IAM \
  --template-body "file://$out/stack.json" --query Id --output text)
aws --region "$region" cloudformation wait change-set-create-complete --change-set-name "$change"
aws --region "$region" cloudformation describe-change-set --change-set-name "$change" \
  --query 'Changes[].ResourceChange.[Action,LogicalResourceId,ResourceType,Replacement]' --output table
```

Review the IAM trust statements and data permissions in `stack-review.json`. Confirm the change set adds only the resources above and their policies. Execute that exact change set when approved.

```bash
aws --region "$region" cloudformation execute-change-set --change-set-name "$change"
aws --region "$region" cloudformation wait stack-create-complete --stack-name "$stack"
aws --region "$region" cloudformation update-termination-protection \
  --stack-name "$stack" --enable-termination-protection
python3 "$dir/verify.py" "${args[@]}"
```

The verifier checks the account, OIDC provider, each role's trust policy, S3 region, ownership, encryption, versioning and public-access settings, and SQS encryption, ARNs, visibility, retention and both redrive directions. It makes no data-plane requests. Allow for IAM propagation and [S3's initial versioning propagation window](https://docs.aws.amazon.com/AmazonS3/latest/userguide/manage-versioning-examples.html) of 15 minutes before first writes.

## 4. Bind the installation and run the live probes

1. Merge `aws-values.json` into the site's **private** production Helm values, preserving unrelated keys. Save the merged result in the signed bundle as `production-values.yaml`. Keep the same `zasp` namespace. Check any historical KMS pins and read grants first. This new stack supplies no historical KMS permissions. Preserve previous signing keys and old object-version references until their verified migration or expiration.
2. Review the production network policies with the actual regional endpoints. Populate and refresh `network.connectorEgressCIDRs.aws`, `network.s3CIDRs`, `network.outboxEgressCIDRs`, `network.runtimeEgressCIDRs`, `network.redTeamEgressCIDRs` and `network.recoveryEgressCIDRs` as applicable. Permit DNS and outbound HTTPS for the required regional STS, S3 and SQS services and the existing site dependencies. Never substitute a local endpoint or a catch-all CIDR for those addresses.
3. Merge `aws-doctor.env` into the private `zasp.env` by key. Create the `zasp-vps-doctor` service account once with API token automount disabled. Inspect an existing account before using it. From a trusted operator shell with the verified cluster context, private kubeconfig and permission to request its short-lived tokens, run the doctor. Keep shell tracing off.

```bash
# Set ctx to the verified VPS context and config to the absolute private zasp.env path.
kubectl --context "$ctx" -n zasp create -f - <<'YAML'
apiVersion: v1
kind: ServiceAccount
metadata:
  name: zasp-vps-doctor
  namespace: zasp
automountServiceAccountToken: false
YAML
```

```bash
(
  umask 077
  token=$(mktemp)
  trap 'rm -f -- "$token"' EXIT
  kubectl --context "$ctx" -n zasp create token zasp-vps-doctor \
    --audience sts.amazonaws.com --duration 15m > "$token"
  ZASP_VPS_AWS_DOCTOR_TOKEN_FILE="$token" ./zasp --profile vps --config "$config" doctor
)
```

4. Render the signed [VPS product release](release-advisories.md#build-the-private-evidence-bundle) with `deploy/staging/product` and `deploy/vps/production/values.yaml`. Use the signed installation flow for the separate `agentsec` release. The existing `zasp` image-only installer cannot change the chart or deploy the new workers. Run the [STS probe](k3s-aws-identity.md#check-one-workload) for each enabled identity with `--existing-service-account` after Helm has created its service account.
5. Before moving traffic, rehearse a discovery job, a sensor upload through all stages, recovery and DLQ handling using authorized test data. Confirm the target bucket versions, receipts and queue drain. Follow the [site cutover checklist](openbao-workload-projection.md#site-cutover) to pause previous writers, migrate retained records, move traffic and retire LocalStack. Preserve the previous installation for rollback until the new system and backups are verified.

## Redeploy and roll back

Retain the reviewed input values, stack name, issuer, account, region and provider ownership choice. A Helm-only redeploy reuses the existing AWS resources. For a stack update, regenerate the files in step 2 without the first-install collision check. Use `--change-set-type UPDATE` and `wait stack-update-complete` in step 3. Review any replacement or removal before applying it. Run `verify.py` again. To roll back, pause writers, restore the previous signed configuration and verify the previous store before resuming processing. Keep the issuer and roles until every dependent workload has moved. The stack retains buckets, queues and their policies after deletion of a successful installation. Never use stack deletion for an application rollback.
