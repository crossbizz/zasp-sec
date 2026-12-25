"""Render AWS CloudFormation, a Helm overlay or VPS doctor settings. Never calls AWS."""

import argparse
import json
import re
import sys
from pathlib import Path

# Use the exact trust contract and role names checked by the STS preflight.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from render import AUDIENCE, ROLE_SUFFIXES, SERVICE_ACCOUNTS, render

# Matches deploy/staging/main.tf queue_contract and the worker readiness checks.
# The doctor also checks the audit queue, even with the legacy workers disabled.
# name: visibility seconds, delivery limit, publisher, consumer
QUEUES = {
    "discovery-jobs": (30, 5, "outbox-publisher", "discovery-worker"),
    "runtime-events": (120, 5, "runtime-outbox", "runtime-coordinator"),
    "recovery-backup-jobs": (30, 100, "recovery-backup-outbox", "recovery-backup"),
    "recovery-restore-jobs": (30, 100, "recovery-restore-outbox", "recovery-restore"),
    "red-team-tests": (900, 5, "red-team-outbox", "red-team-worker"),
    "audit-exports": (300, 20, None, None),
}

# Workload -> serviceAccounts key, workload settings, role ARN field.
# The API's connector role is distinct from any CSI startup identity.
WORKLOADS = {
    "api-connectors": ("api", "connectors", "roleArn"),
    "discovery-worker": ("worker", "discovery", "roleArn"),
    "outbox-publisher": ("outbox", "outbox", "roleArn"),
    "security-agent": ("securityAgent", "authorizationTemporal", "workerRoleArn"),
    "red-team-adapter": ("redTeamAdapter", "redTeam", "adapterRoleArn"),
    "red-team-outbox": ("redTeamOutbox", "redTeam", "outboxRoleArn"),
    "red-team-worker": ("redTeamWorker", "redTeam", "workerRoleArn"),
    "projection-search": ("projectionSearch", "projectionSearch", "roleArn"),
    "projection-search-init": ("projectionSearchInit", "projectionSearch", "initRoleArn"),
    "projection-graph": ("projectionGraph", "projectionGraph", "roleArn"),
    "projection-graph-init": ("projectionGraphInit", "projectionGraph", "initRoleArn"),
    "recovery-backup": ("recoveryBackup", "recovery", "backupRoleArn"),
    "recovery-restore": ("recoveryRestore", "recovery", "restoreRoleArn"),
    "recovery-backup-outbox": ("recoveryBackupOutbox", "recovery", "backupOutboxRoleArn"),
    "recovery-restore-outbox": ("recoveryRestoreOutbox", "recovery", "restoreOutboxRoleArn"),
    "runtime-ingest": ("runtimeIngest", "runtime", "eventIngestRoleArn"),
    "runtime-outbox": ("runtimeOutbox", "runtime", "outboxRoleArn"),
    "runtime-coordinator": ("runtimeCoordinator", "runtime", "coordinatorRoleArn"),
    **{f"runtime-{stage}": ("runtime" + stage.title(), "runtime", stage + "RoleArn")
       for stage in ("archive", "index", "correlation", "projection", "complete")},
}

MANAGED = "provider-managed"
ARTIFACTS = "organizations/*/workspaces/*/environments/*/artifacts/*"
RAW = "runtime/v15/*"
VERSION = "2012-10-17"


def allow(actions, resource):
    return {"Effect": "Allow", "Action": actions, "Resource": resource}


def policy(*statements):
    return {"Version": VERSION, "Statement": list(statements)}


def deny_plaintext(service, resources):
    return {"Effect": "Deny", "Principal": "*", "Action": service + ":*", "Resource": resources,
            "Condition": {"Bool": {"aws:SecureTransport": "false"}}}


def retained(kind, **properties):
    return {"Type": kind, "DeletionPolicy": "RetainExceptOnCreate", "UpdateReplacePolicy": "Retain",
            "Properties": properties}


class Site:
    def __init__(self, cluster, account, region, issuer, existing_provider=False):
        self.account, self.region, self.issuer = account, region, issuer
        self.existing_provider = existing_provider
        self.trusts = {workload: render("trust", workload, cluster, account, issuer)
                       for workload in (*WORKLOADS, "vps-doctor")}
        if "/" in issuer.removeprefix("https://") or issuer.endswith((".local", ".internal", ".localhost")):
            raise ValueError("choose the public HTTPS origin configured on the K3s server")
        if not re.fullmatch(r"(?:af|ap|ca|eu|il|me|mx|sa|us)-[a-z]+-[0-9]", region):
            raise ValueError("choose a commercial AWS region")
        self.roles = {key: cluster + "-" + ROLE_SUFFIXES.get(key, key) for key in self.trusts}
        self.buckets = {purpose: f"zasp-{cluster}-{account}-{region}-{purpose}"
                        for purpose in ("evidence", "runtime", "red-team")}
        if max(map(len, self.buckets.values())) > 63:
            raise ValueError("shorten the cluster name to keep each bucket name within 63 characters")
        self.queue_arns = {name: f"arn:aws:sqs:{region}:{account}:agentsec-{name}" for name in QUEUES}

    def role_arn(self, name):
        return f"arn:aws:iam::{self.account}:role/{self.roles[name]}"

    def queue_url(self, name):
        return f"https://sqs.{self.region}.amazonaws.com/{self.account}/agentsec-{name}"

    def doctor(self):
        return {
            "ZASP_AWS_REGION": self.region,
            "ZASP_EVIDENCE_PROVIDER": "s3", "ZASP_EVIDENCE_ENCRYPTION": MANAGED,
            "ZASP_EVIDENCE_BUCKET": self.buckets["evidence"], "ZASP_EVIDENCE_BUCKET_OWNER": self.account,
            "ZASP_RUNTIME_RAW_BUCKET": self.buckets["runtime"], "ZASP_RUNTIME_RAW_BUCKET_OWNER": self.account,
            "ZASP_QUEUE_PROVIDER": "sqs", "ZASP_QUEUE_ENCRYPTION": MANAGED,
            "ZASP_AUDIT_EXPORT_QUEUE_ENCRYPTION": MANAGED,
            "ZASP_DISCOVERY_QUEUE_URL": self.queue_url("discovery-jobs"),
            "ZASP_AUDIT_EXPORT_QUEUE_URL": self.queue_url("audit-exports"),
            "ZASP_RUNTIME_QUEUE_URL": self.queue_url("runtime-events"),
            "ZASP_RED_TEAM_QUEUE_URL": self.queue_url("red-team-tests"),
            "ZASP_VPS_AWS_DOCTOR_ROLE_ARN": self.role_arn("vps-doctor"),
        }

    def values(self):
        evidence = {"evidenceBucket": self.buckets["evidence"], "evidenceBucketOwner": self.account,
                    "evidenceEncryption": MANAGED}
        values = {
            "global": {"awsIdentity": "k3s-oidc", "queueEncryption": MANAGED},
            "secrets": {"region": self.region},
            "serviceAccounts": {},
            "discovery": {**evidence, "queueURL": self.queue_url("discovery-jobs")},
            "outbox": {"queueURL": self.queue_url("discovery-jobs")},
            "recovery": {**evidence, "backupQueueURL": self.queue_url("recovery-backup-jobs"),
                         "restoreQueueURL": self.queue_url("recovery-restore-jobs")},
            "redTeam": {**evidence, "evidenceBucket": self.buckets["red-team"],
                        "queueURL": self.queue_url("red-team-tests")},
            "runtime": {"rawBucket": self.buckets["runtime"], "rawBucketOwner": self.account,
                        "rawEncryption": MANAGED, "queueURL": self.queue_url("runtime-events")},
            "authorizationTemporal": {"adapterRoleArn": self.role_arn("red-team-adapter")},
        }
        for key, (service_account, section, field) in WORKLOADS.items():
            account = {"name": SERVICE_ACCOUNTS[key]}
            if service_account != "api":
                account["roleArn"] = self.role_arn(key)
            values["serviceAccounts"][service_account] = account
            values.setdefault(section, {})[field] = self.role_arn(key)
            if section != "authorizationTemporal":
                values[section]["awsRegion"] = self.region
        return values

    def _storage(self, resources, grants):
        for purpose, bucket in self.buckets.items():
            key = purpose.title().replace("-", "") + "Bucket"
            arn = "arn:aws:s3:::" + bucket
            resources[key] = retained(
                "AWS::S3::Bucket", BucketName=bucket, VersioningConfiguration={"Status": "Enabled"},
                OwnershipControls={"Rules": [{"ObjectOwnership": "BucketOwnerEnforced"}]},
                PublicAccessBlockConfiguration={"BlockPublicAcls": True, "IgnorePublicAcls": True,
                                                "BlockPublicPolicy": True, "RestrictPublicBuckets": True},
                BucketEncryption={"ServerSideEncryptionConfiguration": [
                    {"ServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]})
            resources[key + "Policy"] = retained(
                "AWS::S3::BucketPolicy", Bucket={"Ref": key},
                PolicyDocument=policy(deny_plaintext("s3", [arn, arn + "/*"]), {
                    "Effect": "Deny", "Principal": "*", "Action": "s3:PutObject", "Resource": arn + "/*",
                    "Condition": {"StringNotEquals": {"s3:x-amz-server-side-encryption": "AES256"}},
                }))
            grants["vps-doctor"].append(allow(["s3:GetBucketLocation", "s3:GetBucketOwnershipControls",
                                               "s3:GetBucketVersioning", "s3:GetEncryptionConfiguration"], arn))

        # HeadBucket requires ListBucket. Runtime payloads and stage receipts
        # share a bucket, with distinct prefixes and writers. Restoration also
        # writes immutable validation evidence (recovery_kubernetes_api.go).
        def objects(role, purpose, read, write):
            arn = "arn:aws:s3:::" + self.buckets[purpose]
            grants[role].append(allow(["s3:ListBucket", "s3:GetBucketVersioning",
                                       "s3:GetEncryptionConfiguration"], arn))
            grants[role].append(allow(["s3:GetObjectVersion"], [arn + "/" + path for path in read]))
            if write:
                # A retry reconciles an uncertain PUT by HEAD on the current version.
                grants[role].append(allow(["s3:GetObject", "s3:PutObject"], arn + "/" + write))

        for role in ("discovery-worker", "recovery-backup", "recovery-restore"):
            objects(role, "evidence", [ARTIFACTS], ARTIFACTS)
        for role in ("security-agent", "red-team-worker"):
            objects(role, "red-team", [ARTIFACTS], ARTIFACTS)
        objects("runtime-ingest", "runtime", [RAW], RAW)
        objects("runtime-archive", "runtime", [RAW], None)
        for stage in ("index", "correlation", "projection"):
            objects("runtime-" + stage, "runtime", [RAW, ARTIFACTS], ARTIFACTS)
        objects("runtime-complete", "runtime", [ARTIFACTS], ARTIFACTS)

    def _queues(self, resources, grants):
        for name, (visibility, limit, publisher, consumer) in QUEUES.items():
            key = name.title().replace("-", "")
            arn = self.queue_arns[name]
            dlq = key + "DLQ"
            common = {"SqsManagedSseEnabled": True, "MaximumMessageSize": 262144,
                      "Tags": [{"Key": "Schema", "Value": f"agentsec.{name}.v1"}]}
            # Derive only the source ARN by name to avoid a circular dependency.
            resources[dlq] = retained(
                "AWS::SQS::Queue", **common, QueueName=f"agentsec-{name}-dlq", MessageRetentionPeriod=1209600,
                VisibilityTimeout=30, ReceiveMessageWaitTimeSeconds=20,
                RedriveAllowPolicy={"redrivePermission": "byQueue", "sourceQueueArns": [arn]})
            resources[key] = retained(
                "AWS::SQS::Queue", **common, QueueName="agentsec-" + name, MessageRetentionPeriod=345600,
                VisibilityTimeout=visibility, ReceiveMessageWaitTimeSeconds=20,
                RedrivePolicy={"deadLetterTargetArn": {"Fn::GetAtt": [dlq, "Arn"]}, "maxReceiveCount": limit})
            for queue, address in ((key, arn), (dlq, arn + "-dlq")):
                resources[queue + "Policy"] = retained(
                    "AWS::SQS::QueuePolicy", Queues=[{"Ref": queue}],
                    PolicyDocument=policy(deny_plaintext("sqs", address)))
            metadata = allow(["sqs:GetQueueAttributes"], [arn, arn + "-dlq"])
            grants["vps-doctor"].append(metadata)
            if publisher:
                grants[publisher].extend([metadata, allow(["sqs:SendMessage"], arn)])
                grants[consumer].extend([metadata, allow(["sqs:ReceiveMessage", "sqs:DeleteMessage",
                                                         "sqs:ChangeMessageVisibility"], arn)])

    def template(self):
        resources = {}
        if not self.existing_provider:
            resources["Issuer"] = {"Type": "AWS::IAM::OIDCProvider",
                                   "Properties": {"Url": self.issuer, "ClientIdList": [AUDIENCE]}}
        grants = {role: [] for role in self.roles}
        self._storage(resources, grants)
        self._queues(resources, grants)
        for key, name in self.roles.items():
            trust = self.trusts[key]
            if not self.existing_provider:
                trust = {**trust, "Principal": {"Federated": {"Ref": "Issuer"}}}
            props = {"RoleName": name, "AssumeRolePolicyDocument": policy(trust)}
            if grants[key]:
                props["Policies"] = [{"PolicyName": "ZaspStorage", "PolicyDocument": policy(*grants[key])}]
            resources[key.title().replace("-", "") + "Role"] = {"Type": "AWS::IAM::Role", "Properties": props}
        return {
            "AWSTemplateFormatVersion": "2010-09-09",
            "Description": "Zasp production K3s web identity, versioned sensor and evidence storage and queues",
            "Rules": {"IntendedTarget": {"Assertions": [
                {"Assert": {"Fn::Equals": [{"Ref": "AWS::AccountId"}, self.account]},
                 "AssertDescription": "Use the AWS account selected during rendering"},
                {"Assert": {"Fn::Equals": [{"Ref": "AWS::Region"}, self.region]},
                 "AssertDescription": "Use the AWS region selected during rendering"},
            ]}},
            "Resources": resources,
        }


def add_site_arguments(parser):
    for arg in ("cluster", "account", "region", "issuer"):
        parser.add_argument("--" + arg, required=True)
    parser.add_argument("--existing-provider", action="store_true", help="Reuse an IAM OIDC provider at the exact issuer URL")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", choices=("template", "values", "doctor"))
    add_site_arguments(parser)
    args = vars(parser.parse_args())
    output = args.pop("output")
    try:
        site = Site(**args)
        if output == "doctor":
            for key, value in site.doctor().items():
                print(f"{key}={value}")
        elif output == "values":
            print(json.dumps(site.values(), indent=2))
        else:
            template = json.dumps(site.template(), separators=(",", ":"))
            if len(template) + 1 > 51200:
                raise ValueError("rendered template exceeds the inline CloudFormation size limit")
            print(template)
    except ValueError as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
