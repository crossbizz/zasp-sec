"""Verify the deployed issuer, role trust and S3/SQS configuration with read-only AWS CLI calls."""

import json

if __package__:
    from .inspect_aws import main, verify_provider
    from .render_stack import QUEUES
else:
    from inspect_aws import main, verify_provider
    from render_stack import QUEUES


def verify(site, request):
    verify_provider(site, request)
    for workload, role in site.roles.items():
        result = request("iam", "get-role", "--role-name", role)["Role"]
        statements = result["AssumeRolePolicyDocument"]["Statement"]
        if result["Arn"] != site.role_arn(workload) or statements != [site.trusts[workload]]:
            raise ValueError(f"verify the exact provider, subject and audience on {role}")

    for bucket in site.buckets.values():
        def get(operation):
            return request("s3api", operation, "--bucket", bucket, "--expected-bucket-owner", site.account)

        location = get("get-bucket-location")["LocationConstraint"]
        public = get("get-public-access-block")["PublicAccessBlockConfiguration"]
        ownership = get("get-bucket-ownership-controls")["OwnershipControls"]["Rules"]
        rules = get("get-bucket-encryption")["ServerSideEncryptionConfiguration"]["Rules"]
        if (get("get-bucket-versioning").get("Status") != "Enabled"
                or {None: "us-east-1", "EU": "eu-west-1"}.get(location, location) != site.region
                or ownership != [{"ObjectOwnership": "BucketOwnerEnforced"}]
                or not all(public.get(field) is True for field in ("BlockPublicAcls", "IgnorePublicAcls",
                                                                   "BlockPublicPolicy", "RestrictPublicBuckets"))
                or len(rules) != 1 or rules[0].get("BucketKeyEnabled")
                or rules[0]["ApplyServerSideEncryptionByDefault"] != {"SSEAlgorithm": "AES256"}):
            raise ValueError(f"verify region, versioning, ownership, Block Public Access and SSE-S3 for {bucket}")

    for name, arn in site.queue_arns.items():
        visibility, limit, _, _ = QUEUES[name]
        for suffix, field in (("", "RedrivePolicy"), ("-dlq", "RedriveAllowPolicy")):
            attrs = request("sqs", "get-queue-attributes", "--queue-url", site.queue_url(name) + suffix,
                            "--attribute-names", "QueueArn", "SqsManagedSseEnabled", "KmsMasterKeyId",
                            "VisibilityTimeout", "MessageRetentionPeriod", field)["Attributes"]
            if (attrs["QueueArn"] != arn + suffix or attrs.get("SqsManagedSseEnabled") != "true"
                    or "KmsMasterKeyId" in attrs or attrs["MessageRetentionPeriod"] != ("1209600" if suffix else "345600")
                    or attrs["VisibilityTimeout"] != ("30" if suffix else str(visibility))):
                raise ValueError(f"verify queue ARN, visibility, retention and SSE-SQS for {name}{suffix}")
            settings = json.loads(attrs[field])
            if suffix:
                if settings != {"redrivePermission": "byQueue", "sourceQueueArns": [arn]}:
                    raise ValueError(f"verify {field} for {name}{suffix}")
            elif (settings.get("deadLetterTargetArn") != arn + "-dlq"
                  or str(settings.get("maxReceiveCount")) != str(limit)):
                raise ValueError(f"verify {field} for {name}")


if __name__ == "__main__":
    main(verify, __doc__)
    print("Verified AWS account, OIDC provider, workload trust, three S3 buckets and six SQS pairs.")
