"""Read-only AWS CLI preflight for a *new* K3s stack, before any CreateQueue or CreateBucket."""

if __package__:
    from .inspect_aws import main, verify_provider
else:
    from inspect_aws import main, verify_provider


def check_new(site, request):
    provider = site.trusts["vps-doctor"]["Principal"]["Federated"]
    registered = request("iam", "list-open-id-connect-providers")["OpenIDConnectProviderList"]
    if any(p["Arn"] == provider for p in registered) != site.existing_provider:
        raise ValueError("issuer registration differs from --existing-provider selection")
    if site.existing_provider:
        verify_provider(site, request)
    # SQS CreateQueue may return an existing URL for the same attributes.
    # S3 CreateBucket can succeed for an existing owned bucket in us-east-1.
    names = {arn.rsplit(":", 1)[1] + suffix for arn in site.queue_arns.values() for suffix in ("", "-dlq")}
    found = request("sqs", "list-queues", "--queue-name-prefix", "agentsec-", "--page-size", "100")
    if names.intersection(url.rsplit("/", 1)[-1] for url in found.get("QueueUrls", [])):
        raise ValueError("queue name in use, check the existing work queues and DLQs")
    if set(site.buckets.values()).intersection(item["Name"] for item in request("s3api", "list-buckets")["Buckets"]):
        raise ValueError("bucket name already in use by this account")
    if set(site.roles.values()).intersection(item["RoleName"] for item in request("iam", "list-roles")["Roles"]):
        raise ValueError("workload role name already in use")


if __name__ == "__main__":
    main(check_new, __doc__)
    print("Verified AWS account and issuer registration choice. No conflicting resources found in this account.")
