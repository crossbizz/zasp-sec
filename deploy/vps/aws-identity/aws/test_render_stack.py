import json
import unittest

from unittest.mock import patch

if __package__:
    from . import inspect_aws
    from .check_new import check_new
    from .verify import verify
    from .render_stack import ARTIFACTS, QUEUES, RAW, Site, WORKLOADS
else:
    import inspect_aws
    from check_new import check_new
    from verify import verify
    from render_stack import ARTIFACTS, QUEUES, RAW, Site, WORKLOADS


def build(**changes):
    return Site(**({"cluster": "zasp-prod", "account": "123456789012", "region": "us-east-1",
                    "issuer": "https://identity.example.org"} | changes))


class StackTest(unittest.TestCase):
    def setUp(self):
        self.site = build()
        self.stack = self.site.template()
        self.resources = self.stack["Resources"]
        self.values = self.site.values()
        self.roles = {r["Properties"]["RoleName"]: r["Properties"] for r in self.resources.values()
                      if r["Type"] == "AWS::IAM::Role"}

    def grants(self, workload):
        role = self.roles[self.site.roles[workload]]
        for p in role.get("Policies", []):
            for statement in p["PolicyDocument"]["Statement"]:
                self.assertEqual(statement["Effect"], "Allow")
                resource = statement["Resource"]
                for arn in resource if isinstance(resource, list) else [resource]:
                    self.assertNotEqual(arn, "*")
                    for action in statement["Action"]:
                        self.assertTrue(action.startswith(("sqs:", "s3:")))
                        self.assertNotIn("*", action)
                        yield action, arn

    def test_target_and_template_size(self):
        self.assertLess(len(json.dumps(self.stack, separators=(",", ":"))), 51200)
        checks = self.stack["Rules"]["IntendedTarget"]["Assertions"]
        self.assertEqual([item["Assert"]["Fn::Equals"] for item in checks], [
            [{"Ref": "AWS::AccountId"}, self.site.account], [{"Ref": "AWS::Region"}, self.site.region]])
        for field, bad in (("cluster", "x" * 45), ("account", "000000000000"),
                           ("region", "localhost"), ("issuer", "https://identity.example.org?x=1"),
                           ("issuer", "https://kubernetes.default.svc.cluster.local"),
                           ("issuer", "https://identity.example.org/subpath")):
            with self.subTest(field=field), self.assertRaises(ValueError):
                build(**{field: bad})

    def test_trust_and_helm_bind_the_same_service_accounts(self):
        self.assertEqual(self.resources["Issuer"]["Properties"],
                         {"Url": self.site.issuer, "ClientIdList": ["sts.amazonaws.com"]})
        self.assertEqual(len(self.roles), len(WORKLOADS) + 1)
        subjects = set()
        for workload, (service_account, section, field) in WORKLOADS.items():
            account = self.values["serviceAccounts"][service_account]
            self.assertNotIn(account["name"], subjects)
            subjects.add(account["name"])
            role = self.roles[self.site.roles[workload]]
            trust, = role["AssumeRolePolicyDocument"]["Statement"]
            self.assertEqual(trust["Principal"], {"Federated": {"Ref": "Issuer"}})
            self.assertEqual(trust["Action"], "sts:AssumeRoleWithWebIdentity")
            self.assertEqual(trust["Condition"], {"StringEquals": {
                "identity.example.org:sub": "system:serviceaccount:zasp:" + account["name"],
                "identity.example.org:aud": "sts.amazonaws.com"}})
            self.assertEqual(self.values[section][field], self.site.role_arn(workload))
            if service_account != "api":
                self.assertEqual(account["roleArn"], self.values[section][field])
        for workload in ("api-connectors", "red-team-adapter", "projection-graph", "projection-search",
                         "projection-graph-init", "projection-search-init"):
            self.assertEqual(list(self.grants(workload)), [])
        existing = build(existing_provider=True).template()["Resources"]
        self.assertNotIn("Issuer", existing)
        for role in existing.values():
            if role["Type"] == "AWS::IAM::Role":
                trust, = role["Properties"]["AssumeRolePolicyDocument"]["Statement"]
                self.assertEqual(trust["Principal"]["Federated"], "arn:aws:iam::123456789012:oidc-provider/identity.example.org")

    def test_queue_encryption_redrive_and_split_grants(self):
        self.assertEqual(self.values["global"]["queueEncryption"], "provider-managed")
        for name, (visibility, maximum, publisher, consumer) in QUEUES.items():
            key = name.title().replace("-", "")
            source, dlq = self.resources[key]["Properties"], self.resources[key + "DLQ"]["Properties"]
            arn = self.site.queue_arns[name]
            for queue in (source, dlq):
                self.assertIs(queue["SqsManagedSseEnabled"], True)
                self.assertNotIn("KmsMasterKeyId", queue)
                self.assertEqual(queue["MaximumMessageSize"], 262144)
            self.assertEqual((source["VisibilityTimeout"], source["MessageRetentionPeriod"]), (visibility, 345600))
            self.assertEqual(source["RedrivePolicy"], {"deadLetterTargetArn": {"Fn::GetAtt": [key + "DLQ", "Arn"]},
                                                       "maxReceiveCount": maximum})
            self.assertEqual(dlq["RedriveAllowPolicy"], {"redrivePermission": "byQueue", "sourceQueueArns": [arn]})
            self.assertEqual(dlq["MessageRetentionPeriod"], 1209600)
            for workload in self.site.roles:
                actions = {action for action, address in self.grants(workload) if address == arn}
                expected = set()
                if workload in (publisher, consumer, "vps-doctor"):
                    expected.add("sqs:GetQueueAttributes")
                if publisher == workload:
                    expected.add("sqs:SendMessage")
                if consumer == workload:
                    expected.update(["sqs:ReceiveMessage", "sqs:ChangeMessageVisibility", "sqs:DeleteMessage"])
                self.assertEqual(actions, expected)
                self.assertEqual({action for action, address in self.grants(workload) if address == arn + "-dlq"},
                                 expected & {"sqs:GetQueueAttributes"})

    def test_private_buckets_and_sensor_payload_isolation(self):
        for key in ("EvidenceBucket", "RuntimeBucket", "RedTeamBucket"):
            resource = self.resources[key]
            self.assertEqual(resource["UpdateReplacePolicy"], "Retain")
            bucket = resource["Properties"]
            self.assertEqual(bucket["VersioningConfiguration"]["Status"], "Enabled")
            self.assertEqual(bucket["OwnershipControls"]["Rules"], [{"ObjectOwnership": "BucketOwnerEnforced"}])
            self.assertTrue(all(bucket["PublicAccessBlockConfiguration"].values()))
            rule, = bucket["BucketEncryption"]["ServerSideEncryptionConfiguration"]
            self.assertEqual(rule, {"ServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}})
            rules = self.resources[key + "Policy"]["Properties"]["PolicyDocument"]["Statement"]
            self.assertEqual(rules[0]["Condition"], {"Bool": {"aws:SecureTransport": "false"}})
            self.assertEqual(rules[1]["Condition"], {"StringNotEquals": {"s3:x-amz-server-side-encryption": "AES256"}})
        runtime = "arn:aws:s3:::" + self.values["runtime"]["rawBucket"] + "/"
        for workload in self.site.roles:
            grants = set(self.grants(workload))
            self.assertEqual(("s3:PutObject", runtime + RAW) in grants, workload == "runtime-ingest")
            self.assertEqual(("s3:GetObjectVersion", runtime + RAW) in grants, workload in
                             ("runtime-ingest", "runtime-archive", "runtime-index", "runtime-correlation", "runtime-projection"))
            self.assertEqual(("s3:PutObject", runtime + ARTIFACTS) in grants, workload in
                             ("runtime-index", "runtime-correlation", "runtime-projection", "runtime-complete"))
            self.assertFalse(any(action.startswith("s3:Delete") for action, _ in grants))
        doctor = self.site.doctor()
        self.assertEqual(doctor["ZASP_RUNTIME_QUEUE_URL"], self.values["runtime"]["queueURL"])
        self.assertEqual(doctor["ZASP_DISCOVERY_QUEUE_URL"], self.values["discovery"]["queueURL"])
        self.assertEqual(doctor["ZASP_AUDIT_EXPORT_QUEUE_URL"], self.site.queue_url("audit-exports"))
        self.assertFalse(any("Object" in action for action, _ in self.grants("vps-doctor")))

    def test_cli_refuses_wrong_account_before_inventory(self):
        argv = ["verify.py", "--cluster", "zasp-prod", "--issuer", self.site.issuer,
                "--region", self.site.region, "--account", self.site.account]
        with patch("sys.argv", argv), patch.object(inspect_aws.subprocess, "run") as call, patch("sys.stderr"):
            call.return_value.stdout = b'{"Account":"999999999999"}'
            with self.assertRaises(SystemExit) as failure:
                inspect_aws.main(verify, "Test verification")
            self.assertEqual(failure.exception.code, 2)
            self.assertEqual(call.call_count, 1)
            self.assertEqual(call.call_args.args[0][-2:], ["sts", "get-caller-identity"])
            self.assertEqual(call.call_args.kwargs["env"]["AWS_IGNORE_CONFIGURED_ENDPOINT_URLS"], "true")

    def test_first_install_refuses_to_adopt_resources(self):
        inventory = {"list-open-id-connect-providers": {"OpenIDConnectProviderList": []},
                     "list-queues": {}, "list-buckets": {"Buckets": []}, "list-roles": {"Roles": []}}
        provider = self.site.trusts["vps-doctor"]["Principal"]["Federated"]
        registered = {"OpenIDConnectProviderList": [{"Arn": provider}]}
        check_new(self.site, lambda _, op, *args: inventory[op])
        for operation, collision in (
            ("list-open-id-connect-providers", registered),
            ("list-queues", {"QueueUrls": [self.site.queue_url("runtime-events") + "-dlq"]}),
            ("list-buckets", {"Buckets": [{"Name": self.site.buckets["evidence"]}]}),
            ("list-roles", {"Roles": [{"RoleName": self.site.roles["runtime-index"]}]}),
        ):
            with self.subTest(operation=operation), self.assertRaises(ValueError):
                check_new(self.site, lambda _, op, *args: collision if op == operation else inventory[op])
        reuse = build(existing_provider=True)
        inventory["list-open-id-connect-providers"] = registered
        inventory["get-open-id-connect-provider"] = {"Url": "identity.example.org", "ClientIDList": ["example"]}
        with self.assertRaises(ValueError):
            check_new(reuse, lambda _, op, *args: inventory[op])
        inventory["get-open-id-connect-provider"]["ClientIDList"].append("sts.amazonaws.com")
        check_new(reuse, lambda _, op, *args: inventory[op])

    def test_post_install_checks_live_metadata_and_each_subject(self):
        responses = {"get-open-id-connect-provider": {"Url": "identity.example.org", "ClientIDList": ["sts.amazonaws.com"]},
                     "get-bucket-location": {"LocationConstraint": None},
                     "get-bucket-versioning": {"Status": "Enabled"},
                     "get-bucket-encryption": {"ServerSideEncryptionConfiguration": {"Rules": [
                         {"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]}},
                     "get-public-access-block": {"PublicAccessBlockConfiguration":
                         self.resources["RuntimeBucket"]["Properties"]["PublicAccessBlockConfiguration"]},
                     "get-bucket-ownership-controls": {"OwnershipControls": {"Rules": [
                         {"ObjectOwnership": "BucketOwnerEnforced"}]}}}
        for workload, role in self.site.roles.items():
            responses[role] = {"Role": {"Arn": self.site.role_arn(workload),
                "AssumeRolePolicyDocument": {"Statement": [self.site.trusts[workload]]}}}
        for name, (visibility, limit, _, _) in QUEUES.items():
            arn = self.site.queue_arns[name]
            address = self.site.queue_url(name)
            responses[address] = {"Attributes": {"QueueArn": arn, "SqsManagedSseEnabled": "true",
                "VisibilityTimeout": str(visibility), "MessageRetentionPeriod": "345600",
                "RedrivePolicy": json.dumps({"deadLetterTargetArn": arn + "-dlq", "maxReceiveCount": str(limit)})}}
            responses[address + "-dlq"] = {"Attributes": {"QueueArn": arn + "-dlq", "SqsManagedSseEnabled": "true",
                "VisibilityTimeout": "30", "MessageRetentionPeriod": "1209600",
                "RedriveAllowPolicy": json.dumps({"redrivePermission": "byQueue", "sourceQueueArns": [arn]})}}

        calls = set()
        def request(service, operation, *flags):
            self.assertTrue(operation.startswith("get-"))
            if service == "s3api":
                self.assertEqual(flags[2:], ("--expected-bucket-owner", self.site.account))
            key = flags[1] if operation in ("get-role", "get-queue-attributes") else operation
            calls.add((key, flags[1]))
            return responses[key]

        verify(self.site, request)
        self.assertEqual(len(calls), 1 + 24 + 3 * 5 + 12)
        for key, changed in (
            ("get-open-id-connect-provider", {"Url": "identity.example.org", "ClientIDList": ["unknown"]}),
            ("get-bucket-versioning", {"Status": "Suspended"}),
            ("get-public-access-block", {"PublicAccessBlockConfiguration": {}}),
            ("get-bucket-ownership-controls", {"OwnershipControls": {"Rules": [{"ObjectOwnership": "ObjectWriter"}]}}),
            ("get-bucket-encryption", {"ServerSideEncryptionConfiguration": {"Rules": []}}),
            (role, {"Role": {"Arn": self.site.role_arn(workload), "AssumeRolePolicyDocument": {"Statement": []}}}),
            (address, {"Attributes": {**responses[address]["Attributes"], "SqsManagedSseEnabled": "false"}}),
            (address + "-dlq", {"Attributes": {**responses[address + "-dlq"]["Attributes"],
                                               "RedriveAllowPolicy": '{"redrivePermission":"allowAll"}'}}),
        ):
            original = responses[key]
            responses[key] = changed
            with self.subTest(key=key), self.assertRaises(ValueError):
                verify(self.site, request)
            responses[key] = original
