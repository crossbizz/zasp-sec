"""Shared read-only AWS CLI calls for operator-side provisioning checks."""

import argparse
import json
import os
import subprocess

if __package__:
    from .render_stack import AUDIENCE, Site, add_site_arguments
else:
    from render_stack import AUDIENCE, Site, add_site_arguments


def verify_provider(site, request):
    provider = site.trusts["vps-doctor"]["Principal"]["Federated"]
    record = request("iam", "get-open-id-connect-provider", "--open-id-connect-provider-arn", provider)
    audiences = record["ClientIDList"]
    if (record["Url"].removeprefix("https://") != site.issuer.removeprefix("https://")
            or AUDIENCE not in audiences or (not site.existing_provider and audiences != [AUDIENCE])):
        raise ValueError("verify the issuer URL and STS audience on the IAM OIDC provider")


def main(check, description):
    parser = argparse.ArgumentParser(description=description)
    add_site_arguments(parser)
    args = parser.parse_args()

    def request(*argv):
        command = ["aws", "--region", args.region, "--output", "json", *argv]
        env = dict(os.environ, AWS_IGNORE_CONFIGURED_ENDPOINT_URLS="true", AWS_EC2_METADATA_DISABLED="true",
                   AWS_PAGER="", AWS_CLI_AUTO_PROMPT="off")
        try:
            output = subprocess.run(command, check=True, capture_output=True, timeout=90, env=env)
        except subprocess.CalledProcessError:
            parser.error(f"AWS CLI failed during {argv[0]} {argv[1]}, check the profile, resources and permissions")
        return json.loads(output.stdout)

    try:
        site = Site(**vars(args))
        if request("sts", "get-caller-identity")["Account"] != site.account:
            raise ValueError("the AWS CLI identity is in another account")
        check(site, request)
    except (OSError, KeyError, TypeError, subprocess.SubprocessError, json.JSONDecodeError):
        parser.error("AWS inventory unavailable, check the CLI profile and read permissions")
    except ValueError as error:
        parser.error(str(error))
