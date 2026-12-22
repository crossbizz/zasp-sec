package main

import (
	"context"
	"regexp"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/sqs"
	"github.com/aws/aws-sdk-go-v2/service/sqs/types"
)

func validQueueEncryption(mode string) bool {
	return mode == "" || mode == "aws-kms" || mode == "provider-managed"
}

var kmsKeyResourceID = regexp.MustCompile(`^key/(?:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|mrk-[0-9a-f]{32})$`)

// Terraform configures key ARNs when using KMS. Queue metadata must identify
// a key in the same region and AWS account as the expected queue.
func queueEncryptionMatches(mode, queueARN string, attributes map[string]string) bool {
	if attributes["QueueArn"] != queueARN {
		return false
	}
	key, hasKey := attributes["KmsMasterKeyId"]
	managed, hasManaged := attributes["SqsManagedSseEnabled"]
	switch mode {
	case "provider-managed":
		return managed == "true" && !hasKey
	case "aws-kms":
		if hasManaged && managed != "false" {
			return false
		}
		parts := strings.Split(queueARN, ":")
		if len(parts) != 6 || parts[0] != "arn" || parts[1] != "aws" || parts[2] != "sqs" {
			return false
		}
		prefix := "arn:aws:kms:" + parts[3] + ":" + parts[4] + ":"
		id, ok := strings.CutPrefix(key, prefix)
		return ok && kmsKeyResourceID.MatchString(id)
	default:
		return false
	}
}

// AWS and older emulators return the redrive count as a number and a
// quoted decimal respectively. Accept only the expected canonical value.
func matchesReceiveCount(raw []byte, expected string) bool {
	return string(raw) == expected || string(raw) == `"`+expected+`"`
}

// Releases predating the selector have no DLQ attribute permissions. Both
// production profiles explicitly select a mode and verify both queue ARNs.
func verifyQueueEncryption(ctx context.Context, api outboxQueueReadinessAPI, url, arn, mode string) error {
	if mode == "" {
		return nil
	}
	if !validQueueEncryption(mode) || ctx == nil || ctx.Err() != nil || api == nil {
		return errRuntimeUnavailable
	}
	for _, suffix := range []string{"", "-dlq"} {
		probe, err := api.GetQueueAttributes(ctx, &sqs.GetQueueAttributesInput{
			QueueUrl:       aws.String(url + suffix),
			AttributeNames: []types.QueueAttributeName{types.QueueAttributeNameQueueArn, types.QueueAttributeNameSqsManagedSseEnabled, types.QueueAttributeNameKmsMasterKeyId},
		}, func(options *sqs.Options) { options.Retryer = aws.NopRetryer{} })
		if err != nil || probe == nil || ctx.Err() != nil || !queueEncryptionMatches(mode, arn+suffix, probe.Attributes) {
			return errRuntimeUnavailable
		}
	}
	return nil
}
