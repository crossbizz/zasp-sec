package main

import (
	"context"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/sqs"
)

type encryptedPair struct {
	discoveryQueueAPIStub
	url, arn, mode, bad string
	calls               int
}

func (q *encryptedPair) GetQueueAttributes(_ context.Context, in *sqs.GetQueueAttributesInput, _ ...func(*sqs.Options)) (*sqs.GetQueueAttributesOutput, error) {
	q.calls++
	suffix := strings.TrimPrefix(aws.ToString(in.QueueUrl), q.url)
	attrs := map[string]string{"QueueArn": q.arn + suffix}
	if len(in.AttributeNames) == 2 {
		attrs["RedrivePolicy"] = `{"deadLetterTargetArn":"` + q.arn + `-dlq","maxReceiveCount":5}`
	} else if q.bad != suffix {
		if q.mode == "aws-kms" {
			attrs["KmsMasterKeyId"] = "arn:aws:kms:us-west-2:123456789012:key/145d67a6-e462-4944-a3ba-0f68bcc17737"
		} else {
			attrs["SqsManagedSseEnabled"] = "true"
		}
	}
	return &sqs.GetQueueAttributesOutput{Attributes: attrs}, nil
}

func TestProductionDiscoveryQueueEncryptionPairs(t *testing.T) {
	for _, name := range []string{"agentsec-discovery-jobs", "agentsec-red-team-tests", "agentsec-attack-lab-jobs"} {
		for _, mode := range []string{"provider-managed", "aws-kms"} {
			for _, bad := range []string{"neither", "", "-dlq"} {
				q := &encryptedPair{url: "https://sqs.us-west-2.amazonaws.com/123456789012/" + name, arn: "arn:aws:sqs:us-west-2:123456789012:" + name, mode: mode, bad: bad}
				cfg := productionDiscoveryQueueConfig{Region: "us-west-2", QueueURL: q.url, ExpectedQueueName: name, QueueEncryption: mode}
				err := readyProductionDiscoveryQueue(context.Background(), q, cfg)
				if (err == nil) != (bad == "neither") || (err == nil && q.calls != 3) {
					t.Fatalf("queue %s mode %s missing %q: %v", name, mode, bad, err)
				}
			}
		}
	}
}

func TestAuditExportQueueEncryptionInheritsDefault(t *testing.T) {
	for _, mode := range []string{"audit-export", "audit-export-outbox"} {
		env := auditExportProductionEnvironment(mode)
		env["ZASP_QUEUE_ENCRYPTION"] = "provider-managed"
		cfg, err := loadWorkerRuntimeConfig(mapLookup(env))
		if err != nil || cfg.AuditExports.QueueEncryption != "provider-managed" {
			t.Fatal("global mode was not inherited", err)
		}
		env["ZASP_AUDIT_EXPORT_QUEUE_ENCRYPTION"] = "aws-kms"
		cfg, err = loadWorkerRuntimeConfig(mapLookup(env))
		if err != nil || cfg.AuditExports.QueueEncryption != "aws-kms" {
			t.Fatal("override lost", err)
		}
	}
}
