//go:build linux

package main

import (
	"testing"

	"github.com/zasp-ai/zasp-sec/services/platform/artifactstore/s3driver"
)

func TestRetentionUsesGlobalEvidenceEncryption(t *testing.T) {
	const key = "arn:aws:kms:us-east-1:123456789012:key/12345678-1234-4234-8234-123456789012"
	t.Setenv(prefix+"RETENTION_KMS_KEY_ARN", key)
	t.Setenv("ZASP_EVIDENCE_ENCRYPTION", "provider-managed")
	cfg := privateS3Config()
	if cfg.KMSKeyARN != key || !s3driver.ProviderManaged(cfg.Encryption, cfg.KMSKeyARN) {
		t.Fatal("historical key must remain pinned for SSE-S3")
	}
	t.Setenv("ZASP_EVIDENCE_ENCRYPTION", "aws-kms")
	t.Setenv(prefix+"RETENTION_KMS_KEY_ARN", "")
	cfg = privateS3Config()
	if s3driver.ValidEncryption(cfg.Encryption, cfg.KMSKeyARN) {
		t.Fatal("missing key accepted for explicit SSE-KMS")
	}
}
