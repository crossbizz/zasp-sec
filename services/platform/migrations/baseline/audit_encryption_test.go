package baseline

import (
	"context"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/zasp-ai/zasp-sec/services/platform/migrations"
)

// The baseline owns the policy format even on installations where audit
// workers remain disabled. Test the stored shape without activating a worker.
func TestAuditExportEncryptionOnInstalledBaseline(t *testing.T) {
	ctx, db := planFixture(t, "ZASP_V10_PLAN_FRESH_DSN")
	tx, err := db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())

	const insert = `
        INSERT INTO public.zasp_audit_export_policies
        (policy_id, expected_current_policy_id, bucket, expected_bucket_owner, kms_key_arn,
         maximum_export_bytes, maximum_retained_bytes, maximum_inflight, capture_timeout_seconds, policy_digest)
        VALUES ($1, NULLIF($2,''), $3, $4, $5, $6, $7, $8, $9,
          public.zasp_audit_export_policy_digest($1,$3,$4,$5,$6,$7,$8,$9))
        RETURNING encode(policy_digest, 'hex')`
	config := migrations.AuditExportConfiguration{
		PolicyID: "pid_75000001-0000-4000-8000-000000000001", Bucket: "audit-sse-s3-fixture",
		ExpectedBucketOwner: "123456789012", KMSKeyARN: "arn:aws:kms:us-east-1:123456789012:key/75000002-0000-4000-8000-000000000002",
		MaximumExportBytes: 1 << 30, MaximumRetainedBytes: 10 << 30, MaximumInflight: 2, CaptureTimeoutSeconds: 120,
	}
	store := func() (string, error) {
		var digest string
		err := tx.QueryRow(ctx, insert, config.PolicyID, config.ExpectedCurrentPolicyID,
			config.Bucket, config.ExpectedBucketOwner, config.KMSKeyARN,
			config.MaximumExportBytes, config.MaximumRetainedBytes,
			config.MaximumInflight, config.CaptureTimeoutSeconds).Scan(&digest)
		return digest, err
	}
	for _, key := range []string{config.KMSKeyARN, ""} {
		config.KMSKeyARN = key
		expected, err := migrations.AuditExportPolicyDigest(config)
		if err != nil {
			t.Fatal(err)
		}
		if actual, err := store(); err != nil || actual != expected {
			t.Fatalf("stored policy digest mismatch, key present=%v, err=%v", key != "", err)
		}
		config.ExpectedCurrentPolicyID = config.PolicyID
		config.PolicyID = "pid_75000003-0000-4000-8000-000000000003"
	}

	config.PolicyID = "pid_75000004-0000-4000-8000-000000000004"
	config.KMSKeyARN = "untrusted-key"
	var pgErr *pgconn.PgError
	if _, err := store(); !errors.As(err, &pgErr) || pgErr.Code != "23514" || pgErr.ConstraintName != "zasp_audit_export_policies_kms_key_arn_check" {
		t.Fatalf("expected invalid key constraint violation, got %v", err)
	}
}
