package apiserver

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

func TestNangoCloudConfigurationOnInstalledBaselinePostgres(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	connection := installedBaselineConnection(t, ctx)

	const nangoReference = "ref:nango/connection/12345678-1234-4234-8234-123456789012"
	const awsExternalID = "ref:aws/external-id/customer-0001"
	const awsFields = `"external_id_reference":"` + awsExternalID + `","region":"us-east-1","role_arn":"arn:aws:iam::123456789012:role/zasp-discovery"`
	const nativeAWS = `{` + awsFields + `}`
	const managedAWS = `{"connection_reference":"` + nangoReference + `",` + awsFields + `}`
	const managedGCP = `{"identity_reference":"` + nangoReference + `","scope":"projects/alpha-prod"}`
	const invalidUUIDVersion = "ref:nango/connection/12345678-1234-1234-8234-123456789012"
	const invalidUUIDVariant = "ref:nango/connection/12345678-1234-4234-1234-123456789012"
	const gcpAudience = `"audience":"//iam.googleapis.com/projects/123456789012/locations/global/workloadIdentityPools/zasp-pool/providers/zasp-aws"`

	for _, tc := range []struct {
		name, provider, config string
		valid                  bool
	}{
		{"AWS native role", "aws", nativeAWS, true},
		{"AWS Nango connection", "aws", managedAWS, true},
		{"AWS Nango connection without role", "aws", `{"connection_reference":"` + nangoReference + `","external_id_reference":"` + awsExternalID + `","region":"us-east-1"}`, false},
		{"AWS Nango connection without external ID", "aws", `{"connection_reference":"` + nangoReference + `","region":"us-east-1","role_arn":"arn:aws:iam::123456789012:role/zasp-discovery"}`, false},
		{"AWS wrong UUID version", "aws", `{"connection_reference":"` + invalidUUIDVersion + `",` + awsFields + `}`, false},
		{"AWS wrong reference prefix", "aws", `{"connection_reference":"` + awsExternalID + `",` + awsFields + `}`, false},
		{"AWS wrong external ID prefix", "aws", strings.Replace(managedAWS, awsExternalID, "ref:gcp/service-account-key/customer-0001", 1), false},
		{"AWS invalid region", "aws", strings.Replace(managedAWS, "us-east-1", "us-east-0", 1), false},
		{"AWS unexpected field", "aws", `{"connection_reference":"` + nangoReference + `","source":"native",` + awsFields + `}`, false},
		{"GCP workload identity", "gcp", gcpProviderFederation, true},
		{"GCP service account key", "gcp", gcpProviderKey, true},
		{"GCP Nango connection", "gcp", managedGCP, true},
		{"GCP Nango with audience", "gcp", `{"identity_reference":"` + nangoReference + `","scope":"projects/alpha-prod",` + gcpAudience + `}`, false},
		{"GCP wrong UUID variant", "gcp", `{"identity_reference":"` + invalidUUIDVariant + `","scope":"projects/alpha-prod"}`, false},
		{"GCP wrong reference prefix", "gcp", `{"identity_reference":"` + awsExternalID + `","scope":"projects/alpha-prod"}`, false},
		{"GCP numeric scope", "gcp", `{"identity_reference":"` + nangoReference + `","scope":123456789012}`, false},
		{"GCP unexpected field", "gcp", `{"identity_reference":"` + nangoReference + `","scope":"projects/alpha-prod","region":"us-central1"}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var setup, authorization bool
			err := connection.QueryRow(ctx, `SELECT
 COALESCE(zasp_authorization80.integration_setup_valid($1,$2::jsonb),false),
 COALESCE(public.zasp_reference_authorization_configuration_valid($1,$2::jsonb),false)`, tc.provider, tc.config).Scan(&setup, &authorization)
			if err != nil || setup != tc.valid || authorization != tc.valid {
				t.Fatalf("setup=%t authorization=%t want=%t: %v", setup, authorization, tc.valid, err)
			}
		})
	}

	// Both completion functions check the configured reference before their
	// intent. Reaching the deliberately invalid intent proves the reference
	// passed validation without having to seed a workflow or provider grant.
	for _, function := range []string{"public.zasp_complete_reference_authorization", "zasp_authorization80.integration_reference_native_complete"} {
		t.Run(function, func(t *testing.T) {
			for _, tc := range []struct {
				name, provider, config, reference string
				bound                             bool
			}{
				{"native AWS binds external ID", "aws", nativeAWS, awsExternalID, true},
				{"managed AWS binds Nango", "aws", managedAWS, nangoReference, true},
				{"managed AWS rejects external ID", "aws", managedAWS, awsExternalID, false},
				{"managed GCP binds Nango", "gcp", managedGCP, nangoReference, true},
				{"managed GCP rejects another valid Nango reference", "gcp", managedGCP, "ref:nango/connection/12345678-1234-4234-8234-123456789013", false},
			} {
				t.Run(tc.name, func(t *testing.T) {
					const id = "pid_12345678-1234-4234-8234-123456789012"
					var result json.RawMessage
					err := connection.QueryRow(ctx, `SELECT `+function+`($1,$1,$1,$1,$1,$2,$1,$3,'nango-cloud-config-test',1,$4::jsonb,'{}'::jsonb,$1,$1,$1)`, id, tc.provider, tc.reference, tc.config).Scan(&result)
					want := "invalid reference authorization completion"
					if tc.bound {
						want = "invalid reference authorization intent"
					}
					var providerErr *pgconn.PgError
					if !errors.As(err, &providerErr) || providerErr.Code != "22023" || providerErr.Message != want {
						t.Fatalf("completion returned %s, %v, want %q", result, err, want)
					}
				})
			}
		})
	}
}
