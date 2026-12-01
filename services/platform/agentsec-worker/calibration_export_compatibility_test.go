package main

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/zasp-ai/zasp-sec/services/platform/migrations"
)

func TestCalibrationClaimHistoricalErrors(t *testing.T) {
	missing := &pgconn.PgError{Code: "42883"}
	denied := &pgconn.PgError{Code: "42501"}
	for _, tc := range []struct {
		name, statement string
		claimErr        error
		probeResult     string
		probeErr        error
		probed, absent  bool
	}{
		{"historical", calibrationExportClaimSQL, missing, "true", nil, true, true},
		{"modern", calibrationExportClaimSQL, missing, "false", nil, true, false},
		{"malformed", calibrationExportClaimSQL, missing, `"true"`, nil, true, false},
		{"invalid registration", calibrationExportClaimSQL, missing, "", denied, true, false},
		{"denied claim", calibrationExportClaimSQL, denied, "", nil, false, false},
		{"unavailable database", calibrationExportClaimSQL, errors.New("connection closed"), "", nil, false, false},
		{"other operation", compliancePrepareSQL, missing, "", nil, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			probed := false
			db := combinedE2ERecoveryDatabaseFunc(func(_ context.Context, q string, args ...any) (json.RawMessage, error) {
				if q == tc.statement {
					return nil, tc.claimErr
				}
				if q != release58WithoutCalibrationSQL || len(args) != 4 ||
					args[0] != migrations.ProductionSecurityAgentExports().Checksum() || args[1] != migrations.SecurityAgentExportsFingerprint() ||
					args[2] != migrations.ComplianceChecksum() || args[3] != migrations.ComplianceFingerprint() {
					t.Fatal("unexpected historical probe or release pins")
				}
				probed = true
				return json.RawMessage(tc.probeResult), tc.probeErr
			})
			raw, err := newPostgresComplianceExportAuthority(db).query(context.Background(), tc.statement, 1024)
			if probed != tc.probed || (err == nil) != tc.absent || (string(raw) == "null") != tc.absent {
				t.Fatalf("probed=%v result=%s err=%v", probed, raw, err)
			}
		})
	}
}

// Exercise the catalog predicates independently of the live seal and actor
// checks. The public export cleanup process test uses both real release gates.
func TestCalibrationClaimPartialInstallPostgres(t *testing.T) {
	ctx := context.Background()
	db, err := pgx.Connect(ctx, startSingleRecoveryScalarPostgres(t))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close(ctx)
	if _, err := db.Exec(ctx, `CREATE FUNCTION public.zasp_sa_export_readiness(text,text) RETURNS boolean
		LANGUAGE sql AS 'SELECT $1 = ''checksum'' AND $2 = ''fingerprint''';
		CREATE FUNCTION public.zasp_compliance_export_candidates(text,integer,text,text) RETURNS jsonb
		LANGUAGE sql AS 'SELECT CASE WHEN $1 = ''execute'' AND $2 = 1 AND $3 = ''checksum56'' AND $4 = ''fingerprint56''
		THEN jsonb_build_object(''items'',jsonb_build_array()) ELSE NULL END'`); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, ddl string
		absent    bool
	}{
		{"historical", "", true},
		{"modern baseline without claim", "CREATE SCHEMA zasp_baseline", false},
		{"modern authorization without claim", "CREATE SCHEMA zasp_authorization80", false},
		{"later historical release", "CREATE SCHEMA zasp_sa_webhook_prior", false},
		{"partial exports", "CREATE TABLE public.zasp_calibration_exports (id text)", false},
		{"partial grants", "CREATE TABLE public.zasp_calibration_grants (id text)", false},
		{"wrong claim signature", "CREATE FUNCTION public.zasp_calibration_export_worker(text) RETURNS text LANGUAGE sql AS 'SELECT $1'", false},
		{"claim with missing internal function", "CREATE FUNCTION public.zasp_calibration_export_worker(uuid,text,text,integer,text,text) RETURNS jsonb LANGUAGE plpgsql AS 'BEGIN RETURN public.missing_calibration_dependency(); END'", false},
		{"release drift", "CREATE OR REPLACE FUNCTION public.zasp_sa_export_readiness(text,text) RETURNS boolean LANGUAGE sql AS 'SELECT false'", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tx, err := db.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(ctx)
			if tc.ddl != "" {
				if _, err := tx.Exec(ctx, tc.ddl); err != nil {
					t.Fatal(err)
				}
			}
			var absent bool
			if err := tx.QueryRow(ctx, release58WithoutCalibrationSQL, "checksum", "fingerprint", "checksum56", "fingerprint56").Scan(&absent); err != nil || absent != tc.absent {
				t.Fatalf("historical absence=%v err=%v", absent, err)
			}
		})
	}
}
