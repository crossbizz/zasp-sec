package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/zasp-ai/zasp-sec/services/platform/artifactstore"
	"github.com/zasp-ai/zasp-sec/services/platform/domain"
	"github.com/zasp-ai/zasp-sec/services/platform/migrations"
)

const calibrationExportClaimSQL = `SELECT public.zasp_calibration_export_worker(NULL,NULL,NULL,NULL,$1,$2)`

// Release 58 predates calibration exports. Its live export seal and the
// registered executor's read-only candidate lookup both have to succeed.
// Later historical releases delegate the release-58 readiness function.
const release58WithoutCalibrationSQL = `SELECT to_jsonb(CASE WHEN
 pg_catalog.to_regnamespace('zasp_baseline') IS NULL
 AND pg_catalog.to_regnamespace('zasp_authorization80') IS NULL
 AND pg_catalog.to_regnamespace('zasp_sa_webhook_prior') IS NULL
 AND pg_catalog.to_regclass('public.zasp_calibration_exports') IS NULL
 AND pg_catalog.to_regclass('public.zasp_calibration_grants') IS NULL
 AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_proc WHERE pronamespace='public'::regnamespace AND proname='zasp_calibration_export_worker')
 AND public.zasp_sa_export_readiness($1,$2)
 THEN jsonb_typeof(public.zasp_compliance_export_candidates('execute',1,$3,$4)->'items') = 'array'
 ELSE false END)`

func (a *postgresComplianceExportAuthority) release58HasNoCalibrationClaim(ctx context.Context, err error) bool {
	var missing *pgconn.PgError
	if !errors.As(err, &missing) || missing.Code != "42883" || ctx.Err() != nil {
		return false
	}
	raw, err := a.database.QueryJSON(ctx, release58WithoutCalibrationSQL,
		migrations.ProductionSecurityAgentExports().Checksum(), migrations.SecurityAgentExportsFingerprint(),
		migrations.ComplianceChecksum(), migrations.ComplianceFingerprint())
	return err == nil && ctx.Err() == nil && string(raw) == "true"
}

// Tier: 4 | Purpose: frozen calibration evidence export.
// Model: none. A lease exposes only preselected redacted fields.
// Authority: the compliance export identity writes a scoped, immutable object.
// Fallback: retry the same frozen bytes after lease expiry.
func (p *complianceExportProcessor) exportCalibration(ctx context.Context) error {
	bounded, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	raw, err := p.authority.query(bounded, calibrationExportClaimSQL, 2<<20)
	if err != nil || string(raw) == "null" {
		return err
	}
	var j struct {
		O        string            `json:"organization_id"`
		W        string            `json:"workspace_id"`
		E        string            `json:"environment_id"`
		ID       string            `json:"id"`
		Lease    string            `json:"lease"`
		Snapshot []json.RawMessage `json:"snapshot"`
	}
	if json.Unmarshal(raw, &j) != nil || j.Snapshot == nil || len(j.Snapshot) > 2048 || len(j.Lease) != 36 {
		return errWorkerExecution
	}
	o, e1 := domain.ParseProductID(j.O)
	w, e2 := domain.ParseProductID(j.W)
	e, e3 := domain.ParseProductID(j.E)
	id, e4 := domain.ParseProductID(j.ID)
	scope, e5 := domain.NewScope(o, w, e)
	ref, e6 := domain.NewEvidenceRef(id)
	if e1 != nil || e2 != nil || e3 != nil || e4 != nil || e5 != nil || e6 != nil {
		return errWorkerExecution
	}
	var buf bytes.Buffer
	header, _ := json.Marshal(map[string]any{"schema_version": "zasp.calibration.v1", "samples": len(j.Snapshot), "days": 30, "maximum_samples": 2048})
	buf.Write(header)
	buf.WriteByte('\n')
	for _, row := range j.Snapshot {
		if json.Compact(&buf, row) != nil {
			return errWorkerExecution
		}
		buf.WriteByte('\n')
	}
	if buf.Len() > 1<<20 {
		return errWorkerExecution
	}
	item, err := p.store.Put(bounded, artifactstore.PutRequest{Locator: artifactstore.Locator{Scope: scope, Reference: ref}, MediaType: "application/x-ndjson", Body: buf.Bytes()})
	if err != nil {
		return err
	}
	result, err := p.authority.query(bounded, `SELECT public.zasp_calibration_export_worker($1::uuid,$2,$3,$4,$5,$6)`, 32, j.Lease, item.VersionID, hex.EncodeToString(item.SHA256[:]), int(item.Size))
	if err != nil || string(result) != "true" {
		return errWorkerExecution
	}
	return nil
}
