package main

import (
	"context"
	"encoding/json"
	"github.com/zasp-ai/zasp-sec/services/platform/domain"
	"github.com/zasp-ai/zasp-sec/services/platform/evidencepack"
	"github.com/zasp-ai/zasp-sec/services/platform/evidencepack/evidencepacktest"
	"strings"
	"testing"
	"time"
)

func complianceRuntimeEnvironment() map[string]string {
	return map[string]string{
		"ZASP_WORKER_MODE": "compliance-export", "ZASP_POSTGRES_DSN": "postgres://compliance_executor@postgres.internal/zasp?sslmode=verify-full", "ZASP_DATABASE_AUTHORITY": "zasp_compliance_worker", "ZASP_WORKER_ID": "compliance-worker-1", "ZASP_POLL_INTERVAL": "100ms", "ZASP_LEASE_DURATION": "60s", "ZASP_BATCH_SIZE": "2", "ZASP_SHUTDOWN_TIMEOUT": "10s", "ZASP_PROVIDER_TIMEOUT": "5s", "ZASP_AWS_REGION": "us-east-1",
		"ZASP_COMPLIANCE_EXPORT_BUCKET": "zasp-compliance-exports", "ZASP_COMPLIANCE_EXPORT_BUCKET_OWNER": "123456789012", "ZASP_COMPLIANCE_EXPORT_KMS_KEY_ARN": "arn:aws:kms:us-east-1:123456789012:key/00000000-0000-4000-8000-000000000001", "ZASP_COMPLIANCE_EXPORT_ROLE_ARN": "arn:aws:iam::123456789012:role/compliance-export-worker", "ZASP_COMPLIANCE_EXPORT_WEB_IDENTITY_TOKEN_FILE": "/var/run/secrets/eks.amazonaws.com/serviceaccount/token",
	}
}

func complianceRuntimeLease(t *testing.T) complianceExportLease {
	t.Helper()
	o, _ := domain.ParseProductID("pid_10000001-0000-4000-8000-000000000001")
	w, _ := domain.ParseProductID("pid_10000002-0000-4000-8000-000000000002")
	e, _ := domain.ParseProductID("pid_10000003-0000-4000-8000-000000000003")
	s, _ := domain.NewScope(o, w, e)
	return complianceExportLease{Scope: s, ExportID: "pid_10000004-0000-4000-8000-000000000004", WorkerID: "worker-1", Token: strings.Repeat("a", 64), Lane: "execute", Attempt: 1, Generation: 1, ExpiresAt: time.Now().Add(time.Minute)}
}
func complianceSnapshotFixture(t *testing.T, l complianceExportLease) json.RawMessage {
	t.Helper()
	raw, _ := json.Marshal(map[string]any{"mapping_revision": "product-evidence-v1", "snapshot_at": "2026-09-18T00:00:00Z", "organization_id": l.Scope.OrganizationID().String(), "workspace_id": l.Scope.WorkspaceID().String(), "environment_id": l.Scope.EnvironmentID().String(), "controls": []any{map[string]any{"framework": "soc2_security", "control_id": "soc2_security-policies", "label": "Policy definitions", "required_sources": []string{"policy"}, "maximum_age_seconds": 86400, "records": []any{map[string]any{"source_kind": "policy", "source_id": "policy-safe", "source_version": 7, "source_family": "policy", "source_time": "2026-09-17T01:00:00Z", "source_valid": true, "metadata": map[string]string{"verification": "definition_only"}}}}}})
	return raw
}
func TestComplianceRuntimeRendersFrozenSnapshot(t *testing.T) {
	l := complianceRuntimeLease(t)
	raw := complianceSnapshotFixture(t, l)
	p, err := renderComplianceExportPackage(context.Background(), l, raw)
	if err != nil {
		t.Fatal(err)
	}
	var envelope struct {
		Version int             `json:"version"`
		ID      string          `json:"id"`
		JSON    json.RawMessage `json:"json"`
		CSV     string          `json:"csv"`
		Human   string          `json:"human"`
	}
	if json.Unmarshal(p.Bytes, &envelope) != nil || envelope.Version != 1 || envelope.ID != l.ExportID || !strings.Contains(string(envelope.JSON), `"freshness":"fresh"`) || !strings.Contains(string(envelope.JSON), `"source_version":7`) || !strings.Contains(envelope.Human, "definition_only") {
		t.Fatalf("bad frozen package %s", p.Bytes)
	}
	for _, bad := range []string{strings.Replace(string(raw), "definition_only", strings.Repeat("x", 1025), 1), strings.Replace(string(raw), `"verification":"definition_only"`, `"raw_prompt":"secret"`, 1), strings.Replace(string(raw), `"source_valid":true`, `"source_valid":false`, 1), strings.Replace(string(raw), `"source_version":7`, `"source_version":0`, 1)} {
		if _, err = renderComplianceExportPackage(context.Background(), l, []byte(bad)); err == nil {
			t.Fatal("invalid captured source accepted")
		}
	}
	stale := strings.Replace(string(raw), "2026-09-17T01:00:00Z", "2026-09-16T00:00:00Z", 1)
	p, err = renderComplianceExportPackage(context.Background(), l, []byte(stale))
	if err != nil || !strings.Contains(string(p.Bytes), `"freshness":"stale"`) {
		t.Fatalf("source age lost %s %v", p.Bytes, err)
	}
	missing := strings.Replace(string(raw), `"required_sources":["policy"]`, `"required_sources":["policy","test"]`, 1)
	p, err = renderComplianceExportPackage(context.Background(), l, []byte(missing))
	if err != nil || !strings.Contains(string(p.Bytes), `"freshness":"missing"`) {
		t.Fatalf("missing category ignored %s %v", p.Bytes, err)
	}
}

func TestComplianceRuntimeCandidatesRejectUnsafeWire(t *testing.T) {
	db := &complianceDatabaseFixture{body: json.RawMessage(`{"items":[]}`)}
	a := newPostgresComplianceExportAuthority(db)
	if err := a.Ready(context.Background(), "execute"); err != nil {
		t.Fatal(err)
	}
	l := complianceRuntimeLease(t)
	raw, _ := json.Marshal(map[string]any{"items": []any{map[string]string{"organization_id": l.Scope.OrganizationID().String(), "workspace_id": l.Scope.WorkspaceID().String(), "environment_id": l.Scope.EnvironmentID().String(), "export_id": l.ExportID}}})
	db.body = raw
	items, err := a.Candidates(context.Background(), "execute", 1)
	if err != nil || len(items) != 1 || items[0].Scope != l.Scope {
		t.Fatalf("candidate %v %v", items, err)
	}
	for _, body := range []string{`{"items":[],"foreign":true}`, `{"items":[{"organization_id":"foreign"}]}`, `{"items":null}`} {
		db.body = json.RawMessage(body)
		if _, err = a.Candidates(context.Background(), "execute", 1); err == nil {
			t.Fatal("unsafe candidates accepted")
		}
	}
}

// Removing mode installation or accepting mixed authority must fail this test.
func TestComplianceRuntimeConfiguration(t *testing.T) {
	for _, cleanup := range []bool{false, true} {
		env := complianceRuntimeEnvironment()
		if cleanup {
			env["ZASP_WORKER_MODE"] = "compliance-export-cleanup"
			env["ZASP_DATABASE_AUTHORITY"] = "zasp_compliance_cleanup"
			env["ZASP_POSTGRES_DSN"] = "postgres://compliance_cleaner@postgres.internal/zasp?sslmode=verify-full"
			env["ZASP_COMPLIANCE_EXPORT_ROLE_ARN"] = "arn:aws:iam::123456789012:role/compliance-export-cleanup"
		}
		if _, err := loadWorkerRuntimeConfig(mapLookup(env)); err != nil {
			t.Fatalf("dedicated mode rejected: %v", err)
		}
		for _, mode := range []string{"", "provider-managed", "aws-kms", "none"} {
			candidate := cloneStringMap(env)
			delete(candidate, "ZASP_COMPLIANCE_EXPORT_KMS_KEY_ARN")
			candidate["ZASP_EVIDENCE_ENCRYPTION"] = mode
			if _, err := loadWorkerRuntimeConfig(mapLookup(candidate)); (err == nil) != (mode == "" || mode == "provider-managed") {
				t.Fatalf("mode=%q cleanup=%v keyless export: %v", mode, cleanup, err)
			}
		}
		for _, login := range []string{"zasp_svc_compliance_worker", "zasp_svc_compliance_cleanup", "zasp_svc_api", "zasp_operator", "zasp_compliance_worker", "zasp_compliance_cleanup", "zasp_svc_compliance_worker_extra"} {
			candidate := cloneStringMap(env)
			want := !cleanup && login == "zasp_svc_compliance_worker" || cleanup && login == "zasp_svc_compliance_cleanup"
			for _, endpoint := range []string{"@postgres.internal", ".projectref@aws-0-us-west-2.pooler.supabase.com:5432"} {
				candidate["ZASP_POSTGRES_DSN"] = "postgres://" + login + endpoint + "/zasp?sslmode=verify-full"
				if _, err := loadWorkerRuntimeConfig(mapLookup(candidate)); (err == nil) != want {
					t.Errorf("cleanup=%t login=%s endpoint=%s: accepted=%t, want %t", cleanup, login, endpoint, err == nil, want)
				}
			}
		}
		for key, value := range map[string]string{"ZASP_DATABASE_AUTHORITY": "zasp_audit_export_worker", "ZASP_LEASE_DURATION": "90s", "ZASP_PROVIDER_TIMEOUT": "0s", "ZASP_COMPLIANCE_EXPORT_BUCKET_OWNER": "foreign", "ZASP_AUDIT_EXPORT_QUEUE_URL": "https://sqs.us-east-1.amazonaws.com/123456789012/audit", "ZASP_RUNTIME_ROLE_ARN": "arn:aws:iam::123456789012:role/runtime"} {
			bad := cloneStringMap(env)
			bad[key] = value
			if _, err := loadWorkerRuntimeConfig(mapLookup(bad)); err == nil {
				t.Fatalf("accepted mixed/invalid %s", key)
			}
		}
	}
}

// An export of an AI framework renders its controls, with the findings mapped
// to each as records; an unknown framework is still refused.
func TestComplianceRuntimeRendersAnAIFramework(t *testing.T) {
	l := complianceRuntimeLease(t)
	raw, _ := json.Marshal(map[string]any{"mapping_revision": "product-evidence-v1", "snapshot_at": "2026-11-14T00:00:00Z", "organization_id": l.Scope.OrganizationID().String(), "workspace_id": l.Scope.WorkspaceID().String(), "environment_id": l.Scope.EnvironmentID().String(), "controls": []any{
		map[string]any{"framework": "nist_ai_rmf_1_0", "control_id": "GOVERN 1.6", "label": "Mechanisms are in place to inventory AI systems", "required_sources": []string{"finding"}, "maximum_age_seconds": 86400, "records": []any{map[string]any{"source_kind": "finding", "source_id": "pid_10000009-0000-4000-8000-000000000009", "source_version": 2, "source_family": "finding", "source_time": "2026-11-13T12:00:00Z", "source_valid": true, "metadata": map[string]any{"status": "open", "severity": "high", "evidence_ids": []string{}}}}},
		map[string]any{"framework": "nist_ai_rmf_1_0", "control_id": "MANAGE 2.4", "label": "Mechanisms exist to supersede, disengage or deactivate AI systems", "required_sources": []string{"finding"}, "maximum_age_seconds": 86400, "records": []any{}},
	}})
	p, err := renderComplianceExportPackage(context.Background(), l, raw)
	if err != nil {
		t.Fatal(err)
	}
	var envelope struct {
		JSON  json.RawMessage `json:"json"`
		CSV   string          `json:"csv"`
		Human string          `json:"human"`
	}
	if json.Unmarshal(p.Bytes, &envelope) != nil || !strings.Contains(string(envelope.JSON), `"framework":"nist_ai_rmf_1_0"`) || !strings.Contains(string(envelope.JSON), `"id":"GOVERN 1.6"`) || !strings.Contains(string(envelope.JSON), "pid_10000009-0000-4000-8000-000000000009") || !strings.Contains(string(envelope.JSON), `"freshness":"missing"`) || !strings.Contains(envelope.CSV, "GOVERN 1.6") || !strings.Contains(envelope.Human, "GOVERN 1.6") {
		t.Fatalf("bad AI framework package %s", p.Bytes)
	}
	if _, err = renderComplianceExportPackage(context.Background(), l, []byte(strings.ReplaceAll(string(raw), "nist_ai_rmf_1_0", "nist_csf_2_0"))); err == nil {
		t.Fatal("an unknown framework was rendered")
	}
}

// An export that names one agent renders its evidence pack: the pack as the
// JSON format, its records as CSV and its Markdown rendering as the readable
// format. A pack next to controls, or a malformed pack, is refused.
func TestComplianceRuntimeRendersAnAgentEvidencePack(t *testing.T) {
	l := complianceRuntimeLease(t)
	snapshot := func(controls string, pack json.RawMessage) json.RawMessage {
		return json.RawMessage(`{"mapping_revision":"product-evidence-v1","snapshot_at":"2026-11-14T09:00:00Z","organization_id":"` + l.Scope.OrganizationID().String() + `","workspace_id":"` + l.Scope.WorkspaceID().String() + `","environment_id":"` + l.Scope.EnvironmentID().String() + `","controls":` + controls + `,"agent_evidence_pack":` + string(pack) + `}`)
	}
	p, err := renderComplianceExportPackage(context.Background(), l, snapshot("[]", evidencepacktest.Pack()))
	if err != nil {
		t.Fatal(err)
	}
	var envelope struct {
		Version int             `json:"version"`
		ID      string          `json:"id"`
		JSON    json.RawMessage `json:"json"`
		CSV     string          `json:"csv"`
		Human   string          `json:"human"`
	}
	if json.Unmarshal(p.Bytes, &envelope) != nil || envelope.Version != 1 || envelope.ID != l.ExportID || p.RendererRevision != "compliance-envelope-v1" || p.FormatSizes["json"] < 1 || p.FormatSizes["csv"] != int64(len(envelope.CSV)) || p.FormatSizes["readable"] != int64(len(envelope.Human)) {
		t.Fatalf("bad pack package %s", p.Bytes)
	}
	if pack, err := evidencepack.Decode(envelope.JSON); err != nil || pack.Agent.Summary.ID != evidencepacktest.Agent || !strings.Contains(envelope.Human, "# Agent evidence pack: Support &lt;agent&gt;") || !strings.Contains(envelope.Human, "- Captured: 2026-11-14T09:00:00Z") || !strings.Contains(envelope.CSV, "finding,"+evidencepacktest.Finding) {
		t.Fatalf("rendered pack: %v\n%s", err, envelope.Human)
	}
	control := `[{"framework":"soc2_security","control_id":"soc2_security-policies","label":"Policy definitions","required_sources":["policy"],"maximum_age_seconds":86400,"records":[]}]`
	for name, raw := range map[string]json.RawMessage{
		"a pack next to controls": snapshot(control, evidencepacktest.Pack()),
		"a malformed pack":        snapshot("[]", json.RawMessage(strings.Replace(string(evidencepacktest.Pack()), `"kind":"agent"`, `"kind":"tool"`, 1))),
		"an empty pack":           snapshot("[]", json.RawMessage(`{}`)),
	} {
		if _, err := renderComplianceExportPackage(context.Background(), l, raw); err == nil {
			t.Errorf("%s was rendered", name)
		}
	}
	// An export without a pack still needs a control.
	if _, err := renderComplianceExportPackage(context.Background(), l, json.RawMessage(strings.Replace(string(snapshot("[]", json.RawMessage(`null`))), `,"agent_evidence_pack":null`, ``, 1))); err == nil {
		t.Fatal("an export with neither controls nor a pack was rendered")
	}
}
