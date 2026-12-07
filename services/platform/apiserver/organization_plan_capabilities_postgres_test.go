package apiserver

import (
	"errors"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
)

func TestPlanCapabilityInstalledOperationPolicy(t *testing.T) {
	ctx, operator := startBaselineDatabase(t)
	for _, c := range []struct {
		operation  string
		capability string
	}{
		{"inviteMember", "outbound_invitations"},
		{"createSSOConnection", "corporate_sso"},
		{"registerEndpointDevice", "managed_endpoints"},
		{"bindWorkloadCredential", "hosted_runtime"},
		{"createPrivateAddonUpload", "hosted_code_assessment"},
		{"submitAssessmentReport", "hosted_code_assessment"},
		{"runTest", "scheduled_testing"},
		{"putTestSchedule", ""},
		{"createFindingTicket", "delivery"},
		{"listComplianceCoverage", "framework_views"},
		{"getAgentEvidencePack", "generated_evidence_packs"},
		{"listAuditEvents", "audit_views"},
		{"createAuditExport", "governance_write"},
		{"createComplianceExport", "governance_write"},
		{"deleteSSOConnection", ""},
		{"deleteSCIMConnection", ""},
		{"deleteIntegration", ""},
		{"getFinding", ""},
		{"downloadComplianceExport", ""},
		{"disablePolicy", ""},
		{"createGuardrailDecision", ""},
	} {
		var capability string
		if err := operator.QueryRow(ctx, `SELECT coalesce(zasp_org_plan.operation_capability($1),'')`, c.operation).Scan(&capability); err != nil || capability != c.capability {
			t.Fatalf("%s: capability=%q error=%v", c.operation, capability, err)
		}
	}
	const org = "pid_6b000001-0000-4000-8000-000000000001"
	if _, err := operator.Exec(ctx, `INSERT INTO public.zasp_organizations (id,name,domain) VALUES($1,'Plan fixture','plan.example.test')`, org); err != nil {
		t.Fatal(err)
	}
	if _, err := operator.Exec(ctx, `SELECT zasp_org_plan.initialize_free($1)`, org); err != nil {
		t.Fatal(err)
	}
	for _, capability := range []string{"outbound_invitations", "corporate_sso", "managed_endpoints", "hosted_runtime", "hosted_code_assessment", "scheduled_testing", "generated_evidence_packs"} {
		var refused *pgconn.PgError
		if _, err := operator.Exec(ctx, `SELECT zasp_org_plan.require_capability($1,$2)`, org, capability); !errors.As(err, &refused) || refused.Code != "ZP001" {
			t.Fatalf("Free capability %s was not refused: %v", capability, err)
		}
	}
}
