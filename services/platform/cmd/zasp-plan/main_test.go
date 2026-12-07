package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/zasp-ai/zasp-sec/services/platform/orgplan"
)

func TestPlanOperatorArguments(t *testing.T) {
	const organization = "pid_a1000000-0000-4000-8000-000000000001"
	defaults := []string{"set", "--organization-id", organization, "--tier", "free", "--reason", "fixture reason", "--expected-revision", "1"}
	for _, args := range [][]string{
		{"set", "--organization-id", organization, "--tier", "free", "--reason", "missing revision"},
		{"set", "--organization-id", organization, "--tier", "legacy", "--reason", "fixture reason", "--expected-revision", "1"},
		{"set", "--organization-id", organization, "--tier", "startup", "--reason", "missing term", "--expected-revision", "1"},
		{"show", "--organization-id", organization, "--tier", "startup"},
		append(append([]string{}, defaults...), "--override", "discovery_connections=1"),
	} {
		if _, err := parseOptions(args); err == nil {
			t.Error("invalid operator arguments were accepted")
		}
	}
	if _, err := parseOptions(defaults); err != nil {
		t.Fatalf("valid Free grant rejected: %v", err)
	}
	if _, err := parseOptions([]string{"show", "--organization-id", organization}); err != nil {
		t.Fatalf("valid show rejected: %v", err)
	}
}

func TestPlanOperatorInstalledCLI(t *testing.T) {
	dsn := os.Getenv("ZASP_V10_PLAN_FRESH_DSN")
	if dsn == "" {
		t.Skip("disposable PostgreSQL fixture is required")
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	db, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal("connect to the disposable PostgreSQL fixture")
	}
	defer db.Close(context.Background())
	const organization = "pid_a1000000-0000-4000-8000-000000000011"
	if _, err := db.Exec(ctx, `INSERT INTO public.zasp_organizations(id,name,domain)
		VALUES($1,'Operator CLI fixture','operator-cli.invalid')`, organization); err != nil {
		t.Fatal(err)
	}
	defer db.Exec(context.Background(), "DELETE FROM public.zasp_organizations WHERE id=$1", organization)
	if _, err := db.Exec(ctx, "SELECT zasp_org_plan.initialize_free($1)", organization); err != nil {
		t.Fatal(err)
	}
	env := map[string]string{"ZASP_POSTGRES_DSN": dsn, "DATABASE_PROVIDER": "postgres"}
	getenv := func(name string) string { return env[name] }
	var output bytes.Buffer
	now := time.Now().UTC().Add(-time.Minute)
	if err := run(ctx, []string{"set", "--organization-id", organization, "--tier", "enterprise",
		"--starts-at", now.Format(time.RFC3339), "--ends-at", now.AddDate(1, 0, 0).Format(time.RFC3339),
		"--reference", "order-fixture", "--reason", "approved test grant", "--expected-revision", "1",
		"--override", "discovery_connections=21"}, getenv, &output); err != nil {
		t.Fatal(err)
	}
	var grant struct {
		Revision  int    `json:"revision"`
		Reference string `json:"contract_reference"`
		Actor     string `json:"actor"`
	}
	if err := json.Unmarshal(output.Bytes(), &grant); err != nil || grant.Revision != 2 || grant.Reference != "order-fixture" || grant.Actor != "zasp_operator" {
		t.Fatalf("operator grant audit did not round trip: %+v, %v", grant, err)
	}
	output.Reset()
	if err := run(ctx, []string{"show", "--organization-id", organization}, getenv, &output); err != nil {
		t.Fatal(err)
	}
	var result struct {
		Revision int          `json:"revision"`
		Plan     orgplan.Plan `json:"plan"`
	}
	if err := json.Unmarshal(output.Bytes(), &result); err != nil || result.Revision != 2 ||
		result.Plan.Status != orgplan.Active || result.Plan.Tier == nil || *result.Plan.Tier != orgplan.Enterprise ||
		result.Plan.Limits.DiscoveryConnections != 21 || result.Plan.Capabilities.CorporateSSO.Reason != orgplan.ReleaseUnavailable {
		t.Fatalf("operator show did not return the installed plan: %+v, %v", result, err)
	}
}
