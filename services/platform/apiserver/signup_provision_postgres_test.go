package apiserver

import (
	"context"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestSignupProvisionRequiresVerifiedIntentOnInstalledBaseline(t *testing.T) {
	ctx, operator := startBaselineDatabase(t)
	cfg := operator.Config().Copy()
	cfg.User = "zasp_svc_api"
	api, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer api.Close(context.Background())

	const organization = "pid_6a000009-0000-4000-8000-000000000001"
	if _, err := api.Exec(ctx, `SELECT zasp_discovery_signup.finalize('', '', '', '', '', '', '', '')`); !signupDenied(err) {
		t.Fatalf("unverified provisioning result: %v", err)
	}
	if _, err := api.Exec(ctx, `SELECT zasp_discovery_signup.insert_owner($1,$2,$3,$4)`, organization, organization, "organization-signup-test", "member-signup-test"); !signupDenied(err) {
		t.Fatalf("API role was not isolated from owner insertion: %v", err)
	}
	var count int
	if err := operator.QueryRow(ctx, `SELECT count(*) FROM public.zasp_organizations`).Scan(&count); err != nil || count != 0 {
		t.Fatalf("unverified signup changed product state: count=%d err=%v", count, err)
	}
}

func signupDenied(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "42501"
}
