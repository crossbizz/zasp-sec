package main

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/zasp-ai/zasp-sec/services/platform/migrations"
)

func (runner *scriptedMigrationRunner) UpgradeProductionSecurityAgentLegacy62Reader(context.Context) error {
	runner.events = append(runner.events, legacyRunReader62Command)
	if runner.errAt == legacyRunReader62Command {
		return migrations.ErrInvalidState
	}
	return nil
}

func TestLegacyRunReader62Command(t *testing.T) {
	ctx := context.Background()
	args := []string{"up-legacy-run-reader-62"}
	registration := discoveryPrincipalRegistration{migration: "migration_operator"}
	if !isForwardMigration(args) {
		t.Fatal("reader upgrade command was not recognized")
	}
	for _, invalid := range [][]string{nil, {"up-legacy-run-reader-62", "extra"}, {"up-legacy-run-reader-63"}} {
		base := &scriptedMigrationRunner{version: 61}
		if isForwardMigration(invalid) || !errors.Is(runReleaseMigration(ctx, base, invalid), errInvalidMigrationCommand) {
			t.Fatalf("accepted unexpected command %q", invalid)
		}
	}

	for _, tc := range []struct {
		name       string
		version    int64
		refuseRole bool
		refuseDDL  bool
		wantErr    error
		upgrade    bool
	}{
		{name: "installed public62", version: 61, upgrade: true},
		{name: "public62 absent or changed", version: 61, refuseDDL: true, upgrade: true, wantErr: migrations.ErrInvalidState},
		{name: "earlier canonical version", version: 60, wantErr: migrations.ErrInvalidState},
		{name: "unexpected canonical version", version: 62, wantErr: migrations.ErrInvalidState},
		{name: "wrong migration login", version: 61, refuseRole: true, wantErr: errReleasePrincipalRegistration},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base := &scriptedMigrationRunner{version: tc.version}
			check := &releaseReadinessQueryer{}
			if tc.refuseDDL {
				base.errAt = legacyRunReader62Command
			}
			if tc.refuseRole {
				check.failAt = 1
			}
			runner := &registeredReleaseMigrationRunner{releaseMigrationRunner: base, queryer: check, registration: registration}
			err := runReleaseMigration(ctx, runner, args)
			wantEvents := []string{"version"}
			if tc.upgrade {
				wantEvents = append(wantEvents, legacyRunReader62Command)
			}
			if !errors.Is(err, tc.wantErr) || !reflect.DeepEqual(base.events, wantEvents) || base.version != tc.version {
				t.Fatalf("version %d, calls %v, error %v", base.version, base.events, err)
			}
			if tc.version == 61 && (len(check.statements) != 1 || !reflect.DeepEqual(check.arguments[0], []any{registration.migration})) {
				t.Fatal("upgrade did not verify the configured operator")
			}
		})
	}

	wantPins := []any{registration.migration, migrations.ProductionSecurityAgentPublic().Checksum(), migrations.SecurityAgentPublicFingerprint(), migrations.SecurityAgentLegacy62ReaderChecksum(), migrations.SecurityAgentLegacy62ReaderFingerprint(),
		migrations.SecurityAgentActivationReceipt62Checksum(), migrations.SecurityAgentActivationReceipt62Fingerprint()}
	for _, check := range []*releaseReadinessQueryer{{}, {failAt: 1}, {failAt: 1, queryError: true}} {
		err := registerForwardRelease(ctx, check, registration, args)
		if (check.failAt == 0 && err != nil) || (check.failAt != 0 && !errors.Is(err, errReleasePrincipalRegistration)) {
			t.Fatalf("reader readiness error %v", err)
		}
		if len(check.statements) != 1 || check.statements[0] != `SELECT session_user=$1 AND zasp_legacy62.ready($2,$3,$4,$5) AND zasp_receipt62.ready($2,$3,$6,$7)` || !reflect.DeepEqual(check.arguments[0], wantPins) {
			t.Fatalf("unexpected post-install verification %v, arguments %v", check.statements, check.arguments)
		}
	}
}
