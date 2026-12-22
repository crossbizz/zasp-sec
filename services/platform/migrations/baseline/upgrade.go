package baseline

import (
	"context"
	"embed"
	"strings"

	"github.com/jackc/pgx/v5"
)

// Supported predecessors have immutable, recorded catalog seals.
const precedingV2Artifact = "eb705a3d269f2a632327d49514f5a790c29c3595c3a6e67d2f3d6ddd1dcddff9"

const precedingV3Artifact = "93f816f311bae3bf0105c45979125d2c4d6ea93290e3ed54c37dadd16b046ebb"

const precedingFrameworkArtifact = "44af7b31b098ad0a87dce6db8c3ab09e9204c321f1419140014575a0111e4b8d"

const precedingV5Artifact = "2d7533115019c98e7f36940d7154ab6f0aca970ff9b88067f9a7de43e8734254"

const precedingV6Artifact = "75ad24d6a5cdd3510352ac07e0a1fdc8c41156016609dc67a95fbbd077b8853d"

const precedingSkillScannerArtifact = "a7a683b55e6730e1a68c8c49e5fc07804a12066429acf1427ec9f526f4c65796"

const precedingCloudConnectionsArtifact = "3c0bdf975e9da4ab8debdb9637da6d7425009670748ff38caa9a213fce3ab22b"

const precedingRelationshipGraphArtifact = "a7fd56e2ed123586dd053adf329f23c8b110164c0d4d4aad39f71a7f9d3d4616"

const precedingV7Artifact = "85d6ceb51dfe678dcba876940f69e77c517605bab28f8b349b609e09fc84c4a7"

const precedingV8Artifact = "d2cda4946d776a8567a5f13bf9a84c76265daab0cca3ea545d4d24b62aa99d24"

const precedingV8PatchArtifact = "4f53c4f4bdddead836d985d17aac8e24ce9717ebb11c1f9af363440c3b6c3643"

const precedingV9Artifact = "240c6eb1af04169ec286b96453cb46aead871df322da0f941b066b6d6b823201"

const precedingV10Artifact = "addad32b3b8ba860800118aa86faa98f5fb9eff4b0e203ef905386933a1fcff5"

func supportedPredecessor(artifact string) bool {
	switch artifact {
	case precedingV2Artifact, precedingFrameworkArtifact, precedingV3Artifact, precedingV5Artifact, precedingV6Artifact, precedingSkillScannerArtifact, precedingCloudConnectionsArtifact, precedingRelationshipGraphArtifact, precedingV7Artifact, precedingV8Artifact, precedingV8PatchArtifact, precedingV9Artifact, precedingV10Artifact:
		return true
	}
	return false
}

//go:embed custom_framework_editions.sql
var customFrameworkEditionsDDL string

//go:embed nango_cloud_connections.sql
var nangoCloudConnectionsDDL string

//go:embed endpoint_skill_scan.sql
var endpointSkillScanDDL string

//go:embed member_lifecycle.sql
var memberLifecycleDDL string

//go:embed organization_rename.sql
var organizationRenameDDL string

//go:embed feature_v2.sql
var featureV2DDL string

//go:embed framework_context.sql
var frameworkContextDDL string

//go:embed framework_addon.sql
var frameworkAddonDDL string

//go:embed framework_reporting.sql
var frameworkReportingDDL string

//go:embed framework_provider_hooks.sql
var frameworkProviderHooksDDL string

//go:embed framework_endpoint.sql
var frameworkEndpointDDL string

//go:embed intent_classifier.sql
var intentClassifierDDL string

//go:embed policy_replay.sql
var policyReplayDDL string

//go:embed provider_readiness.sql
var providerReadinessDDL string

// Fresh installs and upgrades apply this single manifest in dependency order.
//
//go:embed feature_v3.order
var v3Order string

//go:embed feature_v7.order
var v7Order string

//go:embed feature_v8.order
var v8Order string

//go:embed feature_v8_patch.order
var v8PatchOrder string

//go:embed feature_v9.order
var v9Order string

//go:embed feature_v10.order
var v10Order string

//go:embed feature_v10_patch.order
var v10PatchOrder string

//go:embed feature_v3_*.sql feature_v8_*.sql feature_v9_*.sql feature_v10_*.sql
var orderedSources embed.FS

// Ensure installs an empty database or upgrades an existing sealed baseline.
// Both paths check the operator, catalog and readiness before committing.
func Ensure(ctx context.Context, conn *pgx.Conn, checks ...Check) error {
	if ctx == nil || conn == nil {
		return refuse(StagePreconditions, "no connection", nil)
	}
	installed, err := queryBool(ctx, conn, `SELECT pg_catalog.to_regprocedure('zasp_baseline.state()') IS NOT NULL`)
	if err != nil {
		return refuse(StagePreconditions, "inspect schema", err)
	}
	if installed {
		return UpgradeToV10(ctx, conn, checks...)
	}
	return Install(ctx, conn, checks...)
}

// UpgradeToV2 preserves the original operator API for deployments that
// update their binary before they update their release command.
func UpgradeToV2(ctx context.Context, conn *pgx.Conn, checks ...Check) error {
	return UpgradeToV10(ctx, conn, checks...)
}

// UpgradeToV3 preserves the preceding release's operator entry point.
func UpgradeToV3(ctx context.Context, conn *pgx.Conn, checks ...Check) error {
	return UpgradeToV10(ctx, conn, checks...)
}

// UpgradeToV5 preserves the preceding release's operator entry point.
func UpgradeToV5(ctx context.Context, conn *pgx.Conn, checks ...Check) error {
	return UpgradeToV10(ctx, conn, checks...)
}

// UpgradeToV6 preserves the preceding release's operator entry point.
func UpgradeToV6(ctx context.Context, conn *pgx.Conn, checks ...Check) error {
	return UpgradeToV10(ctx, conn, checks...)
}

// UpgradeToV7 preserves the preceding release's operator entry point.
func UpgradeToV7(ctx context.Context, conn *pgx.Conn, checks ...Check) error {
	return UpgradeToV10(ctx, conn, checks...)
}

// UpgradeToV8 preserves the preceding release's operator entry point.
func UpgradeToV8(ctx context.Context, conn *pgx.Conn, checks ...Check) error {
	return UpgradeToV10(ctx, conn, checks...)
}

// UpgradeToV9 preserves the preceding release's operator entry point.
func UpgradeToV9(ctx context.Context, conn *pgx.Conn, checks ...Check) error {
	return UpgradeToV10(ctx, conn, checks...)
}

// UpgradeToV10 applies the same DDL used by the fresh-install generator. The
// transaction includes temporary privileges, all new objects, the new catalog
// seal and caller-supplied readiness checks. Preserve preexisting privileges.
func UpgradeToV10(ctx context.Context, conn *pgx.Conn, checks ...Check) error {
	if ctx == nil || conn == nil {
		return refuse(StagePreconditions, "no connection", nil)
	}
	if _, err := loadArtifact(); err != nil {
		return refuse(StageArtifact, "invalid release artifact", err)
	}
	if supportedPredecessor(Checksum()) {
		return refuse(StageArtifact, "V10 artifact required", nil)
	}
	tx, err := conn.Begin(ctx)
	if err != nil {
		return refuse(StagePreconditions, "transaction did not start", err)
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	if _, err = tx.Exec(ctx, "SELECT pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended('zasp-baseline-seal',0))"); err != nil {
		return refuse(StagePreconditions, "upgrade lock", err)
	}
	var operator bool
	err = tx.QueryRow(ctx, `SELECT current_user='zasp_operator' AND session_user=current_user AND d.datdba=current_user::regrole FROM pg_catalog.pg_database d WHERE d.datname=current_database()`).Scan(&operator)
	if err != nil || !operator {
		return refuse(StagePreconditions, "connect as the database owner zasp_operator", err)
	}
	var artifact string
	var intact bool
	err = tx.QueryRow(ctx, `SELECT coalesce(state->>'artifact',''), coalesce((state->>'intact')::boolean AND (state->>'sealed')::boolean,false) FROM zasp_baseline.state() AS state`).Scan(&artifact, &intact)
	if err != nil || !intact || (artifact != Checksum() && !supportedPredecessor(artifact)) {
		return refuse(StagePreconditions, "an intact supported baseline is required", err)
	}
	if artifact != Checksum() {
		var alreadyGranted bool
		err = tx.QueryRow(ctx, `SELECT pg_catalog.has_schema_privilege('zasp_discovery_authority','public','CREATE')`).Scan(&alreadyGranted)
		if err != nil {
			return refuse(StageOwnership, "schema grant", err)
		}
		if !alreadyGranted {
			if _, err = tx.Exec(ctx, `GRANT CREATE ON SCHEMA public TO zasp_discovery_authority`); err != nil {
				return refuse(StageOwnership, "temporary schema grant", err)
			}
		}
		// The new resource and revision types extend the typed inventory
		// catalog. Its authority owns the rule rows and cutover constraint.
		// Preserve direct grants, including non-inheriting memberships.
		var inventoryInherited, selfGranted bool
		err = tx.QueryRow(ctx, `SELECT pg_has_role(current_user, 'zasp_inventory_authority', 'USAGE'),
			EXISTS (SELECT FROM pg_auth_members WHERE roleid='zasp_inventory_authority'::regrole
				AND member=current_user::regrole AND grantor=current_user::regrole)`).Scan(&inventoryInherited, &selfGranted)
		if err != nil {
			return refuse(StageOwnership, "inventory role grant", err)
		}
		if !inventoryInherited {
			if _, err = tx.Exec(ctx, `GRANT zasp_inventory_authority TO zasp_operator WITH INHERIT TRUE`); err != nil {
				return refuse(StageOwnership, "temporary inventory role", err)
			}
		}
		// The operator is a member of the discovery authority and owns the
		// registry of private scan grants. Running as that principal permits
		// the explicit owner transitions for both kinds of object.
		var updates []string
		// Each supported seal starts at its first missing schema change.
		switch artifact {
		case precedingV2Artifact:
			updates = append(updates, featureV2DDL)
			fallthrough
		case precedingFrameworkArtifact:
			updates = append(updates, frameworkContextDDL, frameworkAddonDDL, frameworkReportingDDL, frameworkProviderHooksDDL, frameworkEndpointDDL, intentClassifierDDL, policyReplayDDL, providerReadinessDDL)
			fallthrough
		case precedingV3Artifact:
			if updates, err = appendOrderedDDL(updates, v3Order); err != nil {
				return err
			}
			fallthrough
		case precedingV5Artifact:
			updates = append(updates, memberLifecycleDDL, organizationRenameDDL)
			fallthrough
		case precedingV6Artifact:
			updates = append(updates, endpointSkillScanDDL)
			fallthrough
		case precedingSkillScannerArtifact:
			updates = append(updates, customFrameworkEditionsDDL)
			fallthrough
		case precedingCloudConnectionsArtifact:
			updates = append(updates, nangoCloudConnectionsDDL)
			fallthrough
		case precedingRelationshipGraphArtifact:
			if updates, err = appendOrderedDDL(updates, v7Order); err != nil {
				return err
			}
			fallthrough
		case precedingV7Artifact:
			if updates, err = appendOrderedDDL(updates, v8Order); err != nil {
				return err
			}
			fallthrough
		case precedingV8Artifact:
			if updates, err = appendOrderedDDL(updates, v8PatchOrder); err != nil {
				return err
			}
			fallthrough
		case precedingV8PatchArtifact:
			if updates, err = appendOrderedDDL(updates, v9Order); err != nil {
				return err
			}
			fallthrough
		case precedingV9Artifact:
			if updates, err = appendOrderedDDL(updates, v10Order); err != nil {
				return err
			}
			fallthrough
		case precedingV10Artifact:
			if updates, err = appendOrderedDDL(updates, v10PatchOrder); err != nil {
				return err
			}
		}
		for _, ddl := range updates {
			if err = execScript(ctx, conn, ddl); err != nil {
				return refuse(StageObjects, "feature schema upgrade", err)
			}
		}
		if !inventoryInherited {
			restore := "REVOKE zasp_inventory_authority FROM zasp_operator"
			if selfGranted {
				restore = "GRANT zasp_inventory_authority TO zasp_operator WITH INHERIT FALSE"
			}
			if _, err = tx.Exec(ctx, restore); err != nil {
				return refuse(StageOwnership, "restore inventory role", err)
			}
		}
		if !alreadyGranted {
			if _, err = tx.Exec(ctx, `REVOKE CREATE ON SCHEMA public FROM zasp_discovery_authority`); err != nil {
				return refuse(StageOwnership, "restore schema grant", err)
			}
		}
		var sealed bool
		if err = tx.QueryRow(ctx, `SELECT zasp_baseline.accept($1)`, Checksum()).Scan(&sealed); err != nil || !sealed {
			return refuse(StageSeal, "catalog was not accepted", err)
		}
	}
	for _, check := range checks {
		if ok, err := queryBool(ctx, conn, check.SQL, check.Args...); err != nil || !ok {
			return refuse(StageVerification, check.Name, err)
		}
	}
	if ok, err := queryBool(ctx, conn, `SELECT zasp_baseline.intact()`); err != nil || !ok {
		return refuse(StageVerification, "catalog integrity", err)
	}
	if err = tx.Commit(ctx); err != nil {
		return refuse(StageCommit, "upgrade", err)
	}
	return nil
}

func appendOrderedDDL(updates []string, order string) ([]string, error) {
	for _, name := range strings.Fields(order) {
		ddl, err := orderedSources.ReadFile(name)
		if err != nil {
			return nil, refuse(StageArtifact, "missing schema source", err)
		}
		updates = append(updates, string(ddl))
	}
	return updates, nil
}
