package apiserver

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/zasp-ai/zasp-sec/services/platform/migrations"
)

var errRetainedNullCost = fmt.Errorf("retained definition has a null cost: %w", ErrRepositoryUnavailable)

// The security-agent API can execute the v31 readiness chain. On v53 this
// reaches the budget release through the v52 wrapper. Earlier releases can
// also pass v31 readiness. Pin the two release-specific functions and the
// actual activation function, including their definitions, owners and ACLs.
// The digest is taken from an unmodified migration through release 53.
const retainedCost53CatalogDigest = "5a100a2f09b9299ed1221d6705d19d299bd20863667c99d3e1923342e4e7f2c1"

const retainedCost53CatalogSQL = `
SELECT count(*) = 3 AND encode(sha256(convert_to(string_agg(
 p.oid::regprocedure::text || chr(10) || pg_get_functiondef(p.oid) || chr(10) ||
 p.proowner::regrole::text || chr(10) || p.proacl::text, chr(10) ORDER BY p.proname), 'UTF8')), 'hex') = $1
 AND to_regprocedure('public.zasp_production_security_agent_run_context_readiness(text,text)') IS NULL
 AND public.zasp_security_agent_principal_ready('zasp_security_agent_api')
 AND public.zasp_production_workflow_compatibility_readiness($2,$3)
FROM pg_catalog.pg_proc p WHERE p.oid IN (
 to_regprocedure('public.zasp_security_agent_activate(text,text,text,text,text,text,bigint,text,timestamptz,text,text,text)'),
 to_regprocedure('public.zasp_production_audit_exports_readiness(text,text)'),
 to_regprocedure('public.zasp_production_security_agent_budgets_readiness(text,text)'))`

// Project only the legacy null out of an otherwise untouched persisted JSONB
// object. The real mutation always sees the original cost. The scoped read
// also holds the definition table against the v53 migration's exclusive lock.
const retainedCost53DefinitionSQL = `
SELECT (value->'body') - 'max_ai_cost_nano_credits'
FROM public.zasp_security_agent_definition_value($1,$2,$3,$4) AS definition(value)
WHERE value->'body'->'max_ai_cost_nano_credits' = 'null'::jsonb
 AND value->'body'->'environment_ids' = jsonb_build_array($3::text)`

func checkRetainedNullCostDefinition(ctx context.Context, tx pgx.Tx, identity RequestIdentity, definition string) error {
	var body json.RawMessage
	if err := tx.QueryRow(ctx, retainedCost53DefinitionSQL, identity.Scope.OrganizationID().String(), identity.Scope.WorkspaceID().String(), identity.Scope.EnvironmentID().String(), definition).Scan(&body); err != nil {
		return ErrRepositoryUnavailable
	}
	// The v53 contract predates trigger rules, monitor mode, retained tests
	// and webhook bindings. Keep all later or unknown fields out of this path.
	if !budgetJSONFields(body, "id", "name", "trigger_kind", "trigger_source", "environment_ids", "autonomy", "max_steps", "max_duration_seconds", "temporary_policy_seconds", "ai_token_budget", "concurrency_limit", "allowed_actions", "verification_kind", "definition_version", "enabled") {
		return ErrRepositoryUnavailable
	}
	if export, err := securityAgentExportBodyAuthority(body); err != nil || export {
		return ErrRepositoryUnavailable
	}
	return requireAutomaticActivationBody(ctx, nil, definition, body)
}

// The only commit is a disabled, validated definition. For an enabling
// request the historical SQL supplies the native replay, version conflict or
// budget refusal in its original order. The transaction always rolls back.
func (database *PostgresJSONDatabase) resolveRetainedNullCost(ctx context.Context, identity RequestIdentity, input SecurityAgentActivation) (SecurityAgentActivationResult, error) {
	if !stringIn("manage_workflows", identity.Permissions...) {
		return SecurityAgentActivationResult{}, ErrAuthorizationDenied
	}
	database.mu.RLock()
	defer database.mu.RUnlock()
	driver, ok := database.driver.(AuthorizationTransactionDriver)
	if !ok || database.closed || database.currentAuthorization {
		return SecurityAgentActivationResult{}, ErrRepositoryUnavailable
	}
	tx, err := driver.Begin(ctx)
	if err != nil {
		return SecurityAgentActivationResult{}, classifyPostgresError(err)
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = tx.Rollback(cleanup)
	}()
	if _, err := tx.Exec(ctx, "SET LOCAL search_path = pg_catalog, public"); err != nil {
		return SecurityAgentActivationResult{}, ErrRepositoryUnavailable
	}
	if err := checkRetainedNullCostDefinition(ctx, tx, identity, input.DefinitionID); err != nil {
		return SecurityAgentActivationResult{}, err
	}
	var ready bool
	if err := tx.QueryRow(ctx, retainedCost53CatalogSQL, retainedCost53CatalogDigest, migrations.ProductionWorkflowCompatibility().Checksum(), migrations.ProductionWorkflowCompatibilitySemanticFingerprint()).Scan(&ready); err != nil || !ready {
		return SecurityAgentActivationResult{}, ErrRepositoryUnavailable
	}
	var payload json.RawMessage
	if err := tx.QueryRow(ctx, postgresSecurityAgentActivateSQL, identity.Scope.OrganizationID().String(), identity.Scope.WorkspaceID().String(), identity.Scope.EnvironmentID().String(), input.DefinitionID,
		identity.PrincipalID.String(), input.IdempotencyKey, input.ExpectedVersion, input.TargetActivation, input.FreshAuthExpiresAt, input.AuditID, input.CorrelationID, input.ReceiptID).Scan(&payload); err != nil {
		return SecurityAgentActivationResult{}, discoveryProviderError(classifyPostgresError(err))
	}
	result, err := decodeSecurityAgentActivationResult(payload, input)
	if err != nil {
		return SecurityAgentActivationResult{}, err
	}
	if !result.Replayed {
		if input.TargetActivation != "validated" {
			return SecurityAgentActivationResult{}, ErrRepositoryCostBudgetRequired
		}
		// The SQL holds the versioned definition row lock now. Recheck the
		// persisted fields before committing a newly validated draft.
		if err := checkRetainedNullCostDefinition(ctx, tx, identity, input.DefinitionID); err != nil {
			return SecurityAgentActivationResult{}, err
		}
	}
	// v53 validates against the transaction start time. The readiness check
	// and native locks may have outlasted the caller's freshness interval.
	var fresh bool
	if err := tx.QueryRow(ctx, `SELECT clock_timestamp() < $1::timestamptz`, identity.FreshAuthExpiresAt).Scan(&fresh); err != nil {
		return SecurityAgentActivationResult{}, ErrRepositoryUnavailable
	}
	if !fresh {
		return SecurityAgentActivationResult{}, ErrRepositoryOperation
	}
	if result.Replayed {
		return result, nil
	}
	if err := tx.Commit(ctx); err != nil {
		return SecurityAgentActivationResult{}, classifyPostgresError(err)
	}
	return result, nil
}
