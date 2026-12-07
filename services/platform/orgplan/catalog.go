// Package orgplan carries organization plan data and the operator's plan
// commands. PostgreSQL owns the commercial defaults and admission decisions.
package orgplan

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

type Tier string

const (
	Free       Tier = "free"
	Startup    Tier = "startup"
	Enterprise Tier = "enterprise"
)

type Status string

const (
	Active  Status = "active"
	Legacy  Status = "legacy"
	Expired Status = "expired"
	Missing Status = "missing"
)

type Limits struct {
	DiscoveryConnections int `json:"discovery_connections"`
	Workspaces           int `json:"workspaces"`
	Environments         int `json:"environments"`
	SyncIntervalSeconds  int `json:"sync_interval_seconds"`
	SyncHistoryDays      int `json:"sync_history_days"`
}

type Usage struct {
	ActiveConnections   int64 `json:"active_connections"`
	ReservedConnections int64 `json:"reserved_connections"`
	Workspaces          int64 `json:"workspaces"`
	Environments        int64 `json:"environments"`
}

type CapabilityReason string

const (
	PlanRequired       CapabilityReason = "plan_required"
	ScopeNotConfigured CapabilityReason = "scope_not_configured"
	ReleaseUnavailable CapabilityReason = "release_unavailable"
)

type Capability struct {
	Enabled bool             `json:"enabled"`
	Reason  CapabilityReason `json:"reason,omitempty"`
}

type Capabilities struct {
	Discovery              Capability `json:"discovery"`
	Posture                Capability `json:"posture"`
	OutboundInvitations    Capability `json:"outbound_invitations"`
	CorporateSSO           Capability `json:"corporate_sso"`
	GeneratedEvidencePacks Capability `json:"generated_evidence_packs"`
	FrameworkViews         Capability `json:"framework_views"`
	AuditViews             Capability `json:"audit_views"`
	ManagedEndpoints       Capability `json:"managed_endpoints"`
	HostedRuntime          Capability `json:"hosted_runtime"`
	ScheduledTesting       Capability `json:"scheduled_testing"`
	HostedCodeAssessment   Capability `json:"hosted_code_assessment"`
}

type Plan struct {
	OrganizationID string       `json:"organization_id"`
	Tier           *Tier        `json:"tier"`
	Status         Status       `json:"status"`
	StartsAt       *time.Time   `json:"starts_at"`
	EndsAt         *time.Time   `json:"ends_at"`
	Limits         Limits       `json:"limits"`
	Usage          Usage        `json:"usage"`
	Capabilities   Capabilities `json:"capabilities"`
}

var (
	ErrCapability   = errors.New("organization plan capability required")
	ErrCapacity     = errors.New("organization plan limit reached")
	ErrRevision     = errors.New("plan revision or term conflict")
	ErrOrganization = errors.New("organization unavailable")
	ErrInvalid      = errors.New("plan grant invalid")
	ErrDatabase     = errors.New("plan database operation refused")
)

type Queryer interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

type GrantUpdate struct {
	OrganizationID   string
	Tier             Tier
	StartsAt         *time.Time
	EndsAt           *time.Time
	Reference        string
	Reason           string
	ExpectedRevision int64
	Overrides        map[string]int
	ReplaceCurrent   bool
	TransitionUntil  *time.Time
}

const showSQL = `SELECT zasp_org_plan.operator_show($1)`

const setSQL = `SELECT zasp_org_plan.operator_set($1,$2,$3,$4,$5,$6,$7,$8::jsonb,$9,$10)`

func Show(ctx context.Context, database Queryer, organizationID string) (json.RawMessage, error) {
	var result json.RawMessage
	if err := database.QueryRow(ctx, showSQL, organizationID).Scan(&result); err != nil {
		return nil, translateError(err)
	}
	return result, nil
}

func Set(ctx context.Context, database Queryer, grant GrantUpdate) (json.RawMessage, error) {
	if grant.Overrides == nil {
		grant.Overrides = map[string]int{}
	}
	var result json.RawMessage
	err := database.QueryRow(ctx, setSQL, grant.OrganizationID, grant.Tier, grant.StartsAt, grant.EndsAt,
		grant.Reference, grant.Reason, grant.ExpectedRevision, grant.Overrides, grant.ReplaceCurrent, grant.TransitionUntil).Scan(&result)
	if err != nil {
		return nil, translateError(err)
	}
	return result, nil
}

func translateError(err error) error {
	var postgres *pgconn.PgError
	if errors.As(err, &postgres) {
		switch postgres.Code {
		case "ZP001":
			return ErrCapability
		case "ZP002":
			return ErrCapacity
		case "ZP003":
			return ErrRevision
		case "ZP004":
			return ErrOrganization
		case "22023":
			return ErrInvalid
		}
	}
	return ErrDatabase
}
