package apiserver

import (
	"bytes"
	"context"
	"errors"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/zasp-ai/zasp-sec/services/platform/migrations"
)

// The namespaces select a candidate reader. Its statement checks the exact
// release and supplement pins, registered login, actor scope, and run family.
// Keep this probe on QueryJSON so wrappers cannot hide an installed reader.
const securityAgentLegacy62RunProfileSQL = `SELECT pg_catalog.to_jsonb(
 (pg_catalog.to_regnamespace('zasp_ordered_public62') IS NOT NULL OR pg_catalog.to_regnamespace('zasp_legacy62') IS NOT NULL)
 AND pg_catalog.to_regnamespace('zasp_ordered_worker63') IS NULL)`

func (repository *PostgresRepository) getSecurityAgentLegacy62Run(ctx context.Context, identity RequestIdentity, runID string) (SecurityAgentRunDetail, bool, error) {
	var empty SecurityAgentRunDetail
	raw, err := repository.database.QueryJSON(ctx, securityAgentLegacy62RunProfileSQL)
	if err != nil {
		return empty, true, ErrRepositoryUnavailable
	}
	profile := string(bytes.TrimSpace(raw))
	if profile == "false" {
		return empty, false, nil
	}
	if profile != "true" {
		return empty, true, ErrRepositoryUnavailable
	}
	if !currentRequestHasPermission(ctx, identity, "view") {
		return empty, true, ErrRepositoryAuthorization
	}
	args := append(repository.securityAgentScopeArguments(identity, runID),
		migrations.ProductionSecurityAgentPublic().Checksum(), migrations.SecurityAgentPublicFingerprint(),
		migrations.SecurityAgentLegacy62ReaderChecksum(), migrations.SecurityAgentLegacy62ReaderFingerprint())
	raw, err = repository.database.QueryJSON(ctx, migrations.SecurityAgentLegacy62RunContextSQL(), args...)
	if err != nil {
		var pg *pgconn.PgError
		switch {
		case errors.As(err, &pg) && pg.Code == "42501" && pg.Message == "legacy run read permission rejected":
			return empty, true, ErrRepositoryAuthorization
		case errors.Is(err, ErrRepositoryNotFound):
			return empty, true, ErrRepositoryNotFound
		default:
			return empty, true, ErrRepositoryUnavailable
		}
	}
	detail, err := decodeSecurityAgentRunContextEnvelope(raw, runID)
	return detail, true, err
}
