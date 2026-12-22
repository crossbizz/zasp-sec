package apiserver

import (
	"context"

	"github.com/zasp-ai/zasp-sec/services/platform/domain"
)

// RuntimeArchiveEnvelope keeps the opaque payload on pgx's binary path. JSON
// and base64 copies of a 64 MiB batch would dominate worker memory. A nil
// envelope reads the entry. The database checks the active stage lease.
func (database *PostgresJSONDatabase) RuntimeArchiveEnvelope(ctx context.Context, scope domain.Scope, batch domain.ProductID, generation int64, worker, token, reference, version string, digest [32]byte, envelope []byte) ([]byte, error) {
	if database == nil || ctx == nil || ctx.Err() != nil {
		return nil, ErrRepositoryOperation
	}
	database.mu.RLock()
	defer database.mu.RUnlock()
	if database.closed || nilInterface(database.driver) || database.currentAuthorization {
		return nil, ErrRepositoryUnavailable
	}
	const sql = "SELECT public.zasp_runtime_cached_archive($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)"
	var payload []byte
	err := database.driver.QueryRow(ctx, sql, scope.OrganizationID().String(), scope.WorkspaceID().String(), scope.EnvironmentID().String(), batch.String(), generation, worker, token, reference, version, digest[:], envelope).Scan(&payload)
	if err != nil {
		return nil, classifyPostgresError(err)
	}
	return payload, nil
}
