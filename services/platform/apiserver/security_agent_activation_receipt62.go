package apiserver

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/zasp-ai/zasp-sec/services/platform/migrations"
)

const securityAgentActivationReceipt62ProfileSQL = `SELECT pg_catalog.to_jsonb(
 pg_catalog.to_regnamespace('zasp_receipt62') IS NOT NULL
 AND pg_catalog.to_regnamespace('zasp_ordered_worker63') IS NULL)`

// A missing adjunct leaves the original not-found result in place. An
// installed reader must validate its catalog and the original actor's exact
// receipt, audit and definition history before returning the saved response.
func (r *SecurityAgentPublicRepository) readDeletedActivationReceipt(ctx context.Context, intent json.RawMessage) (json.RawMessage, error) {
	bounded, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	raw, err := r.database.QueryJSON(bounded, securityAgentActivationReceipt62ProfileSQL)
	if err != nil {
		return nil, ErrRepositoryUnavailable
	}
	switch string(bytes.TrimSpace(raw)) {
	case "false":
		return nil, ErrRepositoryNotFound
	case "true":
	default:
		return nil, ErrRepositoryUnavailable
	}
	raw, err = r.database.QueryJSON(bounded, migrations.SecurityAgentActivationReceipt62SQL(),
		migrations.ProductionSecurityAgentPublic().Checksum(), migrations.SecurityAgentPublicFingerprint(),
		migrations.SecurityAgentActivationReceipt62Checksum(), migrations.SecurityAgentActivationReceipt62Fingerprint(), intent)
	if bounded.Err() != nil {
		return nil, ErrRepositoryUnavailable
	}
	if err != nil {
		var pg *pgconn.PgError
		if errors.As(err, &pg) && pg.Code == "42501" && pg.Message == "activation receipt permission rejected" {
			return nil, ErrRepositoryAuthorization
		}
		return nil, public62ProviderError(err, "activate_resource")
	}
	if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return nil, ErrRepositoryNotFound
	}
	// Activate validates the complete response and its canonical receipt IDs.
	// This route additionally requires proof that the response is historical.
	var marker struct {
		Replayed bool `json:"replayed"`
	}
	if len(raw) > 4096 || json.Unmarshal(raw, &marker) != nil || !marker.Replayed {
		return nil, ErrRepositoryUnavailable
	}
	return raw, nil
}
