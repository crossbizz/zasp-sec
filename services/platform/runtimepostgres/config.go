package runtimepostgres

import (
	"context"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// ParsePoolConfig preserves pgx connection authority and pool defaults while
// avoiding repeated JIT compilation of the live catalog readiness predicates.
// Readiness still runs freshly at each application entry and exit.
func ParsePoolConfig(dsn string) (*pgxpool.Config, error) {
	config, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, err
	}
	if err := applyTransport(&config.ConnConfig.Config); err != nil {
		return nil, err
	}
	if supabasePooler(config.ConnConfig.Host) {
		// Supavisor does not forward PostgreSQL's JIT startup parameter.
		// Set it on each pinned backend session after authentication.
		delete(config.ConnConfig.RuntimeParams, "jit")
		config.AfterConnect = func(ctx context.Context, conn *pgx.Conn) error {
			_, err := conn.Exec(ctx, "SET jit = off")
			return err
		}
		return config, nil
	}
	if config.ConnConfig.RuntimeParams == nil {
		config.ConnConfig.RuntimeParams = make(map[string]string)
	}
	config.ConnConfig.RuntimeParams["jit"] = "off"
	return config, nil
}
