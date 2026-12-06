// zasp-authorization-reconcile applies pending permission revisions in bounded
// passes. Watch mode wakes on committed PostgreSQL work and polls as a fallback.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/zasp-ai/zasp-sec/services/platform/authorization"
	"github.com/zasp-ai/zasp-sec/services/platform/domain"
	"github.com/zasp-ai/zasp-sec/services/platform/internal/siteworker"
	"github.com/zasp-ai/zasp-sec/services/platform/runtimepostgres"
	"github.com/zasp-ai/zasp-sec/services/platform/runtimeservices"
)

const listenForPendingProjections = "LISTEN zasp_authorization_pending"

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
func run() error {
	mode := flag.String("mode", "reconcile", "configure, reconcile, or watch")
	org := flag.String("organization", "", "canonical product organization ID; required for configure")
	repair := flag.Bool("repair", false, "mark configured organization pending for a full replay")
	limit := flag.Int("limit", 20, "maximum pending organizations in this pass (1..100)")
	timeout := flag.Duration("timeout", 2*time.Minute, "total pass deadline (1s..10m)")
	interval := flag.Duration("poll-interval", 5*time.Second, "fallback polling interval in watch mode")
	flag.Parse()
	watch := *mode == "watch"
	if siteworker.Enabled && (*mode == "configure" || *org != "" || *repair) {
		return authorization.ErrInvalid
	}
	if watch && *org != "" {
		return authorization.ErrInvalid
	}
	if flag.NArg() != 0 || (*mode != "configure" && *mode != "reconcile" && !watch) || *limit < 1 || *limit > 100 || *timeout < time.Second || *timeout > 10*time.Minute || *interval <= 0 || (*repair && *mode != "configure") {
		return authorization.ErrInvalid
	}
	if *org != "" {
		if _, err := domain.ParseProductID(*org); err != nil {
			return authorization.ErrInvalid
		}
	}
	if *mode == "configure" && *org == "" {
		return authorization.ErrInvalid
	}
	config, err := runtimeservices.Load(os.Getenv)
	if err != nil || !config.Enabled {
		return runtimeservices.ErrConfiguration
	}
	signalCtx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithTimeout(signalCtx, *timeout)
	defer cancel()
	dsn := os.Getenv("ZASP_POSTGRES_DSN")
	if dsn == "" {
		return authorization.ErrInvalid
	}
	poolConfig, err := runtimepostgres.ParsePoolConfig(dsn)
	if err != nil {
		return authorization.ErrInvalid
	}
	poolConfig.MaxConns = 3
	pool, err := pgxpool.NewWithConfig(ctx, poolConfig)
	if err != nil {
		return authorization.ErrUnavailable
	}
	defer pool.Close()
	if !siteworker.Enabled && *mode == "configure" {
		var data json.RawMessage
		if err := pool.QueryRow(ctx, `SELECT zasp_authorization79.configure($1,$2,$3,$4)`, *org, config.StoreID, config.ModelID, *repair).Scan(&data); err != nil {
			return authorization.ErrUnavailable
		}
		return json.NewEncoder(os.Stdout).Encode(data)
	}
	pass := func(passCtx context.Context) error {
		return reconcilePass(passCtx, pool, config, *limit, *org, watch)
	}
	if !watch {
		return pass(ctx)
	}
	cancel()
	wake := make(chan struct{}, 1)
	listenerDone := make(chan struct{})
	go func() {
		defer close(listenerDone)
		listenForWork(signalCtx, pool, *interval, wake)
	}()
	defer func() {
		stop()
		<-listenerDone
	}()
	watchQueue(signalCtx, *interval, wake, func(ctx context.Context) error {
		passCtx, cancelPass := context.WithTimeout(ctx, *timeout)
		defer cancelPass()
		return pass(passCtx)
	})
	return nil
}

func reconcilePass(ctx context.Context, pool *pgxpool.Pool, config runtimeservices.Config, limit int, organization string, watch bool) error {
	repository, err := authorization.NewCurrentProjectionRepository(ctx, pool, config.ApprovalMaintenanceProfileChecksum)
	if err != nil {
		return err
	}
	pending, err := repository.Pending(ctx, limit)
	if err != nil {
		return err
	}
	if watch && len(pending) == 0 {
		return nil
	}
	// Reload service credentials each time there is work to apply.
	clients, err := runtimeservices.Connect(ctx, config)
	if err != nil {
		return err
	}
	defer clients.Close()
	writer, err := authorization.NewOpenFGATupleWriter(clients.FGA, config)
	if err != nil {
		return err
	}
	if organization != "" {
		selected := authorization.PendingProjection{Revision: authorization.Revision{OrganizationID: organization}}
		for _, item := range pending {
			if item.OrganizationID == organization {
				selected = item
				break
			}
		}
		pending = []authorization.PendingProjection{selected}
	}
	failed := false
	for _, item := range pending {
		receipt, err := authorization.Reconcile(ctx, repository, writer, item.OrganizationID, config.StoreID, config.ModelID)
		state := "applied"
		if err != nil {
			failed = true
			switch {
			case errors.Is(err, authorization.ErrBusy):
				state = "busy"
			case errors.Is(err, authorization.ErrPending):
				state = "pending_configuration"
			case errors.Is(err, authorization.ErrConflict):
				state = "retry_from_current_state"
			case errors.Is(err, authorization.ErrInvalid):
				state = "invalid_source"
			default:
				state = "delivery_failed"
			}
		}
		// A targeted organization may be outside the bounded pending queue.
		// Unknown age is omitted, never reported as the year-one zero time.
		var pendingSince *time.Time
		if !item.PendingSince.IsZero() {
			pendingSince = &item.PendingSince
		}
		if outputErr := json.NewEncoder(os.Stdout).Encode(struct {
			OrganizationID string                          `json:"organization_id"`
			Status         string                          `json:"status"`
			Receipt        authorization.ProjectionReceipt `json:"receipt"`
			PendingSince   *time.Time                      `json:"pending_since,omitempty"`
		}{item.OrganizationID, state, receipt, pendingSince}); outputErr != nil {
			return authorization.ErrUnavailable
		}
		if ctx.Err() != nil {
			return authorization.ErrUnavailable
		}
	}
	if failed {
		return authorization.ErrPending
	}
	return nil
}

func listenForWork(ctx context.Context, pool *pgxpool.Pool, interval time.Duration, wake chan<- struct{}) {
	for ctx.Err() == nil {
		listen(ctx, pool, interval, wake)
		waitForWork(ctx, interval, nil)
	}
}

func listen(ctx context.Context, pool *pgxpool.Pool, interval time.Duration, wake chan<- struct{}) {
	connectCtx, cancel := context.WithTimeout(ctx, interval)
	defer cancel()
	connection, err := pool.Acquire(connectCtx)
	if err != nil {
		return
	}
	defer connection.Release()
	defer func() {
		// A subscribed connection must never return to the shared pool.
		closeCtx, cancelClose := context.WithTimeout(context.Background(), time.Second)
		defer cancelClose()
		_ = connection.Conn().Close(closeCtx)
	}()
	if _, err := connection.Exec(connectCtx, listenForPendingProjections); err != nil {
		return
	}
	cancel()
	for {
		// Run a pass after LISTEN, including after reconnect, to collect
		// committed rows created before the subscription started.
		select {
		case wake <- struct{}{}:
		default:
		}
		if _, err := connection.Conn().WaitForNotification(ctx); err != nil {
			return
		}
	}
}

func watchQueue(ctx context.Context, interval time.Duration, wake <-chan struct{}, pass func(context.Context) error) {
	for ctx.Err() == nil {
		passWake := wake
		if err := pass(ctx); err != nil && ctx.Err() == nil {
			fmt.Fprintln(os.Stderr, "permission projection pass failed", err)
			// Back off on failure even when work is still being queued.
			passWake = nil
		}
		waitForWork(ctx, interval, passWake)
	}
}

func waitForWork(ctx context.Context, interval time.Duration, wake <-chan struct{}) {
	timer := time.NewTimer(interval)
	defer timer.Stop()
	select {
	case <-ctx.Done():
	case <-timer.C:
	case <-wake:
	}
}
