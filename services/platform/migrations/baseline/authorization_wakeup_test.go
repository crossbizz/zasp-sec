package baseline

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// Run against an installed, disposable database with the standard service roles.
func TestAuthorizationWakeupOnInstalledBaseline(t *testing.T) {
	dsn := os.Getenv("ZASP_AUTHORIZATION_WAKEUP_TEST_DSN")
	if dsn == "" {
		t.Skip("run scripts/test-feature-v2-upgrade.sh against its disposable cluster")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	listenerConfig, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	listenerConfig.User = "zasp_svc_outbox"
	listener, err := pgx.ConnectConfig(ctx, listenerConfig)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close(context.Background())
	writer, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close(context.Background())
	if _, err = writer.Exec(ctx, `SET ROLE zasp_discovery_authority`); err != nil {
		t.Fatal(err)
	}
	const channel = "zasp_authorization_pending"
	if _, err = listener.Exec(ctx, `LISTEN `+channel); err != nil {
		t.Fatal(err)
	}
	assertNotification := func(payload string) {
		t.Helper()
		notification, err := listener.WaitForNotification(ctx)
		if err != nil || notification.Channel != channel || notification.Payload != payload {
			t.Fatalf("expected notification %q on %s: %+v, %v", payload, channel, notification, err)
		}
	}
	// A distinct notification establishes ordering without waiting on an absence
	// timeout. Any unexpected wake-up arrives before this checkpoint.
	checkpoint := func() {
		t.Helper()
		const payload = "test-checkpoint"
		if _, err = listener.Exec(ctx, `SELECT pg_catalog.pg_notify($1,$2)`, channel, payload); err != nil {
			t.Fatal(err)
		}
		assertNotification(payload)
	}
	const organization = "pid_5b738f08-d04f-4a11-bd98-f54df6c9ad0e"
	touchTwice := func() pgx.Tx {
		t.Helper()
		tx, err := writer.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = tx.Exec(ctx, `SELECT zasp_authorization79.touch($1) FROM generate_series(1,2)`, organization); err != nil {
			t.Fatal(err)
		}
		return tx
	}
	tx := touchTwice()
	checkpoint()
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	assertNotification("")
	checkpoint()
	if err = touchTwice().Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	checkpoint()
	updated, err := writer.Exec(ctx, `UPDATE zasp_authorization79.outbox SET applied_at=clock_timestamp() WHERE organization_id=$1`, organization)
	if err != nil || updated.RowsAffected() != 2 {
		t.Fatalf("expected two committed outbox rows: %v, %v", updated, err)
	}
	checkpoint()
}
