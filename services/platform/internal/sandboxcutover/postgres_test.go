package sandboxcutover

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

func TestTimeoutMillisRoundsUpFractionalMilliseconds(t *testing.T) {
	for _, tc := range []struct {
		in   time.Duration
		want string
	}{
		{0, "1"},
		{time.Nanosecond, "1"},
		{999 * time.Microsecond, "1"},
		{time.Millisecond, "1"},
		{time.Millisecond + time.Nanosecond, "2"},
		{990*time.Millisecond + 800*time.Microsecond, "991"},
	} {
		if got := timeoutMillis(tc.in); got != tc.want {
			t.Fatalf("timeoutMillis(%v) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestFenceRollbackFailurePreservesServerDeadlineAndRejectsUnexpectedTermination(t *testing.T) {
	if err := fenceRollbackFailure(nil, nil); err != nil {
		t.Fatalf("healthy rollback returned error: %v", err)
	}
	if err := fenceRollbackFailure(context.DeadlineExceeded, errors.New("conn closed")); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("deadline ctx with failed rollback returned %v", err)
	}
	if err := fenceRollbackFailure(context.Canceled, errors.New("conn closed")); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled ctx with failed rollback returned %v", err)
	}
	if err := fenceRollbackFailure(nil, &pgconn.PgError{Code: "25P04"}); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("server transaction_timeout before local ctx expiry returned %v", err)
	}
	if err := fenceRollbackFailure(nil, errors.New("unexpected backend kill")); !errors.Is(err, errRejected) {
		t.Fatalf("unexpected rollback error returned %v", err)
	}
}
