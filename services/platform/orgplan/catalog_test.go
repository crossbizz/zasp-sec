package orgplan

import (
	"errors"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
)

func TestPlanCapabilityErrors(t *testing.T) {
	for _, test := range []struct {
		state string
		want  error
	}{
		{"ZP001", ErrCapability},
		{"ZP002", ErrCapacity},
		{"ZP003", ErrRevision},
		{"ZP004", ErrOrganization},
		{"22023", ErrInvalid},
	} {
		err := translateError(&pgconn.PgError{Code: test.state, Message: "fixture detail"})
		if !errors.Is(err, test.want) || err.Error() == "fixture detail" {
			t.Errorf("SQLSTATE %s mapped to %v, want %v", test.state, err, test.want)
		}
	}
}
