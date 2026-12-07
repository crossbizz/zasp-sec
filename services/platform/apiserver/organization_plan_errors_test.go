package apiserver

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
)

func TestPlanCapacityProblemResponse(t *testing.T) {
	for _, tc := range []struct {
		state, detail, code, resource string
		status                        int
	}{
		{"ZP001", "", "plan_required", "", http.StatusForbidden},
		{"ZP002", `{"resource":"discovery_connections","limit":5,"use":5}`, "plan_limit_reached", "discovery_connections", http.StatusConflict},
		{"ZP002", `{"resource":"untrusted","limit":5,"use":5}`, "provider_unavailable", "", http.StatusServiceUnavailable},
	} {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/integrations", nil)
		w := httptest.NewRecorder()
		writeWorkflowMutationError(w, req, classifyPostgresError(&pgconn.PgError{Code: tc.state, Detail: tc.detail}))
		var body struct {
			Code, Resource string
			Limit, Use     int
		}
		if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		if w.Code != tc.status || body.Code != tc.code || body.Resource != tc.resource || tc.resource != "" && (body.Use != 5 || body.Limit != 5) {
			t.Fatalf("status=%d code=%q resource=%q limit=%d use=%d", w.Code, body.Code, body.Resource, body.Limit, body.Use)
		}
	}
}
