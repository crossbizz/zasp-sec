package apiserver

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/zasp-ai/zasp-sec/services/platform/migrations"
)

func TestSecurityAgentLegacy62RunDetailRouting(t *testing.T) {
	valid := runContextEnvelopeFixture(t, nil)
	for _, tc := range []struct {
		name, profile string
		body          json.RawMessage
		err           error
		want          int
		wantReads     int
	}{
		{"browser", "true", valid, nil, 200, 1},
		{"bearer", "true", valid, nil, 200, 1},
		{"no_view", "true", nil, nil, 403, 0},
		{"revoked_membership", "true", nil, classifyPostgresError(&pgconn.PgError{Code: "42501", Message: "legacy run read permission rejected"}), 403, 1},
		{"missing_or_foreign", "true", nil, ErrRepositoryNotFound, 404, 1},
		{"absent_reader", "true", nil, &pgconn.PgError{Code: "3F000"}, 503, 1},
		{"unknown_permission_failure", "true", nil, &pgconn.PgError{Code: "42501", Message: "private detail"}, 503, 1},
		{"pin_or_catalog_drift", "true", nil, &pgconn.PgError{Code: "55000", Message: "private detail"}, 503, 1},
		{"closed_projection", "true", json.RawMessage(`{"detail":{},"private":"seeded"}`), nil, 503, 1},
		{"wrong_run", "true", json.RawMessage(strings.ReplaceAll(string(valid), runContextTestRunID, public62Finding)), nil, 503, 1},
		{"malformed_profile", `"true"`, nil, nil, 503, 0},
		{"profile_error", "", nil, nil, 503, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			id := fixtureRequestIdentity(t)
			if tc.name == "no_view" {
				id.Permissions = []string{"manage_findings"}
			}
			if tc.name == "bearer" {
				id.CredentialKind = CredentialBearerToken
			}
			wantArgs := []any{id.Scope.OrganizationID().String(), id.Scope.WorkspaceID().String(), id.Scope.EnvironmentID().String(), runContextTestRunID, id.PrincipalID.String(), migrations.ProductionSecurityAgentPublic().Checksum(), migrations.SecurityAgentPublicFingerprint(), migrations.SecurityAgentLegacy62ReaderChecksum(), migrations.SecurityAgentLegacy62ReaderFingerprint()}
			var history []string
			db := &orderedPublicDB{query: func(_ context.Context, q string, args ...any) (json.RawMessage, error) {
				history = append(history, q)
				switch q {
				case `SELECT to_jsonb(to_regnamespace('zasp_temporal78') IS NOT NULL)`:
					return json.RawMessage(`false`), nil
				case securityAgentLegacy62RunProfileSQL:
					if len(args) != 0 {
						t.Fatal("unexpected profile arguments")
					}
					if tc.profile == "" {
						return nil, errors.New("catalog unavailable")
					}
					return json.RawMessage(tc.profile), nil
				case migrations.SecurityAgentLegacy62RunContextSQL():
					if !reflect.DeepEqual(args, wantArgs) {
						t.Fatal("reader scope, actor or release pins changed")
					}
					return tc.body, tc.err
				default:
					t.Fatalf("unexpected reader: %s", q)
					return nil, nil
				}
			}}
			repo := &PostgresRepository{database: db, securityAgentExecution: true}
			handler := securityAgentPublicHTTPHandler{repository: repo}
			req := orderedHTTPRequest(id, "getSecurityAgentRun", http.MethodGet, runContextTestRunID, "")
			req.Header.Set("X-Zasp-Run-Context", "v1")
			response := httptest.NewRecorder()
			handler.getRun(response, req, RoutedOperation{PathParameters: map[string]string{"id": runContextTestRunID}})
			if response.Code != tc.want || response.Header().Get("Cache-Control") != "no-store" || len(history) != 2+tc.wantReads {
				t.Fatalf("status=%d calls=%d want status=%d calls=%d", response.Code, len(history), tc.want, 2+tc.wantReads)
			}
			body := response.Body.String()
			if strings.Contains(body, "seeded") || strings.Contains(body, "private detail") {
				t.Fatal("private source data reached the response")
			}
			if tc.want == http.StatusOK && (!strings.Contains(body, runContextTestRunID) || !strings.Contains(body, "[REDACTED]")) {
				t.Fatal("missing run identity or redacted run context")
			}
		})
	}
}

type legacy62TemporalReadFixture struct{ *orderedPublicDB }

func (legacy62TemporalReadFixture) TemporalAdmissionAvailable(context.Context) (bool, error) {
	return true, nil
}

func TestSecurityAgentLegacy62RunDetailLaterReaders(t *testing.T) {
	id := fixtureRequestIdentity(t)
	valid := runContextEnvelopeFixture(t, nil)
	for _, version := range []string{"66", "78"} {
		t.Run(version, func(t *testing.T) {
			reads := 0
			db := legacy62TemporalReadFixture{&orderedPublicDB{query: func(_ context.Context, q string, _ ...any) (json.RawMessage, error) {
				switch q {
				case `SELECT to_jsonb(to_regnamespace('zasp_temporal78') IS NOT NULL)`:
					if version == "78" {
						return json.RawMessage(`true`), nil
					}
					return json.RawMessage(`false`), nil
				case `SELECT to_jsonb(zasp_temporal78.api_ready($1,$2))`:
					return json.RawMessage(`true`), nil
				case `SELECT COALESCE((SELECT zasp_temporal78.run_context($1,$2,$3,$4)),'null'::jsonb)`,
					`SELECT zasp_temporal66.run_context($1,$2,$3,$4,$5,$6)`:
					if !strings.Contains(q, "zasp_temporal"+version+".run_context") {
						t.Fatal("wrong temporal run reader")
					}
					reads++
					return valid, nil
				default:
					t.Fatalf("unexpected fallback: %s", q)
					return nil, nil
				}
			}}}
			repo := &PostgresRepository{database: db, securityAgentExecution: true}
			detail, err := repo.GetSecurityAgentRun(context.Background(), id, runContextTestRunID)
			if err != nil || detail.Run.ID != runContextTestRunID || reads != 1 {
				t.Fatalf("release %s read count=%d error=%v", version, reads, err)
			}
		})
	}
}
