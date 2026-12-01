package apiserver

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/zasp-ai/zasp-sec/services/platform/migrations"
)

func TestSecurityAgentDeletedActivationReceipt(t *testing.T) {
	ctx, id := context.Background(), orderedPublicIdentity()
	const key = "receipt-fixture-" + public62Definition
	q := SecurityAgentOrderedActivation{public62Definition, 1, "supervised", key}
	authority, db := orderedHTTPAuthority(t, "ordered_release61", nil, nil)
	classifier := db.query
	audit, _ := CanonicalDiscoveryID(id.Scope, "public62_mutation_audit", id.PrincipalID.String()+"\x1factivate_resource\x1f"+key)
	receipt, _ := CanonicalDiscoveryID(id.Scope, "public62_mutation_receipt", id.PrincipalID.String()+"\x1factivate_resource\x1f"+key)
	reads := 0
	db.query = func(ctx context.Context, statement string, args ...any) (json.RawMessage, error) {
		switch statement {
		case securityAgentPublicSQL:
			var req struct {
				Operation string `json:"operation"`
			}
			if json.Unmarshal(args[2].(json.RawMessage), &req) != nil || req.Operation != "classify_mutation" {
				t.Fatal("historical read reached the public mutation")
			}
			return classifier(ctx, statement, args...)
		case postgresSecurityAgentDefinitionValueSQL:
			return nil, ErrRepositoryNotFound
		case securityAgentActivationReceipt62ProfileSQL:
			return json.RawMessage("true"), nil
		case migrations.SecurityAgentActivationReceipt62SQL():
			reads++
			pins := []any{migrations.ProductionSecurityAgentPublic().Checksum(), migrations.SecurityAgentPublicFingerprint(),
				migrations.SecurityAgentActivationReceipt62Checksum(), migrations.SecurityAgentActivationReceipt62Fingerprint()}
			if len(args) != 5 || !reflect.DeepEqual(args[:4], pins) {
				t.Fatal("missing release or receipt reader pins")
			}
			var intent map[string]any
			want := map[string]any{"operation": "activate_resource", "organization_id": id.Scope.OrganizationID().String(),
				"workspace_id": id.Scope.WorkspaceID().String(), "environment_id": id.Scope.EnvironmentID().String(), "actor_id": id.PrincipalID.String(),
				"definition_id": q.DefinitionID, "definition_version": float64(q.Version), "activation": q.Activation, "idempotency_key": key}
			if json.Unmarshal(args[4].(json.RawMessage), &intent) != nil || !reflect.DeepEqual(intent, want) {
				t.Fatal("reader received a different intent")
			}
			return json.Marshal(map[string]any{"contract_version": 62, "id": q.DefinitionID, "activation": q.Activation, "enabled": true,
				"version": q.Version + 1, "audit_id": audit, "correlation_id": audit, "receipt_id": receipt, "replayed": true})
		default:
			t.Fatalf("unexpected query %s", statement)
			return nil, nil
		}
	}
	got, err := authority.Activate(ctx, id, q)
	if err != nil || !got.Replayed || got.ReceiptID != receipt || got.AuditID != audit || got.Version != q.Version+1 || reads != 1 {
		t.Fatalf("receipt %v, reads %d, err %v", got, reads, err)
	}

	// The older unkeyed operation must still require a current definition.
	if _, err := authority.repository.Activate(ctx, id, q.DefinitionID, q.Version); err != ErrRepositoryNotFound || reads != 1 {
		t.Fatalf("unkeyed activation read a saved result: %v", err)
	}
	preflight := db.query
	db.query = func(ctx context.Context, statement string, args ...any) (json.RawMessage, error) {
		if statement == postgresSecurityAgentDefinitionValueSQL {
			return nil, ErrRepositoryOperation
		}
		if statement == securityAgentActivationReceipt62ProfileSQL {
			t.Fatal("preflight refusal reached the historical reader")
		}
		return preflight(ctx, statement, args...)
	}
	if _, err := authority.Activate(ctx, id, q); err != ErrRepositoryOperation {
		t.Fatalf("preflight refusal = %v", err)
	}
}

func TestSecurityAgentDeletedActivationReceiptRefusals(t *testing.T) {
	for _, tc := range []struct {
		name, profile, response string
		dbErr, want             error
	}{
		{"uninstalled", "false", "", nil, ErrRepositoryNotFound},
		{"invalid profile", "null", "", nil, ErrRepositoryUnavailable},
		{"absent receipt", "true", "null", nil, ErrRepositoryNotFound},
		{"changed intent", "true", "", &pgconn.PgError{Code: "23505"}, ErrRepositoryConflict},
		{"actor revoked", "true", "", &pgconn.PgError{Code: "42501", Message: "activation receipt permission rejected"}, ErrRepositoryAuthorization},
		{"unbound login", "true", "", &pgconn.PgError{Code: "42501"}, ErrRepositoryUnavailable},
		{"missing function", "true", "", &pgconn.PgError{Code: "42883"}, ErrRepositoryUnavailable},
		{"damaged proof", "true", "", &pgconn.PgError{Code: "55000"}, ErrRepositoryUnavailable},
		{"fresh response", "true", `{"replayed":false}`, nil, ErrRepositoryUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := &orderedPublicDB{query: func(_ context.Context, statement string, _ ...any) (json.RawMessage, error) {
				switch statement {
				case securityAgentActivationReceipt62ProfileSQL:
					return json.RawMessage(tc.profile), nil
				case migrations.SecurityAgentActivationReceipt62SQL():
					if tc.profile != "true" {
						t.Fatal("unexpected reader query")
					}
					return json.RawMessage(tc.response), tc.dbErr
				default:
					t.Fatal("unexpected SQL during passive read")
					return nil, nil
				}
			}}
			repo, _ := NewSecurityAgentPublicRepository(db)
			if raw, err := repo.readDeletedActivationReceipt(context.Background(), json.RawMessage("{}")); raw != nil || err != tc.want {
				t.Fatalf("response %s, err %v, want %v", raw, err, tc.want)
			}
		})
	}
}

func TestSecurityAgentDeletedActivationReceiptHTTPDenial(t *testing.T) {
	a, db := orderedHTTPAuthority(t, "ordered_release61", nil, nil)
	classifier := db.query
	db.query = func(ctx context.Context, statement string, args ...any) (json.RawMessage, error) {
		switch statement {
		case securityAgentPublicSQL:
			return classifier(ctx, statement, args...)
		case postgresSecurityAgentDefinitionValueSQL:
			return nil, ErrRepositoryNotFound
		case securityAgentActivationReceipt62ProfileSQL:
			return json.RawMessage("true"), nil
		case migrations.SecurityAgentActivationReceipt62SQL():
			return nil, &pgconn.PgError{Code: "42501", Message: "activation receipt permission rejected"}
		default:
			t.Fatal("unexpected query")
			return nil, nil
		}
	}
	h := orderedHTTPHandler(t, a, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Fatal("unexpected legacy route") }))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, orderedHTTPRequest(public62FreshIdentity(), "activateSecurityAgent", "POST", public62Definition, `{"activation":"supervised"}`))
	if w.Code != http.StatusForbidden || w.Header().Get("X-Mutation-Receipt-ID") != "" {
		t.Fatalf("revoked reader response %d, %v", w.Code, w.Header())
	}
}
