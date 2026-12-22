package openbaokv

import (
	"context"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestOpenBaoApplicationReadsScopedVersion(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/v1/app/data/team/neo4j/auth/db" || r.Header.Get("X-Vault-Token") != "private-token" {
			t.Error("unexpected read")
			w.WriteHeader(403)
			return
		}
		w.Write([]byte(`{"data":{"data":{"value":"YWJj"},"metadata":{"version":3,"created_time":"2025-10-03T12:00:00Z"}}}`))
	}))
	defer server.Close()
	dir := t.TempDir()
	env := map[string]string{"ZASP_OPENBAO_ADDR": server.URL, "ZASP_OPENBAO_TOKEN_FILE": filepath.Join(dir, "token"), "ZASP_OPENBAO_CA_FILE": filepath.Join(dir, "ca"), "ZASP_SECRETS_PROVIDER": "openbao", "ZASP_OPENBAO_APP_KV_MOUNT": "app", "ZASP_OPENBAO_KV_MOUNT": "connectors"}
	if err := os.WriteFile(env["ZASP_OPENBAO_TOKEN_FILE"], []byte("private-token"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(env["ZASP_OPENBAO_CA_FILE"], pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	get := func(key string) string { return env[key] }
	ctx := context.Background()
	v, id, err := ReadApplication(ctx, get, "team", "team/neo4j/auth/db", time.Second)
	if err != nil || string(v) != "abc" || len(id) != 64 {
		t.Fatal("failed to read scoped record", err)
	}
	for _, bad := range []string{"other/secret", "team/../other", "team//key"} {
		if _, _, err := ReadApplication(ctx, get, "team", bad, time.Second); err == nil {
			t.Fatal("invalid path")
		}
	}
	env["ZASP_OPENBAO_APP_KV_MOUNT"] = "connectors"
	if _, _, err := ReadApplication(ctx, get, "team", "team/neo4j/auth/db", time.Second); err == nil {
		t.Fatal("connector mount reused")
	}
}
