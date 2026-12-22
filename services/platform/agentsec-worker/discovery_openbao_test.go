package main

import (
	"context"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/openbaoclient"
	"github.com/zasp-ai/zasp-sec/services/platform/openbaokv"
)

func TestDiscoveryOpenBaoReadsOnlyTheConfiguredWorkloadPrefix(t *testing.T) {
	c := validProductionDiscoveryDependencyConfig(time.Now().UTC())
	dir := t.TempDir()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Error("worker attempted write")
			w.WriteHeader(405)
			return
		}
		switch r.URL.Path {
		case "/v1/zasp-kv/config":
			fmt.Fprint(w, `{"data":{"max_versions":1}}`)
		case "/v1/zasp-kv/data/tenant-a/github/app-private-key-0001":
			fmt.Fprint(w, `{"data":{"data":{"value":"c2VjcmV0"},"metadata":{"version":2}}}`)
		default:
			t.Errorf("unscoped lookup %s", r.URL.Path)
			w.WriteHeader(403)
		}
	}))
	defer server.Close()
	cfg := openbaoclient.Config{Address: server.URL, TokenFile: filepath.Join(dir, "token"), CAFile: filepath.Join(dir, "ca")}
	if err := os.WriteFile(cfg.TokenFile, []byte("worker-token"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg.CAFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	c.Cloud.SecretRoot = "tenant-a"
	c.ConnectorSecrets = openbaokv.Config{Provider: openbaokv.Provider, Client: cfg, Mount: "zasp-kv"}
	reader, closeStore, err := newDiscoveryConnectorSecrets(nil, c)
	if err != nil {
		t.Fatal(err)
	}
	defer closeStore()
	got, err := reader.ResolveDiscoverySecret(context.Background(), "ref:github/app-private-key-0001")
	if err != nil || string(got) != "secret" {
		t.Fatal("credential lookup failed", err)
	}
	for _, ref := range []string{"ref:github/../../tenant-b/other", "ref:%2e%2e/secret", "/tenant-b/secret"} {
		if _, err = reader.ResolveDiscoverySecret(context.Background(), ref); err == nil {
			t.Errorf("accepted reference %q", ref)
		}
	}
}

func TestOpenBaoApplicationRestoreUsesDedicatedRecordAndFailsClosed(t *testing.T) {
	const reference = "ref:neon/project-api-key"
	const root = "zasp-recovery"
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/v1/zasp-app/data/zasp-recovery/neon/project-api-key" || r.Header.Get("X-Vault-Token") != "restore-token" {
			t.Error("unexpected application secret lookup")
			w.WriteHeader(403)
			return
		}
		fmt.Fprint(w, `{"data":{"data":{"value":"c2VjcmV0"},"metadata":{"version":4,"created_time":"2026-01-01T00:00:00Z"}}}`)
	}))
	defer server.Close()
	dir := t.TempDir()
	token, ca := filepath.Join(dir, "token"), filepath.Join(dir, "ca")
	if err := os.WriteFile(token, []byte("restore-token"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ZASP_SECRETS_PROVIDER", "openbao")
	t.Setenv("ZASP_OPENBAO_APP_KV_MOUNT", "zasp-app")
	t.Setenv("ZASP_OPENBAO_KV_MOUNT", "zasp-kv")
	t.Setenv("ZASP_OPENBAO_ADDR", server.URL)
	t.Setenv("ZASP_OPENBAO_TOKEN_FILE", token)
	t.Setenv("ZASP_OPENBAO_CA_FILE", ca)
	aws := &discoverySecretsManagerStub{}
	reader, err := newApplicationSecretReader(aws, root, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := reader.ResolveDiscoverySecret(t.Context(), reference); err != nil || string(got) != "secret" {
		t.Fatal("scoped restore lookup failed", err)
	}
	if _, err := reader.ResolveDiscoverySecret(t.Context(), "ref:github/app-private-key-0001"); err == nil || validWorkloadSecretReference("tenant-a", reference) {
		t.Fatal("restore and connector roots accepted each other's references")
	}
	t.Setenv("ZASP_OPENBAO_TOKEN_FILE", filepath.Join(dir, "missing"))
	if _, err := reader.ResolveDiscoverySecret(t.Context(), reference); err == nil || aws.input != nil {
		t.Fatal("missing OpenBao token allowed a fallback")
	}
	t.Setenv("ZASP_SECRETS_PROVIDER", "aws-secrets-manager")
	reader, err = newApplicationSecretReader(aws, root, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = reader.ResolveDiscoverySecret(t.Context(), reference)
	if aws.input == nil || *aws.input.SecretId != "zasp-recovery/neon/project-api-key" {
		t.Fatal("AWS restore lookup used the wrong path")
	}
}
