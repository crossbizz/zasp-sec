package openbaoclient

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestOpenBaoKeyWrapper(t *testing.T) {
	const keyName = "runtime"
	ciphertext := "vault:v2:" + strings.Repeat("a", 80)
	key := bytes.Repeat([]byte{5}, 32)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.Header.Get("X-Vault-Token") != "test-token" {
			t.Error("unexpected request")
		}
		switch r.URL.Path {
		case "/v1/custom/encrypt/runtime":
			var input struct{ Plaintext []byte }
			if json.NewDecoder(r.Body).Decode(&input) != nil || !bytes.Equal(input.Plaintext, key) {
				t.Error("wrong data key")
			}
			json.NewEncoder(w).Encode(map[string]any{"data": map[string]string{"ciphertext": ciphertext}})
		case "/v1/custom/decrypt/runtime":
			var input struct{ Ciphertext string }
			if json.NewDecoder(r.Body).Decode(&input) != nil || input.Ciphertext != ciphertext {
				w.WriteHeader(403)
				return
			}
			json.NewEncoder(w).Encode(map[string]any{"data": map[string][]byte{"plaintext": key}})
		default:
			t.Error("wrong path")
		}
	}))
	defer server.Close()
	dir := t.TempDir()
	cfg := Config{Address: server.URL, TokenFile: filepath.Join(dir, "token"), CAFile: filepath.Join(dir, "ca")}
	if err := os.WriteFile(cfg.TokenFile, []byte("test-token"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg.CAFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	w, err := NewKeyWrapper(cfg, "custom", keyName, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer w.CloseIdleConnections()
	ctx := context.Background()
	out, err := w.Wrap(ctx, key)
	if err != nil || out != ciphertext {
		t.Fatal("wrap failed", err)
	}
	got, err := w.Unwrap(ctx, out)
	if err != nil || !bytes.Equal(got, key) {
		t.Fatal("unwrap failed", err)
	}
	for _, bad := range []string{"", "another/key", "../key"} {
		if _, err := NewKeyWrapper(cfg, "custom", bad, time.Second); err == nil {
			t.Fatal("accepted invalid key path")
		}
	}
	if _, err := w.Wrap(ctx, key[:30]); err == nil {
		t.Fatal("accepted short key")
	}
	for _, bad := range []string{"", "vault:v0:a", out + "a", "aws-kms:other"} {
		if _, err := w.Unwrap(ctx, bad); err == nil {
			t.Fatal("accepted foreign ciphertext")
		}
	}
}

func TestLiveTransitEncryption(t *testing.T) {
	if os.Getenv("ZASP_TEST_OPENBAO_ENCRYPTION") != "1" {
		t.Skip("requires a scoped Transit encryption key")
	}
	w, err := NewKeyWrapper(FromEnvironment(os.Getenv), "transit", os.Getenv("ZASP_OPENBAO_ENCRYPTION_KEY"), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer w.CloseIdleConnections()
	ctx := context.Background()
	key := make([]byte, 32)
	defer clear(key)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	ciphertext, err := w.Wrap(ctx, key)
	if err != nil {
		t.Fatal(err)
	}
	actual, err := w.Unwrap(ctx, ciphertext)
	defer clear(actual)
	if err != nil || !bytes.Equal(key, actual) {
		t.Fatal("Transit key round trip failed", err)
	}
}
