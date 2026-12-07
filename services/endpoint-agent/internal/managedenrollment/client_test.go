package managedenrollment

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/endpointprotocol"
)

func TestExchangeKeepsCredentialLocalAndSignsClaim(t *testing.T) {
	const group = "pid_42000000-0000-4000-8000-000000000001"
	now := time.Now().UTC()
	public, signer, _ := ed25519.GenerateKey(rand.Reader)
	_, device, _ := ed25519.GenerateKey(rand.Reader)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now, NotAfter: now.Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, public, signer)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	credential, err := NewCredential()
	if err != nil {
		t.Fatal(err)
	}
	nonce := "1765030000." + strings.Repeat("a", 64) + "." + strings.Repeat("b", 64)
	next := make(chan string, 2)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next <- r.URL.Path
		raw, err := io.ReadAll(r.Body)
		if err != nil || strings.Contains(string(raw), credential) || r.Header.Get("Authorization") != "" {
			t.Error("credential appeared on bootstrap wire")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		var input endpointprotocol.ManagedEnrollmentRequest
		if json.Unmarshal(raw, &input) != nil || len(input.DeviceSignature) != ed25519.SignatureSize || len(input.CertificateSignature) != ed25519.SignatureSize || input.PreviousGeneration != 1 {
			t.Error("missing bootstrap proof")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case endpointprotocol.ManagedEnrollmentChallengePath:
			if input.Nonce != "" {
				t.Error("challenge included a nonce")
			}
			_ = json.NewEncoder(w).Encode(endpointprotocol.ManagedEnrollmentChallenge{Nonce: nonce, ExpiresAt: now.Add(2 * time.Minute)})
		case endpointprotocol.ManagedEnrollmentPath:
			if input.Nonce != nonce {
				t.Error("claim omitted challenge nonce")
			}
			_ = json.NewEncoder(w).Encode(endpointprotocol.ManagedEnrollment{
				Binding:      endpointprotocol.Binding{Organization: group, Workspace: group, Environment: group, Device: group, Generation: 2},
				CredentialID: group, PolicyKey: make([]byte, 32), MCPPolicyKey: make([]byte, 32), ExpiresAt: now.Add(time.Hour),
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()
	out, err := exchange(context.Background(), server.Client(), server.URL, group, credential, 1, []*x509.Certificate{leaf}, signer, device, time.Now)
	if err != nil || out.Generation != 2 || out.Device != group {
		t.Fatalf("renewal = %#v, error = %v", out, err)
	}
	if first, second := <-next, <-next; first != endpointprotocol.ManagedEnrollmentChallengePath || second != endpointprotocol.ManagedEnrollmentPath {
		t.Fatalf("unexpected request order %s %s", first, second)
	}
}
