package apiserver

import (
	"crypto/rand"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/endpointprotocol"
)

func TestManagedEnrollmentNonceBindsCertificateDeviceAndGeneration(t *testing.T) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	input := endpointprotocol.ManagedEnrollmentRequest{
		GroupID:            "pid_42000000-0000-4000-8000-000000000001",
		CertificateChain:   [][]byte{[]byte("first cert")},
		DeviceKey:          make([]byte, 32),
		CredentialDigest:   strings.Repeat("aa", 32),
		PreviousGeneration: 4,
	}
	identity := strings.Repeat("bb", 32)
	root := managedEndpointTrust{Provider: "jamf", CA: []byte("CA"), CRL: []byte("CRL")}
	nonce, err := newManagedEndpointNonce(key, input, identity, root, now)
	if err != nil || !nonce.Valid(now) {
		t.Fatalf("nonce = %#v, err = %v", nonce, err)
	}
	input.Nonce = nonce.Nonce
	until, ok := checkManagedEndpointNonce(key, input, identity, root, now)
	if !ok || until != now.Add(2*time.Minute).Unix() {
		t.Fatal("correct nonce was not accepted")
	}
	for _, change := range []func(*endpointprotocol.ManagedEnrollmentRequest){
		func(r *endpointprotocol.ManagedEnrollmentRequest) {
			r.GroupID = "pid_42000000-0000-4000-8000-000000000002"
		},
		func(r *endpointprotocol.ManagedEnrollmentRequest) {
			r.CertificateChain = [][]byte{[]byte("other cert")}
		},
		func(r *endpointprotocol.ManagedEnrollmentRequest) { r.DeviceKey = []byte("other key") },
		func(r *endpointprotocol.ManagedEnrollmentRequest) { r.CredentialDigest = strings.Repeat("66", 32) },
		func(r *endpointprotocol.ManagedEnrollmentRequest) { r.PreviousGeneration++ },
		func(r *endpointprotocol.ManagedEnrollmentRequest) { r.Nonce += "a" },
	} {
		tampered := input
		change(&tampered)
		if _, ok := checkManagedEndpointNonce(key, tampered, identity, root, now); ok {
			t.Fatal("modified request reused nonce")
		}
	}
	for _, args := range []struct {
		identity string
		trust    managedEndpointTrust
		now      time.Time
	}{
		{strings.Repeat("cc", 32), root, now},
		{identity, managedEndpointTrust{Provider: "jamf", CA: root.CA, CRL: []byte("rotated")}, now},
		{identity, root, now.Add(2 * time.Minute)},
	} {
		if _, ok := checkManagedEndpointNonce(key, input, args.identity, args.trust, args.now); ok {
			t.Fatal("expired or unbound nonce verified")
		}
	}
	if len(managedClaimMAC(key, "scope", "proof")) != hex.EncodedLen(32) {
		t.Fatal("claim MAC has wrong format")
	}
}
