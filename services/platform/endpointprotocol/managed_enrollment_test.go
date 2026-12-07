package endpointprotocol

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestManagedEnrollmentTwoProofsAndGroup(t *testing.T) {
	const group = "pid_42000000-0000-4000-8000-000000000001"
	const nextGroup = "pid_42000000-0000-4000-8000-000000000002"
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	rootPublic, rootKey, _ := ed25519.GenerateKey(rand.Reader)
	root := &x509.Certificate{Subject: pkix.Name{CommonName: "Managed group issuing CA"}, SerialNumber: big.NewInt(1),
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign}
	rootDER, err := x509.CreateCertificate(rand.Reader, root, root, rootPublic, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	uri, err := url.Parse("urn:zasp:mdm-device:jamf:42000000-0000-4000-8000-000000000001:42000000-0000-4000-8000-000000000003")
	if err != nil {
		t.Fatal(err)
	}
	newLeaf := func(serial int64) ([]byte, ed25519.PrivateKey) {
		t.Helper()
		public, key, _ := ed25519.GenerateKey(rand.Reader)
		leafDER, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(serial), URIs: []*url.URL{uri},
			NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}, root, public, rootKey)
		if err != nil {
			t.Fatal(err)
		}
		return leafDER, key
	}
	leafDER, certKey := newLeaf(2)
	_, endpointKey, _ := ed25519.GenerateKey(rand.Reader)
	digest := strings.Repeat("ab", 32)
	request, err := SignManagedEnrollment(group, [][]byte{leafDER}, digest, certKey, endpointKey, now)
	if err != nil {
		t.Fatal(err)
	}
	identity, err := request.Verify("jamf", rootDER, now)
	if err != nil || len(identity) != 64 || strings.Contains(identity, "42000000") {
		t.Fatalf("valid enrollment identity = %q, error = %v", identity, err)
	}
	for _, tc := range []struct {
		name   string
		change func(*ManagedEnrollmentRequest)
	}{
		{"wrong group", func(r *ManagedEnrollmentRequest) { r.GroupID = nextGroup }},
		{"credential substitution", func(r *ManagedEnrollmentRequest) { r.CredentialDigest = strings.Repeat("01", 32) }},
		{"missing cert proof", func(r *ManagedEnrollmentRequest) { r.CertificateSignature = nil }},
		{"missing device proof", func(r *ManagedEnrollmentRequest) { r.DeviceSignature = nil }},
		{"wrong device public key", func(r *ManagedEnrollmentRequest) { r.DeviceKey = rootPublic }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tampered := request
			tc.change(&tampered)
			if _, err := tampered.Verify("jamf", rootDER, now); err == nil {
				t.Fatal("tampered request verified")
			}
		})
	}
	if _, err := request.Verify("intune", rootDER, now); err == nil {
		t.Fatal("certificate crossed provider scope")
	}
	if _, err := request.Verify("jamf", rootDER, now.Add(3*time.Minute)); err == nil {
		t.Fatal("expired proof verified")
	}
	if _, err := request.Verify("jamf", leafDER, now); err == nil {
		t.Fatal("leaf trusted as CA")
	}
	otherDER, otherKey := newLeaf(3)
	renewed, err := SignManagedEnrollment(group, [][]byte{otherDER}, digest, otherKey, endpointKey, now)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := renewed.Verify("jamf", rootDER, now); err != nil || got != identity {
		t.Fatalf("renewed certificate identity = %q, error = %v", got, err)
	}
}

func TestManagedEnrollmentRequiresCurrentIssuerRevocationEvidence(t *testing.T) {
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	caKey, caSigner, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{Subject: pkix.Name{CommonName: "Test enrollment CA"}, SerialNumber: big.NewInt(1),
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCRLSign | x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, template, template, caKey, caSigner)
	if err != nil {
		t.Fatal(err)
	}
	root, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	device, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}, root, device, caSigner)
	if err != nil {
		t.Fatal(err)
	}
	approved, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{Number: big.NewInt(1), ThisUpdate: now.Add(-time.Minute), NextUpdate: now.Add(time.Minute)}, root, caSigner)
	if err != nil {
		t.Fatal(err)
	}
	revoked, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{Number: big.NewInt(2), ThisUpdate: now.Add(-time.Minute), NextUpdate: now.Add(time.Minute),
		RevokedCertificateEntries: []x509.RevocationListEntry{{SerialNumber: big.NewInt(2), RevocationTime: now.Add(-time.Second)}}}, root, caSigner)
	if err != nil {
		t.Fatal(err)
	}
	if !VerifyManagedRevocation(der, approved, leaf, now) {
		t.Fatal("current issuer list rejected")
	}
	if VerifyManagedRevocation(der, revoked, leaf, now) || VerifyManagedRevocation(der, approved, leaf, now.Add(2*time.Minute)) ||
		VerifyManagedRevocation(der, nil, leaf, now) {
		t.Fatal("unqualified revocation evidence accepted")
	}
	digest, ok := ManagedCertificateSerialDigest(leaf)
	revocations, valid := ManagedRevocationDigests(der, revoked, now)
	if !ok || !valid || len(revocations) != 1 || revocations[0] != digest || len(digest) != 64 {
		t.Fatal("revocation fingerprint did not match the enrolled certificate")
	}
}
