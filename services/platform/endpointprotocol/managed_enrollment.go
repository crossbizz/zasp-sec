package endpointprotocol

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"time"
)

const ManagedEnrollmentPath = "/api/v1/device-enrollments/managed"
const ManagedEnrollmentChallengePath = ManagedEnrollmentPath + "/challenge"
const ManagedEnrollmentAudience = "zasp.endpoint-managed-enrollment.v1"
const ManagedEnrollmentLimit = 48 << 10

var managedUUID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
var managedNonce = regexp.MustCompile(`^[0-9]{1,12}\.[a-f0-9]{64}\.[a-f0-9]{64}$`)

func ManagedGroupID(value string) bool {
	return strings.HasPrefix(value, "pid_") && managedUUID.MatchString(strings.TrimPrefix(value, "pid_"))
}

type ManagedEnrollmentRequest struct {
	GroupID              string   `json:"group_id"`
	CertificateChain     [][]byte `json:"certificate_chain"`
	DeviceKey            []byte   `json:"device_public_key"`
	CredentialDigest     string   `json:"credential_digest"`
	IssuedAt             int64    `json:"issued_at"`
	CertificateSignature []byte   `json:"certificate_signature"`
	DeviceSignature      []byte   `json:"device_signature"`
	Nonce                string   `json:"nonce,omitempty"`
	PreviousGeneration   uint64   `json:"previous_generation,omitempty"`
}

type ManagedEnrollmentChallenge struct {
	Nonce     string    `json:"nonce"`
	ExpiresAt time.Time `json:"expires_at"`
}

func (c ManagedEnrollmentChallenge) Valid(now time.Time) bool {
	return managedNonce.MatchString(c.Nonce) && c.ExpiresAt.After(now) && c.ExpiresAt.Before(now.Add(3*time.Minute))
}

type ManagedEnrollment struct {
	Binding
	CredentialID string    `json:"credential_id"`
	PolicyKey    []byte    `json:"policy_public_key"`
	MCPPolicyKey []byte    `json:"mcp_policy_public_key"`
	ExpiresAt    time.Time `json:"expires_at"`
}

func (r ManagedEnrollment) Valid(now time.Time) bool {
	return ManagedGroupID(r.Organization) && ManagedGroupID(r.Workspace) && ManagedGroupID(r.Environment) && ManagedGroupID(r.Device) &&
		ManagedGroupID(r.CredentialID) && r.Generation > 0 && r.Generation <= 1<<53 && len(r.PolicyKey) == ed25519.PublicKeySize &&
		len(r.MCPPolicyKey) == ed25519.PublicKeySize && r.ExpiresAt.After(now)
}

type managedEnrollmentProof struct {
	Audience         string `json:"audience"`
	GroupID          string `json:"group_id"`
	Certificate      string `json:"certificate_sha256"`
	DeviceKey        []byte `json:"device_public_key"`
	CredentialDigest string `json:"credential_digest"`
	IssuedAt         int64  `json:"issued_at"`
	Nonce            string `json:"nonce,omitempty"`
	Previous         uint64 `json:"previous_generation,omitempty"`
}

func (r ManagedEnrollmentRequest) transcript() ([]byte, bool) {
	if !ManagedGroupID(r.GroupID) || !Digest.MatchString(r.CredentialDigest) || len(r.DeviceKey) != ed25519.PublicKeySize ||
		len(r.CertificateChain) < 1 || len(r.CertificateChain) > 4 || r.PreviousGeneration > 1<<53 || (r.Nonce != "" && !managedNonce.MatchString(r.Nonce)) {
		return nil, false
	}
	for _, der := range r.CertificateChain {
		if len(der) == 0 || len(der) > 8<<10 {
			return nil, false
		}
	}
	raw, err := json.Marshal(managedEnrollmentProof{ManagedEnrollmentAudience, r.GroupID, digest(r.CertificateChain[0]), r.DeviceKey, r.CredentialDigest, r.IssuedAt, r.Nonce, r.PreviousGeneration})
	return raw, err == nil
}

func SignManagedEnrollment(group string, chain [][]byte, credentialDigest string, certificateKey crypto.Signer, deviceKey ed25519.PrivateKey, now time.Time) (ManagedEnrollmentRequest, error) {
	return SignManagedEnrollmentClaim(group, chain, credentialDigest, "", 0, certificateKey, deviceKey, now)
}

func SignManagedEnrollmentClaim(group string, chain [][]byte, credentialDigest, nonce string, previous uint64, certificateKey crypto.Signer, deviceKey ed25519.PrivateKey, now time.Time) (ManagedEnrollmentRequest, error) {
	if certificateKey == nil || len(deviceKey) != ed25519.PrivateKeySize {
		return ManagedEnrollmentRequest{}, ErrInvalid
	}
	r := ManagedEnrollmentRequest{GroupID: group, CertificateChain: chain, CredentialDigest: credentialDigest, DeviceKey: deviceKey.Public().(ed25519.PublicKey), IssuedAt: now.Unix(), Nonce: nonce, PreviousGeneration: previous}
	raw, ok := r.transcript()
	if !ok {
		return ManagedEnrollmentRequest{}, ErrInvalid
	}
	data, algorithm, opts, ok := managedCertificateProof(certificateKey.Public(), raw)
	if !ok {
		return ManagedEnrollmentRequest{}, ErrInvalid
	}
	leaf, err := x509.ParseCertificate(chain[0])
	if err != nil {
		return ManagedEnrollmentRequest{}, ErrInvalid
	}
	r.CertificateSignature, err = certificateKey.Sign(rand.Reader, data, opts)
	if err != nil || leaf.CheckSignature(algorithm, raw, r.CertificateSignature) != nil {
		return ManagedEnrollmentRequest{}, ErrInvalid
	}
	r.DeviceSignature = ed25519.Sign(deviceKey, raw)
	return r, nil
}

func managedCertificateProof(key crypto.PublicKey, raw []byte) ([]byte, x509.SignatureAlgorithm, crypto.SignerOpts, bool) {
	hash := sha256.Sum256(raw)
	switch key := key.(type) {
	case *rsa.PublicKey:
		return hash[:], x509.SHA256WithRSA, crypto.SHA256, key.N.BitLen() >= 2048 && key.N.BitLen() <= 4096
	case *ecdsa.PublicKey:
		return hash[:], x509.ECDSAWithSHA256, crypto.SHA256, key.Curve.Params().BitSize >= 256
	case ed25519.PublicKey:
		return raw, x509.PureEd25519, crypto.Hash(0), len(key) == ed25519.PublicKeySize
	default:
		return nil, x509.UnknownSignatureAlgorithm, nil, false
	}
}

// Verify accepts certificates issued by one dedicated approved group authority.
// The certificate subject and serial number never become device identities.
func (r ManagedEnrollmentRequest) Verify(provider string, rootDER []byte, now time.Time) (string, error) {
	raw, ok := r.transcript()
	if !ok || (provider != "jamf" && provider != "intune") || r.IssuedAt < now.Unix()-120 || r.IssuedAt > now.Unix()+30 ||
		len(r.CertificateSignature) < 1 || len(r.CertificateSignature) > 512 || !ed25519.Verify(r.DeviceKey, raw, r.DeviceSignature) {
		return "", ErrInvalid
	}
	root, err := x509.ParseCertificate(rootDER)
	if err != nil || !root.BasicConstraintsValid || !root.IsCA || root.KeyUsage&x509.KeyUsageCertSign == 0 {
		return "", ErrInvalid
	}
	leaf, err := x509.ParseCertificate(r.CertificateChain[0])
	if err != nil {
		return "", ErrInvalid
	}
	identity, err := ManagedCertificateIdentity(leaf, provider, r.GroupID, now)
	if err != nil {
		return "", ErrInvalid
	}
	options := x509.VerifyOptions{Roots: x509.NewCertPool(), Intermediates: x509.NewCertPool(), CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	options.Roots.AddCert(root)
	for _, data := range r.CertificateChain[1:] {
		certificate, err := x509.ParseCertificate(data)
		if err != nil {
			return "", ErrInvalid
		}
		options.Intermediates.AddCert(certificate)
	}
	if _, err := leaf.Verify(options); err != nil {
		return "", ErrInvalid
	}
	_, algorithm, _, ok := managedCertificateProof(leaf.PublicKey, raw)
	if !ok || leaf.CheckSignature(algorithm, raw, r.CertificateSignature) != nil {
		return "", ErrInvalid
	}
	return identity, nil
}

// ManagedCertificateIdentity selects the deployment identity. Callers still
// must verify certificate trust, revocation and both request signatures.
func ManagedCertificateIdentity(leaf *x509.Certificate, provider, group string, now time.Time) (string, error) {
	if leaf == nil || !ManagedGroupID(group) || leaf.IsCA || leaf.NotBefore.After(now) || !leaf.NotAfter.After(now) ||
		leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 || !slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageClientAuth) {
		return "", ErrInvalid
	}
	var managedURI string
	for _, uri := range leaf.URIs {
		if strings.HasPrefix(uri.String(), "urn:zasp:mdm-device:") {
			if managedURI != "" {
				return "", ErrInvalid
			}
			managedURI = uri.String()
		}
	}
	stableID, found := strings.CutPrefix(managedURI, "urn:zasp:mdm-device:"+provider+":"+strings.TrimPrefix(group, "pid_")+":")
	if !found {
		return "", ErrInvalid
	}
	return ManagedIdentityDigest(provider, stableID)
}

func ManagedIdentityDigest(provider, stableID string) (string, error) {
	stableID = strings.ToLower(stableID)
	if (provider != "jamf" && provider != "intune") || !managedUUID.MatchString(stableID) || stableID == "00000000-0000-0000-0000-000000000000" {
		return "", ErrInvalid
	}
	return digest([]byte("zasp-managed-mdm-identity-v1\x00" + provider + "\x00" + stableID)), nil
}

// A deployment pins the dedicated certificate issuer and a current signed CRL.
// Neither certificate-provided URLs nor device-supplied revocation data are used.
func VerifyManagedRevocation(rootDER, crlDER, leafDER []byte, now time.Time) bool {
	crl, root, ok := managedRevocationList(rootDER, crlDER, now)
	if !ok {
		return false
	}
	if len(leafDER) == 0 {
		return true
	}
	leaf, err := x509.ParseCertificate(leafDER)
	if err != nil || string(leaf.RawIssuer) != string(root.RawSubject) || leaf.CheckSignatureFrom(root) != nil {
		return false
	}
	for _, revoked := range crl.RevokedCertificateEntries {
		if revoked.SerialNumber.Cmp(leaf.SerialNumber) == 0 {
			return false
		}
	}
	return true
}

func managedRevocationList(rootDER, crlDER []byte, now time.Time) (*x509.RevocationList, *x509.Certificate, bool) {
	root, err := x509.ParseCertificate(rootDER)
	if err != nil || !root.BasicConstraintsValid || !root.IsCA || root.KeyUsage&x509.KeyUsageCertSign == 0 {
		return nil, nil, false
	}
	crl, err := x509.ParseRevocationList(crlDER)
	if err != nil || crl.ThisUpdate.After(now) || !crl.NextUpdate.After(now) || crl.CheckSignatureFrom(root) != nil ||
		string(crl.RawIssuer) != string(root.RawSubject) || len(crl.RevokedCertificateEntries) > 2048 {
		return nil, nil, false
	}
	return crl, root, true
}

func ManagedRevocationDigests(rootDER, crlDER []byte, now time.Time) ([]string, bool) {
	crl, _, ok := managedRevocationList(rootDER, crlDER, now)
	if !ok {
		return nil, false
	}
	digests := make([]string, 0, len(crl.RevokedCertificateEntries))
	for _, revoked := range crl.RevokedCertificateEntries {
		if revoked.SerialNumber.Sign() <= 0 || revoked.SerialNumber.BitLen() > 160 {
			return nil, false
		}
		digests = append(digests, managedSerialDigest(revoked.SerialNumber.Bytes()))
	}
	return digests, true
}

func ManagedCertificateSerialDigest(der []byte) (string, bool) {
	leaf, err := x509.ParseCertificate(der)
	if err != nil || leaf.SerialNumber.Sign() <= 0 || leaf.SerialNumber.BitLen() > 160 {
		return "", false
	}
	return managedSerialDigest(leaf.SerialNumber.Bytes()), true
}

func managedSerialDigest(serial []byte) string {
	return digest(append([]byte("zasp-managed-certificate-serial-v1\x00"), serial...))
}
