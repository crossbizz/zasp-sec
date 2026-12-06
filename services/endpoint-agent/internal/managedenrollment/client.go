// Package managedenrollment bootstraps a scoped credential for an MDM-assigned device.
package managedenrollment

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/zasp-ai/zasp-sec/services/endpoint-agent/internal/devicehttp"
	"github.com/zasp-ai/zasp-sec/services/platform/endpointprotocol"
)

const prefix = "zasp_pat_"

var ErrUnavailable = errors.New("managed enrollment unavailable")

// NewCredential generates unique bearer material which the daemon must store
// in its OS credential store before requesting binding. Only its digest leaves
// the device during bootstrap, so a lost response needs no secret recovery.
func NewCredential() (string, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", ErrUnavailable
	}
	return prefix + base64.RawURLEncoding.EncodeToString(raw[:]), nil
}

func Exchange(ctx context.Context, origin, group, credential string, chain []*x509.Certificate, certificateKey crypto.Signer, deviceKey ed25519.PrivateKey) (endpointprotocol.ManagedEnrollment, error) {
	return exchange(ctx, devicehttp.New(), origin, group, credential, 0, chain, certificateKey, deviceKey, time.Now)
}

func Renew(ctx context.Context, origin, group, replacementCredential string, previousGeneration uint64, chain []*x509.Certificate, certificateKey crypto.Signer, deviceKey ed25519.PrivateKey) (endpointprotocol.ManagedEnrollment, error) {
	if previousGeneration == 0 {
		return endpointprotocol.ManagedEnrollment{}, ErrUnavailable
	}
	return exchange(ctx, devicehttp.New(), origin, group, replacementCredential, previousGeneration, chain, certificateKey, deviceKey, time.Now)
}

func exchange(ctx context.Context, client *http.Client, origin, group, credential string, previousGeneration uint64, chain []*x509.Certificate, certificateKey crypto.Signer, deviceKey ed25519.PrivateKey, clock func() time.Time) (endpointprotocol.ManagedEnrollment, error) {
	var grant endpointprotocol.ManagedEnrollment
	token, ok := strings.CutPrefix(credential, prefix)
	raw, decodeErr := base64.RawURLEncoding.Strict().DecodeString(token)
	if !ok || decodeErr != nil || len(raw) != 32 || !devicehttp.ValidOrigin(origin) || len(chain) < 1 || len(chain) > 4 {
		return grant, ErrUnavailable
	}
	digest := sha256.Sum256([]byte(credential))
	certificates := make([][]byte, 0, len(chain))
	for _, cert := range chain {
		if cert == nil {
			return grant, ErrUnavailable
		}
		certificates = append(certificates, cert.Raw)
	}
	send := func(path, nonce string, output any) error {
		input, err := endpointprotocol.SignManagedEnrollmentClaim(group, certificates, hex.EncodeToString(digest[:]), nonce, previousGeneration, certificateKey, deviceKey, clock())
		if err != nil {
			return ErrUnavailable
		}
		message, err := json.Marshal(input)
		if err != nil || len(message) > endpointprotocol.ManagedEnrollmentLimit {
			return ErrUnavailable
		}
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, origin+path, bytes.NewReader(message))
		if err != nil {
			return ErrUnavailable
		}
		request.Header.Set("Content-Type", "application/json")
		response, err := client.Do(request)
		if err != nil {
			return ErrUnavailable
		}
		defer response.Body.Close()
		data, err := io.ReadAll(io.LimitReader(response.Body, 4097))
		if err != nil || len(data) > 4096 || response.StatusCode != http.StatusOK || !endpointprotocol.StrictPolicyJSON(data, output) {
			return ErrUnavailable
		}
		return nil
	}
	var challenge endpointprotocol.ManagedEnrollmentChallenge
	if err := send(endpointprotocol.ManagedEnrollmentChallengePath, "", &challenge); err != nil || !challenge.Valid(clock()) {
		return grant, ErrUnavailable
	}
	if err := send(endpointprotocol.ManagedEnrollmentPath, challenge.Nonce, &grant); err != nil || !grant.Valid(clock()) ||
		previousGeneration > 0 && grant.Generation != previousGeneration+1 {
		return endpointprotocol.ManagedEnrollment{}, ErrUnavailable
	}
	return grant, nil
}
