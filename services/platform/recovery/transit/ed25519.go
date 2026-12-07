package transit

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"net/http"
	"strconv"
	"strings"
)

var errEd25519Authority = errors.New("Ed25519 Transit signing authority unavailable")

// Ed25519 signs raw payloads using one non-exportable Transit key version.
// Local verification proves that the returned bytes match the approved public key.
type Ed25519 struct {
	client  Client
	key     string
	version int32
	public  ed25519.PublicKey
}

func NewEd25519(client Client, key string, version int32, public ed25519.PublicKey) (*Ed25519, error) {
	if client == nil || !ValidKey(key) || version < 1 || len(public) != ed25519.PublicKeySize {
		return nil, errEd25519Authority
	}
	return &Ed25519{client: client, key: key, version: version, public: append(ed25519.PublicKey(nil), public...)}, nil
}

func (a *Ed25519) Sign(ctx context.Context, payload []byte) ([]byte, error) {
	if ctx == nil || ctx.Err() != nil || len(payload) == 0 || len(payload) > 32<<10 {
		return nil, errEd25519Authority
	}
	var metadata struct {
		Data struct {
			Name                 string `json:"name"`
			Type                 string `json:"type"`
			LatestVersion        int32  `json:"latest_version"`
			MinEncryptionVersion int32  `json:"min_encryption_version"`
			SupportsSigning      bool   `json:"supports_signing"`
			Exportable           *bool  `json:"exportable"`
			AllowPlaintextBackup *bool  `json:"allow_plaintext_backup"`
			DeletionAllowed      *bool  `json:"deletion_allowed"`
		} `json:"data"`
	}
	if a.client.Do(ctx, http.MethodGet, "transit/keys/"+a.key, nil, &metadata) != nil {
		return nil, errEd25519Authority
	}
	d := metadata.Data
	if d.Name != a.key || d.Type != "ed25519" || !d.SupportsSigning || d.LatestVersion < a.version || d.MinEncryptionVersion > a.version ||
		d.Exportable == nil || *d.Exportable || d.AllowPlaintextBackup == nil || *d.AllowPlaintextBackup || d.DeletionAllowed == nil || *d.DeletionAllowed {
		return nil, errEd25519Authority
	}
	request := struct {
		Input   string `json:"input"`
		Version int32  `json:"key_version"`
	}{base64.StdEncoding.EncodeToString(payload), a.version}
	var reply struct {
		Data struct {
			Signature string `json:"signature"`
		} `json:"data"`
	}
	if a.client.Do(ctx, http.MethodPost, "transit/sign/"+a.key, request, &reply) != nil || ctx.Err() != nil {
		return nil, errEd25519Authority
	}
	encoded, ok := strings.CutPrefix(reply.Data.Signature, "vault:v"+strconv.FormatInt(int64(a.version), 10)+":")
	sig, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if !ok || err != nil || base64.StdEncoding.EncodeToString(sig) != encoded || !ed25519.Verify(a.public, payload, sig) {
		return nil, errEd25519Authority
	}
	return sig, nil
}
