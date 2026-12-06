package transit

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"testing"
)

type ed25519TestClient func(string, string, any, any) error

func (c ed25519TestClient) Do(_ context.Context, method, path string, in, out any) error {
	return c(method, path, in, out)
}

func TestEd25519TransitPinsApprovedKeyVersion(t *testing.T) {
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	const key = "09e6ea35-7fd2-40a0-bf7d-8f41c1716587"
	const data = "device policy snapshot"
	metadata := `{"data":{"name":"` + key + `","type":"ed25519","latest_version":2,"min_encryption_version":0,"supports_signing":true,"exportable":false,"allow_plaintext_backup":false,"deletion_allowed":false}}`
	version := "1"
	signer, err := NewEd25519(ed25519TestClient(func(method, path string, input, reply any) error {
		if method == http.MethodGet && path == "transit/keys/"+key {
			return json.Unmarshal([]byte(metadata), reply)
		}
		if method != http.MethodPost || path != "transit/sign/"+key {
			t.Fatalf("unexpected Transit request %s %s", method, path)
		}
		raw, err := json.Marshal(input)
		if err != nil || string(raw) != `{"input":"`+base64.StdEncoding.EncodeToString([]byte(data))+`","key_version":1}` {
			t.Fatalf("signing input %s, %v", raw, err)
		}
		sig := base64.StdEncoding.EncodeToString(ed25519.Sign(private, []byte(data)))
		return json.Unmarshal([]byte(`{"data":{"signature":"vault:v`+version+`:`+sig+`"}}`), reply)
	}), key, 1, public)
	if err != nil {
		t.Fatal(err)
	}
	if received, err := signer.Sign(context.Background(), []byte(data)); err != nil || !ed25519.Verify(public, []byte(data), received) {
		t.Fatalf("signature rejected: %v", err)
	}
	version = "2"
	if _, err := signer.Sign(context.Background(), []byte(data)); err == nil {
		t.Fatal("a different key version was accepted")
	}
	version = "1"
	metadata = `{"data":{"name":"` + key + `","type":"ed25519","latest_version":2,"supports_signing":true,"exportable":true,"allow_plaintext_backup":false,"deletion_allowed":false}}`
	if _, err := signer.Sign(context.Background(), []byte(data)); err == nil {
		t.Fatal("an exportable key was accepted")
	}
}
