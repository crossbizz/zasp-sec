package githubdiscovery

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"testing"
)

func TestInstallationDeliveryTR03SignedReplayIdentity(t *testing.T) {
	t.Parallel()
	secret := []byte("synthetic-webhook-fixture")
	body := []byte(`{"action":"removed","installation":{"id":100,"app_id":200,"account":{"id":300,"type":"Organization"}},"repositories_removed":[{"id":501},{"id":500}]}`)
	mac := hmac.New(sha256.New, secret)
	mac.Write(body)
	signature := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	delivery := "11111111-1111-4111-8111-111111111111"
	first, err := VerifyInstallationDelivery(secret, 200, "installation_repositories", delivery, signature, body)
	if err != nil || first.DeliveryID != delivery || first.InstallationID != 100 || first.OwnerID != 300 || !slices.Equal(first.RemovedRepositoryIDs, []int64{500, 501}) {
		t.Fatalf("verified event = %#v / %v", first, err)
	}
	redelivered, err := VerifyInstallationDelivery(secret, 200, "installation_repositories", "22222222-2222-4222-8222-222222222222", signature, body)
	if err != nil || redelivered.BodyDigest != first.BodyDigest {
		t.Fatal("changing an unsigned delivery identifier changed the signed-body replay identity")
	}
	for _, invalid := range []struct {
		name, event, signature string
		body                   []byte
		app                    int64
	}{
		{"missing signature", "installation_repositories", "", body, 200},
		{"wrong event", "installation", signature, body, 200},
		{"wrong app", "installation_repositories", signature, body, 201},
		{"changed body", "installation_repositories", signature, append(append([]byte(nil), body...), ' '), 200},
	} {
		t.Run(invalid.name, func(t *testing.T) {
			if _, err := VerifyInstallationDelivery(secret, invalid.app, invalid.event, delivery, invalid.signature, invalid.body); err == nil {
				t.Fatal("accepted invalid delivery")
			}
		})
	}
}
