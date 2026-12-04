package apiserver

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/connectors/githubdiscovery"
)

func TestGitHubWebhookTR03RequiresFreshSignedBodyAndBindsInstallation(t *testing.T) {
	t.Parallel()
	key := []byte("synthetic-github-webhook-fixture")
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	var deliveries []githubdiscovery.InstallationDelivery
	handler, err := newGitHubInstallationWebhook(func(_ context.Context, appID int64, event githubdiscovery.InstallationDelivery) error {
		if appID != 77 || event.InstallationID != 101 || event.OwnerID != 501 {
			t.Fatal("unscoped installation delivery reached the database")
		}
		deliveries = append(deliveries, event)
		return nil
	}, 77, key, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	body := func(instant time.Time, appID int64) string {
		return fmt.Sprintf(`{"action":"removed","installation":{"id":101,"app_id":%d,"updated_at":%q,"account":{"id":501,"type":"Organization"}},"repositories_removed":[{"id":809}]}`, appID, instant.Format(time.RFC3339))
	}
	for _, test := range []struct {
		name, received, signed, id string
		status, count              int
	}{
		{"valid", body(now, 77), body(now, 77), "11111111-1111-4111-8111-111111111111", http.StatusAccepted, 1},
		{"same authenticated payload with a different delivery header", body(now, 77), body(now, 77), "22222222-2222-4222-8222-222222222222", http.StatusAccepted, 2},
		{"expired timestamp in signed body", body(now.Add(-time.Hour), 77), body(now.Add(-time.Hour), 77), "33333333-3333-4333-8333-333333333333", http.StatusAccepted, 2},
		{"replaced timestamp without signature", body(now, 77), body(now.Add(-time.Hour), 77), "44444444-4444-4444-8444-444444444444", http.StatusUnauthorized, 2},
		{"wrong app", body(now, 88), body(now, 88), "55555555-5555-4555-8555-555555555555", http.StatusUnauthorized, 2},
	} {
		t.Run(test.name, func(t *testing.T) {
			m := hmac.New(sha256.New, key)
			m.Write([]byte(test.signed))
			request := httptest.NewRequest(http.MethodPost, GitHubInstallationWebhookPath, strings.NewReader(test.received))
			request.Header.Set("Content-Type", "application/json")
			request.Header.Set("X-Hub-Signature-256", "sha256="+hex.EncodeToString(m.Sum(nil)))
			request.Header.Set("X-GitHub-Delivery", test.id)
			request.Header.Set("X-GitHub-Event", "installation_repositories")
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != test.status || len(deliveries) != test.count || response.Body.Len() != 0 {
				t.Fatalf("result status=%d admitted=%d body=%d", response.Code, len(deliveries), response.Body.Len())
			}
		})
	}
	if deliveries[0].BodyDigest != deliveries[1].BodyDigest || deliveries[0].DeliveryID == deliveries[1].DeliveryID {
		t.Fatal("unsigned delivery header changed the authenticated replay key")
	}
}
