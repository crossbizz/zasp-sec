package githubchecks

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestTP04PullDeliveryAuthenticatesScopeAndLinksDigestAcrossReplay(t *testing.T) {
	secret := []byte("synthetic pull advisory webhook fixture")
	const firstID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	const changedID = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
	base, head := strings.Repeat("c", 40), strings.Repeat("d", 40)
	signedBody := func(observed time.Time, headRepo int) []byte {
		return []byte(fmt.Sprintf(`{"action":"synchronize","installation":{"id":210},"repository":{"id":101,"owner":{"id":55}},"number":7,"pull_request":{"number":7,"state":"open","updated_at":%q,"base":{"ref":"main","sha":%q,"repo":{"id":101,"owner":{"id":55}}},"head":{"ref":"feature/one","sha":%q,"repo":{"id":%d,"owner":{"id":55}}}}}`,
			observed.Format(time.RFC3339), base, head, headRepo))
	}
	sign := func(payload []byte) string {
		mac := hmac.New(sha256.New, secret)
		_, _ = mac.Write(payload)
		return "sha256=" + hex.EncodeToString(mac.Sum(nil))
	}
	good := signedBody(fixtureNow, 101)
	original, err := VerifyPullDelivery(secret, "pull_request", firstID, sign(good), good, fixtureNow)
	if err != nil || original.InstallationID != 210 || original.RepositoryID != 101 || original.OwnerID != 55 || original.Number != 7 || original.HeadSHA != head || original.BaseBranch != "main" {
		t.Fatalf("invalid signed proof: %+v, %v", original, err)
	}
	replay, err := VerifyPullDelivery(secret, "pull_request", changedID, sign(good), good, fixtureNow)
	if err != nil || replay.BodyDigest != original.BodyDigest || replay.DeliveryID == original.DeliveryID {
		t.Fatal("the unsigned delivery header changed the authenticated replay identity")
	}
	if _, err := VerifyPullDelivery(secret, "pull_request", firstID, sign(good), signedBody(fixtureNow, 102), fixtureNow); !errors.Is(err, ErrDenied) {
		t.Fatal("tampered event passed verification")
	}
	fork := signedBody(fixtureNow, 102)
	if _, err := VerifyPullDelivery(secret, "pull_request", firstID, sign(fork), fork, fixtureNow); !errors.Is(err, ErrDenied) {
		t.Fatal("a signed fork event crossed the scoped repository boundary")
	}
	stale := signedBody(fixtureNow.Add(-time.Hour), 101)
	if _, err := VerifyPullDelivery(secret, "pull_request", firstID, sign(stale), stale, fixtureNow); !errors.Is(err, ErrIgnoredDelivery) {
		t.Fatal("stale proof was eligible for durable admission")
	}
}
