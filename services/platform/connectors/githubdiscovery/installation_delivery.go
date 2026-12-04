package githubdiscovery

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"slices"
	"strings"
	"time"
)

const MaximumInstallationDeliveryBytes = 1 << 20

const InstallationDeliveryWindow = 15 * time.Minute

var githubDeliveryID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// InstallationDelivery is a verified notification for an existing GitHub
// App. Reconcile through authenticated provider reads before changing grants.
// Store both the delivery ID and signed body digest when scheduling a read.
type InstallationDelivery struct {
	DeliveryID, BodyDigest  string
	InstallationID, OwnerID int64
	RemovedRepositoryIDs    []int64
	Action                  string
	ObservedAt              time.Time
}

// VerifyInstallationDelivery accepts notifications for one configured App.
// The key is the App's GitHub webhook secret. Treat the delivery header as an
// additional replay identifier because the GitHub signature covers the body.
func VerifyInstallationDelivery(secret []byte, appID int64, event, deliveryID, signature string, body []byte) (InstallationDelivery, error) {
	if len(secret) < 16 || len(secret) > 512 || !validGitHubNumericID(appID) || !githubDeliveryID.MatchString(deliveryID) || len(body) == 0 || len(body) > MaximumInstallationDeliveryBytes || len(signature) != len("sha256=")+2*sha256.Size {
		return InstallationDelivery{}, ErrInvalid
	}
	signed, ok := strings.CutPrefix(signature, "sha256=")
	if !ok {
		return InstallationDelivery{}, ErrInvalid
	}
	decoded, err := hex.DecodeString(signed)
	if err != nil {
		return InstallationDelivery{}, ErrInvalid
	}
	mac := hmac.New(sha256.New, secret)
	mac.Write(body)
	if !hmac.Equal(mac.Sum(nil), decoded) {
		return InstallationDelivery{}, ErrProvider
	}
	var payload struct {
		Action       string `json:"action"`
		Installation struct {
			ID          int64      `json:"id"`
			AppID       int64      `json:"app_id"`
			UpdatedAt   time.Time  `json:"updated_at"`
			SuspendedAt *time.Time `json:"suspended_at"`
			Account     struct {
				ID   int64  `json:"id"`
				Type string `json:"type"`
			} `json:"account"`
		} `json:"installation"`
		Removed []struct {
			ID int64 `json:"id"`
		} `json:"repositories_removed"`
	}
	if !decodeInstallationResponse(body, &payload) || payload.Installation.AppID != appID || !validGitHubNumericID(payload.Installation.ID) ||
		!validGitHubNumericID(payload.Installation.Account.ID) || payload.Installation.Account.Type != "Organization" || len(payload.Removed) > 10_000 {
		return InstallationDelivery{}, ErrProvider
	}
	switch event {
	case "installation":
		switch payload.Action {
		case "created", "deleted", "suspend", "unsuspend", "new_permissions_accepted":
		default:
			return InstallationDelivery{}, ErrInvalid
		}
		if len(payload.Removed) != 0 {
			return InstallationDelivery{}, ErrInvalid
		}
	case "installation_repositories":
		if payload.Action != "added" && payload.Action != "removed" {
			return InstallationDelivery{}, ErrInvalid
		}
	default:
		return InstallationDelivery{}, ErrInvalid
	}
	removed := make([]int64, 0, len(payload.Removed))
	for _, repository := range payload.Removed {
		if !validGitHubNumericID(repository.ID) {
			return InstallationDelivery{}, ErrProvider
		}
		removed = append(removed, repository.ID)
	}
	slices.Sort(removed)
	removed = slices.Compact(removed)
	digest := sha256.Sum256(body)
	observed := payload.Installation.UpdatedAt
	if payload.Action == "suspend" && payload.Installation.SuspendedAt != nil && payload.Installation.SuspendedAt.After(observed) {
		observed = *payload.Installation.SuspendedAt
	}
	return InstallationDelivery{DeliveryID: deliveryID, BodyDigest: hex.EncodeToString(digest[:]), InstallationID: payload.Installation.ID,
		OwnerID: payload.Installation.Account.ID, RemovedRepositoryIDs: removed, Action: payload.Action, ObservedAt: observed.UTC()}, nil
}

func (delivery InstallationDelivery) Fresh(now time.Time) bool {
	return !delivery.ObservedAt.IsZero() && !now.IsZero() && !delivery.ObservedAt.Before(now.Add(-InstallationDeliveryWindow)) && !delivery.ObservedAt.After(now.Add(time.Minute))
}

func validGitHubNumericID(id int64) bool {
	return id > 0 && id <= 1<<53
}
