package githubchecks

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"strings"
	"time"
)

const MaximumPullDeliveryBytes = 256 << 10

var deliveryUUID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

type PullDelivery struct {
	DeliveryID     string
	BodyDigest     string
	InstallationID int64
	RepositoryID   int64
	OwnerID        int64
	Number         int64
	HeadSHA        string
	BaseBranch     string
	ObservedAt     time.Time
}

// VerifyPullDelivery authenticates the raw GitHub event before exposing
// identifiers. Durable admission must deduplicate the authenticated digest
// independently of the external delivery header.
func VerifyPullDelivery(secret []byte, eventType, eventID, signature string, payload []byte, now time.Time) (PullDelivery, error) {
	if len(secret) < 16 || len(secret) > 512 || len(payload) == 0 || len(payload) > MaximumPullDeliveryBytes || now.IsZero() || !deliveryUUID.MatchString(eventID) {
		return PullDelivery{}, ErrDenied
	}
	encoded, present := strings.CutPrefix(signature, "sha256=")
	if !present || len(encoded) != 2*sha256.Size {
		return PullDelivery{}, ErrDenied
	}
	mac, err := hex.DecodeString(encoded)
	if err != nil {
		return PullDelivery{}, ErrDenied
	}
	hasher := hmac.New(sha256.New, secret)
	_, _ = hasher.Write(payload)
	if !hmac.Equal(mac, hasher.Sum(nil)) {
		return PullDelivery{}, ErrDenied
	}
	if eventType != "pull_request" {
		return PullDelivery{}, ErrIgnoredDelivery
	}
	var body struct {
		Action  string `json:"action"`
		Number  int64  `json:"number"`
		Changes struct {
			Base *struct {
				Ref *struct {
					From string `json:"from"`
				} `json:"ref"`
			} `json:"base"`
		} `json:"changes"`
		Installation struct {
			ID int64 `json:"id"`
		} `json:"installation"`
		Repository struct {
			ID    int64 `json:"id"`
			Owner struct {
				ID int64 `json:"id"`
			} `json:"owner"`
		} `json:"repository"`
		Pull struct {
			State     string       `json:"state"`
			Number    int64        `json:"number"`
			UpdatedAt time.Time    `json:"updated_at"`
			Base      pullEndpoint `json:"base"`
			Head      pullEndpoint `json:"head"`
		} `json:"pull_request"`
	}
	if json.Unmarshal(payload, &body) != nil {
		return PullDelivery{}, ErrDenied
	}
	allowed := body.Action == "opened" || body.Action == "synchronize" || body.Action == "reopened" || body.Action == "ready_for_review" ||
		body.Action == "edited" && body.Changes.Base != nil && body.Changes.Base.Ref != nil && validBranch(body.Changes.Base.Ref.From) && body.Changes.Base.Ref.From != body.Pull.Base.Ref
	if !allowed || body.Pull.UpdatedAt.Before(now.Add(-15*time.Minute)) || body.Pull.UpdatedAt.After(now.Add(time.Minute)) {
		return PullDelivery{}, ErrIgnoredDelivery
	}
	if body.Pull.State != "open" || body.Number != body.Pull.Number || !validID(body.Number) || !validID(body.Installation.ID) || !validID(body.Repository.ID) ||
		!validID(body.Repository.Owner.ID) || body.Pull.Base.Repository.ID != body.Repository.ID || body.Pull.Head.Repository.ID != body.Repository.ID ||
		body.Pull.Base.Repository.Owner.ID != body.Repository.Owner.ID || body.Pull.Head.Repository.Owner.ID != body.Repository.Owner.ID ||
		!validBranch(body.Pull.Base.Ref) || !validBranch(body.Pull.Head.Ref) || !gitSHA.MatchString(body.Pull.Base.SHA) || !gitSHA.MatchString(body.Pull.Head.SHA) {
		return PullDelivery{}, ErrDenied
	}
	digest := sha256.Sum256(payload)
	return PullDelivery{DeliveryID: eventID, BodyDigest: hex.EncodeToString(digest[:]), InstallationID: body.Installation.ID, RepositoryID: body.Repository.ID,
		OwnerID: body.Repository.Owner.ID, Number: body.Number, HeadSHA: body.Pull.Head.SHA, BaseBranch: body.Pull.Base.Ref, ObservedAt: body.Pull.UpdatedAt.UTC()}, nil
}
