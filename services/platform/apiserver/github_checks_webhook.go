//go:build !siteworker

package apiserver

import (
	"bytes"
	"context"
	"errors"
	"io"
	"mime"
	"net/http"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/connectors/githubchecks"
)

const GitHubPullRequestWebhookPath = "/api/v1/webhooks/github-pull-request"
const recordGitHubPullDeliverySQL = `SELECT zasp_code_cloud.record_github_check_delivery($1,$2,$3,$4,$5::uuid,$6,$7,$8,$9,$10)`

func NewGitHubPullRequestWebhook(database *PostgresJSONDatabase, appID int64, secret []byte, now func() time.Time) (http.Handler, error) {
	if database == nil {
		return nil, ErrRepositoryConfiguration
	}
	return newGitHubPullRequestWebhook(database.recordGitHubPullDelivery, appID, secret, now)
}

func newGitHubPullRequestWebhook(record func(context.Context, int64, githubchecks.PullDelivery) error, appID int64, secret []byte, now func() time.Time) (http.Handler, error) {
	if record == nil || appID < 1 || appID >= 1<<53 || len(secret) < 16 || len(secret) > 512 || now == nil || now().IsZero() {
		return nil, ErrRepositoryConfiguration
	}
	key := bytes.Clone(secret)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.URL.Path != GitHubPullRequestWebhookPath || r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || media != "application/json" || len(r.Header.Values("Content-Type")) != 1 || r.Body == nil || len(r.Header.Values("X-Hub-Signature-256")) != 1 || len(r.Header.Values("X-GitHub-Event")) != 1 || len(r.Header.Values("X-GitHub-Delivery")) != 1 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, githubchecks.MaximumPullDeliveryBytes))
		defer clear(body)
		if err != nil {
			var limit *http.MaxBytesError
			if errors.As(err, &limit) {
				w.WriteHeader(http.StatusRequestEntityTooLarge)
				return
			}
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		proof, err := githubchecks.VerifyPullDelivery(key, r.Header.Get("X-GitHub-Event"), r.Header.Get("X-GitHub-Delivery"), r.Header.Get("X-Hub-Signature-256"), body, now())
		if errors.Is(err, githubchecks.ErrIgnoredDelivery) {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		if err != nil {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if record(r.Context(), appID, proof) != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusAccepted)
	}), nil
}

func (database *PostgresJSONDatabase) recordGitHubPullDelivery(ctx context.Context, app int64, event githubchecks.PullDelivery) error {
	if ctx == nil || ctx.Err() != nil {
		return ErrRepositoryOperation
	}
	database.mu.RLock()
	defer database.mu.RUnlock()
	if database.closed || nilInterface(database.driver) {
		return ErrRepositoryUnavailable
	}
	var accepted bool
	if err := database.driver.QueryRow(ctx, recordGitHubPullDeliverySQL, app, event.InstallationID, event.OwnerID, event.RepositoryID, event.DeliveryID,
		event.BodyDigest, event.Number, event.HeadSHA, event.BaseBranch, event.ObservedAt).Scan(&accepted); err != nil {
		return classifyPostgresError(err)
	}
	return nil
}
