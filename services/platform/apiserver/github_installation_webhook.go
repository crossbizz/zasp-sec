package apiserver

import (
	"bytes"
	"context"
	"io"
	"mime"
	"net/http"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/connectors/githubdiscovery"
)

const GitHubInstallationWebhookPath = "/api/v1/webhooks/github-installation"
const githubRecordDeliverySQL = `SELECT zasp_code_cloud.record_github_installation_event($1,$2,$3,$4::uuid,$5,$6,$7,$8)`

func NewGitHubInstallationWebhook(db *PostgresJSONDatabase, appID int64, secret []byte, now func() time.Time) (http.Handler, error) {
	if db == nil {
		return nil, ErrRepositoryConfiguration
	}
	return newGitHubInstallationWebhook(db.recordGitHubInstallationDelivery, appID, secret, now)
}

func newGitHubInstallationWebhook(record func(context.Context, int64, githubdiscovery.InstallationDelivery) error, appID int64, secret []byte, now func() time.Time) (http.Handler, error) {
	if record == nil || appID < 1 || appID > 1<<53 || len(secret) < 16 || len(secret) > 512 || now == nil || now().IsZero() {
		return nil, ErrRepositoryConfiguration
	}
	key := bytes.Clone(secret)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.URL.Path != GitHubInstallationWebhookPath || r.URL.RawPath != "" || r.URL.RawQuery != "" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || media != "application/json" || len(r.Header.Values("X-Hub-Signature-256")) != 1 || len(r.Header.Values("X-GitHub-Event")) != 1 || len(r.Header.Values("X-GitHub-Delivery")) != 1 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, githubdiscovery.MaximumInstallationDeliveryBytes))
		defer clear(body)
		if err != nil {
			w.WriteHeader(http.StatusRequestEntityTooLarge)
			return
		}
		delivery, err := githubdiscovery.VerifyInstallationDelivery(key, appID, r.Header.Get("X-GitHub-Event"), r.Header.Get("X-GitHub-Delivery"), r.Header.Get("X-Hub-Signature-256"), body)
		if err != nil {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if delivery.Fresh(now()) && record(r.Context(), appID, delivery) != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusAccepted)
	}), nil
}

func (database *PostgresJSONDatabase) recordGitHubInstallationDelivery(ctx context.Context, appID int64, event githubdiscovery.InstallationDelivery) error {
	if ctx == nil || ctx.Err() != nil {
		return ErrRepositoryOperation
	}
	database.mu.RLock()
	defer database.mu.RUnlock()
	if database.closed || nilInterface(database.driver) {
		return ErrRepositoryUnavailable
	}
	var accepted bool
	if err := database.driver.QueryRow(ctx, githubRecordDeliverySQL, appID, event.InstallationID, event.OwnerID, event.DeliveryID, event.BodyDigest, event.Action, event.ObservedAt, event.RemovedRepositoryIDs).Scan(&accepted); err != nil {
		return classifyPostgresError(err)
	}
	return nil
}
