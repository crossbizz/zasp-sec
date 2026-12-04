package main

import (
	"bytes"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/apiserver"
)

func mountGitHubPullRequestWebhook(next http.Handler, config RuntimeConfig, database apiserver.JSONDatabase) (http.Handler, error) {
	if config.GitHubChecksWebhookSecretFile == "" && config.GitHubChecksReadAppID == "" {
		return next, nil
	}
	app, err := strconv.ParseInt(config.GitHubChecksReadAppID, 10, 64)
	db, native := database.(*apiserver.PostgresJSONDatabase)
	path := config.GitHubChecksWebhookSecretFile
	if next == nil || err != nil || app < 1 || app >= 1<<53 || config.GitHubChecksReadAppID != strconv.FormatInt(app, 10) || config.GitHubChecksReadAppID == config.GitHubAppID ||
		config.GitHubChecksReadAppID == config.GitHubFixAppID || !native || db == nil || !db.CurrentAuthorizationRequired() || !filepath.IsAbs(path) || filepath.Clean(path) != path ||
		path == config.GitHubWebhookSecretFile {
		return nil, errRuntimeUnavailable
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, errRuntimeUnavailable
	}
	secret, err := io.ReadAll(io.LimitReader(file, 515))
	defer clear(secret)
	closeErr := file.Close()
	if err != nil || closeErr != nil || len(secret) > 514 {
		return nil, errRuntimeUnavailable
	}
	secret = bytes.TrimRight(secret, "\r\n")
	webhook, err := apiserver.NewGitHubPullRequestWebhook(db, app, secret, time.Now)
	if err != nil {
		return nil, errRuntimeUnavailable
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r != nil && r.URL != nil && r.URL.Path == apiserver.GitHubPullRequestWebhookPath {
			webhook.ServeHTTP(w, r)
			return
		}
		next.ServeHTTP(w, r)
	}), nil
}
