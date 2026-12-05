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

func configuredGitHubInstallationWebhook(config RuntimeConfig, database apiserver.JSONDatabase) (http.Handler, error) {
	if config.GitHubWebhookSecretFile == "" {
		return nil, nil
	}
	db, supported := database.(*apiserver.PostgresJSONDatabase)
	appID, err := strconv.ParseInt(config.GitHubAppID, 10, 64)
	if !supported || db == nil || err != nil || config.GitHubNangoAppSlug == "" || !filepath.IsAbs(config.GitHubWebhookSecretFile) {
		return nil, errRuntimeUnavailable
	}
	file, err := os.Open(config.GitHubWebhookSecretFile)
	if err != nil {
		return nil, errRuntimeUnavailable
	}
	secret, err := io.ReadAll(io.LimitReader(file, 514))
	defer clear(secret)
	closeErr := file.Close()
	if err != nil || closeErr != nil || len(secret) > 513 {
		return nil, errRuntimeUnavailable
	}
	return apiserver.NewGitHubInstallationWebhook(db, appID, bytes.TrimRight(secret, "\r\n"), func() time.Time { return time.Now().UTC() })
}
