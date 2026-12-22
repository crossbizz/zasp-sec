package openbaokv

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strconv"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/openbaoclient"
)

// Application records live on a separate KV v2 mount with independent retention.
// Like connector records their value is base64 encoded. Only the current version
// is read. A failed read never falls back to a different authority.
func ReadApplication(ctx context.Context, getenv func(string) string, root, name string, timeout time.Duration) ([]byte, string, error) {
	config := Config{Provider: getenv("ZASP_SECRETS_PROVIDER"), Client: openbaoclient.FromEnvironment(getenv), Mount: getenv("ZASP_OPENBAO_APP_KV_MOUNT")}
	if config.Mount == getenv("ZASP_OPENBAO_KV_MOUNT") {
		return nil, "", openbaoclient.ErrUnavailable
	}
	store, err := New(config, root, timeout)
	if err != nil {
		return nil, "", openbaoclient.ErrUnavailable
	}
	defer store.CloseIdleConnections()
	path, err := store.path(name)
	if err != nil {
		return nil, "", err
	}
	var result struct {
		Data struct {
			Data     record
			Metadata struct {
				Version      int
				CreatedTime  string `json:"created_time"`
				DeletionTime string `json:"deletion_time"`
				Destroyed    bool
			}
		}
	}
	err = store.client.Do(ctx, http.MethodGet, path, nil, &result)
	r, metadata := result.Data.Data, result.Data.Metadata
	_, timeErr := time.Parse(time.RFC3339Nano, metadata.CreatedTime)
	if err != nil || timeErr != nil || metadata.Version < 1 || metadata.DeletionTime != "" || metadata.Destroyed || r.Deleted || len(r.Value) == 0 || len(r.Value) > 32<<10 {
		clear(r.Value)
		return nil, "", openbaoclient.ErrUnavailable
	}
	// Include creation time so deleting and recreating KV metadata cannot
	// silently reuse the same target credential version.
	id := sha256.Sum256([]byte(path + "\x00" + strconv.Itoa(metadata.Version) + "\x00" + metadata.CreatedTime))
	return r.Value, hex.EncodeToString(id[:]), nil
}
