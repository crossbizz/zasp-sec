package apiserver

import (
	"context"
	"net/http"

	"github.com/zasp-ai/zasp-sec/services/platform/connectors/nango"
	platformintegration "github.com/zasp-ai/zasp-sec/services/platform/integration"
)

// NangoCatalogCapabilities uses the deployment's current Nango inventory to
// resolve the available cloud, SaaS and managed OAuth connections.
type NangoCatalogCapabilities struct {
	CombinedConnectorCapabilities
	AllowEmulatedAWSSetup bool
	GitHubNangoEnabled    bool
}

type nangoCatalogRequestKey struct{}
type nangoCatalogSnapshot map[string]string

func (c NangoCatalogCapabilities) nangoCloudManifest(ctx context.Context, key string) (platformintegration.ConnectorManifest, bool) {
	configured, _ := c.ConfiguredNangoIntegrations(ctx)
	var present bool
	switch key {
	case "aws":
		present = nango.AWSIntegrationKey(configured) != ""
	case "gcp":
		present = configured["google-service-account"] == "google-service-account"
	}
	if !present || !c.ConnectorAvailable(ctx, key) {
		return platformintegration.ConnectorManifest{}, false
	}
	return platformintegration.NangoCloudManifest(key)
}

func (c NangoCatalogCapabilities) nangoGitHubAvailable(ctx context.Context) bool {
	if !c.GitHubNangoEnabled {
		return false
	}
	configured, _ := c.ConfiguredNangoIntegrations(ctx)
	return configured[nango.GitHubDiscoveryConnectorKey] == nango.GitHubDiscoveryConnectorKey && c.ConnectorAvailable(ctx, "github")
}

func (c NangoCatalogCapabilities) ConfiguredNangoIntegrations(ctx context.Context) (map[string]string, bool) {
	if configured, ok := ctx.Value(nangoCatalogRequestKey{}).(nangoCatalogSnapshot); ok {
		return configured, c.SaaSSignInEnabled
	}
	return c.CombinedConnectorCapabilities.ConfiguredNangoIntegrations(ctx)
}

func (c NangoCatalogCapabilities) ConnectorAvailable(ctx context.Context, key string) bool {
	if key == "slack" {
		if configured, ok := ctx.Value(nangoCatalogRequestKey{}).(nangoCatalogSnapshot); ok && configured[key] != key {
			return false
		}
	}
	return c.CombinedConnectorCapabilities.ConnectorAvailable(ctx, key)
}

// CatalogSurface reads the configured providers once per authorized catalog
// request. The existing handler applies its query filters to the same snapshot.
func (c NangoCatalogCapabilities) CatalogSurface(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		routed, routedOK := RoutedOperationFromRequest(r)
		_, authenticated := IdentityFromRequest(r)
		if !authenticated || !routedOK || routed.OperationID != "listIntegrationCatalog" || r.Method != http.MethodGet {
			next.ServeHTTP(w, r)
			return
		}
		if _, valid := exactWorkflowQuery(r.URL.RawQuery, map[string]int{"q": 128, "category": 63, "data_type": 63, "action": 63, "auth_mode": 63}); !valid {
			next.ServeHTTP(w, r)
			return
		}
		var configured nangoCatalogSnapshot
		if c.ListNangoIntegrations != nil {
			values, err := c.ListNangoIntegrations(r.Context())
			if err != nil || values == nil {
				writeProductionError(w, r, ErrRepositoryUnavailable)
				return
			}
			configured = values
		}
		ctx := context.WithValue(r.Context(), nangoCatalogRequestKey{}, configured)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}
