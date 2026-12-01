package gcpdiscovery

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/connectors/collection"
	"github.com/zasp-ai/zasp-sec/services/platform/connectors/nango"
)

const NangoIntegrationID = nango.GoogleServiceAccountConnectorKey

var gcpNangoHost = regexp.MustCompile(`^(?:cloudresourcemanager|(?:[a-z][a-z0-9-]{1,39}-)?(?:aiplatform|dialogflow)|discoveryengine(?:\.(?:us|eu)\.rep)?|run|cloudfunctions|iam|logging|modelarmor(?:\.[a-z][a-z0-9-]{1,39}\.rep)?)\.googleapis\.com$`)
var gcpNangoIAMPolicyPath = regexp.MustCompile(`^/v3/(?:organizations|folders|projects)/[a-z0-9][a-z0-9-]{0,29}:getIamPolicy$`)

type NangoProxy interface {
	Do(context.Context, nango.Request) (nango.ProxyResponse, error)
}

func NewProductionNangoProxy(config nango.Config, secrets nango.ServiceSecretResolver, resolver nango.DNSResolver, providerTimeout time.Duration) (*nango.Adapter, *nango.ProductionProxyClient, error) {
	timeout := min(providerTimeout, 10*time.Second)
	client, err := nango.NewProductionProxyClient(secrets, timeout)
	if err != nil {
		return nil, nil, err
	}
	proxy, err := newNangoProxy(config, resolver, client, timeout)
	if err != nil {
		_ = client.Close()
		return nil, nil, err
	}
	return proxy, client, nil
}

func newNangoProxy(config nango.Config, resolver nango.DNSResolver, client nango.ProxyClient, timeout time.Duration) (*nango.Adapter, error) {
	listQuery := []string{"pageSize", "pageToken"}
	config.Entries = []nango.Entry{{Key: NangoIntegrationID, AuthMode: "oauth", HostPattern: gcpNangoHost, HostSuffixes: []string{".googleapis.com"}, Rules: []nango.Rule{
		{Method: http.MethodGet, PathPrefix: "/v1/projects/", QueryKeys: listQuery},
		{Method: http.MethodGet, PathPrefix: "/v1alpha/projects/", QueryKeys: listQuery},
		{Method: http.MethodGet, PathPrefix: "/v2/projects/", QueryKeys: listQuery},
		{Method: http.MethodGet, PathPrefix: "/v3/projects/", QueryKeys: listQuery},
		{Method: http.MethodGet, PathPrefix: "/v3/projects:search", QueryKeys: []string{"pageSize", "pageToken", "query"}},
		{Method: http.MethodGet, PathPrefix: "/v3/folders/"},
		{Method: http.MethodGet, PathPrefix: "/v3/organizations/"},
		{Method: http.MethodPost, PathPrefix: "/v2/entries:list"},
		{Method: http.MethodPost, PathPrefix: "/v3/projects/"},
		{Method: http.MethodPost, PathPrefix: "/v3/folders/"},
		{Method: http.MethodPost, PathPrefix: "/v3/organizations/"},
	}}}
	return nango.NewAdapter(config, resolver, client, timeout)
}

func ValidNangoReference(value string) bool {
	return nango.ValidConnectionReference(value)
}

func (api *GCPCollectionAPI) doNangoRequest(request *http.Request, reference string, body []byte) (*http.Response, error) {
	host, method, path := request.URL.Hostname(), request.Method, request.URL.Path
	if api.nango == nil || !gcpNangoHost.MatchString(host) || !validNangoDiscoveryRequest(host, method, path, body) || request.URL.EscapedPath() != path {
		return nil, ErrInvalid
	}
	if err := collection.CheckEffectBoundary(request.Context()); err != nil {
		return nil, err
	}
	query, err := url.ParseQuery(request.URL.RawQuery)
	if err != nil {
		return nil, ErrInvalid
	}
	response, err := api.nango.Do(request.Context(), nango.Request{ConnectorKey: NangoIntegrationID, ConnectionReference: reference, Host: host, Method: method, Path: path, Query: query, Body: body})
	code, payload := response.StatusCode, response.Body
	var retryAfter string
	if err != nil {
		var status *nango.StatusError
		if !errors.As(err, &status) {
			return nil, err
		}
		code, retryAfter = status.StatusCode, status.RetryAfter
		if status.GoogleServiceDisabled {
			payload = []byte(`{"error":{"details":[{"domain":"googleapis.com","reason":"SERVICE_DISABLED"}]}}`)
		}
	}
	return &http.Response{StatusCode: code, Header: http.Header{"Retry-After": {retryAfter}}, Body: io.NopCloser(bytes.NewReader(payload))}, nil
}

func validNangoDiscoveryRequest(host, method, path string, body []byte) bool {
	switch method {
	case http.MethodGet:
		return len(body) == 0
	case http.MethodPost:
		if host == gcpResourceManagerHost {
			return gcpNangoIAMPolicyPath.MatchString(path) && bytes.Equal(body, []byte(`{"options":{"requestedPolicyVersion":3}}`))
		}
		return host == gcpLoggingHost && path == "/v2/entries:list" && len(body) > 0
	default:
		return false
	}
}

func (api *GCPCollectionAPI) performProviderRequest(request *http.Request, credential, body []byte) (*http.Response, error) {
	if ValidNangoReference(string(credential)) {
		return api.doNangoRequest(request, string(credential), body)
	}
	if credential != nil {
		request.Header.Set("Authorization", "Bearer "+string(credential))
	}
	return doGCPRequest(api.client, request)
}
