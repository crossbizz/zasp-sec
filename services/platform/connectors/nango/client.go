package nango

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/connectors/collection"
)

const maximumProxyResponseBytes = 1 << 20
const GoogleServiceAccountConnectorKey = "google-service-account"

var connectionReferencePattern = regexp.MustCompile(`^ref:nango/connection/([0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12})$`)

func ValidConnectionReference(reference string) bool {
	return connectionReferencePattern.MatchString(reference)
}

type ServiceSecretResolver interface {
	Resolve(context.Context, string) ([]byte, error)
}

type ProductionProxyClient struct {
	resolver ServiceSecretResolver
	client   *http.Client
}

func NewProductionProxyClient(resolver ServiceSecretResolver, timeout time.Duration) (*ProductionProxyClient, error) {
	if resolver == nil || timeout < 100*time.Millisecond || timeout > 10*time.Second {
		return nil, ErrInvalid
	}
	transport := &http.Transport{
		Proxy:                  nil,
		DialContext:            (&net.Dialer{Timeout: 3 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		ForceAttemptHTTP2:      true,
		TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout:    3 * time.Second,
		ResponseHeaderTimeout:  timeout,
		MaxResponseHeaderBytes: 1 << 20,
	}
	return newProductionProxyClientWithHTTP(resolver, &http.Client{
		Transport: transport,
		Timeout:   timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	})
}

// NewProxyClientWithHTTP builds the proxy client over a caller's HTTP client.
// It exists for a stand-in Nango server in tests; production composes
// NewProductionProxyClient. The client must have a transport, a timeout of
// 100 milliseconds to 10 seconds and must not follow redirects.
func NewProxyClientWithHTTP(resolver ServiceSecretResolver, client *http.Client) (*ProductionProxyClient, error) {
	return newProductionProxyClientWithHTTP(resolver, client)
}

func newProductionProxyClientWithHTTP(resolver ServiceSecretResolver, client *http.Client) (*ProductionProxyClient, error) {
	if resolver == nil || client == nil || client.Transport == nil || client.Timeout < 100*time.Millisecond || client.Timeout > 10*time.Second || client.CheckRedirect == nil {
		return nil, ErrInvalid
	}
	return &ProductionProxyClient{resolver: resolver, client: client}, nil
}

func (client *ProductionProxyClient) Proxy(ctx context.Context, request ProxyRequest) (ProxyResponse, error) {
	connection := connectionReferencePattern.FindStringSubmatch(request.ConnectionReference)
	if client == nil || client.resolver == nil || client.client == nil || ctx == nil || ctx.Err() != nil ||
		!validBaseURL(request.NangoBaseURL) || !referencePattern.MatchString(request.ServiceSecretReference) ||
		!environmentPattern.MatchString(request.Environment) || !keyPattern.MatchString(request.ConnectorKey) ||
		len(connection) != 2 || !validProviderHost(request.ProviderHost) || !validProxyPath(request.Path) ||
		!validCanonicalRawQuery(request.ConnectorKey, request.RawQuery) || request.Method != http.MethodGet && request.Method != http.MethodPost || len(request.Body) > 64<<10 || containsSecret(request.Body) {
		return ProxyResponse{}, ErrInvalid
	}
	base, err := url.Parse(request.NangoBaseURL)
	if err != nil {
		return ProxyResponse{}, ErrInvalid
	}
	base.Path = "/proxy" + request.Path
	base.RawQuery = request.RawQuery
	secret, err := client.resolver.Resolve(ctx, request.ServiceSecretReference)
	if err != nil || !validServiceSecret(secret) {
		clear(secret)
		return ProxyResponse{}, ErrProxy
	}
	httpRequest, err := http.NewRequestWithContext(ctx, request.Method, base.String(), bytes.NewReader(request.Body))
	if err != nil {
		clear(secret)
		return ProxyResponse{}, ErrProxy
	}
	httpRequest.Header.Set("Authorization", "Bearer "+string(secret))
	httpRequest.Header.Set("Connection-Id", connection[1])
	httpRequest.Header.Set("Provider-Config-Key", request.ConnectorKey)
	httpRequest.Header.Set("Nango-Is-Sync", "false")
	if request.PinHost {
		// DOCUMENTED: https://github.com/NangoHQ/nango (packages/node-client,
		// published as @nangohq/node 0.72.4, proxy()): the SDK sends the
		// proxy option baseUrlOverride as the header Base-Url-Override. It
		// replaces the base URL of the integration for this request, so the
		// request goes to the host the adapter validated and resolved and not
		// to the host stored in the connection. Not run against a Nango
		// server from here.
		httpRequest.Header.Set("Base-Url-Override", "https://"+request.ProviderHost)
	}
	// DOCUMENTED: the same SDK function sends each custom header of a proxy
	// call as Nango-Proxy-<name>; Nango forwards it to the provider as
	// <name>. The names were admitted by the rule of the request.
	for name, value := range request.Headers {
		if !ValidForwardedHeaderName(name) || !validQueryValue(value) {
			clear(secret)
			return ProxyResponse{}, ErrInvalid
		}
		httpRequest.Header.Set("Nango-Proxy-"+name, value)
	}
	httpRequest.Header.Set("Accept", "application/json")
	if len(request.Body) > 0 {
		httpRequest.Header.Set("Content-Type", "application/json")
	}
	clear(secret)
	if err := collection.CheckEffectBoundary(ctx); err != nil {
		return ProxyResponse{}, err
	}
	response, err := client.client.Do(httpRequest)
	if err != nil || response == nil {
		return ProxyResponse{}, ErrProxy
	}
	defer response.Body.Close()
	maxResponseBytes := proxyResponseLimit(request.ConnectorKey)
	payload, readErr := io.ReadAll(io.LimitReader(response.Body, int64(maxResponseBytes+1)))
	if readErr == nil && (response.StatusCode < 200 || response.StatusCode > 299) {
		statusErr := proxyStatusError(response.StatusCode, response.Header.Get("Retry-After"))
		if status, ok := statusErr.(*StatusError); ok && request.ConnectorKey == GoogleServiceAccountConnectorKey && response.StatusCode == http.StatusForbidden {
			status.GoogleServiceDisabled = googleServiceDisabled(payload)
		}
		clear(payload)
		return ProxyResponse{}, statusErr
	}
	link := response.Header.Get("Link")
	if readErr != nil || len(payload) > maxResponseBytes || response.Header.Get("Location") != "" || len(link) > 8192 || containsSecret(payload) || containsSecret([]byte(link)) {
		clear(payload)
		return ProxyResponse{}, ErrProxy
	}
	return ProxyResponse{StatusCode: response.StatusCode, Body: payload, Link: link}, nil
}

func proxyResponseLimit(key string) int {
	if key == GoogleServiceAccountConnectorKey {
		return 16 << 20
	}
	return maximumProxyResponseBytes
}

func googleServiceDisabled(payload []byte) bool {
	var response struct {
		Error struct {
			Details []struct {
				Domain string `json:"domain"`
				Reason string `json:"reason"`
			} `json:"details"`
		} `json:"error"`
	}
	if len(payload) > 64<<10 || json.Unmarshal(payload, &response) != nil {
		return false
	}
	for _, detail := range response.Error.Details {
		if detail.Domain == "googleapis.com" && (detail.Reason == "SERVICE_DISABLED" || detail.Reason == "BILLING_DISABLED") {
			return true
		}
	}
	return false
}

func proxyQueryLimit(key string) int {
	if key == GoogleServiceAccountConnectorKey {
		return 16 << 10
	}
	return 2048
}

func validCanonicalRawQuery(key, value string) bool {
	if len(value) > proxyQueryLimit(key) {
		return false
	}
	query, err := url.ParseQuery(value)
	return err == nil && query.Encode() == value
}

func (client *ProductionProxyClient) Close() error {
	if client != nil && client.client != nil {
		client.client.CloseIdleConnections()
	}
	return nil
}

func validProviderHost(value string) bool {
	return len(value) >= 4 && len(value) <= 253 && strings.ToLower(value) == value && net.ParseIP(value) == nil && !strings.ContainsAny(value, "/:@?#\\\x00\r\n\t ") && !strings.HasSuffix(value, ".local") && !strings.HasSuffix(value, ".internal")
}

func validServiceSecret(value []byte) bool {
	if len(value) < 16 || len(value) > 4096 || !bytes.Equal(value, bytes.TrimSpace(value)) {
		return false
	}
	for _, character := range value {
		if character < 0x21 || character > 0x7e {
			return false
		}
	}
	return true
}
