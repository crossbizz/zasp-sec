package main

import (
	"context"

	"github.com/zasp-ai/zasp-sec/services/platform/apiserver"
	"github.com/zasp-ai/zasp-sec/services/platform/connectors/gcpdiscovery"
	"github.com/zasp-ai/zasp-sec/services/platform/connectors/nango"
)

// Google Cloud authorization proves that the configured Nango connection
// or existing native service account can read the integration's scope.

type gcpReferenceTokens interface {
	FederatedToken(ctx context.Context, audience, serviceAccount string) (gcpdiscovery.AccessToken, error)
	KeyToken(ctx context.Context, keyFile []byte) (gcpdiscovery.AccessToken, error)
}

type gcpReferenceScopeReader interface {
	ProbeScope(ctx context.Context, credential []byte, scope string) error
}

type gcpReferenceProbe struct {
	resolver *referenceSecretResolver
	tokens   gcpReferenceTokens
	scopes   gcpReferenceScopeReader
}

func (probe *gcpReferenceProbe) ProbeReferenceAuthorization(ctx context.Context, target apiserver.ReferenceAuthorizationTarget) (apiserver.ReferenceAuthorizationSubject, error) {
	var config struct {
		Audience          string `json:"audience,omitempty"`
		IdentityReference string `json:"identity_reference"`
		Scope             string `json:"scope"`
	}
	if probe == nil || probe.scopes == nil || !decodeStrictReferenceJSON(target.Configuration, &config, 4096) || config.IdentityReference != target.ConnectionReference || !gcpdiscovery.ValidScope(config.Scope) {
		return apiserver.ReferenceAuthorizationSubject{}, errRuntimeUnavailable
	}
	if gcpdiscovery.ValidNangoReference(config.IdentityReference) {
		if config.Audience != "" || probe.scopes.ProbeScope(ctx, []byte(config.IdentityReference), config.Scope) != nil {
			return apiserver.ReferenceAuthorizationSubject{}, errRuntimeUnavailable
		}
		return apiserver.ReferenceAuthorizationSubject{Kind: "gcp_scope", ID: config.Scope}, nil
	}
	serviceAccount, federated := gcpdiscovery.FederationServiceAccount(config.IdentityReference)
	if probe.tokens == nil || federated != (config.Audience != "") || federated && !gcpdiscovery.ValidAudience(config.Audience) || !federated && !gcpdiscovery.ValidKeyReference(config.IdentityReference) {
		return apiserver.ReferenceAuthorizationSubject{}, errRuntimeUnavailable
	}
	var token gcpdiscovery.AccessToken
	var err error
	if federated {
		token, err = probe.tokens.FederatedToken(ctx, config.Audience, serviceAccount)
	} else {
		if probe.resolver == nil {
			return apiserver.ReferenceAuthorizationSubject{}, errRuntimeUnavailable
		}
		keyFile, secretErr := probe.resolver.Resolve(ctx, config.IdentityReference)
		if secretErr != nil {
			clear(keyFile)
			return apiserver.ReferenceAuthorizationSubject{}, errRuntimeUnavailable
		}
		token, err = probe.tokens.KeyToken(ctx, keyFile)
		clear(keyFile)
	}
	defer token.Destroy()
	if err != nil {
		return apiserver.ReferenceAuthorizationSubject{}, errRuntimeUnavailable
	}
	credential, ok := gcpdiscovery.EncodeCredential(token.Token)
	defer clear(credential)
	if !ok || probe.scopes.ProbeScope(ctx, credential, config.Scope) != nil {
		return apiserver.ReferenceAuthorizationSubject{}, errRuntimeUnavailable
	}
	return apiserver.ReferenceAuthorizationSubject{Kind: "gcp_scope", ID: config.Scope}, nil
}

func newGCPReferenceScopes(config RuntimeConfig, resolver nango.ServiceSecretResolver) (*gcpdiscovery.GCPCollectionAPI, *nango.ProductionProxyClient, error) {
	var proxy gcpdiscovery.NangoProxy
	var client *nango.ProductionProxyClient
	if config.NangoBaseURL != "" {
		adapter, proxyClient, err := gcpdiscovery.NewProductionNangoProxy(nango.Config{BaseURL: config.NangoBaseURL, ServiceSecretReference: config.NangoServiceSecretReference, Environment: config.NangoEnvironment}, resolver, nangoProviderDNSResolver{}, config.ProviderTimeout)
		if err != nil {
			return nil, nil, err
		}
		proxy, client = adapter, proxyClient
	}
	scopes, err := gcpdiscovery.NewGCPCollectionAPI(gcpdiscovery.CollectionAPIConfig{Timeout: config.ProviderTimeout, Nango: proxy})
	if err != nil {
		_ = client.Close()
		return nil, nil, err
	}
	return scopes, client, nil
}

var _ apiserver.ReferenceAuthorizationProbe = (*gcpReferenceProbe)(nil)
var _ gcpReferenceTokens = (*gcpdiscovery.TokenExchanger)(nil)
var _ gcpReferenceScopeReader = (*gcpdiscovery.GCPCollectionAPI)(nil)
