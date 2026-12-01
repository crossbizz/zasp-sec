package main

import (
	"context"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/connectors/collection"
	"github.com/zasp-ai/zasp-sec/services/platform/connectors/gcpdiscovery"
	"github.com/zasp-ai/zasp-sec/services/platform/connectors/nango"
)

// A Google Cloud integration names its scope and Nango connection. For
// existing native integrations the worker still resolves the saved identity:
//
//   - workload identity federation: identity_reference is
//     ref:gcp/workload-identity/<project>/<service account name> and audience
//     the customer's workload identity pool provider. The worker's own AWS
//     role is exchanged for a token of that service account. Nothing is
//     stored anywhere.
//   - a service account key: identity_reference is
//     ref:gcp/service-account-key/<id> and the key file lives in Secrets
//     Manager under the discovery secret root at
//     <root>/gcp/service-account-key/<id>. The key never leaves the resolver.
type discoveryGCPTokenAPI interface {
	FederatedToken(ctx context.Context, audience, serviceAccount string) (gcpdiscovery.AccessToken, error)
	KeyToken(ctx context.Context, keyFile []byte) (gcpdiscovery.AccessToken, error)
}

func (resolver *productionDiscoveryCredentialResolver) resolveGCP(ctx context.Context, bound discoveryCredentialMaterialRequest, now time.Time) (discoveryCredentialEnvelope, error) {
	// The members are in the order the stored configuration holds them.
	var config struct {
		Audience          string `json:"audience,omitempty"`
		IdentityReference string `json:"identity_reference"`
		Scope             string `json:"scope"`
	}
	// A refused document may still have filled some members: nothing of it
	// is used unless the whole document was accepted.
	canonical := decodeCanonicalDiscoveryCredentialJSON(bound.configuration(), &config, 4096)
	if !canonical || !gcpdiscovery.ValidScope(config.Scope) || config.Scope != bound.Credential.ExpectedSubject.ID || config.IdentityReference != bound.Credential.Reference {
		return discoveryCredentialEnvelope{}, discoveryCredentialFailure(ctx, collection.FailureMalformed)
	}
	if gcpdiscovery.ValidNangoReference(config.IdentityReference) {
		if config.Audience != "" {
			return discoveryCredentialEnvelope{}, discoveryCredentialFailure(ctx, collection.FailureMalformed)
		}
		if err := bound.checkCurrent(ctx); err != nil {
			return discoveryCredentialEnvelope{}, err
		}
		return newDiscoveryCredentialEnvelope(bound, now.Add(discoveryStaticCredentialTTL), func(value *discoveryCredentialEnvelope) {
			value.BearerToken = []byte(config.IdentityReference)
		}), nil
	}
	serviceAccount, federated := gcpdiscovery.FederationServiceAccount(config.IdentityReference)
	if nilDiscoveryCredentialDependency(resolver.config.GCP) ||
		federated != (config.Audience != "") || federated && !gcpdiscovery.ValidAudience(config.Audience) || !federated && !gcpdiscovery.ValidKeyReference(config.IdentityReference) {
		return discoveryCredentialEnvelope{}, discoveryCredentialFailure(ctx, collection.FailureMalformed)
	}
	if err := bound.checkCurrent(ctx); err != nil {
		return discoveryCredentialEnvelope{}, err
	}
	var token gcpdiscovery.AccessToken
	var tokenErr error
	if federated {
		token, tokenErr = resolver.config.GCP.FederatedToken(ctx, config.Audience, serviceAccount)
	} else {
		keyFile, secretErr := resolver.resolveCurrentSecret(ctx, bound, config.IdentityReference)
		if secretErr != nil || len(keyFile) < 64 {
			clear(keyFile)
			return discoveryCredentialEnvelope{}, mapDiscoveryCredentialDependency(ctx, secretErr)
		}
		if err := bound.checkCurrent(ctx); err != nil {
			clear(keyFile)
			return discoveryCredentialEnvelope{}, err
		}
		token, tokenErr = resolver.config.GCP.KeyToken(ctx, keyFile)
		clear(keyFile)
	}
	defer token.Destroy()
	if tokenErr != nil || ctx.Err() != nil {
		return discoveryCredentialEnvelope{}, mapDiscoveryCredentialDependency(ctx, tokenErr)
	}
	expiresAt := providerDiscoveryCredentialExpiry(now, token.ExpiresAt)
	credential, ok := gcpdiscovery.EncodeCredential(token.Token)
	if !ok || !expiresAt.After(now) {
		clear(credential)
		return discoveryCredentialEnvelope{}, discoveryCredentialFailure(ctx, collection.FailureDenied)
	}
	return newDiscoveryCredentialEnvelope(bound, expiresAt, func(value *discoveryCredentialEnvelope) { value.BearerToken = credential }), nil
}

func newProductionDiscoveryGCPProxy(config discoveryNangoConfig, providerTimeout time.Duration) (*nango.Adapter, *nango.ProductionProxyClient, error) {
	secrets, err := nango.NewFileServiceSecretResolver(discoveryNangoServiceKeyPath, config.ServiceSecretReference)
	if err != nil {
		return nil, nil, errRuntimeUnavailable
	}
	return gcpdiscovery.NewProductionNangoProxy(nango.Config{BaseURL: config.BaseURL, ServiceSecretReference: config.ServiceSecretReference, Environment: config.Environment}, secrets, discoveryProviderDNSResolver{}, providerTimeout)
}

var _ discoveryGCPTokenAPI = (*gcpdiscovery.TokenExchanger)(nil)
