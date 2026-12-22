package main

import (
	"context"
	"os"
	"strings"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/connectors/githubdiscovery"
	"github.com/zasp-ai/zasp-sec/services/platform/openbaokv"
)

type discoveryGitHubKeyFileReader struct {
	fallback discoverySecretReader
	path     string
}

func (r *discoveryGitHubKeyFileReader) ResolveDiscoverySecret(ctx context.Context, reference string) ([]byte, error) {
	if reference != githubdiscovery.PrivateKeyReference {
		return r.fallback.ResolveDiscoverySecret(ctx, reference)
	}
	value, err := githubdiscovery.ReadCredentialFile(ctx, reference, r.path)
	if err != nil {
		return nil, errDiscoveryCredentialUnavailable
	}
	return value, nil
}

type discoveryKVReader struct {
	store *openbaokv.Store
	root  string
}

func newDiscoveryConnectorSecrets(aws discoverySecretsManagerAPI, c productionDiscoveryDependencyConfig) (discoverySecretReader, func(), error) {
	if !c.ConnectorSecrets.Valid() {
		return nil, nil, errRuntimeUnavailable
	}
	if c.ConnectorSecrets.Provider != openbaokv.Provider {
		r, err := newDiscoverySecretsManagerReader(aws, c.Cloud.SecretRoot, c.Cloud.Timeout)
		return r, nil, err
	}
	store, err := openbaokv.New(c.ConnectorSecrets, c.Cloud.SecretRoot, c.Cloud.Timeout)
	if err != nil {
		return nil, nil, err
	}
	if err = store.Ready(context.Background()); err != nil {
		store.CloseIdleConnections()
		return nil, nil, err
	}
	return &discoveryKVReader{store, c.Cloud.SecretRoot}, store.CloseIdleConnections, nil
}

func (r *discoveryKVReader) ResolveDiscoverySecret(ctx context.Context, ref string) ([]byte, error) {
	if r == nil || !validDiscoveryCredentialReference(ref, "ref:") {
		return nil, errDiscoveryCredentialUnavailable
	}
	value, err := r.store.Read(ctx, r.root+"/"+strings.TrimPrefix(ref, "ref:"))
	if err != nil {
		return nil, errDiscoveryCredentialUnavailable
	}
	return value, nil
}

// Recovery and remediation credentials use the application mount, separately
// from the one-version connector mount used for single-use OAuth grants.
type applicationKVReader struct {
	root    string
	timeout time.Duration
}

func newApplicationSecretReader(client discoverySecretsManagerAPI, root string, timeout time.Duration) (discoverySecretReader, error) {
	switch os.Getenv("ZASP_SECRETS_PROVIDER") {
	case "", "aws-secrets-manager":
		return newDiscoverySecretsManagerReader(client, root, timeout)
	case openbaokv.Provider:
		if validDiscoverySecretRoot(root) && timeout >= 100*time.Millisecond && timeout <= 30*time.Second {
			return applicationKVReader{root, timeout}, nil
		}
	}
	return nil, errRuntimeUnavailable
}

func (r applicationKVReader) ResolveDiscoverySecret(ctx context.Context, ref string) ([]byte, error) {
	if ctx == nil || ctx.Err() != nil || !validWorkloadSecretReference(r.root, ref) {
		return nil, errDiscoveryCredentialUnavailable
	}
	value, _, err := openbaokv.ReadApplication(ctx, os.Getenv, r.root, r.root+"/"+strings.TrimPrefix(ref, "ref:"), r.timeout)
	if err != nil {
		return nil, errDiscoveryCredentialUnavailable
	}
	return value, nil
}
