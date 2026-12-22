package main

import (
	"context"
	"github.com/zasp-ai/zasp-sec/services/platform/openbaokv"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	kmstypes "github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	s3types "github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"

	"github.com/zasp-ai/zasp-sec/services/platform/connectors/gcpdiscovery"
	"github.com/zasp-ai/zasp-sec/services/platform/connectors/githubdiscovery"
	"github.com/zasp-ai/zasp-sec/services/platform/connectors/nango"
	"github.com/zasp-ai/zasp-sec/services/platform/connectors/saasdiscovery"
)

type productionDiscoveryDependencyConfig struct {
	ConnectorSecrets           openbaokv.Config
	Cloud                      productionDiscoveryCloudConfig
	Artifacts                  productionDiscoveryArtifactConfig
	GitHubAppID                string
	GitHubPrivateKeyReference  string
	GitHubPrivateKeyFile       string
	OktaClientID               string
	OktaClientSecretReference  string
	AWSCollectorVersion        string
	KubernetesCollectorVersion string
	GitHubCollectorVersion     string
	OktaCollectorVersion       string
	MicrosoftCollectorVersion  string
	// MicrosoftAzure: the Microsoft collector also reads Azure Resource
	// Manager with the same application.
	MicrosoftAzure             bool
	SalesforceCollectorVersion string
	SaaSCollectorVersion       string
	GCPCollectorVersion        string
	Nango                      discoveryNangoConfig
	ParserVersion              string
	ToolVersion                string
	KubernetesAllowedCIDRs     []string
	ProviderTimeout            time.Duration
	ReadinessTimeout           time.Duration
	QueueURL                   string
	QueueEncryption            string
	QueueOperationTimeout      time.Duration
	LeaseDuration              time.Duration
	ShutdownTimeout            time.Duration
}

type discoveryArtifactReadinessAPI interface {
	HeadBucket(context.Context, *s3.HeadBucketInput, ...func(*s3.Options)) (*s3.HeadBucketOutput, error)
	GetBucketVersioning(context.Context, *s3.GetBucketVersioningInput, ...func(*s3.Options)) (*s3.GetBucketVersioningOutput, error)
	GetBucketEncryption(context.Context, *s3.GetBucketEncryptionInput, ...func(*s3.Options)) (*s3.GetBucketEncryptionOutput, error)
}

type discoveryKMSReadinessAPI interface {
	DescribeKey(context.Context, *kms.DescribeKeyInput, ...func(*kms.Options)) (*kms.DescribeKeyOutput, error)
}

type discoveryRoleReadinessAPI interface {
	GetCallerIdentity(context.Context, *sts.GetCallerIdentityInput, ...func(*sts.Options)) (*sts.GetCallerIdentityOutput, error)
}

func readyProductionDiscoveryArtifactAuthority(ctx context.Context, s3API discoveryArtifactReadinessAPI, kmsAPI discoveryKMSReadinessAPI, cloud productionDiscoveryCloudConfig, artifacts productionDiscoveryArtifactConfig) (resultErr error) {
	defer func() {
		if recover() != nil {
			resultErr = errRuntimeUnavailable
		}
	}()
	if ctx == nil || ctx.Err() != nil || nilWorkerDependency(s3API) || !validEvidenceEncryptionAuthority(artifacts.Encryption, artifacts.KMSKeyARN, cloud.Region, artifacts.ExpectedBucketOwner) || !validProductionDiscoveryCloudConfig(cloud) {
		return errRuntimeUnavailable
	}
	head, err := s3API.HeadBucket(ctx, &s3.HeadBucketInput{Bucket: aws.String(artifacts.Bucket), ExpectedBucketOwner: aws.String(artifacts.ExpectedBucketOwner)}, func(options *s3.Options) { options.Retryer = aws.NopRetryer{} })
	if err != nil || ctx.Err() != nil || head == nil || aws.ToString(head.BucketRegion) != cloud.Region {
		return errRuntimeUnavailable
	}
	versioning, err := s3API.GetBucketVersioning(ctx, &s3.GetBucketVersioningInput{Bucket: aws.String(artifacts.Bucket), ExpectedBucketOwner: aws.String(artifacts.ExpectedBucketOwner)}, func(options *s3.Options) { options.Retryer = aws.NopRetryer{} })
	if err != nil || ctx.Err() != nil || versioning == nil || versioning.Status != s3types.BucketVersioningStatusEnabled {
		return errRuntimeUnavailable
	}
	encryption, err := s3API.GetBucketEncryption(ctx, &s3.GetBucketEncryptionInput{Bucket: aws.String(artifacts.Bucket), ExpectedBucketOwner: aws.String(artifacts.ExpectedBucketOwner)}, func(options *s3.Options) { options.Retryer = aws.NopRetryer{} })
	if err != nil || ctx.Err() != nil || encryption == nil || encryption.ServerSideEncryptionConfiguration == nil || len(encryption.ServerSideEncryptionConfiguration.Rules) != 1 {
		return errRuntimeUnavailable
	}
	rule := encryption.ServerSideEncryptionConfiguration.Rules[0]
	defaults := rule.ApplyServerSideEncryptionByDefault
	if defaults == nil {
		return errRuntimeUnavailable
	}
	if providerManagedEvidence(artifacts.Encryption, artifacts.KMSKeyARN) {
		if defaults.SSEAlgorithm != s3types.ServerSideEncryptionAes256 || defaults.KMSMasterKeyID != nil || aws.ToBool(rule.BucketKeyEnabled) {
			return errRuntimeUnavailable
		}
		if artifacts.KMSKeyARN == "" {
			return nil
		}
	} else if defaults.SSEAlgorithm != s3types.ServerSideEncryptionAwsKms || aws.ToString(defaults.KMSMasterKeyID) != artifacts.KMSKeyARN || !aws.ToBool(rule.BucketKeyEnabled) {
		return errRuntimeUnavailable
	}
	if nilWorkerDependency(kmsAPI) {
		return errRuntimeUnavailable
	}
	key, err := kmsAPI.DescribeKey(ctx, &kms.DescribeKeyInput{KeyId: aws.String(artifacts.KMSKeyARN)}, func(options *kms.Options) { options.Retryer = aws.NopRetryer{} })
	if err != nil || ctx.Err() != nil || key == nil || key.KeyMetadata == nil {
		return errRuntimeUnavailable
	}
	metadata := key.KeyMetadata
	wantKeyID := strings.TrimPrefix(strings.Split(artifacts.KMSKeyARN, ":")[5], "key/")
	if aws.ToString(metadata.Arn) != artifacts.KMSKeyARN || aws.ToString(metadata.KeyId) != wantKeyID || aws.ToString(metadata.AWSAccountId) != artifacts.ExpectedBucketOwner || !metadata.Enabled || metadata.KeyManager != kmstypes.KeyManagerTypeCustomer || metadata.KeyState != kmstypes.KeyStateEnabled || metadata.KeyUsage != kmstypes.KeyUsageTypeEncryptDecrypt || metadata.KeySpec != kmstypes.KeySpecSymmetricDefault || metadata.Origin != kmstypes.OriginTypeAwsKms {
		return errRuntimeUnavailable
	}
	return nil
}

func readyProductionDiscoveryRole(ctx context.Context, api discoveryRoleReadinessAPI, cloud productionDiscoveryCloudConfig, artifacts productionDiscoveryArtifactConfig) (resultErr error) {
	defer func() {
		if recover() != nil {
			resultErr = errRuntimeUnavailable
		}
	}()
	role := discoveryAWSRolePattern.FindStringSubmatch(cloud.RoleARN)
	if ctx == nil || ctx.Err() != nil || nilWorkerDependency(api) || len(role) != 2 || role[1] != artifacts.ExpectedBucketOwner {
		return errRuntimeUnavailable
	}
	output, err := api.GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{}, func(options *sts.Options) { options.Retryer = aws.NopRetryer{} })
	roleName := cloud.RoleARN[strings.LastIndex(cloud.RoleARN, "/")+1:]
	if err != nil || ctx.Err() != nil || output == nil || aws.ToString(output.Account) != artifacts.ExpectedBucketOwner || !strings.HasPrefix(aws.ToString(output.Arn), "arn:aws:sts::"+artifacts.ExpectedBucketOwner+":assumed-role/"+roleName+"/") {
		return errRuntimeUnavailable
	}
	return nil
}

type productionDiscoveryDependencies struct {
	Factory   discoveryCollectorFactory
	Queue     discoveryQueue
	ready     func(context.Context) error
	close     func() error
	closeOnce sync.Once
	closeErr  error
}

func newProductionDiscoveryDependencies(config productionDiscoveryDependencyConfig) (*productionDiscoveryDependencies, error) {
	return newProductionDiscoveryDependenciesWithIO(config, newProductionDiscoveryIO)
}

func newProductionDiscoveryDependenciesWithIO(config productionDiscoveryDependencyConfig, create func(productionDiscoveryDependencyConfig) (discoveryDependencyIO, error)) (*productionDiscoveryDependencies, error) {
	enterStartupStage("discovery-authority")
	if !validProductionDiscoveryDependencyAuthority(config) || create == nil {
		return nil, errRuntimeUnavailable
	}
	enterStartupStage("discovery-cloud-clients")
	cloud, err := create(config)
	if err != nil {
		return nil, errRuntimeUnavailable
	}
	if cloud.Close == nil {
		return nil, errRuntimeUnavailable
	}
	var closeSecrets func()
	var closeGCPProxy func() error
	var queue productionDiscoveryQueue
	var artifactCache *discoveryArtifactCache
	var nangoAWSRole *nango.ProductionConnectionClient
	fail := func() (*productionDiscoveryDependencies, error) {
		if closeSecrets != nil {
			closeSecrets()
		}
		if closeGCPProxy != nil {
			_ = closeGCPProxy()
		}
		_ = queue.Close()
		if artifactCache != nil {
			_ = artifactCache.Close()
		}
		if nangoAWSRole != nil {
			_ = nangoAWSRole.Close()
		}
		_ = cloud.Close()
		return nil, errRuntimeUnavailable
	}
	enterStartupStage("discovery-secrets")
	var secrets discoverySecretReader
	secrets, closeSecrets, err = newDiscoveryConnectorSecrets(cloud.Secrets, config)
	if err != nil {
		return fail()
	}
	if config.GitHubPrivateKeyFile != "" {
		secrets = &discoveryGitHubKeyFileReader{fallback: secrets, path: config.GitHubPrivateKeyFile}
	}
	enterStartupStage("discovery-provider-http")
	providerHTTP, providerTransport, err := newDiscoveryProviderHTTPClient(config.ProviderTimeout)
	if err != nil {
		return fail()
	}
	enterStartupStage("discovery-github")
	github, err := newProductionDiscoveryGitHubTokenClient(providerHTTP, config.Cloud.Clock)
	if err != nil {
		providerTransport.CloseIdleConnections()
		return fail()
	}
	enterStartupStage("discovery-okta")
	okta, err := newProductionDiscoveryOktaTokenClient(providerHTTP, config.Cloud.Clock)
	if err != nil {
		providerTransport.CloseIdleConnections()
		return fail()
	}
	// The token clients of the optional providers exist only where the
	// provider's collector is configured.
	var microsoft discoveryMicrosoftTokenAPI
	if config.MicrosoftCollectorVersion != "" {
		enterStartupStage("discovery-microsoft")
		client, clientErr := newProductionDiscoveryMicrosoftTokenClient(providerHTTP, config.Cloud.Clock)
		if clientErr != nil {
			providerTransport.CloseIdleConnections()
			return fail()
		}
		microsoft = client
	}
	var salesforce discoverySalesforceTokenAPI
	if config.SalesforceCollectorVersion != "" {
		enterStartupStage("discovery-salesforce")
		client, clientErr := newProductionDiscoverySalesforceTokenClient(providerHTTP)
		if clientErr != nil {
			providerTransport.CloseIdleConnections()
			return fail()
		}
		salesforce = client
	}
	// The saas collector reads every platform through the Nango proxy. Its
	// proxy exists only where the saas collector is configured.
	var saasProxy saasdiscovery.Proxy
	if config.SaaSCollectorVersion != "" {
		enterStartupStage("discovery-saas")
		proxy, proxyErr := newProductionDiscoverySaaSProxy(config.Nango, config.ProviderTimeout)
		if proxyErr != nil {
			providerTransport.CloseIdleConnections()
			return fail()
		}
		saasProxy = proxy
	}
	var gcp discoveryGCPTokenAPI
	var gcpProxy gcpdiscovery.NangoProxy
	if config.GCPCollectorVersion != "" {
		enterStartupStage("discovery-gcp")
		exchanger, exchangerErr := gcpdiscovery.NewTokenExchanger(gcpdiscovery.TokenExchangerConfig{HTTP: providerHTTP, AWSCredentials: cloud.Credentials, AWSRegion: config.Cloud.Region, Clock: config.Cloud.Clock})
		if exchangerErr != nil {
			providerTransport.CloseIdleConnections()
			return fail()
		}
		gcp = exchanger
		if config.Nango.BaseURL != "" {
			proxy, client, err := newProductionDiscoveryGCPProxy(config.Nango, config.ProviderTimeout)
			if err != nil {
				providerTransport.CloseIdleConnections()
				return fail()
			}
			gcpProxy, closeGCPProxy = proxy, client.Close
		}
	}
	enterStartupStage("discovery-credentials")
	if config.Nango.BaseURL != "" {
		nangoSecrets, secretErr := nango.NewFileServiceSecretResolver(discoveryNangoServiceKeyPath, config.Nango.ServiceSecretReference)
		if secretErr != nil {
			providerTransport.CloseIdleConnections()
			return fail()
		}
		nangoAWSRole, err = nango.NewProductionConnectionClient(nangoSecrets, min(config.ProviderTimeout, 10*time.Second))
		if err != nil {
			providerTransport.CloseIdleConnections()
			return fail()
		}
	}
	credentials, err := newProductionDiscoveryCredentialResolver(productionDiscoveryCredentialConfig{
		Secrets: secrets, AssumeRole: cloud.AssumeRole, GitHub: github, Okta: okta, Microsoft: microsoft, Salesforce: salesforce, GCP: gcp, MicrosoftAzure: config.MicrosoftAzure && config.MicrosoftCollectorVersion != "",
		GitHubAppID: config.GitHubAppID, GitHubPrivateKeyReference: config.GitHubPrivateKeyReference,
		OktaClientID: config.OktaClientID, OktaClientSecretReference: config.OktaClientSecretReference, Clock: config.Cloud.Clock,
		NangoAWSRole: nangoAWSRole, NangoAWS: config.Nango,
	})
	if err != nil {
		providerTransport.CloseIdleConnections()
		return fail()
	}
	enterStartupStage("discovery-aws-inventory")
	inventory, err := newDiscoveryAWSCollectionInventoryCaller(cloud.Inventory, config.Cloud.Clock)
	if err != nil {
		providerTransport.CloseIdleConnections()
		return fail()
	}
	enterStartupStage("discovery-artifacts")
	artifacts, err := newProductionDiscoveryArtifactAuthority(cloud.S3, config.Artifacts)
	if err != nil {
		providerTransport.CloseIdleConnections()
		return fail()
	}
	enterStartupStage("discovery-artifact-cache")
	artifactCache, err = newDiscoveryArtifactCache(artifacts, config.Artifacts, 1024, 64<<20)
	if err != nil {
		providerTransport.CloseIdleConnections()
		return fail()
	}
	enterStartupStage("discovery-queue")
	queue, err = newProductionDiscoveryQueue(cloud.Queue, productionDiscoveryQueueConfig{QueueEncryption: config.QueueEncryption, Region: config.Cloud.Region, QueueURL: config.QueueURL, OperationTimeout: config.QueueOperationTimeout, Visibility: config.LeaseDuration, ShutdownTimeout: config.ShutdownTimeout})
	if err != nil {
		providerTransport.CloseIdleConnections()
		return fail()
	}
	enterStartupStage("discovery-collectors")
	factory, err := newProductionLiveDiscoveryCollectorFactory(productionDiscoveryClientConfig{
		Artifacts: artifactCache, Credentials: credentials, AWSInventory: inventory, AWSSecurity: cloud.Security,
		AWSCollectorVersion: config.AWSCollectorVersion, KubernetesCollectorVersion: config.KubernetesCollectorVersion,
		GitHubCollectorVersion: config.GitHubCollectorVersion, OktaCollectorVersion: config.OktaCollectorVersion,
		MicrosoftCollectorVersion: config.MicrosoftCollectorVersion, SalesforceCollectorVersion: config.SalesforceCollectorVersion,
		SaaSCollectorVersion: config.SaaSCollectorVersion, SaaSProxy: saasProxy, GCPCollectorVersion: config.GCPCollectorVersion, GCPProxy: gcpProxy,
		ParserVersion: config.ParserVersion, ToolVersion: config.ToolVersion,
		KubernetesAllowedCIDRs: config.KubernetesAllowedCIDRs, ProviderTimeout: config.ProviderTimeout,
		KubernetesNetwork: cloud.KubernetesNetwork,
		ReadinessTimeout:  config.ReadinessTimeout, Clock: config.Cloud.Clock,
	})
	if err != nil {
		providerTransport.CloseIdleConnections()
		return fail()
	}
	dependencies := &productionDiscoveryDependencies{Factory: factory, Queue: queue.Queue}
	dependencies.ready = func(ctx context.Context) error {
		if readyProductionDiscoveryDependencies(ctx, cloud, secrets, config) != nil {
			enterStartupStage("discovery-readiness-cloud")
			return errRuntimeUnavailable
		}
		if queue.Ready(ctx) != nil {
			enterStartupStage("discovery-readiness-queue")
			return errRuntimeUnavailable
		}
		return nil
	}
	dependencies.close = func() error {
		if closeSecrets != nil {
			closeSecrets()
		}
		if closeGCPProxy != nil {
			_ = closeGCPProxy()
		}
		queueErr := queue.Close()
		_ = artifactCache.Close()
		if nangoAWSRole != nil {
			_ = nangoAWSRole.Close()
		}
		providerTransport.CloseIdleConnections()
		cloudErr := cloud.Close()
		if queueErr != nil {
			return queueErr
		}
		return cloudErr
	}
	return dependencies, nil
}

func (dependencies *productionDiscoveryDependencies) Ready(ctx context.Context) error {
	if dependencies == nil || dependencies.ready == nil {
		return errRuntimeUnavailable
	}
	return dependencies.ready(ctx)
}

func (dependencies *productionDiscoveryDependencies) Close() error {
	if dependencies == nil {
		return nil
	}
	dependencies.closeOnce.Do(func() {
		if dependencies.close != nil {
			dependencies.closeErr = dependencies.close()
		}
	})
	return dependencies.closeErr
}

func readyProductionDiscoveryDependencies(ctx context.Context, cloud discoveryDependencyIO, secrets discoverySecretReader, config productionDiscoveryDependencyConfig) error {
	if ctx == nil || ctx.Err() != nil || nilWorkerDependency(cloud.Credentials) || nilWorkerDependency(cloud.S3) || nilWorkerDependency(secrets) {
		return errRuntimeUnavailable
	}
	bounded, cancel := context.WithTimeout(ctx, config.ReadinessTimeout)
	defer cancel()
	credentials, err := cloud.Credentials.Retrieve(bounded)
	clearAWSCredentials(&credentials)
	if err != nil || bounded.Err() != nil {
		return errRuntimeUnavailable
	}
	if readyProductionDiscoveryRole(bounded, cloud.AssumeRole, config.Cloud, config.Artifacts) != nil || readyProductionDiscoveryArtifactAuthority(bounded, cloud.S3, cloud.KMS, config.Cloud, config.Artifacts) != nil {
		return errRuntimeUnavailable
	}
	for _, reference := range []string{config.GitHubPrivateKeyReference, config.OktaClientSecretReference} {
		value, secretErr := secrets.ResolveDiscoverySecret(bounded, reference)
		clear(value)
		if secretErr != nil || bounded.Err() != nil {
			return errRuntimeUnavailable
		}
	}
	return nil
}

func validProductionDiscoveryDependencyAuthority(config productionDiscoveryDependencyConfig) bool {
	role := discoveryAWSRolePattern.FindStringSubmatch(config.Cloud.RoleARN)
	queue, queueErr := url.Parse(config.QueueURL)
	if len(role) != 2 || !validEvidenceEncryptionAuthority(config.Artifacts.Encryption, config.Artifacts.KMSKeyARN, config.Cloud.Region, config.Artifacts.ExpectedBucketOwner) || queueErr != nil || queue == nil || role[1] != config.Artifacts.ExpectedBucketOwner {
		return false
	}
	queueParts := strings.Split(strings.TrimPrefix(queue.Path, "/"), "/")
	if !validSQSURL(config.QueueURL) || queue.Hostname() != "sqs."+config.Cloud.Region+".amazonaws.com" || len(queueParts) != 2 || queueParts[0] != role[1] || queueParts[1] != "agentsec-discovery-jobs" {
		return false
	}
	return validProductionDiscoveryCloudConfig(config.Cloud) &&
		validDiscoveryCredentialReference(config.GitHubPrivateKeyReference, "ref:github/") &&
		githubdiscovery.ValidCredentialFileSetting(config.GitHubPrivateKeyFile, config.GitHubPrivateKeyReference, githubdiscovery.PrivateKeyReference) &&
		validDiscoveryCredentialReference(config.OktaClientSecretReference, "ref:okta/") &&
		validDiscoveryCIDRs(config.KubernetesAllowedCIDRs) && config.ProviderTimeout >= 100*time.Millisecond && config.ProviderTimeout <= 30*time.Second &&
		config.ReadinessTimeout >= time.Second && config.ReadinessTimeout <= 10*time.Second
}
