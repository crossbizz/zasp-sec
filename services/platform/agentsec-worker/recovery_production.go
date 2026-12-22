package main

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	kmstypes "github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
	"github.com/aws/aws-sdk-go-v2/service/sqs"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/zasp-ai/zasp-sec/services/platform/domain"
	"github.com/zasp-ai/zasp-sec/services/platform/localcloud"
)

type productionRecoveryDependencies struct {
	Queue          discoveryQueue
	Publisher      recoveryBackupPublisher
	Loader         recoveryManifestLoader
	Infrastructure recoveryRestoreInfrastructure
	ready          func(context.Context) error
	close          func() error
	closeOnce      sync.Once
	closeErr       error
}

func newProductionRecoveryDependencies(ctx context.Context, config workerRuntimeConfig, postgresLSN func(context.Context, domain.Scope) (string, error)) (*productionRecoveryDependencies, error) {
	if ctx == nil || ctx.Err() != nil || !validWorkerRuntimeConfig(config) || config.Mode != workerModeRecovery || postgresLSN == nil {
		return nil, errRuntimeUnavailable
	}
	timeout := minDuration(config.LeaseDuration/3, 30*time.Second)
	transport := &http.Transport{Proxy: nil, DialContext: (&net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}).DialContext, ForceAttemptHTTP2: true, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}, TLSHandshakeTimeout: timeout, ResponseHeaderTimeout: timeout, MaxResponseHeaderBytes: 1 << 20}
	httpClient := &http.Client{Transport: transport, Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	base := aws.Config{Region: config.AWSRegion, HTTPClient: httpClient, Credentials: aws.AnonymousCredentials{}, Retryer: func() aws.Retryer { return aws.NopRetryer{} }}
	localcloud.Current().Apply(&base)
	provider := &outboxWebIdentityProvider{client: sts.NewFromConfig(base), roleARN: config.RecoveryRoleARN, tokenFile: config.RecoveryTokenFile, timeout: timeout, session: "zasp-recovery-worker"}
	credentials := aws.NewCredentialsCache(provider)
	base.Credentials = credentials
	s3Client := s3.NewFromConfig(base, localcloud.Current().S3)
	var kmsClient *kms.Client
	if config.RecoverySigningKMSKeyARN != "" || config.EvidenceKMSKeyARN != "" {
		kmsClient = kms.NewFromConfig(base)
	}
	queueClient := sqs.NewFromConfig(base)
	queue, err := newProductionDiscoveryQueue(queueClient, productionDiscoveryQueueConfig{QueueEncryption: config.QueueEncryption, Region: config.AWSRegion, QueueURL: config.RecoveryQueueURL, OperationTimeout: timeout, Visibility: config.LeaseDuration, ShutdownTimeout: config.ShutdownTimeout, ExpectedQueueName: "agentsec-recovery-" + config.RecoveryOperationKind + "-jobs", MaximumReceiveCount: 100})
	if err != nil {
		transport.CloseIdleConnections()
		return nil, errRuntimeUnavailable
	}
	artifacts := productionDiscoveryArtifactConfig{Bucket: config.EvidenceBucket, ExpectedBucketOwner: config.EvidenceOwner, KMSKeyARN: config.EvidenceKMSKeyARN, Encryption: config.EvidenceEncryption, OperationTimeout: timeout, MaximumBytes: recoveryMaximumCapturedBytes}
	store, err := newProductionDiscoveryArtifactAuthority(s3Client, artifacts)
	if err != nil {
		_ = queue.Close()
		transport.CloseIdleConnections()
		return nil, errRuntimeUnavailable
	}
	signing, err := newRecoveryAuthorities(config, kmsClient, timeout)
	if err != nil {
		_ = queue.Close()
		transport.CloseIdleConnections()
		return nil, errRuntimeUnavailable
	}
	initialized := false
	defer func() {
		if !initialized {
			signing.close()
		}
	}()
	dependencies := &productionRecoveryDependencies{Queue: queue.Queue}
	var kubernetesTransport *recoveryKubernetesHTTPTransport
	if config.RecoveryOperationKind == "backup" {
		publisher, publisherErr := newRecoveryArtifactPublisher(recoveryArtifactPublisherConfig{Store: store, Signer: signing.signer, NeonProjectID: config.RecoveryNeonProjectID, NeonBranchID: config.RecoveryNeonBranchID, PostgresLSN: postgresLSN, Now: func() time.Time { return time.Now().UTC().Truncate(time.Second) }})
		if publisherErr != nil {
			_ = queue.Close()
			transport.CloseIdleConnections()
			return nil, errRuntimeUnavailable
		}
		dependencies.Publisher = publisher
	} else {
		secretsReader, secretsErr := newApplicationSecretReader(secretsmanager.NewFromConfig(base), "zasp-recovery", timeout)
		neon, neonErr := newRotatingRecoveryNeonClient(secretsReader, config.RecoveryNeonSecretReference, config.RecoveryNeonProjectID, config.RecoveryNeonBranchID, timeout)
		kubernetesTransport, err = newProductionRecoveryKubernetesHTTPTransport(config.RecoveryKubernetesURL, config.RecoveryKubernetesToken, config.RecoveryKubernetesCA, timeout)
		if secretsErr != nil || neonErr != nil || err != nil {
			_ = queue.Close()
			transport.CloseIdleConnections()
			if kubernetesTransport != nil {
				_ = kubernetesTransport.Close()
			}
			return nil, errRuntimeUnavailable
		}
		kubernetes, kubernetesErr := newRecoveryKubernetesAPI(recoveryKubernetesAPIConfig{Transport: kubernetesTransport, Store: store, RunnerImage: config.RecoveryRunnerImage, ServiceAccount: config.RecoveryRunnerServiceAccount, SourcePostgresDSN: config.PostgresDSN, NeonCIDRs: config.RecoveryNeonEgressCIDRs, PollInterval: 250 * time.Millisecond, Resolve: func(resolveCtx context.Context, host string) ([]net.IP, error) {
			return net.DefaultResolver.LookupIP(resolveCtx, "ip", host)
		}})
		loader, loaderErr := newRecoveryArtifactManifestLoader(recoveryManifestLoaderConfig{Store: store, Verifier: signing.verifier, Now: func() time.Time { return time.Now().UTC().Truncate(time.Second) }})
		infrastructure, infrastructureErr := newProductionRecoveryRestoreInfrastructure(productionRecoveryRestoreInfrastructureConfig{Neon: neon, Kubernetes: kubernetes, ProjectID: config.RecoveryNeonProjectID, ParentBranchID: config.RecoveryNeonBranchID})
		if kubernetesErr != nil || loaderErr != nil || infrastructureErr != nil {
			_ = queue.Close()
			transport.CloseIdleConnections()
			_ = kubernetesTransport.Close()
			return nil, errRuntimeUnavailable
		}
		dependencies.Loader = loader
		dependencies.Infrastructure = infrastructure
	}
	cloud := productionDiscoveryCloudConfig{Region: config.AWSRegion, RoleARN: config.RecoveryRoleARN, TokenFile: config.RecoveryTokenFile, SecretRoot: "zasp-recovery", Timeout: timeout, Clock: func() time.Time { return time.Now().UTC() }, Session: "zasp-recovery-worker"}
	roleAPI := sts.NewFromConfig(base)
	ready := func(readyCtx context.Context) error {
		if readyCtx == nil || readyCtx.Err() != nil {
			return errRuntimeUnavailable
		}
		bounded, cancel := context.WithTimeout(readyCtx, timeout)
		defer cancel()
		credential, credentialErr := credentials.Retrieve(bounded)
		clearAWSCredentials(&credential)
		if credentialErr != nil || readyProductionDiscoveryRole(bounded, roleAPI, cloud, artifacts) != nil || queue.Ready(bounded) != nil || readyProductionDiscoveryArtifactAuthority(bounded, s3Client, kmsClient, cloud, artifacts) != nil || signing.ready(bounded) != nil || config.RecoveryOperationKind == "restore" && dependencies.Infrastructure.Ready(bounded) != nil {
			return errRuntimeUnavailable
		}
		return nil
	}
	dependencies.ready = ready
	dependencies.close = func() error {
		signing.close()
		queueErr := queue.Close()
		transport.CloseIdleConnections()
		if kubernetesTransport != nil {
			if err := kubernetesTransport.Close(); err != nil {
				return err
			}
		}
		return queueErr
	}
	initialized = true
	return dependencies, nil
}

func readyProductionRecoverySigningKey(ctx context.Context, api discoveryKMSReadinessAPI, keyARN, account string) (resultErr error) {
	defer func() {
		if recover() != nil {
			resultErr = errRuntimeUnavailable
		}
	}()
	if ctx == nil || ctx.Err() != nil || nilWorkerDependency(api) || !workerKMSPattern.MatchString(keyARN) || !workerAccountPattern.MatchString(account) {
		return errRuntimeUnavailable
	}
	output, err := api.DescribeKey(ctx, &kms.DescribeKeyInput{KeyId: aws.String(keyARN)}, func(options *kms.Options) { options.Retryer = aws.NopRetryer{} })
	if err != nil || output == nil || output.KeyMetadata == nil {
		return errRuntimeUnavailable
	}
	metadata := output.KeyMetadata
	wantKeyID := strings.TrimPrefix(strings.Split(keyARN, ":")[5], "key/")
	if aws.ToString(metadata.Arn) != keyARN || aws.ToString(metadata.KeyId) != wantKeyID || aws.ToString(metadata.AWSAccountId) != account || !metadata.Enabled || metadata.KeyManager != kmstypes.KeyManagerTypeCustomer || metadata.KeyState != kmstypes.KeyStateEnabled || metadata.KeyUsage != kmstypes.KeyUsageTypeSignVerify || metadata.KeySpec != kmstypes.KeySpecEccNistP256 || metadata.Origin != kmstypes.OriginTypeAwsKms {
		return errRuntimeUnavailable
	}
	return nil
}

func (dependencies *productionRecoveryDependencies) Ready(ctx context.Context) error {
	if dependencies == nil || dependencies.ready == nil {
		return errRuntimeUnavailable
	}
	return dependencies.ready(ctx)
}

func (dependencies *productionRecoveryDependencies) Close() error {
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
