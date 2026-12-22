package main

import (
	"strings"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/artifactstore"
	"github.com/zasp-ai/zasp-sec/services/platform/artifactstore/s3driver"
)

type productionDiscoveryArtifactConfig struct {
	Bucket              string
	ExpectedBucketOwner string
	KMSKeyARN           string
	Encryption          string
	OperationTimeout    time.Duration
	MaximumBytes        int64
}

func newProductionDiscoveryArtifactAuthority(client s3driver.API, config productionDiscoveryArtifactConfig) (artifactstore.ObjectReferencingArtifactStore, error) {
	driver, err := s3driver.New(client, s3driver.Config{Encryption: config.Encryption, Bucket: config.Bucket, ExpectedBucketOwner: config.ExpectedBucketOwner, KMSKeyARN: config.KMSKeyARN, MaximumBytes: config.MaximumBytes})
	if err != nil {
		return nil, errRuntimeUnavailable
	}
	store, err := artifactstore.New(driver, artifactstore.Config{OperationTimeout: config.OperationTimeout, MaximumBytes: config.MaximumBytes})
	if err != nil {
		return nil, errRuntimeUnavailable
	}
	return store, nil
}

func providerManagedEvidence(mode, key string) bool {
	return s3driver.ProviderManaged(mode, key)
}

func validEvidenceEncryptionAuthority(mode, key, region, owner string) bool {
	if !s3driver.ValidEncryption(mode, key) {
		return false
	}
	return key == "" || workerRegionPattern.MatchString(region) && strings.HasPrefix(key, "arn:aws:kms:"+region+":"+owner+":key/")
}
