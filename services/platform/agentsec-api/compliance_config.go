package main

import (
	"crypto/tls"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/zasp-ai/zasp-sec/services/platform/apiserver"
	"github.com/zasp-ai/zasp-sec/services/platform/artifactstore/s3driver"
	"github.com/zasp-ai/zasp-sec/services/platform/awsclient"
	"github.com/zasp-ai/zasp-sec/services/platform/localcloud"
	"github.com/zasp-ai/zasp-sec/services/platform/runtimepath"
	"net"
	"net/http"
	"regexp"
	"strings"
	"time"
)

type complianceAPIRuntimeConfig struct{ Bucket, Owner, KMSKey, Encryption, ReaderRoleARN, TokenFile string }

func loadComplianceAPIConfiguration(lookup func(string) (string, bool)) (*complianceAPIRuntimeConfig, error) {
	if _, present := lookup("ZASP_COMPLIANCE_EXPORT_ROLE_ARN"); present {
		return nil, errInvalidRuntimeConfig
	}
	keys := []string{"ZASP_COMPLIANCE_EXPORT_BUCKET", "ZASP_COMPLIANCE_EXPORT_BUCKET_OWNER", "ZASP_COMPLIANCE_EXPORT_READER_ROLE_ARN", "ZASP_COMPLIANCE_EXPORT_WEB_IDENTITY_TOKEN_FILE"}
	values := make([]string, len(keys))
	present := 0
	for i, k := range keys {
		v, ok := lookup(k)
		if ok {
			if v == "" {
				return nil, errInvalidRuntimeConfig
			}
			present++
		}
		values[i] = v
	}
	key, _ := lookup("ZASP_COMPLIANCE_EXPORT_KMS_KEY_ARN")
	if present == 0 && key == "" {
		return nil, nil
	}
	if present != len(keys) {
		return nil, errInvalidRuntimeConfig
	}
	mode, _ := lookup("ZASP_EVIDENCE_ENCRYPTION")
	return &complianceAPIRuntimeConfig{Bucket: values[0], Owner: values[1], KMSKey: key, Encryption: mode, ReaderRoleARN: values[2], TokenFile: values[3]}, nil
}
func validComplianceAPIConfiguration(c RuntimeConfig) bool {
	p := c.ComplianceExports
	if p == nil {
		return true
	}
	if !regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$`).MatchString(p.Bucket) || !regexp.MustCompile(`^[0-9]{12}$`).MatchString(p.Owner) || !connectorRolePattern.MatchString(p.ReaderRoleARN) || p.ReaderRoleARN == c.ConnectorRoleARN || c.AuditExports != nil && p.ReaderRoleARN == c.AuditExports.ReaderRoleARN || p.TokenFile != runtimepath.Fixed("/var/run/secrets/eks.amazonaws.com/serviceaccount/token") {
		return false
	}
	if !s3driver.ValidEncryption(p.Encryption, p.KMSKey) {
		return false
	}
	role := strings.Split(p.ReaderRoleARN, ":")
	_, err := s3driver.ExportRegion(p.KMSKey, c.ConnectorAWSRegion)
	return err == nil && (p.KMSKey == "" || strings.Split(p.KMSKey, ":")[4] == p.Owner) && len(role) == 6 && role[4] == p.Owner
}

type complianceStorageResources struct {
	config      apiserver.ComplianceHandlerConfiguration
	transport   *http.Transport
	credentials *connectorWebIdentityProvider
}

func newComplianceStorageResources(c RuntimeConfig) (complianceStorageResources, error) {
	if !validRuntimeConfig(c) || c.ComplianceExports == nil {
		return complianceStorageResources{}, errRuntimeUnavailable
	}
	p := c.ComplianceExports
	region, err := s3driver.ExportRegion(p.KMSKey, c.ConnectorAWSRegion)
	if err != nil {
		return complianceStorageResources{}, errRuntimeUnavailable
	}
	transport := &http.Transport{Proxy: nil, DialContext: (&net.Dialer{Timeout: 3 * time.Second}).DialContext, ForceAttemptHTTP2: true, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}, TLSHandshakeTimeout: 3 * time.Second, ResponseHeaderTimeout: c.ProviderTimeout, MaxResponseHeaderBytes: 1 << 20}
	client := &http.Client{Transport: transport, Timeout: c.ProviderTimeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	base := aws.Config{Region: region.String(), HTTPClient: client, Credentials: aws.AnonymousCredentials{}, Retryer: func() aws.Retryer { return aws.NopRetryer{} }}
	localcloud.Current().Apply(&base)
	provider := &connectorWebIdentityProvider{client: sts.NewFromConfig(base), roleARN: p.ReaderRoleARN, tokenFile: p.TokenFile, timeout: c.ProviderTimeout, sessionName: "zasp-api-compliance-read"}
	clients, err := awsclient.New(awsclient.Options{Mode: awsclient.ModeProduction, Region: region, Credentials: aws.NewCredentialsCache(provider), HTTPClient: client})
	if err != nil {
		transport.CloseIdleConnections()
		return complianceStorageResources{}, errRuntimeUnavailable
	}
	return complianceStorageResources{config: apiserver.ComplianceHandlerConfiguration{Bucket: p.Bucket, ExpectedBucketOwner: p.Owner, KMSKeyARN: p.KMSKey, Encryption: p.Encryption, Client: clients.S3(), ProviderTimeout: c.ProviderTimeout}, transport: transport, credentials: provider}, nil
}
