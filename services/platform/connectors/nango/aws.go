package nango

import (
	"bytes"
	"context"
	"encoding/xml"
	"io"
	"mime"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/sts/types"
	"github.com/zasp-ai/zasp-sec/services/platform/connectors/collection"
)

const awsInventoryProvider = "aws-multi-service"

var (
	awsInventoryRole   = regexp.MustCompile(`^arn:aws:iam::([0-9]{12}):role/[A-Za-z0-9+=,.@_/-]{1,128}$`)
	awsInventoryRegion = regexp.MustCompile(`^[a-z]{2}-[a-z]+-[1-9][0-9]?$`)
	awsExternalID      = regexp.MustCompile(`^[A-Za-z0-9_+=,.@:/-]{16,256}$`)
	awsSessionName     = regexp.MustCompile(`^[A-Za-z0-9_+=,.@-]{2,64}$`)
	awsAccessKey       = regexp.MustCompile(`^[A-Z0-9]{16,128}$`)
	awsSecretKey       = regexp.MustCompile(`^[A-Za-z0-9+/=]{32,128}$`)
	awsSessionToken    = regexp.MustCompile(`^[!-~]+$`)
)

// AWSIntegrationKey returns the configured ID of the Nango provider that signs
// AWS requests. The AWS Cognito provider with the ID "aws" uses OAuth tokens.
func AWSIntegrationKey(configured map[string]string) string {
	for _, key := range []string{"aws", awsInventoryProvider} {
		if configured[key] == awsInventoryProvider {
			return key
		}
	}
	return ""
}

type AWSRoleRequest struct {
	BaseURL, ServiceSecretReference, ConnectionReference string
	RoleARN, Region, SessionName                         string
	ExternalID                                           []byte
}

// AssumeAWSRole asks Nango to sign a single regional STS AssumeRole request
// with the IAM key held in its connection. Only temporary role credentials,
// scoped to the requested role and session, leave the Nango proxy.
func (client *ProductionConnectionClient) AssumeAWSRole(ctx context.Context, input AWSRoleRequest) (*types.Credentials, error) {
	connection := connectionReferencePattern.FindStringSubmatch(input.ConnectionReference)
	account := awsInventoryRole.FindStringSubmatch(input.RoleARN)
	if client == nil || client.resolver == nil || client.client == nil || ctx == nil || ctx.Err() != nil ||
		!validBaseURL(input.BaseURL) || !referencePattern.MatchString(input.ServiceSecretReference) ||
		len(connection) != 2 || len(account) != 2 || !awsInventoryRegion.MatchString(input.Region) ||
		!awsSessionName.MatchString(input.SessionName) || !awsExternalID.Match(input.ExternalID) {
		return nil, ErrInvalid
	}
	if err := collection.CheckEffectBoundary(ctx); err != nil {
		return nil, err
	}
	configured, err := client.ConfiguredIntegrations(ctx, input.BaseURL, input.ServiceSecretReference)
	key := AWSIntegrationKey(configured)
	if err != nil || key == "" {
		return nil, ErrConnection
	}
	secret, err := client.resolver.Resolve(ctx, input.ServiceSecretReference)
	defer clear(secret)
	if err != nil || !validServiceSecret(secret) {
		return nil, ErrConnection
	}
	if configured["aws"] == awsInventoryProvider && configured[awsInventoryProvider] == awsInventoryProvider {
		if err := collection.CheckEffectBoundary(ctx); err != nil {
			return nil, err
		}
		key, err = client.awsConnectionIntegration(ctx, input.BaseURL, connection[1], secret)
		if err != nil {
			return nil, err
		}
	}
	form := []byte(url.Values{
		"Action":          {"AssumeRole"},
		"DurationSeconds": {"900"},
		"ExternalId":      {string(input.ExternalID)},
		"RoleArn":         {input.RoleARN},
		"RoleSessionName": {input.SessionName},
		"Version":         {"2011-06-15"},
	}.Encode())
	defer clear(form)
	// Nango mounts the proxy on /proxy/*splat and strips a leading slash
	// from the proxied path. The second slash fills the wildcard so STS
	// receives its root path. Octet-stream preserves the form bytes while
	// the forwarded header sets the STS content type for SigV4 and AWS.
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, input.BaseURL+"/proxy//", bytes.NewReader(form))
	if err != nil {
		return nil, ErrConnection
	}
	request.Header.Set("Authorization", "Bearer "+string(secret))
	request.Header.Set("Connection-Id", connection[1])
	request.Header.Set("Provider-Config-Key", key)
	request.Header.Set("Base-Url-Override", "https://sts."+input.Region+".amazonaws.com")
	request.Header.Set("Content-Type", "application/octet-stream")
	request.Header.Set("Nango-Proxy-Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Nango-Is-Dry-Run", "true")
	request.Header.Set("Forward-Headers-On-Redirect", "false")
	request.Header.Set("Accept", "text/xml, application/xml")
	if err := collection.CheckEffectBoundary(ctx); err != nil {
		return nil, err
	}
	response, err := client.client.Do(request)
	if err != nil || response == nil {
		return nil, ErrConnection
	}
	defer response.Body.Close()
	mediaType, _, mediaErr := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if response.StatusCode != http.StatusOK || response.Header.Get("Location") != "" || mediaErr != nil ||
		mediaType != "text/xml" && mediaType != "application/xml" {
		return nil, ErrConnection
	}
	payload, err := io.ReadAll(io.LimitReader(response.Body, 16<<10+1))
	defer clear(payload)
	if err != nil || len(payload) > 16<<10 {
		return nil, ErrConnection
	}
	var assumed struct {
		XMLName xml.Name `xml:"https://sts.amazonaws.com/doc/2011-06-15/ AssumeRoleResponse"`
		Result  struct {
			ARN         string            `xml:"AssumedRoleUser>Arn"`
			Credentials types.Credentials `xml:"Credentials"`
		} `xml:"AssumeRoleResult"`
	}
	decoder := xml.NewDecoder(bytes.NewReader(payload))
	if decoder.Decode(&assumed) != nil || len(bytes.TrimSpace(payload[decoder.InputOffset():])) != 0 {
		return nil, ErrConnection
	}
	now := client.now()
	credentials := assumed.Result.Credentials
	if assumed.Result.ARN != "arn:aws:sts::"+account[1]+":assumed-role/"+path.Base(input.RoleARN)+"/"+input.SessionName ||
		credentials.AccessKeyId == nil || !awsAccessKey.MatchString(*credentials.AccessKeyId) ||
		credentials.SecretAccessKey == nil || !awsSecretKey.MatchString(*credentials.SecretAccessKey) ||
		credentials.SessionToken == nil || len(*credentials.SessionToken) < 16 || len(*credentials.SessionToken) > 4096 ||
		!awsSessionToken.MatchString(*credentials.SessionToken) ||
		credentials.Expiration == nil || !credentials.Expiration.After(now.Add(time.Minute)) ||
		credentials.Expiration.After(now.Add(16*time.Minute)) {
		return nil, ErrConnection
	}
	return &credentials, nil
}

// Resolve an existing reference by connection ID if both supported
// integration IDs are configured. Adding an alias must leave old references
// usable. An ambiguous duplicate requires the operator to use distinct IDs.
func (client *ProductionConnectionClient) awsConnectionIntegration(ctx context.Context, baseURL, connectionID string, secret []byte) (string, error) {
	query := url.Values{
		"connectionId":  {connectionID},
		"integrationId": {"aws," + awsInventoryProvider},
		"limit":         {"2"},
	}
	var result struct {
		Connections []nangoPublicConnection `json:"connections"`
	}
	if err := client.doJSON(ctx, http.MethodGet, baseURL+"/connections?"+query.Encode(), secret, nil, http.StatusOK, &result); err != nil || len(result.Connections) != 1 {
		return "", ErrConnection
	}
	connection := result.Connections[0]
	if connection.ID < 1 || connection.ConnectionID != connectionID || connection.Provider != awsInventoryProvider ||
		connection.ProviderConfigKey != "aws" && connection.ProviderConfigKey != awsInventoryProvider {
		return "", ErrConnection
	}
	return connection.ProviderConfigKey, nil
}
