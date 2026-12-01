package nango

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestAWSNangoAssumeRoleUsesOnlyCompatibleIntegration(t *testing.T) {
	now := time.Date(2026, 11, 30, 15, 0, 0, 0, time.UTC)
	input := AWSRoleRequest{
		BaseURL: "http://nango.connector.svc.cluster.local:3003", ServiceSecretReference: "ref:nango/service-key-0001",
		ConnectionReference: "ref:nango/connection/11111111-1111-4111-8111-111111111111",
		RoleARN:             "arn:aws:iam::123456789012:role/zasp/read", Region: "us-east-1",
		SessionName: "zasp-discovery-1", ExternalID: []byte("unique/external+id-001"),
	}
	const serviceSecret = "00000000-0000-4000-8000-000000000001"
	const account = "123456789012"
	tests := []struct {
		name, integrations, connections, key, account string
		wantError                                     bool
	}{
		{"existing id", `{"data":[{"unique_key":"aws","provider":"aws-multi-service"}]}`, "", "aws", account, false},
		{"stock id", `{"data":[{"unique_key":"aws","provider":"aws"},{"unique_key":"aws-multi-service","provider":"aws-multi-service"}]}`, "", "aws-multi-service", account, false},
		{"stock id retained after alias is added", `{"data":[{"unique_key":"aws","provider":"aws-multi-service"},{"unique_key":"aws-multi-service","provider":"aws-multi-service"}]}`, `{"connections":[{"id":1,"connection_id":"11111111-1111-4111-8111-111111111111","provider_config_key":"aws-multi-service","provider":"aws-multi-service"}]}`, "aws-multi-service", account, false},
		{"Cognito", `{"data":[{"unique_key":"aws","provider":"aws"}]}`, "", "", "", true},
		{"wrong IAM account", `{"data":[{"unique_key":"aws","provider":"aws-multi-service"}]}`, "", "aws", "000000000000", true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			proxyCalls := 0
			client, err := newProductionConnectionClientWithHTTP(serviceSecretResolverFunc(func(context.Context, string) ([]byte, error) {
				return []byte(serviceSecret), nil
			}), &http.Client{
				Transport: roundTripperFunc(func(request *http.Request) (*http.Response, error) {
					if request.URL.Hostname() != "nango.connector.svc.cluster.local" || request.Header.Get("Authorization") != "Bearer "+serviceSecret {
						t.Fatal("AWS request escaped the Nango service")
					}
					if request.Method == http.MethodGet && request.URL.Path == "/integrations" {
						return jsonHTTPResponse(http.StatusOK, test.integrations), nil
					}
					if request.Method == http.MethodGet && request.URL.Path == "/connections" {
						if test.connections == "" || request.URL.Query().Get("connectionId") != "11111111-1111-4111-8111-111111111111" ||
							request.URL.Query().Get("integrationId") != "aws,aws-multi-service" {
							t.Fatal("unexpected AWS connection lookup")
						}
						return jsonHTTPResponse(http.StatusOK, test.connections), nil
					}
					proxyCalls++
					if request.Method != http.MethodPost || request.URL.Path != "/proxy//" || request.URL.RawQuery != "" ||
						request.Header.Get("Connection-Id") != "11111111-1111-4111-8111-111111111111" || request.Header.Get("Provider-Config-Key") != test.key ||
						request.Header.Get("Base-Url-Override") != "https://sts.us-east-1.amazonaws.com" ||
						request.Header.Get("Content-Type") != "application/octet-stream" ||
						request.Header.Get("Nango-Proxy-Content-Type") != "application/x-www-form-urlencoded" ||
						request.Header.Get("Nango-Is-Dry-Run") != "true" ||
						request.Header.Get("Forward-Headers-On-Redirect") != "false" {
						t.Fatal("AWS request did not use the regional STS proxy")
					}
					body, err := io.ReadAll(request.Body)
					values, parseErr := url.ParseQuery(string(body))
					if err != nil || parseErr != nil || len(values) != 6 || values.Get("Action") != "AssumeRole" || values.Get("DurationSeconds") != "900" ||
						values.Get("Version") != "2011-06-15" || values.Get("RoleArn") != input.RoleARN || values.Get("RoleSessionName") != input.SessionName ||
						values.Get("ExternalId") != string(input.ExternalID) {
						t.Fatal("AWS request did not send the exact STS assume role parameters")
					}
					payload := `<AssumeRoleResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><AssumeRoleResult><AssumedRoleUser><Arn>arn:aws:sts::` + test.account + `:assumed-role/read/zasp-discovery-1</Arn></AssumedRoleUser>` +
						`<Credentials><AccessKeyId>ASIA0000000000000000</AccessKeyId><SecretAccessKey>aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa</SecretAccessKey>` +
						`<SessionToken>session-example-only</SessionToken><Expiration>2026-11-30T15:15:00Z</Expiration></Credentials></AssumeRoleResult></AssumeRoleResponse>`
					return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"text/xml; charset=utf-8"}}, Body: io.NopCloser(strings.NewReader(payload))}, nil
				}),
				Timeout: time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
			}, func() time.Time { return now })
			if err != nil {
				t.Fatal(err)
			}
			credentials, err := client.AssumeAWSRole(context.Background(), input)
			if test.wantError {
				if credentials != nil || !errors.Is(err, ErrConnection) {
					t.Fatalf("unsupported provider or mismatched account accepted: %v", err)
				}
			} else if err != nil || credentials == nil || !credentials.Expiration.Equal(now.Add(15*time.Minute)) {
				t.Fatalf("AWS credentials were not decoded: %v", err)
			}
			if test.key == "" && proxyCalls != 0 || test.key != "" && proxyCalls != 1 {
				t.Fatalf("unexpected number of AWS proxy calls: %d", proxyCalls)
			}
		})
	}
}
