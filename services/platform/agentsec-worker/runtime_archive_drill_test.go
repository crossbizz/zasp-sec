package main

import (
	"context"
	"net/http"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/sqs"
	"github.com/zasp-ai/zasp-sec/services/platform/openbaoclient"
	"github.com/zasp-ai/zasp-sec/services/platform/runtimeevent"
	"github.com/zasp-ai/zasp-sec/services/platform/runtimeevent/s3rawstore"
)

type runtimeReadCounter struct {
	runtimeArchiveAPI
	getCalls int
}

func (r *runtimeReadCounter) GetObject(ctx context.Context, input *s3.GetObjectInput, opts ...func(*s3.Options)) (*s3.GetObjectOutput, error) {
	r.getCalls++
	return r.runtimeArchiveAPI.GetObject(ctx, input, opts...)
}

// The OpenBao restore drill owns an isolated, loopback-only Moto process.
// Use the real AWS clients with fixture credentials, never a machine profile.
func runtimeStorageDrill(t *testing.T, ctx context.Context, port string, lease *runtimeevent.StageLease, key string, body []byte) (runtimeArchiveAPI, runtimeCacheKeyWrapper, func()) {
	t.Helper()
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || n == 0 || strconv.FormatUint(n, 10) != port {
		t.Fatal("invalid test port")
	}
	endpoint := "http://127.0.0.1:" + port
	cfg := aws.Config{
		Region: "us-east-1",
		HTTPClient: &http.Client{Transport: &http.Transport{}, Timeout: 10 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
			return aws.Credentials{AccessKeyID: "test", SecretAccessKey: "test"}, nil
		}),
	}
	client := s3.NewFromConfig(cfg, func(o *s3.Options) { o.BaseEndpoint = &endpoint; o.UsePathStyle = true })
	broker := sqs.NewFromConfig(cfg, func(o *sqs.Options) { o.BaseEndpoint = &endpoint })
	queue := endpoint + "/123456789012/agentsec-runtime-events"
	const arn = "arn:aws:sqs:us-east-1:123456789012:agentsec-runtime-events"
	if err := verifyQueueEncryption(ctx, broker, queue, arn, "provider-managed"); err != nil {
		t.Fatal("work queue or dead-letter queue encryption", err)
	}
	store, err := s3rawstore.New(client, s3rawstore.Config{Bucket: "runtime-evidence", ExpectedBucketOwner: "123456789012",
		MaximumBytes: 1 << 20, OperationTimeout: 10 * time.Second, Encryption: "provider-managed"})
	if err != nil {
		t.Fatal(err)
	}
	obj, err := store.Put(ctx, runtimeevent.RawArtifactPut{Scope: lease.Scope, Key: key, MediaType: "application/json", Body: body, ContentDigest: lease.InputDigest})
	if err != nil || obj.Reference != lease.InputReference || obj.Encryption != "provider-managed" {
		t.Fatal("raw S3 upload", err)
	}

	pushed, err := broker.SendMessage(ctx, &sqs.SendMessageInput{QueueUrl: &queue, MessageBody: &obj.VersionID})
	if err != nil {
		t.Fatal("publish test version", err)
	}
	pulled, err := broker.ReceiveMessage(ctx, &sqs.ReceiveMessageInput{QueueUrl: &queue, MaxNumberOfMessages: 1, WaitTimeSeconds: 1})
	if err != nil || len(pulled.Messages) != 1 || aws.ToString(pulled.Messages[0].MessageId) != aws.ToString(pushed.MessageId) ||
		aws.ToString(pulled.Messages[0].Body) != obj.VersionID {
		t.Fatal("receive test version", err)
	}
	lease.InputVersionID = aws.ToString(pulled.Messages[0].Body)
	keys, err := openbaoclient.NewKeyWrapper(openbaoclient.FromEnvironment(os.Getenv), "transit", "runtime-cache", 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(keys.CloseIdleConnections)
	return client, keys, func() {
		if _, err := broker.DeleteMessage(ctx, &sqs.DeleteMessageInput{QueueUrl: &queue, ReceiptHandle: pulled.Messages[0].ReceiptHandle}); err != nil {
			t.Fatal("acknowledge test version", err)
		}
	}
}
