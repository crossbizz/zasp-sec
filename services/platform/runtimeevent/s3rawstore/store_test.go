package s3rawstore

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	s3types "github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/smithy-go"
	"github.com/zasp-ai/zasp-sec/services/platform/domain"
	"github.com/zasp-ai/zasp-sec/services/platform/runtimeevent"
)

func TestStorePutsExactCreateOnlyVersionedRuntimeArtifact(t *testing.T) {
	request := rawPut(t)
	api := &rawS3Stub{}
	api.put = func(_ context.Context, input *s3.PutObjectInput) (*s3.PutObjectOutput, error) {
		if aws.ToString(input.Bucket) != "zasp-runtime-prod" || aws.ToString(input.Key) != request.Key || aws.ToString(input.IfNoneMatch) != "*" || input.ServerSideEncryption != s3types.ServerSideEncryptionAwsKms || aws.ToString(input.SSEKMSKeyId) != rawKMSKey || aws.ToString(input.ExpectedBucketOwner) != "123456789012" || aws.ToInt64(input.ContentLength) != int64(len(request.Body)) || aws.ToString(input.ContentType) != "application/json" {
			t.Fatalf("put=%#v", input)
		}
		body := make([]byte, len(request.Body))
		if _, err := input.Body.Read(body); err != nil || !bytes.Equal(body, request.Body) {
			t.Fatalf("body=%x err=%v", body, err)
		}
		return &s3.PutObjectOutput{VersionId: aws.String("version-v15-1"), ChecksumSHA256: aws.String(checksumText(request.ContentDigest)), ServerSideEncryption: s3types.ServerSideEncryptionAwsKms, SSEKMSKeyId: aws.String(rawKMSKey)}, nil
	}
	api.head = exactHead(request, "version-v15-1")
	store, err := New(api, Config{Bucket: "zasp-runtime-prod", ExpectedBucketOwner: "123456789012", KMSKeyARN: rawKMSKey, MaximumBytes: 1 << 20, OperationTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	artifact, err := store.Put(context.Background(), request)
	if err != nil || artifact.Key != request.Key || artifact.Reference != "s3://zasp-runtime-prod/"+request.Key || artifact.VersionID != "version-v15-1" || artifact.ContentDigest != request.ContentDigest || artifact.Size != int64(len(request.Body)) || artifact.KMSKeyARN != rawKMSKey {
		t.Fatalf("artifact=%#v err=%v", artifact, err)
	}
}

func TestStoreReconcilesLostPutAcknowledgementAndRejectsDrift(t *testing.T) {
	request := rawPut(t)
	for _, test := range []struct {
		name    string
		head    *s3.HeadObjectOutput
		wantErr bool
	}{
		{name: "exact", head: exactHead(request, "version-v15-lost")},
		{name: "drift", head: exactHead(request, "version-v15-lost"), wantErr: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			if test.wantErr {
				test.head.ChecksumSHA256 = aws.String(checksumText(sha256.Sum256([]byte("different"))))
			}
			api := &rawS3Stub{put: func(context.Context, *s3.PutObjectInput) (*s3.PutObjectOutput, error) {
				return nil, errors.New("provider-secret")
			}, head: test.head}
			store, _ := New(api, Config{Bucket: "zasp-runtime-prod", ExpectedBucketOwner: "123456789012", KMSKeyARN: rawKMSKey, MaximumBytes: 1 << 20, OperationTimeout: time.Second})
			artifact, err := store.Put(context.Background(), request)
			if test.wantErr {
				if !errors.Is(err, runtimeevent.ErrProductionIngestUnknown) || artifact != (runtimeevent.RawArtifact{}) || bytes.Contains([]byte(err.Error()), []byte("provider-secret")) {
					t.Fatalf("artifact=%#v err=%v", artifact, err)
				}
				return
			}
			if err != nil || artifact.VersionID != "version-v15-lost" || api.putCalls != 1 || api.headCalls != 1 {
				t.Fatalf("artifact=%#v err=%v calls=%d/%d", artifact, err, api.putCalls, api.headCalls)
			}
		})
	}
}

func TestStoreInspectsExactPinnedRuntimeArtifactAndClassifiesDrift(t *testing.T) {
	request := rawPut(t)
	inspect := runtimeevent.RawArtifactInspect{Scope: request.Scope, Key: request.Key, ContentDigest: request.ContentDigest, Size: int64(len(request.Body)), MediaType: request.MediaType}
	for _, test := range []struct {
		name    string
		head    *s3.HeadObjectOutput
		wantErr error
	}{
		{name: "exact", head: exactHead(request, "version-v15-inspect")},
		{name: "drift", head: exactHead(request, "version-v15-drift"), wantErr: runtimeevent.ErrProductionIngestArtifactDrift},
	} {
		t.Run(test.name, func(t *testing.T) {
			if test.wantErr != nil {
				test.head.ChecksumSHA256 = aws.String(checksumText(sha256.Sum256([]byte("drift"))))
			}
			api := &rawS3Stub{head: test.head}
			store, _ := New(api, Config{Bucket: "zasp-runtime-prod", ExpectedBucketOwner: "123456789012", KMSKeyARN: rawKMSKey, MaximumBytes: 1 << 20, OperationTimeout: time.Second})
			artifact, err := store.Inspect(context.Background(), inspect)
			if test.wantErr != nil {
				if !errors.Is(err, test.wantErr) || artifact != (runtimeevent.RawArtifact{}) {
					t.Fatalf("artifact=%#v err=%v", artifact, err)
				}
				return
			}
			if err != nil || artifact.VersionID != "version-v15-inspect" || artifact.Reference != "s3://zasp-runtime-prod/"+request.Key || api.putCalls != 0 || api.headCalls != 1 {
				t.Fatalf("artifact=%#v err=%v calls=%d/%d", artifact, err, api.putCalls, api.headCalls)
			}
		})
	}
}

func TestStoreInspectClassifiesMissingWithoutProviderDetail(t *testing.T) {
	request := rawPut(t)
	api := &rawS3Stub{headErr: &smithy.GenericAPIError{Code: "NotFound", Message: "provider-secret"}}
	store, _ := New(api, Config{Bucket: "zasp-runtime-prod", ExpectedBucketOwner: "123456789012", KMSKeyARN: rawKMSKey, MaximumBytes: 1 << 20, OperationTimeout: time.Second})
	artifact, err := store.Inspect(context.Background(), runtimeevent.RawArtifactInspect{Scope: request.Scope, Key: request.Key, ContentDigest: request.ContentDigest, Size: int64(len(request.Body)), MediaType: request.MediaType})
	if !errors.Is(err, runtimeevent.ErrProductionIngestArtifactNotFound) || artifact != (runtimeevent.RawArtifact{}) || bytes.Contains([]byte(err.Error()), []byte("provider-secret")) {
		t.Fatalf("artifact=%#v err=%v", artifact, err)
	}
}

const rawKMSKey = "arn:aws:kms:us-west-2:123456789012:key/11111111-1111-4111-8111-111111111111"

func rawPut(t *testing.T) runtimeevent.RawArtifactPut {
	t.Helper()
	scope, err := domain.NewScope(rawID(t, 1), rawID(t, 2), rawID(t, 3))
	if err != nil {
		t.Fatal(err)
	}
	body := []byte(`{"source":"tetragon","events":[{"id":"one"}]}`)
	return runtimeevent.RawArtifactPut{Scope: scope, Key: "runtime/v15/" + scope.OrganizationID().String() + "/" + scope.WorkspaceID().String() + "/" + scope.EnvironmentID().String() + "/pid_00000004-0000-4000-8000-000000000004/00000000000000000001/pid_00000005-0000-4000-8000-000000000005.json", MediaType: "application/json", Body: body, ContentDigest: sha256.Sum256(body)}
}

func rawID(t *testing.T, seed int) domain.ProductID {
	t.Helper()
	value, err := domain.ParseProductID(map[int]string{1: "pid_00000001-0000-4000-8000-000000000001", 2: "pid_00000002-0000-4000-8000-000000000002", 3: "pid_00000003-0000-4000-8000-000000000003"}[seed])
	if err != nil {
		t.Fatal(err)
	}
	return value
}

func exactHead(request runtimeevent.RawArtifactPut, version string) *s3.HeadObjectOutput {
	return &s3.HeadObjectOutput{VersionId: aws.String(version), ContentLength: aws.Int64(int64(len(request.Body))), ContentType: aws.String(request.MediaType), ChecksumSHA256: aws.String(checksumText(request.ContentDigest)), ServerSideEncryption: s3types.ServerSideEncryptionAwsKms, SSEKMSKeyId: aws.String(rawKMSKey), Metadata: rawMetadata(request)}
}

type rawS3Stub struct {
	put       func(context.Context, *s3.PutObjectInput) (*s3.PutObjectOutput, error)
	head      *s3.HeadObjectOutput
	headErr   error
	putCalls  int
	headCalls int
}

func (stub *rawS3Stub) PutObject(ctx context.Context, input *s3.PutObjectInput, _ ...func(*s3.Options)) (*s3.PutObjectOutput, error) {
	stub.putCalls++
	return stub.put(ctx, input)
}
func (stub *rawS3Stub) HeadObject(context.Context, *s3.HeadObjectInput, ...func(*s3.Options)) (*s3.HeadObjectOutput, error) {
	stub.headCalls++
	return stub.head, stub.headErr
}

func TestRuntimeSSES3WriteInspectAndHistoricalKey(t *testing.T) {
	request := rawPut(t)
	check := runtimeevent.RawArtifactInspect{Scope: request.Scope, Key: request.Key, ContentDigest: request.ContentDigest, Size: int64(len(request.Body)), MediaType: request.MediaType}
	for _, mode := range []string{"", "provider-managed"} {
		config := Config{Bucket: "zasp-runtime-prod", ExpectedBucketOwner: "123456789012", MaximumBytes: 1 << 20, OperationTimeout: time.Second, Encryption: mode}
		if mode != "" {
			config.KMSKeyARN = rawKMSKey
		}
		head := exactHead(request, "managed-version")
		head.ServerSideEncryption = s3types.ServerSideEncryptionAes256
		head.SSEKMSKeyId = nil
		api := &rawS3Stub{head: head, put: func(_ context.Context, input *s3.PutObjectInput) (*s3.PutObjectOutput, error) {
			if input.ChecksumAlgorithm != s3types.ChecksumAlgorithmSha256 || aws.ToString(input.ChecksumSHA256) != checksumText(request.ContentDigest) || input.ServerSideEncryption != s3types.ServerSideEncryptionAes256 || input.SSEKMSKeyId != nil || aws.ToString(input.IfNoneMatch) != "*" {
				t.Fatal("unexpected SSE-S3 request")
			}
			return &s3.PutObjectOutput{VersionId: head.VersionId, ChecksumSHA256: head.ChecksumSHA256, ServerSideEncryption: head.ServerSideEncryption}, nil
		}}
		store, err := New(api, config)
		if err != nil {
			t.Fatal(err)
		}
		artifact, err := store.Put(context.Background(), request)
		if err != nil || artifact.Encryption != "provider-managed" || artifact.KMSKeyARN != "" || artifact.VersionID != "managed-version" {
			t.Fatalf("put=%#v err=%v", artifact, err)
		}
		found, err := store.Inspect(context.Background(), check)
		if err != nil || found != artifact {
			t.Fatalf("inspect=%#v err=%v", found, err)
		}
		head.VersionId = aws.String("null")
		if _, err = store.Put(context.Background(), request); !errors.Is(err, runtimeevent.ErrProductionIngestUnknown) {
			t.Fatal("accepted an unversioned upload")
		}
		if _, err = store.Inspect(context.Background(), check); !errors.Is(err, runtimeevent.ErrProductionIngestArtifactDrift) {
			t.Fatal("accepted an unversioned object during reconciliation")
		}
		head.VersionId = aws.String("managed-version")
		head.SSEKMSKeyId = aws.String(rawKMSKey)
		if _, err = store.Inspect(context.Background(), check); !errors.Is(err, runtimeevent.ErrProductionIngestArtifactDrift) {
			t.Fatal("accepted unexpected KMS header on AES256")
		}
		api.head = exactHead(request, "historical-version")
		found, err = store.Inspect(context.Background(), check)
		if mode == "provider-managed" {
			if err != nil || found.KMSKeyARN != rawKMSKey || found.Encryption != "aws-kms" {
				t.Fatalf("historical version: %v", err)
			}
		} else if !errors.Is(err, runtimeevent.ErrProductionIngestArtifactDrift) {
			t.Fatal("accepted unconfigured historical key")
		}
		if _, err = store.Put(context.Background(), request); !errors.Is(err, runtimeevent.ErrProductionIngestUnknown) {
			t.Fatal("accepted unexpected KMS encryption on a new SSE-S3 write")
		}
	}
}

func TestRuntimeRawRejectsInvalidEncryptionConfiguration(t *testing.T) {
	for _, test := range []struct{ mode, key string }{{"aws-kms", ""}, {"unknown", rawKMSKey}, {"provider-managed", "invalid"}, {"aws-kms", "arn:aws:kms:us-west-2:999999999999:key/11111111-1111-4111-8111-111111111111"}} {
		if _, err := New(&rawS3Stub{}, Config{Bucket: "zasp-runtime-prod", ExpectedBucketOwner: "123456789012", MaximumBytes: 1 << 20, OperationTimeout: time.Second, Encryption: test.mode, KMSKeyARN: test.key}); err == nil {
			t.Fatalf("accepted mode %q key %q", test.mode, test.key)
		}
	}
}
