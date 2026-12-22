package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/zasp-ai/zasp-sec/services/platform/artifactstore"
	"github.com/zasp-ai/zasp-sec/services/platform/domain"
	"github.com/zasp-ai/zasp-sec/services/platform/runtimeevent"
	"github.com/zasp-ai/zasp-sec/services/platform/sessionsearch"
)

type archiveCacheFixture struct {
	envelope, key []byte
	reads, writes int
	fail          bool
}

func (f *archiveCacheFixture) RuntimeArchiveEnvelope(_ context.Context, _ domain.Scope, _ domain.ProductID, _ int64, worker, token, _, _ string, _ [32]byte, body []byte) ([]byte, error) {
	if worker == "" || token == "" || f.fail {
		return nil, errRuntimeUnavailable
	}
	if body == nil {
		f.reads++
		return bytes.Clone(f.envelope), nil
	}
	f.writes++
	f.envelope = bytes.Clone(body)
	return nil, nil
}
func (f *archiveCacheFixture) Wrap(_ context.Context, key []byte) (string, error) {
	f.key = bytes.Clone(key)
	return "test-wrapper:v1", nil
}
func (f *archiveCacheFixture) Unwrap(_ context.Context, wrapped string) ([]byte, error) {
	if wrapped != "test-wrapper:v1" {
		return nil, errRuntimeUnavailable
	}
	return bytes.Clone(f.key), nil
}

type managedRuntimeS3 struct{ *runtimeArchiveAPIStub }

func (s managedRuntimeS3) HeadObject(ctx context.Context, in *s3.HeadObjectInput, options ...func(*s3.Options)) (*s3.HeadObjectOutput, error) {
	out, err := s.runtimeArchiveAPIStub.HeadObject(ctx, in, options...)
	if err == nil {
		out.ServerSideEncryption = types.ServerSideEncryptionAes256
		out.SSEKMSKeyId = nil
	}
	return out, err
}
func (s managedRuntimeS3) GetObject(ctx context.Context, in *s3.GetObjectInput, options ...func(*s3.Options)) (*s3.GetObjectOutput, error) {
	out, err := s.runtimeArchiveAPIStub.GetObject(ctx, in, options...)
	if err == nil {
		out.ServerSideEncryption = types.ServerSideEncryptionAes256
		out.SSEKMSKeyId = nil
	}
	return out, err
}

type archiveReceipts struct {
	runtimeCorrelationArtifactStoreStub
	lease runtimeevent.StageLease
}

func (r *archiveReceipts) ObjectReference(locator artifactstore.Locator) (string, error) {
	return runtimeTestReceiptReference(r.lease, locator.Reference.String()), nil
}

// Separate executors and readers share only an encrypted database entry.
// Every real receipt is consumed by its successor. Session search reads the
// committed projection after completion, under an independent lease.
func TestRuntimeArchiveSingleDownloadAcrossWorkers(t *testing.T) {
	ctx := context.Background()
	body := runtimeOTLPIndexBody()
	raw := runtimeArchiveLease(t, body)
	api := managedRuntimeS3{&runtimeArchiveAPIStub{body: body, lease: raw}}
	shared := &archiveCacheFixture{}
	reader := func() *runtimeArchiveExecutor {
		r, err := newRuntimeArchiveExecutor(runtimeArchiveExecutorConfig{API: api, Bucket: "runtime-evidence", ExpectedOwner: "123456789012", MaximumBytes: 1 << 20, Cache: &runtimeArchiveCache{database: shared, keys: shared}})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	receipts := &archiveReceipts{lease: raw}
	index, err := newRuntimeIndexExecutor(runtimeIndexExecutorConfig{Reader: reader(), Receipts: receipts, Index: &runtimeIndexStoreStub{}, ImplementationVersion: "runtime-index-v1"})
	if err != nil {
		t.Fatal(err)
	}
	correlation, err := newRuntimeCorrelationExecutor(runtimeCorrelationExecutorConfig{Reader: reader(), Receipts: receipts, Graph: &runtimeCorrelationGraphStoreStub{}, ImplementationVersion: "runtime-correlation-v1"})
	if err != nil {
		t.Fatal(err)
	}
	projection, err := newRuntimeProjectionExecutor(runtimeProjectionExecutorConfig{Reader: reader(), Receipts: receipts, Graph: &runtimeCorrelationGraphStoreStub{}, ImplementationVersion: "runtime-projection-v1"})
	if err != nil {
		t.Fatal(err)
	}
	complete, err := newRuntimeCompleteExecutor(runtimeCompleteExecutorConfig{Receipts: receipts, ImplementationVersion: "runtime-complete-v1"})
	if err != nil {
		t.Fatal(err)
	}
	lease := raw
	var projected artifactstore.Artifact
	for _, step := range []struct {
		stage    runtimeevent.RuntimeStage
		executor runtimeStageExecutor
	}{
		{runtimeevent.RuntimeStageArchive, reader()},
		{runtimeevent.RuntimeStageIndex, index},
		{runtimeevent.RuntimeStageCorrelate, correlation},
		{runtimeevent.RuntimeStageProject, projection},
		{runtimeevent.RuntimeStageComplete, complete},
	} {
		lease.Stage = step.stage
		lease.ImplementationVersion = runtimeStageLease(t, step.stage).ImplementationVersion
		effect, err := callAuthorizedRuntimeStageExecutor(step.executor, ctx, runtimeStageExecution{lease: lease, workerID: "runtime-" + string(step.stage), leaseToken: "lease-token-abcdef12345"})
		if err != nil || !validRuntimeStageEffect(effect) {
			t.Fatalf("%s: %v", step.stage, err)
		}
		lease.InputReference, lease.InputVersionID, lease.InputDigest = effect.ResultReference, effect.ResultVersionID, effect.EffectDigest
		receipts.input = receipts.output
		if step.stage == runtimeevent.RuntimeStageProject {
			projected = receipts.output
		}
	}
	receipts.input = projected
	ref, _ := receipts.ObjectReference(projected.Locator)
	searchLease := runtimeSessionSearchLease{Binding: sessionsearch.ReceiptBinding{Scope: raw.Scope, BatchID: raw.BatchID, Generation: raw.Generation, ReceiptDigest: projected.SHA256}, ReceiptReference: ref, ReceiptVersion: projected.VersionID, Attempt: 1, LeaseUntil: time.Now().Add(time.Minute)}
	documents, err := sessionsearch.BuildDocuments(searchLease.Binding, projected.Body, body)
	if err != nil {
		t.Fatal(err)
	}
	for _, doc := range documents {
		searchLease.DocumentIDs = append(searchLease.DocumentIDs, doc.DocumentID)
	}
	search, err := newRuntimeSessionSearchExecutor(reader(), receipts, &sessionSearchIndexStub{})
	if err != nil {
		t.Fatal(err)
	}
	authority := &sessionSearchAuthorityStub{lease: &searchLease}
	processor, err := newRuntimeSessionSearchProcessor(searchProcessorConfig(authority, search))
	if err != nil {
		t.Fatal(err)
	}
	if err = processor.RunOnce(ctx); err != nil || authority.outcome != "indexed" {
		t.Fatalf("search: %s %v", authority.outcome, err)
	}
	if api.getCalls != 1 || api.headCalls != 1 || shared.writes != 1 || shared.reads != 5 || bytes.Contains(shared.envelope, body) || bytes.Contains(shared.envelope, shared.key) {
		t.Fatalf("S3 GET=%d HEAD=%d cache writes=%d reads=%d", api.getCalls, api.headCalls, shared.writes, shared.reads)
	}
}

func TestRuntimeArchiveCacheBindsPolicyVersionDigestAndFallsBack(t *testing.T) {
	body := bytes.Repeat([]byte("private sensor data "), 2048)
	raw := runtimeArchiveLease(t, body)
	api := managedRuntimeS3{&runtimeArchiveAPIStub{body: body, lease: raw}}
	shared := &archiveCacheFixture{}
	cfg := runtimeArchiveExecutorConfig{API: api, Bucket: "runtime-evidence", ExpectedOwner: "123456789012", MaximumBytes: 1 << 20, Cache: &runtimeArchiveCache{database: shared, keys: shared}}
	reader, err := newRuntimeArchiveExecutor(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.WithValue(context.Background(), runtimeArchiveLeaseKey{}, runtimeArchiveCredentials{worker: "worker", token: "runtime-test-token"})
	unversioned := raw
	unversioned.InputVersionID = "null"
	if _, err := reader.Read(ctx, unversioned); err != errRuntimeStageMalformed || shared.reads != 0 || api.headCalls != 0 || api.getCalls != 0 {
		t.Fatal("unversioned input must be rejected before cache and S3 reads")
	}
	for i := 0; i < 4; i++ {
		switch i {
		case 2:
			shared.envelope[len(shared.envelope)-1] ^= 1
		case 3:
			shared.fail = true
		}
		got, err := reader.Read(ctx, raw)
		if err != nil || !bytes.Equal(got, body) {
			t.Fatalf("read %d: %v", i, err)
		}
		clear(got)
	}
	if api.getCalls != 3 || shared.writes != 2 || len(shared.envelope) >= len(body) {
		t.Fatalf("get=%d writes=%d len=%d", api.getCalls, shared.writes, len(shared.envelope))
	}
	shared.fail = false
	for _, mutate := range []func(*runtimeevent.StageLease, *runtimeArchiveExecutorConfig){
		func(l *runtimeevent.StageLease, _ *runtimeArchiveExecutorConfig) {
			l.InputVersionID = "another-version"
		},
		func(l *runtimeevent.StageLease, _ *runtimeArchiveExecutorConfig) {
			l.InputDigest = sha256.Sum256([]byte("another payload"))
		},
		func(_ *runtimeevent.StageLease, c *runtimeArchiveExecutorConfig) { c.ExpectedOwner = "000000000000" },
		func(_ *runtimeevent.StageLease, c *runtimeArchiveExecutorConfig) { c.Encryption = "aws-kms" },
	} {
		lease, config := raw, cfg
		mutate(&lease, &config)
		if config.cached(ctx, lease) != nil {
			t.Fatal("reused an unrelated cache entry")
		}
	}
	if cfg.cached(context.Background(), raw) != nil {
		t.Fatal("read outside a lease")
	}
}

func TestRuntimeArchiveS3AndHistoricalKMS(t *testing.T) {
	body := runtimeOTLPIndexBody()
	raw := runtimeArchiveLease(t, body)
	api := &runtimeArchiveAPIStub{body: body, lease: raw}
	const key = "arn:aws:kms:us-west-2:123456789012:key/11111111-1111-4111-8111-111111111111"
	for _, tc := range []struct {
		mode, key string
		api       runtimeArchiveAPI
		valid     bool
	}{
		{"", "", managedRuntimeS3{api}, true},
		{"provider-managed", key, managedRuntimeS3{api}, true},
		{"provider-managed", key, api, true},
		{"provider-managed", "", api, false},
		{"aws-kms", key, managedRuntimeS3{api}, false},
		{"aws-kms", "", api, false},
		{"unknown", key, api, false},
	} {
		r, err := newRuntimeArchiveExecutor(runtimeArchiveExecutorConfig{API: tc.api, Bucket: "runtime-evidence", ExpectedOwner: "123456789012", MaximumBytes: 1 << 20, Encryption: tc.mode, KMSKeyARN: tc.key})
		if err == nil {
			_, err = r.Read(context.Background(), raw)
		}
		if (err == nil) != tc.valid {
			t.Fatalf("mode=%s key configured=%t err=%v", tc.mode, tc.key != "", err)
		}
	}
}
