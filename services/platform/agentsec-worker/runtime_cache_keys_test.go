package main

import (
	"bytes"
	"context"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
)

type cacheKeyFixture struct{ arn string }

func (f cacheKeyFixture) Encrypt(_ context.Context, in *kms.EncryptInput, _ ...func(*kms.Options)) (*kms.EncryptOutput, error) {
	if aws.ToString(in.KeyId) != f.arn || in.EncryptionContext["purpose"] != "zasp-runtime-cache-v1" || len(in.Plaintext) != 32 {
		return nil, errRuntimeUnavailable
	}
	return &kms.EncryptOutput{KeyId: &f.arn, CiphertextBlob: []byte("wrapped")}, nil
}

func (f cacheKeyFixture) Decrypt(_ context.Context, in *kms.DecryptInput, _ ...func(*kms.Options)) (*kms.DecryptOutput, error) {
	if aws.ToString(in.KeyId) != f.arn || in.EncryptionContext["purpose"] != "zasp-runtime-cache-v1" || string(in.CiphertextBlob) != "wrapped" {
		return nil, errRuntimeUnavailable
	}
	return &kms.DecryptOutput{KeyId: &f.arn, Plaintext: bytes.Repeat([]byte{1}, 32)}, nil
}

func TestRuntimeCacheKeySelection(t *testing.T) {
	config := workerRuntimeConfig{AWSRegion: "us-east-1", EvidenceOwner: "123456789012"}
	base := aws.Config{Region: config.AWSRegion}
	t.Setenv("ZASP_OPENBAO_ENCRYPTION_KEY", "")
	t.Setenv("ZASP_RUNTIME_CACHE_KMS_KEY_ARN", "")
	if w, err := newRuntimeCacheKeyWrapper(config, base); err != nil || w != nil {
		t.Fatal("unexpected cache defaults")
	}
	arn := "arn:aws:kms:us-east-1:123456789012:key/145d67a6-e462-4944-a3ba-0f68bcc17737"
	t.Setenv("ZASP_RUNTIME_CACHE_KMS_KEY_ARN", arn)
	w, err := newRuntimeCacheKeyWrapper(config, base)
	if err != nil {
		t.Fatal(err)
	}
	w.(*cacheKMSWrapper).client = cacheKeyFixture{arn}
	key := bytes.Repeat([]byte{1}, 32)
	text, err := w.Wrap(context.Background(), key)
	if err != nil {
		t.Fatal(err)
	}
	got, err := w.Unwrap(context.Background(), text)
	if err != nil || !bytes.Equal(got, key) {
		t.Fatal("KMS round trip failed")
	}
	for _, bad := range []string{"vault:v1:bad", "aws-kms:", "aws-kms:Zm9v", "aws-kms:bad?"} {
		if _, err := w.Unwrap(context.Background(), bad); err == nil {
			t.Fatal("accepted invalid envelope")
		}
	}
	config.EvidenceOwner = "222222222222"
	if _, err := newRuntimeCacheKeyWrapper(config, base); err == nil {
		t.Fatal("cross-account key")
	}
	config.EvidenceOwner = "123456789012"
	t.Setenv("ZASP_OPENBAO_ENCRYPTION_KEY", "cache")
	if _, err := newRuntimeCacheKeyWrapper(config, base); err == nil {
		t.Fatal("two authorities")
	}
}
