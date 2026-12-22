package main

import (
	"context"
	"encoding/base64"
	"os"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/zasp-ai/zasp-sec/services/platform/openbaoclient"
)

func newRuntimeCacheKeyWrapper(config workerRuntimeConfig, base aws.Config) (runtimeCacheKeyWrapper, error) {
	key := os.Getenv("ZASP_OPENBAO_ENCRYPTION_KEY")
	arn := os.Getenv("ZASP_RUNTIME_CACHE_KMS_KEY_ARN")
	switch {
	case key != "" && arn != "":
		return nil, errWorkerConfiguration
	case key != "":
		mount := os.Getenv("ZASP_OPENBAO_TRANSIT_MOUNT")
		if mount == "" {
			mount = "transit"
		}
		return openbaoclient.NewKeyWrapper(openbaoclient.FromEnvironment(os.Getenv), mount, key, minDuration(config.LeaseDuration/3, 10*time.Second))
	case arn != "":
		prefix := "arn:aws:kms:" + config.AWSRegion + ":" + config.EvidenceOwner + ":"
		id, ok := strings.CutPrefix(arn, prefix)
		if !ok || !kmsKeyResourceID.MatchString(id) || !workerAccountPattern.MatchString(config.EvidenceOwner) || base.Region != config.AWSRegion {
			return nil, errWorkerConfiguration
		}
		return &cacheKMSWrapper{client: kms.NewFromConfig(base), arn: arn}, nil
	default:
		return nil, nil
	}
}

type cacheKMSWrapper struct {
	client interface {
		Encrypt(context.Context, *kms.EncryptInput, ...func(*kms.Options)) (*kms.EncryptOutput, error)
		Decrypt(context.Context, *kms.DecryptInput, ...func(*kms.Options)) (*kms.DecryptOutput, error)
	}
	arn string
}

func (w *cacheKMSWrapper) Wrap(ctx context.Context, key []byte) (string, error) {
	if len(key) != 32 {
		return "", errRuntimeUnavailable
	}
	out, err := w.client.Encrypt(ctx, &kms.EncryptInput{KeyId: aws.String(w.arn), Plaintext: key,
		EncryptionContext: map[string]string{"purpose": "zasp-runtime-cache-v1"}})
	if err != nil || out == nil || aws.ToString(out.KeyId) != w.arn || len(out.CiphertextBlob) == 0 || len(out.CiphertextBlob) > 6144 {
		return "", errRuntimeUnavailable
	}
	return "aws-kms:" + base64.StdEncoding.EncodeToString(out.CiphertextBlob), nil
}

func (w *cacheKMSWrapper) Unwrap(ctx context.Context, wrapped string) ([]byte, error) {
	b64, ok := strings.CutPrefix(wrapped, "aws-kms:")
	if !ok || len(b64) == 0 || len(b64) > 8192 {
		return nil, errRuntimeUnavailable
	}
	blob, err := base64.StdEncoding.Strict().DecodeString(b64)
	if err != nil || len(blob) == 0 {
		return nil, errRuntimeUnavailable
	}
	out, err := w.client.Decrypt(ctx, &kms.DecryptInput{KeyId: aws.String(w.arn), CiphertextBlob: blob,
		EncryptionContext: map[string]string{"purpose": "zasp-runtime-cache-v1"}})
	if err != nil || out == nil || aws.ToString(out.KeyId) != w.arn || len(out.Plaintext) != 32 {
		if out != nil {
			clear(out.Plaintext)
		}
		return nil, errRuntimeUnavailable
	}
	return out.Plaintext, nil
}

type runtimeCacheKeyWrapper interface {
	Wrap(context.Context, []byte) (string, error)
	Unwrap(context.Context, string) ([]byte, error)
}
