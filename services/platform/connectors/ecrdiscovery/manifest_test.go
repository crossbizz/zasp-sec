package ecrdiscovery

import (
	"context"
	"crypto/sha256"
	"fmt"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ecr"
	"github.com/aws/aws-sdk-go-v2/service/ecr/types"
	"github.com/zasp-ai/zasp-sec/services/platform/domain"
)

type registryFixture struct {
	t        *testing.T
	source   Source
	objects  map[string]types.Image
	requests []string
}

func (fixture *registryFixture) BatchGetImage(_ context.Context, input *ecr.BatchGetImageInput, overrides ...func(*ecr.Options)) (*ecr.BatchGetImageOutput, error) {
	var options ecr.Options
	for _, override := range overrides {
		override(&options)
	}
	if aws.ToString(input.RegistryId) != fixture.source.AccountID || aws.ToString(input.RepositoryName) != fixture.source.Repository ||
		options.Region != fixture.source.Region || len(input.ImageIds) != 1 || input.ImageIds[0].ImageTag != nil {
		fixture.t.Fatal("unscoped or tag-based provider read")
	}
	digest := aws.ToString(input.ImageIds[0].ImageDigest)
	fixture.requests = append(fixture.requests, digest)
	image, ok := fixture.objects[digest]
	if !ok {
		return nil, fmt.Errorf("private provider error")
	}
	return &ecr.BatchGetImageOutput{Images: []types.Image{image}}, nil
}

func (fixture *registryFixture) add(raw, mediaType string) string {
	digest := fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(raw)))
	fixture.objects[digest] = types.Image{RegistryId: aws.String(fixture.source.AccountID), RepositoryName: aws.String(fixture.source.Repository),
		ImageId: &types.ImageIdentifier{ImageDigest: aws.String(digest)}, ImageManifest: aws.String(raw), ImageManifestMediaType: aws.String(mediaType)}
	return digest
}

// T-R10 and T-R11 cover read-only, exact-digest ECR evidence and platform resolution.
func TestTR10TR11ECRExactDigest(t *testing.T) {
	org, _ := domain.NewProductID()
	workspace, _ := domain.NewProductID()
	environment, _ := domain.NewProductID()
	scope, err := domain.NewScope(org, workspace, environment)
	if err != nil {
		t.Fatal(err)
	}
	src := Source{Scope: scope, AccountID: "123456789012", Region: "us-west-2", Repository: "support/api"}
	registry := &registryFixture{t: t, source: src, objects: make(map[string]types.Image)}
	config := fmt.Sprintf("sha256:%x", sha256.Sum256([]byte("{}")))
	image := fmt.Sprintf(`{"schemaVersion":2,"mediaType":"%s","config":{"digest":"%s","mediaType":"application/vnd.oci.image.config.v1+json","size":2},"layers":[]}`, ociManifest, config)
	imageDigest := registry.add(image, ociManifest)
	platform := Platform{OS: "linux", Architecture: "arm64"}
	entry := fmt.Sprintf(`{"digest":"%s","mediaType":"%s","size":%d,"platform":{"os":"linux","architecture":"arm64"}}`, imageDigest, ociManifest, len(image))
	index := fmt.Sprintf(`{"schemaVersion":2,"mediaType":"%s","manifests":[%s]}`, ociIndex, entry)
	indexDigest := registry.add(index, ociIndex)

	manifest, err := ReadManifest(t.Context(), registry, src, indexDigest, platform)
	if err != nil || manifest.Source != src || manifest.SubjectDigest != indexDigest || manifest.ImageDigest != imageDigest ||
		manifest.Config.Digest != config || manifest.ObservedAt.IsZero() || len(registry.requests) != 2 ||
		registry.requests[0] != indexDigest || registry.requests[1] != imageDigest {
		t.Fatalf("scoped platform read = %#v, %v, %#v", manifest, err, registry.requests)
	}
	manifest, err = ReadManifest(t.Context(), registry, src, imageDigest, Platform{})
	if err != nil || manifest.SubjectDigest != imageDigest || manifest.ImageDigest != imageDigest {
		t.Fatalf("direct manifest = %#v, %v", manifest, err)
	}
	responses := len(registry.requests)
	if _, err := ReadManifest(t.Context(), registry, src, "latest", platform); err != ErrInvalid || len(registry.requests) != responses {
		t.Fatalf("tag reached the registry: %v", err)
	}
	if _, err := ReadManifest(t.Context(), registry, src, indexDigest, Platform{OS: "linux", Architecture: "amd64"}); err != ErrPlatformMissing {
		t.Fatalf("missing platform = %v", err)
	}
	ambiguous := registry.add(fmt.Sprintf(`{"schemaVersion":2,"mediaType":"%s","manifests":[%s,%s]}`, ociIndex, entry, entry), ociIndex)
	if _, err := ReadManifest(t.Context(), registry, src, ambiguous, platform); err != ErrPlatformMissing {
		t.Fatalf("ambiguous platform = %v", err)
	}
	original := registry.objects[imageDigest]
	tampered := original
	tampered.ImageManifest = aws.String(image + "\n")
	registry.objects[imageDigest] = tampered
	if _, err := ReadManifest(t.Context(), registry, src, imageDigest, platform); err != ErrManifestMismatch {
		t.Fatalf("mutated manifest = %v", err)
	}
	tampered = original
	tampered.RegistryId = aws.String("012345678901")
	registry.objects[imageDigest] = tampered
	if _, err := ReadManifest(t.Context(), registry, src, imageDigest, platform); err != ErrManifestMismatch {
		t.Fatalf("different account = %v", err)
	}
	delete(registry.objects, imageDigest)
	if manifest, err := ReadManifest(t.Context(), registry, src, imageDigest, platform); err != ErrUnavailable || manifest.ImageDigest != "" {
		t.Fatalf("missing coverage = %#v, %v", manifest, err)
	}
}
