// Package ecrdiscovery reads immutable ECR image manifests within a saved connection's scope.
package ecrdiscovery

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ecr"
	"github.com/aws/aws-sdk-go-v2/service/ecr/types"
	"github.com/zasp-ai/zasp-sec/services/platform/domain"
)

const (
	ociManifest    = "application/vnd.oci.image.manifest.v1+json"
	ociIndex       = "application/vnd.oci.image.index.v1+json"
	dockerManifest = "application/vnd.docker.distribution.manifest.v2+json"
	dockerIndex    = "application/vnd.docker.distribution.manifest.list.v2+json"
	manifestLimit  = 4 << 20
)

var (
	ErrInvalid          = errors.New("invalid registry read request")
	ErrUnavailable      = errors.New("registry manifest unavailable")
	ErrManifestMismatch = errors.New("registry manifest identity mismatch")
	ErrPlatformMissing  = errors.New("unique image manifest for the selected platform unavailable")
	accountPattern      = regexp.MustCompile(`^[0-9]{12}$`)
	regionPattern       = regexp.MustCompile(`^[a-z]{2}(-[a-z0-9]+)+-[0-9]+$`)
	repositoryPattern   = regexp.MustCompile(`^[a-z0-9]+([._-][a-z0-9]+)*(/[a-z0-9]+([._-][a-z0-9]+)*)*$`)
	digestPattern       = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	platformLabel       = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,31}$`)
)

// Source identifies the allowed registry and repository on the scoped ECR
// connection whose credentials and endpoint the caller resolved.
type Source struct {
	Scope      domain.Scope
	AccountID  string
	Region     string
	Repository string
}

type Platform struct {
	OS           string `json:"os"`
	Architecture string `json:"architecture"`
	Variant      string `json:"variant,omitempty"`
}

type Descriptor struct {
	Digest    string   `json:"digest"`
	MediaType string   `json:"mediaType"`
	Size      int64    `json:"size"`
	Platform  Platform `json:"platform,omitempty"`
}

type Manifest struct {
	Source        Source
	SubjectDigest string
	ImageDigest   string
	MediaType     string
	Platform      Platform
	Config        Descriptor
	Layers        []Descriptor
	ObservedAt    time.Time
}

type Client interface {
	BatchGetImage(context.Context, *ecr.BatchGetImageInput, ...func(*ecr.Options)) (*ecr.BatchGetImageOutput, error)
}

type manifestDocument struct {
	Version   int          `json:"schemaVersion"`
	MediaType string       `json:"mediaType"`
	Config    Descriptor   `json:"config"`
	Layers    []Descriptor `json:"layers"`
	Manifests []Descriptor `json:"manifests"`
	Artifact  string       `json:"artifactType"`
}

// ReadManifest proves the digest of the returned bytes. When the running
// digest refers to an index, it follows only the uniquely matching platform
// descriptor and verifies the child independently.
func ReadManifest(ctx context.Context, client Client, source Source, runningDigest string, platform Platform) (Manifest, error) {
	if ctx == nil || client == nil || source.Scope.Validate() != nil || !accountPattern.MatchString(source.AccountID) ||
		len(source.Region) > 32 || !regionPattern.MatchString(source.Region) || len(source.Repository) < 2 ||
		len(source.Repository) > 256 || !repositoryPattern.MatchString(source.Repository) || !digestPattern.MatchString(runningDigest) ||
		!validPlatform(platform) {
		return Manifest{}, ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	document, err := readDocument(ctx, client, source, runningDigest, 0)
	if err != nil {
		return Manifest{}, err
	}
	imageDigest := runningDigest
	if isIndex(document.MediaType) {
		child, err := platformManifest(document.Manifests, platform)
		if err != nil {
			return Manifest{}, err
		}
		imageDigest = child.Digest
		document, err = readDocument(ctx, client, source, imageDigest, child.Size)
		if err != nil {
			return Manifest{}, err
		}
		if document.MediaType != child.MediaType {
			return Manifest{}, ErrManifestMismatch
		}
	}
	if !isImage(document.MediaType) || !validDescriptor(document.Config) || document.Layers == nil || len(document.Layers) > 4096 {
		return Manifest{}, ErrManifestMismatch
	}
	for _, layer := range document.Layers {
		if !validDescriptor(layer) {
			return Manifest{}, ErrManifestMismatch
		}
	}
	return Manifest{Source: source, SubjectDigest: runningDigest, ImageDigest: imageDigest, MediaType: document.MediaType,
		Platform: platform, Config: document.Config, Layers: document.Layers, ObservedAt: time.Now().UTC()}, nil
}

func readDocument(ctx context.Context, client Client, src Source, digest string, expectedSize int64) (manifestDocument, error) {
	out, err := client.BatchGetImage(ctx, &ecr.BatchGetImageInput{
		RegistryId: aws.String(src.AccountID), RepositoryName: aws.String(src.Repository),
		ImageIds: []types.ImageIdentifier{{ImageDigest: aws.String(digest)}},
	}, func(options *ecr.Options) { options.Region = src.Region })
	if err != nil || ctx.Err() != nil || out == nil || len(out.Failures) != 0 || len(out.Images) == 0 {
		return manifestDocument{}, ErrUnavailable
	}
	if len(out.Images) != 1 {
		return manifestDocument{}, ErrManifestMismatch
	}
	image := out.Images[0]
	manifest := aws.ToString(image.ImageManifest)
	if aws.ToString(image.RegistryId) != src.AccountID || aws.ToString(image.RepositoryName) != src.Repository ||
		image.ImageId == nil || aws.ToString(image.ImageId.ImageDigest) != digest ||
		len(manifest) == 0 || len(manifest) > manifestLimit || expectedSize > 0 && int64(len(manifest)) != expectedSize {
		return manifestDocument{}, ErrManifestMismatch
	}
	hash := sha256.Sum256([]byte(manifest))
	if "sha256:"+hex.EncodeToString(hash[:]) != digest {
		return manifestDocument{}, ErrManifestMismatch
	}
	var document manifestDocument
	if json.Unmarshal([]byte(manifest), &document) != nil || document.Version != 2 || document.Artifact != "" {
		return manifestDocument{}, ErrManifestMismatch
	}
	providerType := aws.ToString(image.ImageManifestMediaType)
	if document.MediaType == "" {
		document.MediaType = providerType
	}
	if providerType != "" && document.MediaType != providerType {
		return manifestDocument{}, ErrManifestMismatch
	}
	return document, nil
}

func platformManifest(descriptors []Descriptor, platform Platform) (Descriptor, error) {
	if platform == (Platform{}) || len(descriptors) == 0 || len(descriptors) > 256 {
		return Descriptor{}, ErrPlatformMissing
	}
	found := Descriptor{}
	for _, descriptor := range descriptors {
		if descriptor.Platform != platform || !isImage(descriptor.MediaType) {
			continue
		}
		if found.Digest != "" || !validDescriptor(descriptor) || descriptor.Size < 1 || descriptor.Size > manifestLimit {
			return Descriptor{}, ErrPlatformMissing
		}
		found = descriptor
	}
	if found.Digest == "" {
		return Descriptor{}, ErrPlatformMissing
	}
	return found, nil
}

func validPlatform(platform Platform) bool {
	return platform == (Platform{}) || platformLabel.MatchString(platform.OS) && platformLabel.MatchString(platform.Architecture) &&
		(platform.Variant == "" || platformLabel.MatchString(platform.Variant))
}

func validDescriptor(descriptor Descriptor) bool {
	return digestPattern.MatchString(descriptor.Digest) && len(descriptor.MediaType) > 0 && len(descriptor.MediaType) <= 128 && descriptor.Size >= 0
}

func isIndex(media string) bool { return media == ociIndex || media == dockerIndex }
func isImage(media string) bool { return media == ociManifest || media == dockerManifest }
