package s3driver

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"reflect"
	"regexp"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	s3types "github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/zasp-ai/zasp-sec/services/platform/artifactstore"
	"github.com/zasp-ai/zasp-sec/services/platform/bucketlayout"
)

const maximumArtifactBytes int64 = 64 * 1024 * 1024

var (
	ErrConfiguration = errors.New("s3 artifact configuration rejected")
	ErrArtifact      = errors.New("s3 artifact rejected")
	ErrPut           = errors.New("s3 artifact put failed")
	ErrGet           = errors.New("s3 artifact get failed")
	ErrImmutable     = errors.New("s3 artifact is immutable")

	bucketPattern  = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$`)
	ownerPattern   = regexp.MustCompile(`^[0-9]{12}$`)
	kmsKeyPattern  = regexp.MustCompile(`^arn:aws:kms:[a-z0-9-]+:[0-9]{12}:key/[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	versionPattern = regexp.MustCompile(`^[!-~]+$`)
)

type API interface {
	PutObject(context.Context, *s3.PutObjectInput, ...func(*s3.Options)) (*s3.PutObjectOutput, error)
	HeadObject(context.Context, *s3.HeadObjectInput, ...func(*s3.Options)) (*s3.HeadObjectOutput, error)
	GetObject(context.Context, *s3.GetObjectInput, ...func(*s3.Options)) (*s3.GetObjectOutput, error)
}

type Config struct {
	Bucket              string
	ExpectedBucketOwner string
	KMSKeyARN           string
	Encryption          string
	MaximumBytes        int64
}

type Driver struct {
	client         API
	config         Config
	export         bool
	privateBinding *privateLocator
}

var _ artifactstore.Driver = (*Driver)(nil)
var _ artifactstore.DriverObjectReferencer = (*Driver)(nil)
var _ artifactstore.DriverPlannedObjectReferencer = (*Driver)(nil)

// ProviderManaged preserves existing KMS deployments when only a key was
// configured. An explicit provider-managed profile keeps that key read-only.
func ProviderManaged(mode, key string) bool {
	return mode == "provider-managed" || mode == "" && key == ""
}

// ValidEncryption rejects missing required keys and malformed historical pins.
func ValidEncryption(mode, key string) bool {
	if mode != "" && mode != "provider-managed" && mode != "aws-kms" {
		return false
	}
	return kmsKeyPattern.MatchString(key) || key == "" && ProviderManaged(mode, key)
}

func (config Config) valid() bool {
	return bucketPattern.MatchString(config.Bucket) && ownerPattern.MatchString(config.ExpectedBucketOwner) &&
		ValidEncryption(config.Encryption, config.KMSKeyARN) && config.MaximumBytes > 0 && config.MaximumBytes <= maximumArtifactBytes
}

func New(client API, config Config) (*Driver, error) {
	if nilInterface(client) || !config.valid() {
		return nil, ErrConfiguration
	}
	return &Driver{client: client, config: config}, nil
}

// NewSSES3 writes evidence with SSE-S3. An optional KMSKeyARN pins the only
// legacy key accepted when reading a previously recorded immutable version.
func NewSSES3(client API, config Config) (*Driver, error) {
	if config.Encryption != "" && config.Encryption != "provider-managed" {
		return nil, ErrConfiguration
	}
	config.Encryption = "provider-managed"
	return New(client, config)
}

// NewExport permits only the fixed scoped export profile. New continues to
// permit only the historical artifact profile.
func NewExport(client API, config Config) (*Driver, error) {
	driver, err := New(client, config)
	if err != nil {
		return nil, err
	}
	driver.export = true
	return driver, nil
}

func (driver *Driver) Put(ctx context.Context, object artifactstore.DriverObject) (result artifactstore.DriverObject, resultErr error) {
	defer containPanic(&result, &resultErr, ErrPut)
	if !driver.ready(ctx) {
		return artifactstore.DriverObject{}, ErrPut
	}
	if !driver.validObject(object) || object.VersionID != "" {
		return artifactstore.DriverObject{}, ErrArtifact
	}
	checksum := checksumText(object.SHA256)
	encryption := driver.writeEncryption()
	input := &s3.PutObjectInput{
		Bucket: aws.String(driver.config.Bucket), Key: aws.String(object.Key), Body: bytes.NewReader(bytes.Clone(object.Body)),
		ContentLength: aws.Int64(object.Size), ContentType: aws.String(object.MediaType), ChecksumAlgorithm: s3types.ChecksumAlgorithmSha256, ChecksumSHA256: aws.String(checksum),
		ExpectedBucketOwner: aws.String(driver.config.ExpectedBucketOwner), IfNoneMatch: aws.String("*"),
		ServerSideEncryption: encryption.algorithm, Metadata: metadata(object),
	}
	if encryption.keyARN != "" {
		input.SSEKMSKeyId = aws.String(encryption.keyARN)
	}
	output, putErr := driver.client.PutObject(ctx, input, oneAttemptOption)
	if ctx.Err() != nil {
		return artifactstore.DriverObject{}, ErrPut
	}
	var stored artifactstore.DriverObject
	var fetchErr error
	if putErr == nil && validPutOutput(output, encryption, checksum) {
		locator := object.DriverLocator
		locator.VersionID = aws.ToString(output.VersionId)
		stored, fetchErr = driver.fetch(ctx, locator, false)
	} else {
		stored, fetchErr = driver.discover(ctx, object.DriverLocator)
	}
	if fetchErr != nil || !sameContent(stored, object) {
		return artifactstore.DriverObject{}, ErrPut
	}
	return stored, nil
}

func (driver *Driver) Get(ctx context.Context, locator artifactstore.DriverLocator) (result artifactstore.DriverObject, resultErr error) {
	defer containPanic(&result, &resultErr, ErrGet)
	if !driver.ready(ctx) {
		return artifactstore.DriverObject{}, safeReadError(ctx, nil)
	}
	if !driver.validLocator(locator) || !validVersion(locator.VersionID) {
		return artifactstore.DriverObject{}, ErrArtifact
	}
	return driver.fetch(ctx, locator, true)
}

func (driver *Driver) Delete(ctx context.Context, locator artifactstore.DriverLocator) error {
	if !driver.ready(ctx) {
		return ErrImmutable
	}
	if !driver.validLocator(locator) {
		return ErrArtifact
	}
	return ErrImmutable
}

func (driver *Driver) ObjectReference(locator artifactstore.DriverLocator) (string, error) {
	if driver == nil || !driver.validLocator(locator) || locator.VersionID == "" {
		return "", ErrArtifact
	}
	return "s3://" + driver.config.Bucket + "/" + locator.Key, nil
}

// PlannedObjectReference performs no SDK calls and proves only the configured
// scoped destination, not object existence or a version's durability.
func (driver *Driver) PlannedObjectReference(locator artifactstore.DriverLocator) (string, error) {
	if driver == nil || nilInterface(driver.client) || !driver.validLocator(locator) || locator.VersionID != "" {
		return "", ErrArtifact
	}
	return "s3://" + driver.config.Bucket + "/" + locator.Key, nil
}

func (driver *Driver) fetch(ctx context.Context, locator artifactstore.DriverLocator, historicalRead bool) (artifactstore.DriverObject, error) {
	head, err := driver.client.HeadObject(ctx, &s3.HeadObjectInput{
		Bucket: aws.String(driver.config.Bucket), Key: aws.String(locator.Key), VersionId: aws.String(locator.VersionID), ExpectedBucketOwner: aws.String(driver.config.ExpectedBucketOwner), ChecksumMode: s3types.ChecksumModeEnabled,
	}, oneAttemptOption)
	if err != nil || ctx.Err() != nil {
		return artifactstore.DriverObject{}, safeReadError(ctx, err)
	}
	encryption := driver.writeEncryption()
	if historicalRead && ProviderManaged(driver.config.Encryption, driver.config.KMSKeyARN) && driver.config.KMSKeyARN != "" && head != nil && head.ServerSideEncryption == s3types.ServerSideEncryptionAwsKms {
		encryption = evidenceEncryption{s3types.ServerSideEncryptionAwsKms, driver.config.KMSKeyARN}
	}
	if !validHead(head, driver.config, encryption) || aws.ToString(head.VersionId) != locator.VersionID {
		return artifactstore.DriverObject{}, errors.Join(ErrGet, artifactstore.ErrIntegrity)
	}
	output, err := driver.client.GetObject(ctx, &s3.GetObjectInput{
		Bucket: aws.String(driver.config.Bucket), Key: aws.String(locator.Key), VersionId: aws.String(locator.VersionID), ExpectedBucketOwner: aws.String(driver.config.ExpectedBucketOwner), ChecksumMode: s3types.ChecksumModeEnabled,
	}, oneAttemptOption)
	if err != nil || ctx.Err() != nil {
		if output != nil && output.Body != nil {
			_ = output.Body.Close()
		}
		return artifactstore.DriverObject{}, safeReadError(ctx, err)
	}
	if output == nil || output.Body == nil {
		return artifactstore.DriverObject{}, errors.Join(ErrGet, artifactstore.ErrIntegrity)
	}
	body, readErr := io.ReadAll(io.LimitReader(output.Body, driver.config.MaximumBytes+1))
	closeErr := output.Body.Close()
	if readErr != nil || closeErr != nil || ctx.Err() != nil {
		if ctx.Err() == nil && !errors.Is(closeErr, context.Canceled) && !errors.Is(closeErr, context.DeadlineExceeded) && sdkChecksumMismatch(readErr) {
			return artifactstore.DriverObject{}, errors.Join(ErrGet, artifactstore.ErrIntegrity)
		}
		return artifactstore.DriverObject{}, safeReadError(ctx, errors.Join(readErr, closeErr))
	}
	if int64(len(body)) <= 0 || int64(len(body)) > driver.config.MaximumBytes {
		return artifactstore.DriverObject{}, errors.Join(ErrGet, artifactstore.ErrIntegrity)
	}
	digest := sha256.Sum256(body)
	object := artifactstore.DriverObject{DriverLocator: locator, MediaType: aws.ToString(output.ContentType), Body: body, Size: int64(len(body)), SHA256: digest}
	if !driver.validObject(object) || !validGet(output, head, object, encryption) {
		return artifactstore.DriverObject{}, errors.Join(ErrGet, artifactstore.ErrIntegrity)
	}
	return cloneObject(object), nil
}

// The pinned AWS checksum module emits an unexported concrete error only after
// EOF checksum validation. It exposes no sentinel or marker interface. Match
// its type identity, never provider diagnostic text; the real-SDK transport
// regression must keep passing when the dependency is upgraded.
func sdkChecksumMismatch(err error) bool {
	t := reflect.TypeOf(err)
	return t != nil && t.PkgPath() == "github.com/aws/aws-sdk-go-v2/service/internal/checksum" && t.Name() == "validationError"
}

// Provider errors remain opaque. Cancellation is safe to classify, but does
// not establish that any successfully read object violated its pinned contract.
func safeReadError(ctx context.Context, err error) error {
	if ctx != nil && ctx.Err() != nil {
		return errors.Join(ErrGet, ctx.Err())
	}
	for _, category := range []error{context.Canceled, context.DeadlineExceeded} {
		if errors.Is(err, category) {
			return errors.Join(ErrGet, category)
		}
	}
	return ErrGet
}

func (driver *Driver) discover(ctx context.Context, locator artifactstore.DriverLocator) (artifactstore.DriverObject, error) {
	if !driver.validLocator(locator) || locator.VersionID != "" {
		return artifactstore.DriverObject{}, ErrGet
	}
	head, err := driver.client.HeadObject(ctx, &s3.HeadObjectInput{
		Bucket: aws.String(driver.config.Bucket), Key: aws.String(locator.Key), ExpectedBucketOwner: aws.String(driver.config.ExpectedBucketOwner), ChecksumMode: s3types.ChecksumModeEnabled,
	}, oneAttemptOption)
	if err != nil || ctx.Err() != nil || !validHead(head, driver.config, driver.writeEncryption()) {
		return artifactstore.DriverObject{}, ErrGet
	}
	locator.VersionID = aws.ToString(head.VersionId)
	return driver.fetch(ctx, locator, false)
}

func (driver *Driver) ready(ctx context.Context) bool {
	return driver != nil && !nilInterface(driver.client) && ctx != nil && ctx.Err() == nil
}

func (driver *Driver) validObject(object artifactstore.DriverObject) bool {
	return driver != nil && driver.validLocator(object.DriverLocator) && validMediaType(object.MediaType) && object.Size > 0 && object.Size <= driver.config.MaximumBytes &&
		object.Size == int64(len(object.Body)) && object.SHA256 == sha256.Sum256(object.Body) && (object.VersionID == "" || validVersion(object.VersionID))
}

func (driver *Driver) validLocator(locator artifactstore.DriverLocator) bool {
	if locator.Scope.Validate() != nil || locator.Reference.Validate() != nil {
		return false
	}
	want := "organizations/" + locator.OrganizationID().String() + "/workspaces/" + locator.WorkspaceID().String() + "/environments/" + locator.EnvironmentID().String() + "/artifacts/" + locator.Reference.String()
	if driver.privateBinding != nil {
		return driver.privateBinding.locator == locator.Key && driver.privateBinding.scope == locator.Scope && driver.privateBinding.reference == locator.Reference && (locator.VersionID == "" || validVersion(locator.VersionID) && locator.VersionID != "null")
	}
	if driver.export {
		var err error
		want, err = bucketlayout.ExportKey(locator.Scope, locator.Reference.ArtifactID())
		if err != nil {
			return false
		}
	}
	return locator.Key == want && (locator.VersionID == "" || validVersion(locator.VersionID))
}

func validMediaType(value string) bool {
	switch value {
	case "application/json", "application/x-ndjson", "application/octet-stream", "application/gzip", "text/plain",
		"application/vnd.zasp.recovery-configuration+json", "application/vnd.zasp.recovery-projection+json",
		"application/vnd.zasp.recovery-evidence+json", "application/vnd.zasp.recovery-manifest+json":
		return true
	default:
		return false
	}
}

type evidenceEncryption struct {
	algorithm s3types.ServerSideEncryption
	keyARN    string
}

func (driver *Driver) writeEncryption() evidenceEncryption {
	if ProviderManaged(driver.config.Encryption, driver.config.KMSKeyARN) {
		return evidenceEncryption{algorithm: s3types.ServerSideEncryptionAes256}
	}
	return evidenceEncryption{s3types.ServerSideEncryptionAwsKms, driver.config.KMSKeyARN}
}

func (e evidenceEncryption) matches(algorithm s3types.ServerSideEncryption, key *string) bool {
	if e.keyARN == "" {
		return algorithm == e.algorithm && key == nil
	}
	return algorithm == e.algorithm && aws.ToString(key) == e.keyARN
}

func validPutOutput(output *s3.PutObjectOutput, encryption evidenceEncryption, checksum string) bool {
	return output != nil && validVersion(aws.ToString(output.VersionId)) && aws.ToString(output.ChecksumSHA256) == checksum &&
		encryption.matches(output.ServerSideEncryption, output.SSEKMSKeyId)
}

func validHead(output *s3.HeadObjectOutput, config Config, encryption evidenceEncryption) bool {
	return output != nil && output.ContentLength != nil && *output.ContentLength > 0 && *output.ContentLength <= config.MaximumBytes &&
		validMediaType(aws.ToString(output.ContentType)) && validVersion(aws.ToString(output.VersionId)) &&
		encryption.matches(output.ServerSideEncryption, output.SSEKMSKeyId) &&
		validChecksumText(aws.ToString(output.ChecksumSHA256))
}

func validGet(output *s3.GetObjectOutput, head *s3.HeadObjectOutput, object artifactstore.DriverObject, encryption evidenceEncryption) bool {
	wantChecksum := checksumText(object.SHA256)
	return aws.ToString(output.VersionId) == object.VersionID && aws.ToString(output.VersionId) == aws.ToString(head.VersionId) &&
		aws.ToInt64(output.ContentLength) == object.Size && aws.ToInt64(head.ContentLength) == object.Size &&
		aws.ToString(output.ContentType) == object.MediaType && aws.ToString(head.ContentType) == object.MediaType &&
		aws.ToString(output.ChecksumSHA256) == wantChecksum && aws.ToString(head.ChecksumSHA256) == wantChecksum &&
		encryption.matches(output.ServerSideEncryption, output.SSEKMSKeyId) &&
		equalMap(output.Metadata, metadata(object)) && equalMap(head.Metadata, metadata(object))
}

func metadata(object artifactstore.DriverObject) map[string]string {
	return map[string]string{
		"organization_id": object.OrganizationID().String(), "workspace_id": object.WorkspaceID().String(), "environment_id": object.EnvironmentID().String(),
		"artifact_id": object.Reference.String(), "media_type": object.MediaType, "sha256": hex.EncodeToString(object.SHA256[:]),
	}
}

func sameContent(left, right artifactstore.DriverObject) bool {
	return left.Key == right.Key && left.Scope == right.Scope && left.Reference == right.Reference && left.MediaType == right.MediaType && left.Size == right.Size && left.SHA256 == right.SHA256 && bytes.Equal(left.Body, right.Body)
}

func checksumText(digest [sha256.Size]byte) string {
	return base64.StdEncoding.EncodeToString(digest[:])
}
func validVersion(value string) bool {
	return value != "null" && len(value) >= 1 && len(value) <= 1024 && versionPattern.MatchString(value)
}
func validChecksumText(value string) bool {
	decoded, err := base64.StdEncoding.DecodeString(value)
	return err == nil && len(decoded) == sha256.Size && base64.StdEncoding.EncodeToString(decoded) == value
}
func equalMap(left, right map[string]string) bool {
	if len(left) != len(right) {
		return false
	}
	for key, value := range left {
		if right[key] != value {
			return false
		}
	}
	return true
}
func cloneObject(object artifactstore.DriverObject) artifactstore.DriverObject {
	object.Body = bytes.Clone(object.Body)
	return object
}
func oneAttemptOption(options *s3.Options) { options.Retryer = aws.NopRetryer{} }

func containPanic(result *artifactstore.DriverObject, resultErr *error, stable error) {
	if recover() != nil {
		*result = artifactstore.DriverObject{}
		*resultErr = stable
	}
}

func nilInterface(value any) bool {
	if value == nil {
		return true
	}
	reflected := reflect.ValueOf(value)
	switch reflected.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return reflected.IsNil()
	default:
		return false
	}
}
