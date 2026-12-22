package runtimeevent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"reflect"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/zasp-ai/zasp-sec/services/platform/domain"
	"github.com/zasp-ai/zasp-sec/services/platform/sensor"
)

const (
	productionRuntimeSchema      = "runtime-event-v1"
	productionEnrollmentSchema   = "runtime-event-enrollment-v1"
	maximumProductionIngestBytes = 64 << 20
	maximumProductionEvents      = 1000
)

var (
	ErrProductionIngest                 = errors.New("production runtime ingest rejected")
	ErrProductionIngestDenied           = errors.New("production runtime ingest authentication rejected")
	ErrProductionIngestRateLimited      = errors.New("production runtime ingest rate limited")
	ErrProductionIngestArtifactNotFound = errors.New("production runtime ingest artifact not found")
	ErrProductionIngestArtifactDrift    = errors.New("production runtime ingest artifact drift")
	ErrProductionIngestUnknown          = errors.New("production runtime ingest outcome unknown")
	ErrProductionIngestUnavailable      = errors.New("production runtime ingest unavailable")
	productionIdempotencyPattern        = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{15,127}$`)
	productionEnrollmentPattern         = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

type IngestAuthority struct {
	Scope           domain.Scope
	SensorID        domain.ProductID
	TokenID         domain.ProductID
	TokenGeneration int64
	Source          string
	Mode            string
}

type IngestReserveRequest struct {
	Scope          domain.Scope
	BatchID        domain.ProductID
	IdempotencyKey string
	ContentDigest  [sha256.Size]byte
	Source         string
	MediaType      string
	SchemaVersion  string
	PayloadSize    int64
	EventCount     int
}

type IngestReservation struct {
	BatchID       domain.ProductID
	Generation    int64
	ArtifactKey   string
	RequestDigest [sha256.Size]byte
	State         string
	Replayed      bool
}

type RawArtifactPut struct {
	Scope         domain.Scope
	Key           string
	MediaType     string
	Body          []byte
	ContentDigest [sha256.Size]byte
}

type RawArtifactInspect struct {
	Scope         domain.Scope
	Key           string
	ContentDigest [sha256.Size]byte
	Size          int64
	MediaType     string
}

type RawArtifact struct {
	Scope         domain.Scope
	Key           string
	Reference     string
	VersionID     string
	ContentDigest [sha256.Size]byte
	Size          int64
	MediaType     string
	Encryption    string
	KMSKeyARN     string
}

type IngestFinalizeRequest struct {
	BatchID  domain.ProductID
	JobID    domain.ProductID
	OutboxID domain.ProductID
	Artifact RawArtifact
}

type IngestResult struct {
	BatchID    domain.ProductID
	Generation int64
	State      string
	Replayed   bool
}

type ProductionIngestRepository interface {
	Ready(context.Context) error
	Authenticate(context.Context, *sensor.TokenCredential) (IngestAuthority, error)
	Reserve(context.Context, *sensor.TokenCredential, IngestReserveRequest) (IngestReservation, error)
	Finalize(context.Context, *sensor.TokenCredential, IngestFinalizeRequest) (IngestResult, error)
}

type RawArtifactAuthority interface {
	Put(context.Context, RawArtifactPut) (RawArtifact, error)
}

type RawArtifactInspector interface {
	Inspect(context.Context, RawArtifactInspect) (RawArtifact, error)
}

type ProductionIngestConfig struct {
	Repository   ProductionIngestRepository
	Artifacts    RawArtifactAuthority
	MaximumBytes int64
	Clock        func() time.Time
}

type ProductionIngestHandler struct {
	config    ProductionIngestConfig
	precision bool
}

// ArchivedBatch is the strict, canonical runtime-event representation used by
// every post-archive stage. It intentionally excludes transport credentials and
// caller-provided scope; scope is supplied by the durable stage lease.
type ArchivedBatch struct {
	Source  string
	Records []Record
}

func DecodeArchivedBatch(scope domain.Scope, body []byte) (ArchivedBatch, error) {
	if scope.Validate() != nil || len(body) == 0 || len(body) > maximumProductionIngestBytes || !utf8.Valid(body) || !uniqueProductionJSON(body) {
		return ArchivedBatch{}, ErrProductionIngest
	}
	var input ingestInput
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&input) != nil || decoder.Decode(&struct{}{}) != io.EOF || input.Source != "tetragon" && input.Source != "otlp" || len(input.Events) == 0 || len(input.Events) > maximumProductionEvents {
		return ArchivedBatch{}, ErrProductionIngest
	}
	records := make([]Record, len(input.Events))
	for index, event := range input.Events {
		record, err := event.toRecord(scope, input.Source)
		if err != nil {
			return ArchivedBatch{}, ErrProductionIngest
		}
		records[index] = cloneRecord(record)
	}
	return ArchivedBatch{Source: input.Source, Records: records}, nil
}

func NewProductionIngestHandler(config ProductionIngestConfig) (*ProductionIngestHandler, error) {
	if nilProductionIngestValue(config.Repository) || nilProductionIngestValue(config.Artifacts) || config.MaximumBytes <= 0 || config.MaximumBytes > maximumProductionIngestBytes || config.Clock == nil {
		return nil, ErrProductionIngest
	}
	now := config.Clock()
	if now.IsZero() || now.Location() != time.UTC {
		return nil, ErrProductionIngest
	}
	return &ProductionIngestHandler{config: config}, nil
}

func (handler *ProductionIngestHandler) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	if writer == nil {
		return
	}
	writer.Header().Set("Cache-Control", "no-store")
	if handler == nil || request == nil || request.URL == nil || request.Method != http.MethodPost || request.URL.Path != "/internal/v1/runtime/events" || request.URL.RawQuery != "" || !validProductionIngestHeadersProfile(request.Header, handler.precision) {
		writeProductionIngestError(writer, http.StatusBadRequest, false)
		return
	}
	expectedEnrollment, _ := productionEnrollmentConstraintProfile(request.Header, handler.precision)
	preciseRequest := request.Header.Get("X-Zasp-Runtime-Schema") == "runtime-event-enrollment-v2"
	credential, err := productionIngestCredential(request.Header)
	if err != nil {
		writeProductionIngestError(writer, http.StatusForbidden, false)
		return
	}
	defer credential.Destroy()
	ctx := request.Context()
	if ctx == nil || ctx.Err() != nil || safeProductionReady(ctx, handler.config.Repository) != nil {
		writeProductionIngestError(writer, http.StatusServiceUnavailable, true)
		return
	}
	if preciseRequest && safeProductionPrecisionReady(ctx, handler.config.Repository) != nil {
		writeProductionIngestError(writer, http.StatusServiceUnavailable, true)
		return
	}
	authority, err := safeProductionAuthenticate(ctx, handler.config.Repository, credential)
	if err != nil || !validIngestAuthority(authority) {
		writeProductionIngestError(writer, http.StatusForbidden, false)
		return
	}
	// This is a constraint on authority obtained from the exact credential used
	// below, not caller-supplied tenant authority. Its transport schema prevents
	// older handlers from silently ignoring the expected-enrollment condition.
	if expectedEnrollment != "" {
		actual, bindingErr := sensor.EnrollmentBinding(authority.Scope, authority.SensorID)
		if bindingErr != nil || actual != expectedEnrollment {
			writeProductionIngestError(writer, http.StatusForbidden, false)
			return
		}
	}
	body, err := io.ReadAll(io.LimitReader(request.Body, handler.config.MaximumBytes+1))
	if err != nil || len(body) == 0 || int64(len(body)) > handler.config.MaximumBytes {
		writeProductionIngestError(writer, http.StatusBadRequest, false)
		return
	}
	defer clear(body)
	var archivedBody []byte
	var source string
	var eventCount int
	schema := productionRuntimeSchema
	if preciseRequest {
		var input preciseIngestInput
		input, archivedBody, err = decodePreciseProductionInput(body, authority, handler.config.Clock())
		source, eventCount, schema = input.Source, len(input.Events), "runtime-event-v2"
	} else {
		var input ingestInput
		input, archivedBody, err = decodeProductionInput(body, authority, handler.config.Clock())
		source, eventCount = input.Source, len(input.Events)
	}
	if err != nil || int64(len(archivedBody)) > handler.config.MaximumBytes {
		writeProductionIngestError(writer, http.StatusBadRequest, false)
		return
	}
	defer clear(archivedBody)
	digest := sha256.Sum256(archivedBody)
	idempotencyKey := request.Header.Get("Idempotency-Key")
	batchID, err := deterministicID(authority.SensorID.String() + "\x00runtime-batch\x00" + idempotencyKey + "\x00" + hex.EncodeToString(digest[:]))
	if err != nil {
		writeProductionIngestError(writer, http.StatusServiceUnavailable, true)
		return
	}
	jobID, jobErr := deterministicID(batchID.String() + "\x00runtime-job")
	outboxID, outboxErr := deterministicID(batchID.String() + "\x00runtime-outbox")
	if jobErr != nil || outboxErr != nil {
		writeProductionIngestError(writer, http.StatusServiceUnavailable, true)
		return
	}
	reserveRequest := IngestReserveRequest{Scope: authority.Scope, BatchID: batchID, IdempotencyKey: idempotencyKey, ContentDigest: digest, Source: source, MediaType: "application/json", SchemaVersion: schema, PayloadSize: int64(len(archivedBody)), EventCount: eventCount}
	if expectedEnrollment != "" {
		repository, ok := handler.config.Repository.(ProductionAcceptanceRepository)
		if !ok || nilProductionIngestValue(repository) {
			writeProductionIngestError(writer, http.StatusServiceUnavailable, true)
			return
		}
		accepted, lookupErr := safeProductionLookupAcceptance(ctx, repository, credential, IngestAcceptanceRequest{IngestReserveRequest: reserveRequest, EnrollmentBinding: expectedEnrollment, JobID: jobID, OutboxID: outboxID})
		if lookupErr != nil {
			writeProductionIngestError(writer, http.StatusServiceUnavailable, true)
			return
		}
		if accepted.Found {
			writer.Header().Set("Content-Type", "application/json")
			writer.WriteHeader(http.StatusAccepted)
			_ = json.NewEncoder(writer).Encode(map[string]string{"batch_id": batchID.String()})
			return
		}
	}
	reservation, err := safeProductionReserve(ctx, handler.config.Repository, credential, reserveRequest)
	if errors.Is(err, ErrProductionIngestRateLimited) {
		writer.Header().Set("Retry-After", "1")
		writeProductionIngestError(writer, http.StatusTooManyRequests, true)
		return
	}
	if err != nil || !validReservation(reservation, batchID) {
		writeProductionIngestError(writer, http.StatusServiceUnavailable, true)
		return
	}
	rawRequest := RawArtifactPut{Scope: authority.Scope, Key: reservation.ArtifactKey, MediaType: "application/json", Body: bytes.Clone(archivedBody), ContentDigest: digest}
	artifact, err := safeProductionArtifactPut(ctx, handler.config.Artifacts, rawRequest)
	clear(rawRequest.Body)
	if err != nil || !validRawArtifact(artifact, authority.Scope, reservation.ArtifactKey, digest, int64(len(archivedBody))) {
		writeProductionIngestError(writer, http.StatusServiceUnavailable, true)
		return
	}
	result, err := safeProductionFinalize(ctx, handler.config.Repository, credential, IngestFinalizeRequest{BatchID: batchID, JobID: jobID, OutboxID: outboxID, Artifact: artifact})
	if err != nil || result.BatchID != batchID || result.Generation != reservation.Generation || !validAcceptedIngestState(result.State, result.Replayed) {
		writeProductionIngestError(writer, http.StatusServiceUnavailable, true)
		return
	}
	writer.Header().Set("Content-Type", "application/json")
	writer.WriteHeader(http.StatusAccepted)
	_ = json.NewEncoder(writer).Encode(map[string]string{"batch_id": batchID.String()})
}

func validProductionIngestHeaders(header http.Header) bool {
	return validProductionIngestHeadersProfile(header, false)
}

func validProductionIngestHeadersProfile(header http.Header, precision bool) bool {
	if len(header.Values("Authorization")) != 1 || len(header.Values("Content-Type")) != 1 || header.Get("Content-Type") != "application/json" || len(header.Values("X-Zasp-Runtime-Schema")) != 1 || len(header.Values("Idempotency-Key")) != 1 || !productionIdempotencyPattern.MatchString(header.Get("Idempotency-Key")) {
		return false
	}
	if _, valid := productionEnrollmentConstraintProfile(header, precision); !valid {
		return false
	}
	for _, name := range []string{"X-Zasp-Organization", "X-Zasp-Workspace", "X-Zasp-Environment", "X-Zasp-Sensor", "X-Zasp-Organization-ID", "X-Zasp-Workspace-ID", "X-Zasp-Environment-ID", "X-Zasp-Scope", "X-Organization-ID", "X-Workspace-ID", "X-Environment-ID", "X-Scope", "X-Tenant", "X-Tenant-ID", "X-Forwarded-Authorization", "Forwarded", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto"} {
		if len(header.Values(name)) != 0 {
			return false
		}
	}
	return header.Get("Content-Encoding") == ""
}

func productionEnrollmentConstraint(header http.Header) (string, bool) {
	return productionEnrollmentConstraintProfile(header, false)
}

func productionEnrollmentConstraintProfile(header http.Header, precision bool) (string, bool) {
	const name = "X-Zasp-Expected-Enrollment"
	var values []string
	present := false
	for key, candidate := range header {
		if strings.EqualFold(key, name) {
			// net/http canonicalizes real incoming header names. Explicitly reject
			// map aliases too, so injected duplicate casing cannot hide a constraint.
			if present || key != http.CanonicalHeaderKey(name) {
				return "", false
			}
			present, values = true, candidate
		}
	}
	switch header.Get("X-Zasp-Runtime-Schema") {
	case productionRuntimeSchema:
		return "", !present
	case productionEnrollmentSchema:
		if present && len(values) == 1 && productionEnrollmentPattern.MatchString(values[0]) {
			return values[0], true
		}
	case "runtime-event-enrollment-v2":
		if precision && present && len(values) == 1 && productionEnrollmentPattern.MatchString(values[0]) {
			return values[0], true
		}
	}
	return "", false
}

func productionIngestCredential(header http.Header) (*sensor.TokenCredential, error) {
	values := header.Values("Authorization")
	if len(values) != 1 || !strings.HasPrefix(values[0], "Bearer ") || strings.Count(values[0], " ") != 1 {
		return nil, ErrProductionIngestDenied
	}
	return sensor.ParseTokenCredential(strings.TrimPrefix(values[0], "Bearer "))
}

func decodeProductionInput(body []byte, authority IngestAuthority, now time.Time) (ingestInput, []byte, error) {
	var input ingestInput
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if !utf8.Valid(body) || !uniqueProductionJSON(body) || decoder.Decode(&input) != nil || decoder.Decode(&struct{}{}) != io.EOF || input.Source != authority.Source || len(input.Events) == 0 || len(input.Events) > maximumProductionEvents || now.IsZero() || now.Location() != time.UTC {
		return ingestInput{}, nil, ErrProductionIngest
	}
	canonicalEvents := make([]ingestEvent, len(input.Events))
	for index, event := range input.Events {
		record, err := event.toRecord(authority.Scope, authority.Source)
		if err != nil || record.EventTime.Before(now.Add(-24*time.Hour)) || record.EventTime.After(now.Add(5*time.Minute)) {
			return ingestInput{}, nil, ErrProductionIngest
		}
		filtered, filterErr := FilterRecord(record, authority.Mode)
		if filterErr != nil {
			return ingestInput{}, nil, ErrProductionIngest
		}
		canonical, canonicalErr := canonicalIngestEvent(filtered)
		if canonicalErr != nil {
			return ingestInput{}, nil, ErrProductionIngest
		}
		canonicalEvents[index] = canonical
	}
	input.Events = canonicalEvents
	canonicalBody, err := json.Marshal(input)
	if err != nil || len(canonicalBody) == 0 || len(canonicalBody) > maximumProductionIngestBytes {
		return ingestInput{}, nil, ErrProductionIngest
	}
	return input, canonicalBody, nil
}

func canonicalIngestEvent(record Record) (ingestEvent, error) {
	if !validRecord(record) || record.Event.Evidence.Validate() != nil {
		return ingestEvent{}, ErrProductionIngest
	}
	event := ingestEvent{ObservedLineage: record.ObservedLineage, SearchMetadata: record.SearchMetadata, EventTime: record.EventTime.Format(timestampLayout), EvidenceID: record.Event.Evidence.String(), Content: cloneContent(record.Content)}
	switch record.Source {
	case "tetragon":
		event.EventID = record.SourceEventID
		event.Class = record.Class
		event.Action = record.Action
		event.WorkloadID = record.WorkloadID
	case "otlp":
		event.Attributes = map[string]string{
			"event.id": record.SourceEventID, "event.class": record.Class, "event.action": record.Action,
			"agent.id": record.AgentID.String(), "session.id": record.SessionID.String(), "task.id": record.TaskID,
			"tool.id": record.ToolID, "sandbox.id": record.SandboxID, "trace.id": record.TraceID, "span.id": record.SpanID,
		}
	default:
		return ingestEvent{}, ErrProductionIngest
	}
	return event, nil
}

func validIngestAuthority(value IngestAuthority) bool {
	return value.Scope.Validate() == nil && !value.SensorID.IsZero() && !value.TokenID.IsZero() && value.TokenGeneration > 0 && (value.Source == "tetragon" || value.Source == "otlp") && (value.Mode == "full" || value.Mode == "metadata_only")
}

func validReservation(value IngestReservation, batchID domain.ProductID) bool {
	return value.BatchID == batchID && value.Generation > 0 && len(value.ArtifactKey) >= 32 && len(value.ArtifactKey) <= 1024 && strings.HasPrefix(value.ArtifactKey, "runtime/v15/") && !strings.Contains(value.ArtifactKey, "..") && value.RequestDigest != [sha256.Size]byte{} && (value.State == "uploading" || validAcceptedIngestState(value.State, value.Replayed))
}

// A replay confirms original acceptance, not successful downstream processing.
// Unknown uploads still require reconciliation and must not receive acceptance.
func validAcceptedIngestState(state string, replayed bool) bool {
	return state == "queued" || replayed && (state == "processing" || state == "succeeded" || state == "failed" || state == "quarantined")
}

// The v15 authority field carries the verified algorithm for SSE-S3 and
// the exact key ARN for SSE-KMS. Never persist an empty encryption identity.
func (a RawArtifact) encryptionIdentity() string {
	if a.Encryption == "provider-managed" && a.KMSKeyARN == "" {
		return "AES256"
	}
	if (a.Encryption == "" || a.Encryption == "aws-kms") && productionKMSKeyPattern.MatchString(a.KMSKeyARN) {
		return a.KMSKeyARN
	}
	return ""
}

func validRawArtifact(value RawArtifact, scope domain.Scope, key string, digest [sha256.Size]byte, size int64) bool {
	return value.Scope == scope && value.Key == key && value.ContentDigest == digest && value.Size == size && value.MediaType == "application/json" && len(value.Reference) >= len(key)+6 && strings.HasPrefix(value.Reference, "s3://") && strings.HasSuffix(value.Reference, "/"+key) && value.VersionID != "null" && len(value.VersionID) >= 1 && len(value.VersionID) <= 1024 && value.encryptionIdentity() != ""
}

func safeProductionReady(ctx context.Context, repository ProductionIngestRepository) (err error) {
	defer func() {
		if recover() != nil {
			err = ErrProductionIngestUnavailable
		}
	}()
	if postgres, ok := repository.(*PostgresProductionIngestRepository); ok {
		return postgres.intakePreflight(ctx)
	}
	return repository.Ready(ctx)
}
func safeProductionAuthenticate(ctx context.Context, repository ProductionIngestRepository, credential *sensor.TokenCredential) (value IngestAuthority, err error) {
	defer func() {
		if recover() != nil {
			value = IngestAuthority{}
			err = ErrProductionIngestUnavailable
		}
	}()
	return repository.Authenticate(ctx, credential)
}
func safeProductionReserve(ctx context.Context, repository ProductionIngestRepository, credential *sensor.TokenCredential, request IngestReserveRequest) (value IngestReservation, err error) {
	defer func() {
		if recover() != nil {
			value = IngestReservation{}
			err = ErrProductionIngestUnknown
		}
	}()
	return repository.Reserve(ctx, credential, request)
}
func safeProductionArtifactPut(ctx context.Context, artifacts RawArtifactAuthority, request RawArtifactPut) (value RawArtifact, err error) {
	defer func() {
		if recover() != nil {
			value = RawArtifact{}
			err = ErrProductionIngestUnknown
		}
	}()
	return artifacts.Put(ctx, request)
}
func safeProductionFinalize(ctx context.Context, repository ProductionIngestRepository, credential *sensor.TokenCredential, request IngestFinalizeRequest) (value IngestResult, err error) {
	defer func() {
		if recover() != nil {
			value = IngestResult{}
			err = ErrProductionIngestUnknown
		}
	}()
	return repository.Finalize(ctx, credential, request)
}

func writeProductionIngestError(writer http.ResponseWriter, status int, retryable bool) {
	writer.Header().Set("Content-Type", "application/json")
	writer.WriteHeader(status)
	_ = json.NewEncoder(writer).Encode(map[string]any{"code": "runtime_event_rejected", "message": "Request rejected", "retryable": retryable})
}

func uniqueProductionJSON(payload []byte) bool {
	decoder := json.NewDecoder(bytes.NewReader(payload))
	if !consumeUniqueProductionJSON(decoder) {
		return false
	}
	_, err := decoder.Token()
	return err == io.EOF
}

func consumeUniqueProductionJSON(decoder *json.Decoder) bool {
	token, err := decoder.Token()
	if err != nil {
		return false
	}
	delimiter, ok := token.(json.Delim)
	if !ok {
		return true
	}
	switch delimiter {
	case '{':
		seen := map[string]struct{}{}
		for decoder.More() {
			keyToken, keyErr := decoder.Token()
			key, keyOK := keyToken.(string)
			if keyErr != nil || !keyOK {
				return false
			}
			if _, exists := seen[key]; exists {
				return false
			}
			seen[key] = struct{}{}
			if !consumeUniqueProductionJSON(decoder) {
				return false
			}
		}
		end, endErr := decoder.Token()
		return endErr == nil && end == json.Delim('}')
	case '[':
		for decoder.More() {
			if !consumeUniqueProductionJSON(decoder) {
				return false
			}
		}
		end, endErr := decoder.Token()
		return endErr == nil && end == json.Delim(']')
	default:
		return false
	}
}

func nilProductionIngestValue(value any) bool {
	if value == nil {
		return true
	}
	reflected := reflect.ValueOf(value)
	return reflected.Kind() == reflect.Pointer && reflected.IsNil()
}
