package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/cmd/internal/periodsnapshot"
	"github.com/zasp-ai/zasp-sec/services/platform/domain"
)

const receiptVersion = "zasp.siem-receipt.v1"

var (
	errInvalid     = errors.New("invalid SIEM delivery input")
	receiptID      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
	eventIDPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

type event struct {
	Schema        string    `json:"schema"`
	EventID       string    `json:"event_id"`
	FindingID     string    `json:"finding_id"`
	EnvironmentID string    `json:"environment_id"`
	OccurredAt    time.Time `json:"event_time"`
	Link          string    `json:"link"`
}

type receipt struct {
	Schema     string    `json:"schema"`
	SnapshotID string    `json:"snapshot_id"`
	ExpiresAt  time.Time `json:"expires_at"`
	Event      event     `json:"event"`
	Target     string    `json:"destination"`
	State      string    `json:"state"`
	Attempts   int       `json:"attempts"`
	Ack        string    `json:"acknowledgement,omitempty"`
	Error      string    `json:"error,omitempty"`
}

type publisher struct {
	Scope       domain.Scope
	ExportActor string
	Origin      string
	Destination string
	Key         []byte
	Client      *http.Client
	Source      periodsnapshot.Source
}

func (p publisher) currentSnapshot(ctx context.Context, id string, now time.Time) ([]receipt, error) {
	raw, err := p.Source.Read(ctx, id)
	if err != nil {
		return nil, err
	}
	defer clear(raw)
	return p.readSnapshot(raw, now)
}

func (p publisher) readSnapshot(raw []byte, now time.Time) ([]receipt, error) {
	var snapshot struct {
		Schema         string    `json:"schema"`
		ID             string    `json:"id"`
		OrganizationID string    `json:"organization_id"`
		WorkspaceID    string    `json:"workspace_id"`
		EnvironmentID  string    `json:"environment_id"`
		Actor          string    `json:"export_actor"`
		CapturedAt     time.Time `json:"captured_at"`
		ExpiresAt      time.Time `json:"expires_at"`
		Occurrences    []struct {
			FindingID string `json:"finding_id"`
		} `json:"occurrences"`
	}
	if len(raw) > 8<<20 || json.Unmarshal(raw, &snapshot) != nil || snapshot.Schema != "code-cloud-period.v1" ||
		!isProductID(snapshot.ID) || snapshot.OrganizationID != p.Scope.OrganizationID().String() ||
		snapshot.WorkspaceID != p.Scope.WorkspaceID().String() || snapshot.EnvironmentID != p.Scope.EnvironmentID().String() ||
		snapshot.Actor != p.ExportActor || snapshot.CapturedAt.IsZero() || snapshot.CapturedAt.After(now) ||
		!snapshot.ExpiresAt.After(now) || snapshot.ExpiresAt.Sub(snapshot.CapturedAt) > 8*24*time.Hour ||
		snapshot.Occurrences == nil || len(snapshot.Occurrences) > 2000 {
		return nil, errInvalid
	}
	findings := map[string]bool{}
	for _, row := range snapshot.Occurrences {
		if !isProductID(row.FindingID) {
			return nil, errInvalid
		}
		findings[row.FindingID] = true
	}
	result := make([]receipt, 0, len(findings))
	for finding := range findings {
		result = append(result, receipt{
			Schema: receiptVersion, SnapshotID: snapshot.ID, ExpiresAt: snapshot.ExpiresAt.UTC(), State: "queued", Target: p.Destination,
			Event: p.findingEvent(snapshot.ID, finding, snapshot.CapturedAt),
		})
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Event.EventID < result[j].Event.EventID })
	return result, nil
}

func (p publisher) findingEvent(snapshot, finding string, at time.Time) event {
	const schema = "zasp.finding-snapshot.v1"
	org, workspace, environment := p.Scope.OrganizationID().String(), p.Scope.WorkspaceID().String(), p.Scope.EnvironmentID().String()
	digest := sha256.Sum256([]byte(schema + "\x00" + org + "\x00" + workspace + "\x00" + environment + "\x00" + snapshot + "\x00" + finding))
	query := url.Values{"entity_id": {finding}, "organization_id": {org}, "workspace_id": {workspace}, "environment_id": {environment}}
	return event{Schema: schema, EventID: hex.EncodeToString(digest[:]), FindingID: finding, EnvironmentID: environment,
		OccurredAt: at.UTC(), Link: p.Origin + "/violations?" + query.Encode()}
}

func (p publisher) validReceipt(r receipt) bool {
	return r.Schema == receiptVersion && isProductID(r.SnapshotID) && isProductID(r.Event.FindingID) &&
		!r.Event.OccurredAt.IsZero() && r.ExpiresAt.After(r.Event.OccurredAt) && r.Target == p.Destination &&
		r.Event == p.findingEvent(r.SnapshotID, r.Event.FindingID, r.Event.OccurredAt) &&
		r.Attempts >= 0 && r.Attempts <= 100 && (r.State == "acknowledged" && receiptID.MatchString(r.Ack) && r.Error == "" ||
		r.Ack == "" && (r.State == "queued" || r.State == "sent" || r.State == "failed"))
}

func (p publisher) deliver(ctx context.Context, r receipt) (state, ack, failure string) {
	body, err := json.Marshal(r.Event)
	if err != nil {
		return "failed", "", "invalid_event"
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, p.Destination, bytes.NewReader(body))
	if err != nil {
		return "failed", "", "invalid_destination"
	}
	mac := hmac.New(sha256.New, p.Key)
	_, _ = mac.Write(body)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Idempotency-Key", r.Event.EventID)
	request.Header.Set("X-Zasp-Signature", "sha256="+hex.EncodeToString(mac.Sum(nil)))
	response, err := p.Client.Do(request)
	if err != nil || response == nil {
		return r.State, "", "acknowledgement_unavailable"
	}
	defer response.Body.Close()
	switch response.StatusCode {
	case http.StatusOK:
		data, err := io.ReadAll(io.LimitReader(response.Body, 1025))
		media, _, mediaErr := mime.ParseMediaType(response.Header.Get("Content-Type"))
		var answer struct {
			EventID string `json:"event_id"`
			Receipt string `json:"receipt_id"`
		}
		decoder := json.NewDecoder(bytes.NewReader(data))
		decoder.DisallowUnknownFields()
		if err != nil || mediaErr != nil || media != "application/json" || len(data) > 1024 || decoder.Decode(&answer) != nil || decoder.Decode(new(any)) != io.EOF ||
			answer.EventID != r.Event.EventID || !receiptID.MatchString(answer.Receipt) {
			return "sent", "", "invalid_acknowledgement"
		}
		return "acknowledged", answer.Receipt, ""
	case http.StatusAccepted, http.StatusNoContent:
		return "sent", "", "acknowledgement_pending"
	case http.StatusBadRequest, http.StatusRequestEntityTooLarge, http.StatusUnprocessableEntity:
		return "failed", "", "http_" + strconv.Itoa(response.StatusCode)
	default:
		return r.State, "", "http_" + strconv.Itoa(response.StatusCode)
	}
}

func isProductID(value string) bool {
	_, err := domain.ParseProductID(value)
	return err == nil
}
