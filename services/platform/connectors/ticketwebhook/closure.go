package ticketwebhook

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
	"regexp"
	"strings"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/domain"
)

const ClosurePath = "/api/v1/webhooks/finding-ticket"

const (
	closureEvent       = "finding.ticket.closed"
	maximumClosureBody = 4096
)

var (
	providerTicketID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$`)
	ErrConfiguration = errors.New("ticket closure webhook unavailable")
)

type Closure struct {
	DeliveryID string    `json:"delivery_id"`
	TicketID   string    `json:"ticket_id"`
	ClosedAt   time.Time `json:"closed_at"`
	Event      string    `json:"event"`
	Version    int       `json:"version"`
}

type Binding struct {
	RouteID         string
	RouteVersion    int64
	SecretReference string
}

type ClosureRepository interface {
	LoadClosureBinding(context.Context, Closure) (Binding, bool, error)
	RecordClosure(context.Context, Closure, Binding, string) (bool, error)
}

type SecretResolver interface {
	ResolveFindingTicketSecret(context.Context, string) ([]byte, error)
}

func NewClosureHandler(repository ClosureRepository, secrets SecretResolver, now func() time.Time) (http.Handler, error) {
	if repository == nil || secrets == nil || now == nil || now().IsZero() {
		return nil, ErrConfiguration
	}
	return &closureHandler{repository: repository, secrets: secrets, now: now}, nil
}

type closureHandler struct {
	repository ClosureRepository
	secrets    SecretResolver
	now        func() time.Time
}

func (handler *closureHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.URL.Path != ClosurePath || r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" || len(r.Header.Values("Content-Type")) != 1 || len(r.Header.Values("X-Zasp-Delivery-ID")) != 1 ||
		len(r.Header.Values("X-Zasp-Payload-Digest")) != 1 || len(r.Header.Values("X-Zasp-Signature")) != 1 {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if r.Body == nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maximumClosureBody))
	defer clear(body)
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			w.WriteHeader(http.StatusRequestEntityTooLarge)
			return
		}
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	signature, valid := decodeSignature(r.Header.Get("X-Zasp-Signature"))
	digest := sha256.Sum256(body)
	digestText := "sha256:" + hex.EncodeToString(digest[:])
	if !valid || !hmac.Equal([]byte(r.Header.Get("X-Zasp-Payload-Digest")), []byte(digestText)) {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	event, valid := decodeClosure(body)
	if !valid || r.Header.Get("X-Zasp-Delivery-ID") != event.DeliveryID || event.ClosedAt.After(handler.now().Add(time.Minute)) {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	binding, found, err := handler.repository.LoadClosureBinding(r.Context(), event)
	if err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	if !found {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	secret, err := handler.secrets.ResolveFindingTicketSecret(r.Context(), binding.SecretReference)
	defer clear(secret)
	if err != nil || len(secret) < 32 || len(secret) > 4096 {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write(body)
	if !hmac.Equal(signature, mac.Sum(nil)) {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	recorded, err := handler.repository.RecordClosure(r.Context(), event, binding, digestText)
	if err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	if !recorded {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func decodeSignature(value string) ([]byte, bool) {
	encoded, prefixed := strings.CutPrefix(value, "sha256=")
	if !prefixed || len(encoded) != sha256.Size*2 {
		return nil, false
	}
	signature, err := hex.DecodeString(encoded)
	return signature, err == nil
}

func decodeClosure(body []byte) (Closure, bool) {
	decoder := json.NewDecoder(bytes.NewReader(body))
	open, err := decoder.Token()
	if err != nil || open != json.Delim('{') {
		return Closure{}, false
	}
	var event Closure
	fields := map[string]any{
		"delivery_id": &event.DeliveryID,
		"ticket_id":   &event.TicketID,
		"closed_at":   &event.ClosedAt,
		"event":       &event.Event,
		"version":     &event.Version,
	}
	for decoder.More() {
		key, err := decoder.Token()
		name, named := key.(string)
		target, expected := fields[name]
		if err != nil || !named || !expected || decoder.Decode(target) != nil {
			return Closure{}, false
		}
		delete(fields, name)
	}
	end, err := decoder.Token()
	if err != nil || end != json.Delim('}') || len(fields) != 0 || decoder.Decode(new(any)) != io.EOF {
		return Closure{}, false
	}
	_, deliveryErr := domain.ParseProductID(event.DeliveryID)
	return event, deliveryErr == nil && providerTicketID.MatchString(event.TicketID) && !event.ClosedAt.IsZero() && event.Event == closureEvent && event.Version == 1
}
