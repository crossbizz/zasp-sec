// Package lineartracker connects a single Zasp Environment to one Linear project
// through the product's signed finding ticket webhook contract.
package lineartracker

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/domain"
)

const (
	DeliveryPath = "/zasp/finding-tickets"
	StatusPath   = "/linear/issue-events"
	reviewPrefix = "Review in Zasp: "
)

var (
	ErrConfig    = errors.New("invalid Linear tracker configuration")
	providerID   = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	slugPattern  = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	issueKey     = regexp.MustCompile(`^[A-Z][A-Z0-9]{0,15}-[1-9][0-9]{0,11}$`)
	visibleASCII = regexp.MustCompile(`^[!-~]+$`)
)

type Config struct {
	Scope                   domain.Scope
	ProductOrigin           string
	LinearWorkspace         string
	LinearOrganizationID    string
	LinearTeamID            string
	LinearProjectID         string
	LinearAssigneeID        string
	LinearAccessToken       string
	LinearWebhookSecret     []byte
	ProductWebhookSecret    []byte
	ReconciliationDirectory string
}

type bridge struct {
	config  Config
	linear  linearClient
	http    *http.Client
	now     func() time.Time
	journal *issueJournal
}

func New(config Config) (http.Handler, error) {
	defaultTransport, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		return nil, ErrConfig
	}
	transport := defaultTransport.Clone()
	transport.Proxy = nil
	return newBridge(config, transport, time.Now)
}

func newBridge(config Config, transport http.RoundTripper, now func() time.Time) (*bridge, error) {
	origin, err := url.Parse(config.ProductOrigin)
	if err != nil || origin.Scheme != "https" || origin.Host == "" || origin.User != nil || origin.Port() != "" ||
		origin.Hostname() != strings.ToLower(origin.Hostname()) || !strings.Contains(origin.Hostname(), ".") ||
		net.ParseIP(origin.Hostname()) != nil || origin.String() != "https://"+origin.Hostname() ||
		strings.HasSuffix(origin.Hostname(), ".local") || strings.HasSuffix(origin.Hostname(), ".internal") ||
		config.Scope.Validate() != nil || !slugPattern.MatchString(config.LinearWorkspace) ||
		!providerID.MatchString(config.LinearOrganizationID) || !providerID.MatchString(config.LinearTeamID) ||
		!providerID.MatchString(config.LinearProjectID) || !providerID.MatchString(config.LinearAssigneeID) ||
		len(config.LinearAccessToken) < 16 || len(config.LinearAccessToken) > 4096 || !visibleASCII.MatchString(config.LinearAccessToken) || len(config.LinearWebhookSecret) < 16 ||
		len(config.ProductWebhookSecret) < 32 || len(config.LinearWebhookSecret) > 4096 || len(config.ProductWebhookSecret) > 4096 ||
		hmac.Equal(config.LinearWebhookSecret, config.ProductWebhookSecret) || transport == nil || now == nil {
		return nil, ErrConfig
	}
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	config.LinearWebhookSecret = bytes.Clone(config.LinearWebhookSecret)
	config.ProductWebhookSecret = bytes.Clone(config.ProductWebhookSecret)
	journal, err := openIssueJournal(config)
	if err != nil {
		return nil, ErrConfig
	}
	return &bridge{config: config, linear: linearClient{http: client, token: config.LinearAccessToken, organizationID: config.LinearOrganizationID}, http: client, now: now, journal: journal}, nil
}

func (bridge *bridge) ServeHTTP(w http.ResponseWriter, request *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if request.URL.RawQuery != "" || request.URL.ForceQuery || request.URL.RawPath != "" ||
		request.URL.Path != DeliveryPath && request.URL.Path != StatusPath {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if request.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if len(request.Header.Values("Content-Type")) != 1 || !isJSON(request.Header.Get("Content-Type")) || request.Body == nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	limit := int64(16 << 10)
	if request.URL.Path == StatusPath {
		limit = 256 << 10
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, request.Body, limit))
	defer clear(body)
	if err != nil {
		var exceeded *http.MaxBytesError
		if errors.As(err, &exceeded) {
			w.WriteHeader(http.StatusRequestEntityTooLarge)
		} else {
			w.WriteHeader(http.StatusBadRequest)
		}
		return
	}
	if request.URL.Path == DeliveryPath {
		bridge.deliver(w, request, body)
		return
	}
	bridge.observe(w, request, body)
}

type scopeWire struct {
	OrganizationID string `json:"organization_id"`
	WorkspaceID    string `json:"workspace_id"`
	EnvironmentID  string `json:"environment_id"`
}

func (scope scopeWire) matches(value domain.Scope) bool {
	return scope.OrganizationID == value.OrganizationID().String() && scope.WorkspaceID == value.WorkspaceID().String() &&
		scope.EnvironmentID == value.EnvironmentID().String()
}

type delivery struct {
	ID          string    `json:"delivery_id"`
	Event       string    `json:"event"`
	Scope       scopeWire `json:"scope"`
	Version     int       `json:"version"`
	RequestedAt time.Time `json:"requested_at"`
	RequestedBy string    `json:"requested_by"`
	Finding     *struct {
		ID       string `json:"id"`
		Version  int    `json:"version"`
		Title    string `json:"title"`
		Severity string `json:"severity"`
	} `json:"finding"`
	SentAt      time.Time `json:"sent_at"`
	Integration *struct {
		ID      string `json:"id"`
		Version int    `json:"version"`
	} `json:"integration"`
}

func (bridge *bridge) deliver(w http.ResponseWriter, request *http.Request, body []byte) {
	if !authenticated(request, "X-Zasp-Signature", "sha256=", bridge.config.ProductWebhookSecret, body) ||
		!headerMatches(request, "X-Zasp-Payload-Digest", payloadDigest(body)) {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	var input delivery
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&input) != nil || decoder.Decode(new(any)) != io.EOF || input.Version != 1 || !validProductID(input.ID) ||
		!input.Scope.matches(bridge.config.Scope) || !headerMatches(request, "X-Zasp-Delivery-ID", input.ID) {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if input.Event == "integration.webhook.test" && headerMatches(request, "X-Zasp-Event", input.Event) && input.Finding == nil &&
		input.Integration != nil && validProductID(input.Integration.ID) && input.Integration.Version > 0 && !input.SentAt.IsZero() {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if input.Event != "finding.ticket.requested" || input.Finding == nil || input.Integration != nil || !validProductID(input.Finding.ID) ||
		input.Finding.Version < 1 || !validProductID(input.RequestedBy) || input.RequestedAt.IsZero() ||
		input.RequestedAt.After(bridge.now().Add(time.Minute)) {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	key := strings.TrimPrefix(input.ID, "pid_")
	description := bridge.description(input.Finding.ID)
	ticket, err := bridge.linear.fetch(request.Context(), key)
	if err == nil && ticket == nil {
		ticket, err = bridge.linear.create(request.Context(), map[string]any{
			"id": key, "teamId": bridge.config.LinearTeamID, "projectId": bridge.config.LinearProjectID,
			"assigneeId": bridge.config.LinearAssigneeID, "title": "Review Zasp finding " + input.Finding.ID,
			"description": description,
		})
		if err != nil && request.Context().Err() == nil {
			// An ambiguous response or concurrent retry can follow a committed
			// create. Recover only the original provider UUID.
			ticket, err = bridge.linear.fetch(request.Context(), key)
		} else if err == nil && (ticket.Assignee == nil || ticket.Assignee.ID != bridge.config.LinearAssigneeID) {
			w.WriteHeader(http.StatusConflict)
			return
		}
	}
	if err != nil || ticket == nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	link := bridge.ticketLink(ticket, key)
	if link == "" || ticket.Description != description {
		w.WriteHeader(http.StatusConflict)
		return
	}
	if bridge.journal != nil && bridge.journal.track(input.ID, input.Finding.ID, link, bridge.now()) != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(struct {
		TicketID string `json:"ticket_id"`
	}{TicketID: link})
}

func (bridge *bridge) description(findingID string) string {
	scope := bridge.config.Scope
	query := url.Values{
		"entity_id": {findingID}, "organization_id": {scope.OrganizationID().String()},
		"workspace_id": {scope.WorkspaceID().String()}, "environment_id": {scope.EnvironmentID().String()},
	}
	return reviewPrefix + bridge.config.ProductOrigin + "/violations?" + query.Encode()
}

func (bridge *bridge) ownsDescription(description string) bool {
	link, ok := strings.CutPrefix(description, reviewPrefix)
	if !ok {
		return false
	}
	parsed, err := url.Parse(link)
	if err != nil {
		return false
	}
	id := parsed.Query().Get("entity_id")
	return validProductID(id) && bridge.description(id) == description
}

func (bridge *bridge) ticketLink(ticket *issue, id string) string {
	if ticket.ID != id || !issueKey.MatchString(ticket.Identifier) || ticket.Team == nil || ticket.Team.ID != bridge.config.LinearTeamID ||
		ticket.Project == nil || ticket.Project.ID != bridge.config.LinearProjectID {
		return ""
	}
	path := "/" + bridge.config.LinearWorkspace + "/issue/" + ticket.Identifier
	provider, err := url.Parse(ticket.URL)
	if err != nil || provider.Scheme != "https" || provider.Host != "linear.app" || provider.User != nil || provider.RawQuery != "" ||
		provider.Fragment != "" || provider.RawPath != "" || provider.Path != path && !strings.HasPrefix(provider.Path, path+"/") {
		return ""
	}
	return "https://linear.app" + path
}

func isJSON(value string) bool {
	mediaType, _, err := mime.ParseMediaType(value)
	return err == nil && mediaType == "application/json"
}

func validProductID(value string) bool {
	_, err := domain.ParseProductID(value)
	return err == nil
}

func authenticated(request *http.Request, header, prefix string, secret, body []byte) bool {
	return headerMatches(request, header, prefix+signature(secret, body))
}

func headerMatches(request *http.Request, name, expected string) bool {
	values := request.Header.Values(name)
	return len(values) == 1 && hmac.Equal([]byte(values[0]), []byte(expected))
}

func signature(secret, body []byte) string {
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write(body)
	return hex.EncodeToString(mac.Sum(nil))
}

func payloadDigest(body []byte) string {
	digest := sha256.Sum256(body)
	return "sha256:" + hex.EncodeToString(digest[:])
}
