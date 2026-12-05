package lineartracker

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/connectors/ticketwebhook"
)

func (bridge *bridge) observe(w http.ResponseWriter, request *http.Request, body []byte) {
	if !authenticated(request, "Linear-Signature", "", bridge.config.LinearWebhookSecret, body) {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	var event struct {
		Action       string `json:"action"`
		Type         string `json:"type"`
		Organization string `json:"organizationId"`
		Timestamp    int64  `json:"webhookTimestamp"`
		Data         struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	now := bridge.now()
	if json.Unmarshal(body, &event) != nil || event.Organization != bridge.config.LinearOrganizationID ||
		event.Timestamp < now.Add(-time.Minute).UnixMilli() || event.Timestamp > now.Add(time.Minute).UnixMilli() {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if event.Type != "Issue" || event.Action != "update" || !validProductID("pid_"+event.Data.ID) {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	issue, err := bridge.linear.fetch(request.Context(), event.Data.ID)
	if err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	if issue != nil && issue.State != nil && issue.State.Type == "completed" && !issue.CompletedAt.IsZero() &&
		!issue.CompletedAt.After(now) && bridge.ownsDescription(issue.Description) {
		link := bridge.ticketLink(issue, event.Data.ID)
		if link != "" {
			closure := ticketwebhook.Closure{
				DeliveryID: "pid_" + event.Data.ID, TicketID: link, ClosedAt: issue.CompletedAt.UTC(),
				Event: "finding.ticket.closed", Version: 1,
			}
			if err := bridge.sendClosure(request.Context(), closure); err != nil {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
		}
	}
	w.WriteHeader(http.StatusNoContent)
}

func (bridge *bridge) sendClosure(ctx context.Context, closure ticketwebhook.Closure) error {
	body, err := json.Marshal(closure)
	if err != nil {
		return errUnavailable
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, bridge.config.ProductOrigin+ticketwebhook.ClosurePath, bytes.NewReader(body))
	if err != nil {
		return errUnavailable
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-Zasp-Delivery-ID", closure.DeliveryID)
	request.Header.Set("X-Zasp-Payload-Digest", payloadDigest(body))
	request.Header.Set("X-Zasp-Signature", "sha256="+signature(bridge.config.ProductWebhookSecret, body))
	response, err := bridge.http.Do(request)
	if err != nil || response == nil {
		return errUnavailable
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusNoContent {
		return errUnavailable
	}
	return nil
}
