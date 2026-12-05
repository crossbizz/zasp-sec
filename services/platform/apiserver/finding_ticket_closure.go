package apiserver

import (
	"context"
	"encoding/json"
	"net/http"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/connectors/ticketwebhook"
)

const FindingTicketClosurePath = ticketwebhook.ClosurePath

const (
	findingTicketClosureBindingSQL = `SELECT zasp_code_cloud.finding_ticket_closure_binding($1,$2)`
	findingTicketRecordClosureSQL  = `SELECT zasp_code_cloud.record_finding_ticket_closure($1,$2,$3,$4,$5,$6,$7)`
)

type findingTicketVerificationRequest struct {
	DeliveryID  string    `json:"delivery_id"`
	ClosedAt    time.Time `json:"closed_at"`
	RequestedAt time.Time `json:"requested_at"`
}

func (receipt findingTicketVerificationRequest) valid() bool {
	return validProductID(receipt.DeliveryID) && !receipt.ClosedAt.IsZero() && !receipt.RequestedAt.IsZero() && !receipt.ClosedAt.After(receipt.RequestedAt.Add(time.Minute))
}

func NewFindingTicketClosureWebhook(database *PostgresJSONDatabase, tickets FindingTicketCreator, now func() time.Time) (http.Handler, error) {
	service, ok := tickets.(*findingTicketService)
	if database == nil || !ok || service == nil || nilInterface(service.secrets) {
		return nil, ErrRepositoryConfiguration
	}
	return ticketwebhook.NewClosureHandler(findingTicketClosureRepository{database}, service.secrets, now)
}

type findingTicketClosureRepository struct{ database *PostgresJSONDatabase }

func (repository findingTicketClosureRepository) LoadClosureBinding(ctx context.Context, event ticketwebhook.Closure) (ticketwebhook.Binding, bool, error) {
	database := repository.database
	database.mu.RLock()
	defer database.mu.RUnlock()
	if database.closed || nilInterface(database.driver) {
		return ticketwebhook.Binding{}, false, ErrRepositoryUnavailable
	}
	var payload json.RawMessage
	if err := database.driver.QueryRow(ctx, findingTicketClosureBindingSQL, event.DeliveryID, event.TicketID).Scan(&payload); err != nil {
		return ticketwebhook.Binding{}, false, classifyPostgresError(err)
	}
	if len(payload) == 0 || string(payload) == "null" {
		return ticketwebhook.Binding{}, false, nil
	}
	var response struct {
		RouteID         string `json:"route_id"`
		RouteVersion    int64  `json:"route_version"`
		SecretReference string `json:"secret_reference"`
	}
	if decodeStrictRisk(payload, &response) != nil || !validProductID(response.RouteID) || response.RouteVersion < 1 || !findingTicketReferencePattern.MatchString(response.SecretReference) {
		return ticketwebhook.Binding{}, false, ErrRepositoryUnavailable
	}
	return ticketwebhook.Binding{RouteID: response.RouteID, RouteVersion: response.RouteVersion, SecretReference: response.SecretReference}, true, nil
}

func (repository findingTicketClosureRepository) RecordClosure(ctx context.Context, event ticketwebhook.Closure, binding ticketwebhook.Binding, digest string) (bool, error) {
	database := repository.database
	database.mu.RLock()
	defer database.mu.RUnlock()
	if database.closed || nilInterface(database.driver) {
		return false, ErrRepositoryUnavailable
	}
	var accepted bool
	if err := database.driver.QueryRow(ctx, findingTicketRecordClosureSQL, event.DeliveryID, event.TicketID,
		binding.RouteID, binding.RouteVersion, binding.SecretReference, event.ClosedAt, digest).Scan(&accepted); err != nil {
		return false, classifyPostgresError(err)
	}
	return accepted, nil
}
