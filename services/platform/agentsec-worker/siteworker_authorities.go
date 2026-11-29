//go:build siteworker

package main

import (
	"context"
	"encoding/json"

	"github.com/zasp-ai/zasp-sec/services/platform/apiserver"
	"github.com/zasp-ai/zasp-sec/services/platform/domain"
)

// These views keep the API server's administrative methods out of the
// worker's method sets while sharing its connection, leases and release gates.
type siteWorkerDatabase apiserver.PostgresJSONDatabase

func (db *siteWorkerDatabase) SchemaVersion(ctx context.Context) (string, error) {
	return (*apiserver.PostgresJSONDatabase)(db).SchemaVersion(ctx)
}

func (db *siteWorkerDatabase) QueryJSON(ctx context.Context, statement string, args ...any) (json.RawMessage, error) {
	return (*apiserver.PostgresJSONDatabase)(db).QueryJSON(ctx, statement, args...)
}

func (db *siteWorkerDatabase) Exec(ctx context.Context, statement string, args ...any) error {
	return (*apiserver.PostgresJSONDatabase)(db).Exec(ctx, statement, args...)
}

func (db *siteWorkerDatabase) Close() error {
	return (*apiserver.PostgresJSONDatabase)(db).Close()
}

func (db *siteWorkerDatabase) TemporalDiscoveryAvailable(ctx context.Context, authority string) (bool, error) {
	return (*apiserver.PostgresJSONDatabase)(db).TemporalDiscoveryAvailable(ctx, authority)
}

func (db *siteWorkerDatabase) TemporalDiscoveryRetainedAvailable(ctx context.Context, authority string) (bool, error) {
	return (*apiserver.PostgresJSONDatabase)(db).TemporalDiscoveryRetainedAvailable(ctx, authority)
}

func (db *siteWorkerDatabase) VerifySecurityAgentBudgetRelease(ctx context.Context) error {
	return (*apiserver.PostgresJSONDatabase)(db).VerifySecurityAgentBudgetRelease(ctx)
}

type siteDiscoveryOutbox apiserver.DiscoveryRepository

func newWorkerDiscoveryOutboxAuthority(db apiserver.JSONDatabase) (productionOutboxAuthority, error) {
	repo, err := apiserver.NewDiscoveryExecutionOutboxRepository(db)
	if err != nil {
		return nil, err
	}
	return (*siteDiscoveryOutbox)(repo), nil
}

func (r *siteDiscoveryOutbox) Ready(ctx context.Context) error {
	return (*apiserver.DiscoveryRepository)(r).Ready(ctx)
}

func (r *siteDiscoveryOutbox) ClaimOutboxTopic(ctx context.Context, topic, worker, lease string, seconds, limit int) ([]apiserver.DiscoveryOutboxEvent, error) {
	return (*apiserver.DiscoveryRepository)(r).ClaimOutboxTopic(ctx, topic, worker, lease, seconds, limit)
}

func (r *siteDiscoveryOutbox) HeartbeatOutboxTopic(ctx context.Context, topic, worker, lease string, seconds, count int) (apiserver.OutboxLeaseHeartbeatResult, error) {
	return (*apiserver.DiscoveryRepository)(r).HeartbeatOutboxTopic(ctx, topic, worker, lease, seconds, count)
}

func (r *siteDiscoveryOutbox) AcknowledgeOutboxTopic(ctx context.Context, topic string, scope domain.Scope, id, worker, lease, ack string) (apiserver.OutboxLeaseTransitionResult, error) {
	return (*apiserver.DiscoveryRepository)(r).AcknowledgeOutboxTopic(ctx, topic, scope, id, worker, lease, ack)
}

func (r *siteDiscoveryOutbox) RetryOutboxTopic(ctx context.Context, topic string, scope domain.Scope, id, worker, lease string, seconds int, code string) (apiserver.OutboxLeaseTransitionResult, error) {
	return (*apiserver.DiscoveryRepository)(r).RetryOutboxTopic(ctx, topic, scope, id, worker, lease, seconds, code)
}
