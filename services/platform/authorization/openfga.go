package authorization

import (
	"context"
	"strconv"
	"sync"
	"time"

	sdk "github.com/openfga/go-sdk"
	fga "github.com/openfga/go-sdk/client"
	"github.com/zasp-ai/zasp-sec/services/platform/runtimeservices"
)

// OpenFGA borrows the authenticated official client from runtimeservices.Clients.
// The runtime owner closes it; this adapter neither creates nor mutates a client.
type OpenFGA struct {
	client           *fga.OpenFgaClient
	storeID, modelID string
	timeout          time.Duration
}

const (
	// OpenFGA's server-side BatchCheck limit by default.
	openFGAMaxBatchChecks  = 50
	openFGAParallelBatches = 8
)

func NewOpenFGA(client *fga.OpenFgaClient, config runtimeservices.Config) (*OpenFGA, error) {
	if client == nil || !config.Enabled || config.Validate() != nil {
		return nil, ErrInvalid
	}
	return &OpenFGA{client: client, storeID: config.StoreID, modelID: config.ModelID, timeout: config.Timeout}, nil
}

// A dedicated adapter checks the same mapped decisions through an FGA-only
// connection. It cannot acquire a Temporal client as a side effect.
func NewOpenFGAAuthorizationOnly(client *fga.OpenFgaClient, config runtimeservices.Config) (*OpenFGA, error) {
	if client == nil || config.ValidateAuthorizationOnly() != nil {
		return nil, ErrInvalid
	}
	return &OpenFGA{client: client, storeID: config.StoreID, modelID: config.ModelID, timeout: config.Timeout}, nil
}

// Check performs no caching and no legacy fallback. A model-read readiness
// result is never used here. Grant revision validation belongs to the caller.
func (c *OpenFGA) Check(ctx context.Context, r CheckRequest) (Decision, error) {
	if c == nil || c.client == nil {
		return Decision{}, ErrUnavailable
	}
	decision := Decision{ModelID: c.modelID}
	body, err := mapCheck(r)
	if err != nil || ctx == nil {
		return decision, ErrInvalid
	}
	bounded, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	consistency := sdk.CONSISTENCYPREFERENCE_HIGHER_CONSISTENCY
	result, err := c.client.Check(bounded).Body(body).Options(fga.ClientCheckOptions{StoreId: &c.storeID, AuthorizationModelId: &c.modelID, Consistency: &consistency}).Execute()
	if err != nil || result == nil {
		return decision, ErrUnavailable
	}
	decision.Allowed = result.GetAllowed()
	return decision, nil
}

func mapCheck(request CheckRequest) (fga.ClientCheckRequest, error) {
	binding, err := Map(request)
	if err != nil {
		return fga.ClientCheckRequest{}, err
	}
	check := fga.ClientCheckRequest{User: binding.User, Relation: binding.Relation, Object: binding.Object}
	if request.PrincipalKind != "user" {
		values := map[string]interface{}{"task": request.TaskID}
		check.Context = &values
	}
	return check, nil
}

// CheckBatch preserves the mapping of individual checks and pins the same
// model and consistency. Its caller fences the collection's grant revision.
func (c *OpenFGA) CheckBatch(ctx context.Context, requests []CheckRequest) ([]Decision, error) {
	if c == nil || c.client == nil {
		return nil, ErrUnavailable
	}
	if ctx == nil {
		return nil, ErrInvalid
	}
	items := make([]fga.ClientBatchCheckItem, len(requests))
	for i, request := range requests {
		check, err := mapCheck(request)
		if err != nil {
			return nil, ErrInvalid
		}
		items[i] = fga.ClientBatchCheckItem{
			User: check.User, Relation: check.Relation, Object: check.Object, Context: check.Context,
			CorrelationId: "check-" + strconv.Itoa(i),
		}
	}
	decisions := make([]Decision, len(items))
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var group sync.WaitGroup
	workers := min(openFGAParallelBatches, (len(items)+openFGAMaxBatchChecks-1)/openFGAMaxBatchChecks)
	for worker := range workers {
		group.Go(func() {
			for start := worker * openFGAMaxBatchChecks; start < len(items) && ctx.Err() == nil; start += workers * openFGAMaxBatchChecks {
				end := min(start+openFGAMaxBatchChecks, len(items))
				if err := c.checkBatchChunk(ctx, items[start:end], decisions[start:end]); err != nil {
					cancel()
					return
				}
			}
		})
	}
	group.Wait()
	if ctx.Err() != nil {
		return nil, ErrUnavailable
	}
	return decisions, nil
}

func (c *OpenFGA) checkBatchChunk(ctx context.Context, items []fga.ClientBatchCheckItem, decisions []Decision) error {
	bounded, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	consistency := sdk.CONSISTENCYPREFERENCE_HIGHER_CONSISTENCY
	limit := int32(openFGAMaxBatchChecks)
	response, err := c.client.BatchCheck(bounded).Body(fga.ClientBatchCheckRequest{Checks: items}).Options(fga.BatchCheckOptions{
		StoreId: &c.storeID, AuthorizationModelId: &c.modelID, Consistency: &consistency, MaxBatchSize: &limit,
	}).Execute()
	if err != nil || response == nil {
		return ErrUnavailable
	}
	// Check the exact keys for this chunk before combining any decisions.
	// A merged result map can hide repeated correlation IDs across responses.
	results := response.GetResult()
	if len(results) != len(items) {
		return ErrUnavailable
	}
	for i, item := range items {
		result, present := results[item.CorrelationId]
		if !present || result.HasError() || !result.HasAllowed() {
			return ErrUnavailable
		}
		decisions[i] = Decision{Allowed: result.GetAllowed(), ModelID: c.modelID}
	}
	return nil
}
