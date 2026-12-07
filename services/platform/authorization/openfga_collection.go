//go:build !siteworker

package authorization

import (
	"context"
	"strings"
	"time"

	sdk "github.com/openfga/go-sdk"
	fga "github.com/openfga/go-sdk/client"
)

const (
	openFGAViewCollectionMinChecks = 256
	openFGAViewCollectionMaxChecks = 10_000
	openFGAViewStreamMaxResults    = 20_000
	openFGAViewStreamTimeout       = 1500 * time.Millisecond
	openFGAResourceTypePrefix      = "resource:"
)

// CheckViewCollection uses streamed positives for large, single-scope user
// collections. OpenFGA may end the stream cleanly at its server deadline, so
// every absent object still needs an exact check. The caller fences revision
// and credential changes before accessing the authorized data.
func (c *OpenFGA) CheckViewCollection(ctx context.Context, requests []CheckRequest) ([]Decision, error) {
	if c == nil || c.client == nil {
		return nil, ErrUnavailable
	}
	if ctx == nil {
		return nil, ErrInvalid
	}
	if len(requests) > openFGAViewCollectionMaxChecks {
		return nil, ErrUnavailable
	}
	if len(requests) < openFGAViewCollectionMinChecks {
		return c.CheckBatch(ctx, requests)
	}
	first := requests[0]
	objects := make([]string, len(requests))
	candidates := make(map[string]struct{}, len(requests))
	for i, request := range requests {
		if request.PrincipalKind != "user" || request.PrincipalID != first.PrincipalID || request.Permission != "view" ||
			request.OrganizationID != first.OrganizationID || request.WorkspaceID != first.WorkspaceID || request.EnvironmentID != first.EnvironmentID {
			return c.CheckBatch(ctx, requests)
		}
		binding, err := Map(request)
		if err != nil {
			return nil, err
		}
		if strings.HasPrefix(binding.Object, openFGAResourceTypePrefix) {
			objects[i] = binding.Object
			candidates[binding.Object] = struct{}{}
		}
	}
	if len(candidates) < openFGAViewCollectionMinChecks {
		return c.CheckBatch(ctx, requests)
	}
	allowed := c.streamViewMatches(ctx, "user:"+first.PrincipalID, candidates)
	if len(allowed) == 0 {
		return c.CheckBatch(ctx, requests)
	}
	decisions := make([]Decision, len(requests))
	var unresolved []CheckRequest
	var positions []int
	for i, object := range objects {
		if _, matched := allowed[object]; matched {
			decisions[i] = Decision{Allowed: true, ModelID: c.modelID}
			continue
		}
		unresolved = append(unresolved, requests[i])
		positions = append(positions, i)
	}
	exact, err := c.CheckBatch(ctx, unresolved)
	if err != nil {
		return nil, err
	}
	for i, position := range positions {
		decisions[position] = exact[i]
	}
	return decisions, nil
}

func (c *OpenFGA) streamViewMatches(ctx context.Context, user string, candidates map[string]struct{}) map[string]struct{} {
	bounded, cancel := context.WithTimeout(ctx, min(c.timeout, openFGAViewStreamTimeout))
	defer cancel()
	consistency := sdk.CONSISTENCYPREFERENCE_HIGHER_CONSISTENCY
	stream, err := c.client.StreamedListObjects(bounded).Body(fga.ClientStreamedListObjectsRequest{
		User: user, Relation: "view", Type: "resource",
	}).Options(fga.ClientStreamedListObjectsOptions{
		StoreId: &c.storeID, AuthorizationModelId: &c.modelID, Consistency: &consistency,
	}).Execute()
	if err != nil || stream == nil {
		return nil
	}
	defer stream.Close()
	allowed := make(map[string]struct{}, len(candidates))
	count := 0
	objects, failures := stream.Objects, stream.Errors
	for objects != nil || failures != nil {
		select {
		case <-bounded.Done():
			return nil
		case _, open := <-failures:
			if open {
				return nil
			}
			failures = nil
		case response, open := <-objects:
			if !open {
				objects = nil
				continue
			}
			object := response.GetObject()
			count++
			if count > openFGAViewStreamMaxResults || len(object) > 256 || object == openFGAResourceTypePrefix || !strings.HasPrefix(object, openFGAResourceTypePrefix) {
				return nil
			}
			if _, candidate := candidates[object]; candidate {
				allowed[object] = struct{}{}
			}
		}
	}
	if bounded.Err() != nil {
		return nil
	}
	return allowed
}
