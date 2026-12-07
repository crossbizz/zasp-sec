//go:build siteworker

package main

import (
	"context"
	"reflect"
	"testing"

	"github.com/zasp-ai/zasp-sec/services/platform/orchestration"
	"go.temporal.io/sdk/activity"
)

func TestSiteDiscoveryMaintenanceRunsInventoryAndGatewaySweeps(t *testing.T) {
	var releases, gatewayPasses, mcpPasses int
	p := &temporalDiscoveryScheduleProcessor{
		limit: 25,
		release: func(_ context.Context, limit int) (int, error) {
			if limit != 25 {
				t.Fatalf("unexpected inventory release batch %d", limit)
			}
			releases++
			return 0, nil
		},
		maintain: func(_ context.Context, days, limit int) (gatewayMaintenance, error) {
			if days != defaultGatewayDecisionRetentionDays || limit != 25 {
				t.Fatalf("unexpected gateway retention %d or batch %d", days, limit)
			}
			gatewayPasses++
			return gatewayMaintenance{}, nil
		},
		pruneEndpointMCP: func(_ context.Context, limit int) (int, error) {
			if limit != 250 {
				t.Fatalf("unexpected MCP retention batch %d", limit)
			}
			mcpPasses++
			return 0, nil
		},
		retest: func(context.Context, int) (int, error) {
			t.Fatal("site scheduler reached the automatic retest queue")
			return 0, nil
		},
	}
	for range 2 {
		if err := p.runScheduledMaintenance(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if releases != 1 || gatewayPasses != 1 || mcpPasses != 1 {
		t.Fatalf("expected one inventory release, gateway sweep and MCP retention pass, got %d, %d and %d", releases, gatewayPasses, mcpPasses)
	}
}

type siteDiscoveryRegistry struct {
	workflows  []uintptr
	activities map[string]uintptr
}

func (r *siteDiscoveryRegistry) RegisterWorkflow(handler any) {
	r.workflows = append(r.workflows, reflect.ValueOf(handler).Pointer())
}

func (r *siteDiscoveryRegistry) RegisterActivityWithOptions(handler any, opts activity.RegisterOptions) {
	r.activities[opts.Name] = reflect.ValueOf(handler).Pointer()
}

func TestSiteDiscoveryRegistersOnlyInventoryWork(t *testing.T) {
	activities := &discoveryTemporalActivities{}
	registered := &siteDiscoveryRegistry{activities: make(map[string]uintptr)}
	registerDiscoveryHandlers(registered, activities)
	wantWorkflows := []uintptr{
		reflect.ValueOf(orchestration.DiscoveryWorkflow).Pointer(),
		reflect.ValueOf(orchestration.DiscoveryScheduledWorkflow).Pointer(),
	}
	if !reflect.DeepEqual(registered.workflows, wantWorkflows) {
		t.Fatalf("unexpected registered discovery workflows: %v", registered.workflows)
	}
	wantActivities := map[string]uintptr{
		"AdmitDiscoveryScheduled":   reflect.ValueOf(activities.AdmitDiscoveryScheduled).Pointer(),
		"CollectDiscoveryPage":      reflect.ValueOf(activities.CollectDiscoveryPage).Pointer(),
		"ApplyDiscoverySnapshot":    reflect.ValueOf(activities.ApplyDiscoverySnapshot).Pointer(),
		"FinishDiscovery":           reflect.ValueOf(activities.FinishDiscovery).Pointer(),
		"ReconcileDiscoveryOutcome": reflect.ValueOf(activities.ReconcileDiscoveryOutcome).Pointer(),
	}
	if !reflect.DeepEqual(registered.activities, wantActivities) {
		t.Fatalf("unexpected registered discovery activities: %v", registered.activities)
	}
}
