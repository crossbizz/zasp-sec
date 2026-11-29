//go:build siteworker

package main

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/apiserver"
	"github.com/zasp-ai/zasp-sec/services/platform/domain"
	"github.com/zasp-ai/zasp-sec/services/platform/jobqueue"
	"github.com/zasp-ai/zasp-sec/services/platform/orchestration"
)

// The route, queue and starter are in memory; no provider or database is used.
type siteDiscoveryDelivery struct {
	apiserver.JSONDatabase
	discoveryQueue
	message  jobqueue.Delivery
	response json.RawMessage
	startErr error
	starts   []orchestration.DiscoveryStart
	steps    []string
	queries  int
}

func (d *siteDiscoveryDelivery) QueryJSON(context.Context, string, ...any) (json.RawMessage, error) {
	d.queries++
	return d.response, nil
}

func (d *siteDiscoveryDelivery) Start(_ context.Context, start orchestration.DiscoveryStart) error {
	d.starts = append(d.starts, start)
	return d.startErr
}

func (d *siteDiscoveryDelivery) ConsumeBatch(context.Context, int) ([]jobqueue.Delivery, error) {
	d.steps = append(d.steps, "consume")
	return []jobqueue.Delivery{d.message}, nil
}

func (d *siteDiscoveryDelivery) AcknowledgeBatch(context.Context, []jobqueue.Receipt) error {
	d.steps = append(d.steps, "ack")
	return nil
}

func TestSiteDiscoveryQueueSettlesOnlyMatchingDurableStarts(t *testing.T) {
	id := func(s string) domain.ProductID {
		value, err := domain.ParseProductID(s)
		if err != nil {
			t.Fatal(err)
		}
		return value
	}
	scope, err := domain.NewScope(id("pid_10000010-0000-4000-8000-000000000010"),
		id("pid_10000011-0000-4000-8000-000000000011"), id("pid_10000012-0000-4000-8000-000000000012"))
	if err != nil {
		t.Fatal(err)
	}
	runID := id("pid_80000001-0000-4000-8000-000000000001")
	job := jobqueue.Job{Scope: scope, JobID: runID, Kind: "discovery", Payload: json.RawMessage(`{"version":1}`)}
	start := orchestration.DiscoveryStart{
		Ref: orchestration.RunRef{OrganizationID: scope.OrganizationID().String(), WorkspaceID: scope.WorkspaceID().String(),
			EnvironmentID: scope.EnvironmentID().String(), RunID: runID.String()},
		IntegrationID: "pid_10000013-0000-4000-8000-000000000013",
		InputDigest:   strings.Repeat("a", 64),
		Continuation:  &orchestration.DiscoveryContinuation{Deadline: time.Date(2026, 5, 2, 1, 0, 0, 0, time.UTC)},
	}
	if _, err := orchestration.DiscoveryWorkflowID(start); err != nil {
		t.Fatalf("invalid discovery start fixture: %v", err)
	}
	fixture := func(t *testing.T, message jobqueue.Job, ownership string, routed orchestration.DiscoveryStart) (*temporalDiscoveryStartProcessor, *siteDiscoveryDelivery) {
		t.Helper()
		body, err := json.Marshal(map[string]any{"ownership": ownership, "start": routed})
		if err != nil {
			t.Fatal(err)
		}
		io := &siteDiscoveryDelivery{response: body, message: jobqueue.Delivery{Job: message}}
		processor, err := newTemporalDiscoveryStartProcessor(io, io, io, 1)
		if err != nil {
			t.Fatal(err)
		}
		return processor, io
	}
	for _, test := range []struct {
		name      string
		kind      string
		payload   string
		ownership string
		foreign   bool
		queries   int
	}{
		{"unknown queue kind", "foreign", string(job.Payload), "temporal", false, 0},
		{"malformed envelope", job.Kind, "{", "temporal", false, 0},
		{"unclaimed product job", job.Kind, string(job.Payload), "unowned", false, 1},
		{"mismatched environment", job.Kind, string(job.Payload), "temporal", true, 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			routed := start
			if test.foreign {
				routed.Ref.EnvironmentID = "pid_80000002-0000-4000-8000-000000000002"
			}
			message := job
			message.Kind, message.Payload = test.kind, []byte(test.payload)
			p, io := fixture(t, message, test.ownership, routed)
			if err := p.RunOnce(t.Context()); !errors.Is(err, errWorkerExecution) ||
				len(io.starts) != 0 || slices.Contains(io.steps, "ack") || io.queries != test.queries {
				t.Fatalf("refused item: err=%v starts=%d steps=%v routing queries=%d", err, len(io.starts), io.steps, io.queries)
			}
		})
	}

	p, io := fixture(t, job, "temporal", start)
	io.startErr = errors.New("lost start acknowledgement")
	if err := p.RunOnce(t.Context()); err == nil || len(io.starts) != 1 || slices.Contains(io.steps, "ack") {
		t.Fatalf("ambiguous start: err=%v starts=%d steps=%v", err, len(io.starts), io.steps)
	}
	io.startErr = nil
	if err := p.RunOnce(t.Context()); err != nil || len(io.starts) != 2 ||
		!reflect.DeepEqual(io.starts[0], io.starts[1]) || !slices.Equal(io.steps, []string{"consume", "consume", "ack"}) {
		t.Fatalf("matching redelivery: err=%v starts=%d steps=%v", err, len(io.starts), io.steps)
	}
}

func TestSiteActionsRefuseProviderWriteAuthority(t *testing.T) {
	config := workerRuntimeConfig{
		Mode: workerModeSecurityAgentAction, PostgresDSN: "postgres://security_agent_action@localhost/zasp?sslmode=verify-full",
		DatabaseAuthority: "zasp_security_agent_action_worker", WorkerID: "security-agent-action-01",
		PollInterval: 50 * time.Millisecond, LeaseDuration: 60 * time.Second, BatchSize: 8, ShutdownTimeout: 20 * time.Second,
		GatewaySigningKeyID: "gateway-key-01", GatewaySigningPrivateFile: "/var/run/secrets/zasp-security-agent-action/gateway-signing-private-key",
	}
	config.AWSRegion = "us-east-1"
	config.RemediationRoleARN = "arn:aws:iam::123456789012:role/site-remediation"
	config.RemediationTokenFile = "/var/run/secrets/eks.amazonaws.com/serviceaccount/token"
	config.RemediationSecretPrefix = "site-test/remediation"
	if !validWorkerRuntimeConfig(config) {
		t.Fatal("expected a complete provider configuration to reach the site's authority check")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := buildSiteWorkerRuntime(ctx, config); !errors.Is(err, errWorkerConfiguration) {
		t.Fatalf("expected site configuration refusal before database startup, got %v", err)
	}
}
