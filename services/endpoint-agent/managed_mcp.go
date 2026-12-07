package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"

	"github.com/zasp-ai/zasp-sec/services/endpoint-agent/internal/devicehttp"
	"github.com/zasp-ai/zasp-sec/services/endpoint-agent/internal/managedmcp"
	"github.com/zasp-ai/zasp-sec/services/platform/endpointprotocol"
)

const managedMCPStateFile = "managed-mcp.enc"
const maxManagedMCPEvents = 256
const maxRecentMCPEvents = 2048

type queuedMCPEvent struct {
	endpointprotocol.Signed
	ID         string    `json:"event_id"`
	ObservedAt time.Time `json:"observed_at"`
}

type managedMCPState struct {
	Binding    Binding                 `json:"binding"`
	Latest     time.Time               `json:"clock_floor"`
	Bundle     endpointprotocol.Signed `json:"bundle"`
	Ack        endpointprotocol.Signed `json:"ack"`
	AckPending bool                    `json:"ack_pending"`
	SeenHook   bool                    `json:"seen_hook,omitempty"`
	LastHook   time.Time               `json:"last_hook,omitzero"`
	Events     []queuedMCPEvent        `json:"events"`
	Recent     map[string]time.Time    `json:"recent,omitempty"`
	Gaps       uint64                  `json:"gaps"`
}

type managedMCPStore struct {
	device *store
	state  managedMCPState
}

func openManagedMCP(device *store) (*managedMCPStore, error) {
	m := &managedMCPStore{device: device, state: managedMCPState{Binding: device.state.Binding}}
	raw, err := readFile(filepath.Join(device.dir, managedMCPStateFile), maxStateBytes)
	if errors.Is(err, os.ErrNotExist) {
		return m, nil
	}
	if err != nil {
		return nil, err
	}
	clear, err := device.cipher.Open(nil, nil, raw, []byte(endpointprotocol.MCPEventAudience))
	if err != nil || strictJSON(clear, &m.state) != nil || m.state.Binding != device.state.Binding || len(m.state.Events) > maxManagedMCPEvents || len(m.state.Recent) > maxRecentMCPEvents {
		return nil, errUnavailable
	}
	return m, nil
}

func (m *managedMCPStore) commit(next managedMCPState) error {
	return m.device.writeEncrypted(managedMCPStateFile, endpointprotocol.MCPEventAudience, next, func() { m.state = next })
}

func managedMCPAdapter() string {
	if runtime.GOOS == "darwin" {
		return endpointprotocol.MCPAdapterMacOS
	}
	return endpointprotocol.MCPAdapterSimulation
}

func (b *broker) managedMCPHealth(h *health) {
	m := b.managedMCP
	if m == nil {
		return
	}
	now := b.managedMCPNow()
	policy, valid := m.state.Bundle.AuthenticatedMCPPolicyFor(b.mcpPolicyKey, endpointprotocol.Binding(b.binding), now)
	h.MCPClientStatus = managedmcp.HookCoverage(now, m.state.LastHook, m.state.SeenHook)
	h.MCPStatus = "policy_unavailable"
	if valid {
		h.MCPRevision = policy.Revision
		h.MCPStatus = "verified_cache"
		if !policy.ExpiresAt.After(now) {
			h.MCPStatus = "policy_expired"
			if h.MCPClientStatus == "active" {
				h.MCPClientStatus = "policy_expired"
			}
		}
	}
	h.MCPQueued, h.MCPGaps = len(m.state.Events), m.state.Gaps
}

func (b *broker) managedMCPNow() time.Time {
	now := b.now().UTC()
	if now.Before(b.managedMCP.state.Latest) {
		return b.managedMCP.state.Latest
	}
	return now
}

func (b *broker) admitManagedMCP(candidate endpointprotocol.Signed) error {
	m := b.managedMCP
	now := b.managedMCPNow()
	ack, changed, err := managedmcp.Admit(m.state.Bundle, candidate, b.mcpPolicyKey, endpointprotocol.Binding(b.binding), now)
	if err != nil || !changed {
		return err
	}
	signed, err := managedmcp.Sign(b.key, ack)
	if err != nil {
		return err
	}
	next := m.state
	next.Latest = now
	next.Bundle, next.Ack, next.AckPending = candidate, signed, true
	return m.commit(next)
}

func (b *broker) captureManagedMCP(raw []byte, stage string) (*result, error) {
	m := b.managedMCP
	if m == nil {
		return nil, nil
	}
	adapter := managedMCPAdapter()
	call, ok := managedmcp.Normalize(raw, b.key, adapter)
	if !ok || call.Phase != stage {
		next := m.state
		next.addGap()
		return nil, m.commit(next)
	}
	now := b.managedMCPNow()
	outcome := call.Outcome
	var revision uint64
	if stage == "pre" {
		revision, outcome = managedmcp.Evaluate(m.state.Bundle, b.mcpPolicyKey, endpointprotocol.Binding(b.binding), now, adapter, call.Tool)
	}
	queued, err := b.queueManagedMCP(call, adapter, outcome, revision, now)
	if outcome != "blocked" {
		return nil, err
	}
	decision := &result{Revision: revision, Verdict: "deny", Reason: "managed_mcp_tool_blocked", NextStep: "review_endpoint_policy"}
	if queued && err == nil {
		decision.ReceiptID = endpointprotocol.MCPStageID(call.ID, stage)
	}
	return decision, err
}

func (b *broker) queueManagedMCP(call managedmcp.Call, adapter, outcome string, revision uint64, now time.Time) (bool, error) {
	m := b.managedMCP
	id := endpointprotocol.MCPStageID(call.ID, call.Phase)
	if observed, seen := m.state.Recent[id]; seen && now.Sub(observed) <= endpointprotocol.MCPEventMaxAge {
		next := m.state
		next.SeenHook, next.LastHook, next.Latest = true, now, now
		return false, m.commit(next)
	}
	// Sign the decision before answering the synchronous hook. A known block
	// remains a deny even if the evidence spool cannot durably accept it.
	signed, err := call.Sign(b.key, endpointprotocol.Binding(b.binding), adapter, now, outcome, revision)
	if err != nil {
		return false, err
	}
	next := m.withoutExpired(now)
	next.SeenHook, next.LastHook = true, now
	if len(next.Events) == maxManagedMCPEvents {
		next.addGap()
		if err := m.commit(next); err != nil {
			return false, err
		}
		return false, errUnavailable
	}
	next.Events = append(next.Events, queuedMCPEvent{Signed: signed, ID: id, ObservedAt: now})
	if call.Phase == "post" {
		if _, matched := next.Recent[endpointprotocol.MCPStageID(call.ID, "pre")]; !matched {
			next.addGap()
		}
	}
	if len(next.Recent) == maxRecentMCPEvents {
		var oldest string
		for key, observed := range next.Recent {
			if oldest == "" || observed.Before(next.Recent[oldest]) {
				oldest = key
			}
		}
		delete(next.Recent, oldest)
	}
	next.Recent[id] = now
	return true, m.commit(next)
}

func (m *managedMCPStore) withoutExpired(now time.Time) managedMCPState {
	next := m.state
	next.Latest = now
	next.Events = make([]queuedMCPEvent, 0, len(m.state.Events))
	for _, event := range m.state.Events {
		if now.Sub(event.ObservedAt) > endpointprotocol.MCPEventMaxAge {
			next.addGap()
			continue
		}
		next.Events = append(next.Events, event)
	}
	next.Recent = make(map[string]time.Time, len(m.state.Recent))
	for id, observed := range m.state.Recent {
		if now.Sub(observed) <= endpointprotocol.MCPEventMaxAge {
			next.Recent[id] = observed
		}
	}
	return next
}

func (m *managedMCPState) addGap() {
	if m.Gaps < 1<<53 {
		m.Gaps++
	}
}

func (m *managedMCPStore) acknowledge(ack endpointprotocol.Signed, events []queuedMCPEvent, dropped bool) error {
	next := m.state
	if bytes.Equal(ack.Signature, next.Ack.Signature) {
		next.AckPending = false
	}
	if len(events) > 0 {
		read := make(map[string][]byte, len(events))
		for _, event := range events {
			read[event.ID] = event.Signature
		}
		next.Events = make([]queuedMCPEvent, 0, len(m.state.Events))
		for _, pending := range m.state.Events {
			if !bytes.Equal(read[pending.ID], pending.Signature) {
				next.Events = append(next.Events, pending)
			} else if dropped {
				next.addGap()
			}
		}
	}
	return m.commit(next)
}

func validManagedMCPKey(legacy, mcp []byte) bool {
	return len(mcp) == ed25519.PublicKeySize && !bytes.Equal(legacy, mcp)
}

func (a *remoteAgent) syncManagedMCP(ctx context.Context, mu *sync.Mutex, base, token string) string {
	b := a.b
	m := b.managedMCP
	if m == nil {
		return "connected"
	}
	var fetched struct {
		Bundle *endpointprotocol.Signed `json:"bundle"`
	}
	status := "connected"
	if a.send(ctx, "fetchEndpointMCPPolicy", "GET", base+"/mcp-policy-bundle", token, nil, &fetched) != nil {
		status = "mcp_policy_fetch_unavailable"
	}
	mu.Lock()
	if fetched.Bundle != nil && b.admitManagedMCP(*fetched.Bundle) != nil {
		status = "mcp_policy_rejected"
	}
	now := b.managedMCPNow()
	if len(m.state.Events) > 0 && now.Sub(m.state.Events[0].ObservedAt) > endpointprotocol.MCPEventMaxAge {
		if err := m.commit(m.withoutExpired(now)); err != nil {
			mu.Unlock()
			return "mcp_spool_unavailable"
		}
	}
	ack, pending := m.state.Ack, m.state.AckPending
	batch := append([]queuedMCPEvent(nil), m.state.Events[:min(len(m.state.Events), endpointprotocol.MCPBatchMaxEvents)]...)
	var health health
	b.managedMCPHealth(&health)
	deviceHealth := endpointprotocol.MCPHealth{Client: endpointprotocol.MCPClientClaudeCode, Adapter: managedMCPAdapter(), Status: health.MCPClientStatus, PolicyRevision: health.MCPRevision, Queued: health.MCPQueued, Gaps: health.MCPGaps}
	switch {
	case deviceHealth.Status == "client_pending":
		deviceHealth.PolicyRevision = 0
	case deviceHealth.Status == "active" && (status != "connected" || health.MCPQueued >= maxManagedMCPEvents):
		deviceHealth.Status = "degraded"
	}
	mu.Unlock()

	var recorded struct {
		Recorded bool `json:"recorded"`
	}
	if a.send(ctx, "recordEndpointMCPHealth", "POST", base+"/mcp-health", token, deviceHealth, &recorded) != nil || !recorded.Recorded {
		status = "mcp_health_unavailable"
	}
	if pending {
		recorded.Recorded = false
		if a.send(ctx, "recordEndpointMCPPolicyAck", "POST", base+"/mcp-policy-ack", token, struct {
			Ack endpointprotocol.Signed `json:"ack"`
		}{ack}, &recorded) != nil || !recorded.Recorded {
			status = "mcp_policy_ack_pending"
		} else {
			mu.Lock()
			if err := m.acknowledge(ack, nil, false); err != nil {
				status = "mcp_policy_ack_pending"
			}
			mu.Unlock()
		}
	}
	if len(batch) == 0 {
		return status
	}
	posted := a.sendManagedMCPEvents(ctx, base, token, batch)
	if errors.Is(posted, devicehttp.ErrMCPEventConflict) && len(batch) > 1 {
		// A single conflicting event must not stop delivery of the entire
		// queue. Test the oldest alone before deciding whether to discard it.
		batch = batch[:1]
		posted = a.sendManagedMCPEvents(ctx, base, token, batch)
	}
	dropped := errors.Is(posted, devicehttp.ErrMCPEventConflict)
	if posted != nil && !dropped {
		return "mcp_observations_pending"
	}
	mu.Lock()
	err := m.acknowledge(endpointprotocol.Signed{}, batch, dropped)
	mu.Unlock()
	if err != nil {
		return "mcp_spool_unavailable"
	}
	return status
}

func (a *remoteAgent) sendManagedMCPEvents(ctx context.Context, base, token string, batch []queuedMCPEvent) error {
	envelopes := make([]endpointprotocol.Signed, len(batch))
	for i, event := range batch {
		envelopes[i] = event.Signed
	}
	var recorded struct {
		Recorded bool `json:"recorded"`
	}
	if err := a.send(ctx, "recordEndpointMCPEvents", "POST", base+"/mcp-observations", token, struct {
		Events []endpointprotocol.Signed `json:"events"`
	}{envelopes}, &recorded); err != nil {
		return err
	}
	if !recorded.Recorded {
		return errUnavailable
	}
	return nil
}
