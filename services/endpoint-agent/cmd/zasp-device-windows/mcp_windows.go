//go:build windows

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/zasp-ai/zasp-sec/services/endpoint-agent/internal/devicehttp"
	"github.com/zasp-ai/zasp-sec/services/endpoint-agent/internal/managedmcp"
	"github.com/zasp-ai/zasp-sec/services/endpoint-agent/internal/windowsinventory"
	"github.com/zasp-ai/zasp-sec/services/platform/endpointprotocol"
	"golang.org/x/sys/windows"
)

const mcpPipe = `\\.\pipe\zasp-claude-mcp-v1`
const mcpProbe = "ZASP-MCP-BROKER-HEALTH-V1"
const mcpHookLoss = "ZASP-MCP-HOOK-LOSS-V1"
const mcpConfigName = "mcp-overlay.json"
const mcpAdapter = endpointprotocol.MCPAdapterWindows

type mcpConfig struct {
	Issuer []byte `json:"issuer_public_key,omitempty"`
}

func windowsMCPConfig(root string, key ed25519.PrivateKey, managedIssuer []byte) (ed25519.PublicKey, error) {
	raw, err := read(filepath.Join(root, mcpConfigName), 1024, nil)
	if err != nil {
		return nil, err
	}
	var config mcpConfig
	if !endpointprotocol.StrictPolicyJSON(raw, &config) {
		return nil, invalid
	}
	if len(config.Issuer) == 0 {
		config.Issuer = managedIssuer
	}
	if len(config.Issuer) != ed25519.PublicKeySize || bytes.Equal(config.Issuer, key.Public().(ed25519.PublicKey)) ||
		(len(managedIssuer) != 0 && !bytes.Equal(config.Issuer, managedIssuer)) {
		return nil, invalid
	}
	return config.Issuer, nil
}

type mcpCache struct {
	Policy endpointprotocol.Signed `json:"policy"`
	Ack    endpointprotocol.Signed `json:"ack"`
}

func mcpFile(kind string, generation uint64) string {
	return "mcp-" + kind + "-" + strconv.FormatUint(generation, 10) + ".dpapi"
}

func readMCPCache(root string, binding endpointprotocol.Binding, issuer ed25519.PublicKey, pub ed25519.PublicKey, now time.Time) (mcpCache, error) {
	var state mcpCache
	raw, err := loadSecret(root, mcpFile("policy", binding.Generation))
	if os.IsNotExist(err) {
		return state, nil
	}
	if err != nil || !endpointprotocol.StrictPolicyJSON(raw, &state) {
		return mcpCache{}, invalid
	}
	policy, verified := state.Policy.AuthenticatedMCPPolicyFor(issuer, binding, now)
	ack, acknowledged := state.Ack.AuthenticatedMCPAckFor(pub, binding, now)
	if !verified || !acknowledged || ack.Revision != policy.Revision || ack.Digest != endpointprotocol.MCPPayloadDigest(state.Policy.Payload) {
		return mcpCache{}, invalid
	}
	return state, nil
}

type mcpSpool struct {
	Pending  []endpointprotocol.Signed `json:"pending"`
	Recent   map[string]time.Time      `json:"recent"`
	Dropped  uint64                    `json:"dropped"`
	LastHook time.Time                 `json:"last_hook"`
}

func (s *mcpSpool) admit(event endpointprotocol.Signed, id string, now time.Time) {
	s.LastHook = now
	if s.Recent == nil {
		s.Recent = make(map[string]time.Time)
	}
	if _, seen := s.Recent[id]; seen {
		return
	}
	if len(s.Pending) >= 256 || len(s.Recent) >= 2048 {
		s.drop()
		return
	}
	s.Pending = append(s.Pending, event)
	s.Recent[id] = now
}

func (s *mcpSpool) drop() {
	if s.Dropped < 1<<53 {
		s.Dropped++
	}
}

func (s *mcpSpool) remove(acknowledged endpointprotocol.Signed) {
	out := s.Pending[:0]
	for _, item := range s.Pending {
		if !bytes.Equal(item.Signature, acknowledged.Signature) || !bytes.Equal(item.Payload, acknowledged.Payload) {
			out = append(out, item)
		}
	}
	s.Pending = out
}

// The writer and transport share one protected spool. Never hold its lock
// across HTTP, and preserve immutable stage bytes until an API acknowledgment.
func withMCPSpool(root string, binding endpointprotocol.Binding, public ed25519.PublicKey, now time.Time, update func(*mcpSpool) error) error {
	lock, err := os.OpenFile(filepath.Join(root, "mcp-spool.lock"), os.O_RDWR|os.O_CREATE, 0600)
	if err != nil {
		return err
	}
	defer lock.Close()
	deadline := time.Now().Add(150 * time.Millisecond)
	h := windows.Handle(lock.Fd())
	for {
		err = windows.LockFileEx(h, windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &windows.Overlapped{})
		if !errors.Is(err, windows.ERROR_LOCK_VIOLATION) || time.Now().After(deadline) {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if err != nil {
		return err
	}
	defer windows.UnlockFileEx(h, 0, 1, 0, &windows.Overlapped{})
	if profile, err := intuneBootstrapAt(root); err == nil {
		claim, err := readIntuneClaim(root, profile)
		if err != nil || claim.Grant.Binding != binding {
			return invalid
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	name := mcpFile("observations", binding.Generation)
	var spool mcpSpool
	raw, err := loadSecret(root, name)
	if err == nil {
		if !endpointprotocol.Strict(raw, &spool) || len(spool.Pending) > 256 || len(spool.Recent) > 2048 {
			return invalid
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	for id, at := range spool.Recent {
		if now.Sub(at) >= endpointprotocol.MCPEventMaxAge {
			delete(spool.Recent, id)
		}
	}
	keep := spool.Pending[:0]
	for _, item := range spool.Pending {
		event, valid := item.AuthenticatedMCPEventFor(public, binding, now)
		if !valid || event.Adapter != mcpAdapter {
			spool.drop()
			continue
		}
		keep = append(keep, item)
	}
	spool.Pending = keep
	if err := update(&spool); err != nil {
		return err
	}
	raw, err = json.Marshal(spool)
	if err != nil {
		return err
	}
	return storeSecret(root, name, raw)
}

func decideMCP(root string, c windowsinventory.Config, issuer ed25519.PublicKey, key ed25519.PrivateKey, raw []byte) []byte {
	now := time.Now().UTC()
	public := key.Public().(ed25519.PublicKey)
	call, ok := managedmcp.Normalize(raw, key, mcpAdapter)
	if !ok {
		// Invalid input and the shim's body-free loss notification count as
		// evidence gaps without producing a call or refreshing hook coverage.
		_ = withMCPSpool(root, c.Binding, public, now, func(spool *mcpSpool) error {
			spool.drop()
			return nil
		})
		return []byte("{}")
	}
	revision, outcome := uint64(0), call.Outcome
	if call.Phase == "pre" {
		cache, _ := readMCPCache(root, c.Binding, issuer, public, now)
		revision, outcome = managedmcp.Evaluate(cache.Policy, issuer, c.Binding, now, mcpAdapter, call.Tool)
	}
	signed, err := call.Sign(key, c.Binding, mcpAdapter, now, outcome, revision)
	if err == nil {
		if event, valid := signed.AuthenticatedMCPEventFor(public, c.Binding, now); valid {
			_ = withMCPSpool(root, c.Binding, public, now, func(spool *mcpSpool) error {
				spool.admit(signed, event.EventID, now)
				return nil
			})
		}
	}
	if outcome == "blocked" {
		return hookDeny("This MCP tool is blocked by your managed endpoint policy.")
	}
	return []byte("{}")
}

func mcpBrokerIdentity(c windowsinventory.Config, issuer ed25519.PublicKey, key ed25519.PrivateKey) []byte {
	raw, _ := json.Marshal([]any{c.Binding, c.AssignedSID, issuer})
	return []byte(opaque(key, "mcp-broker-v1", string(raw)))
}

func startMCPBroker(root string) error {
	seed, err := loadSecret(root, "identity.dpapi")
	if err != nil || len(seed) != ed25519.SeedSize {
		return invalid
	}
	key := ed25519.NewKeyFromSeed(seed)
	for {
		c, _, managedIssuer, err := activeWindowsDevice(root)
		if err != nil || !c.Valid() {
			// The device may be waiting for its SCEP certificate or managed SID.
			time.Sleep(10 * time.Second)
			continue
		}
		if _, err := windowsMCPConfig(root, key, managedIssuer); err != nil {
			return err
		}
		sid, err := windows.StringToSid(c.AssignedSID)
		if err != nil {
			return invalid
		}
		active := func() (windowsinventory.Config, ed25519.PublicKey, bool) {
			current, _, managedIssuer, err := activeWindowsDevice(root)
			if err != nil || current.AssignedSID != c.AssignedSID {
				return current, nil, false
			}
			issuer, err := windowsMCPConfig(root, key, managedIssuer)
			return current, issuer, err == nil
		}
		return serveAssignedPipe(mcpPipe, sid, managedmcp.MaxHookBytes, mcpProbe, func() []byte {
			current, issuer, ok := active()
			if !ok {
				return nil
			}
			return mcpBrokerIdentity(current, issuer, key)
		}, func(raw []byte) []byte {
			current, issuer, ok := active()
			if !ok {
				return nil
			}
			return decideMCP(root, current, issuer, key, raw)
		})
	}
}

func readMCPHook(input io.Reader) ([]byte, bool) {
	raw, err := bounded(input, managedmcp.MaxHookBytes)
	if err != nil || !json.Valid(raw) {
		return []byte(mcpHookLoss), false
	}
	return raw, true
}

func mcpHook(name string, pre bool, input io.Reader, output io.Writer) error {
	response := []byte("{}")
	request, valid := readMCPHook(input)
	reply, err := exchangePipe(name, request)
	if pre && valid && err == nil && json.Valid(reply) {
		response = reply
	}
	_, err = output.Write(append(response, '\n'))
	return err
}

func readMCPHealth(root string, c windowsinventory.Config, key ed25519.PrivateKey, managedIssuer []byte) *endpointprotocol.MCPHealth {
	issuer, err := windowsMCPConfig(root, key, managedIssuer)
	if os.IsNotExist(err) && len(managedIssuer) == 0 {
		return nil
	}
	status := &endpointprotocol.MCPHealth{Client: endpointprotocol.MCPClientClaudeCode, Adapter: mcpAdapter, Status: "client_pending"}
	if os.IsNotExist(err) || c.AssignedSID == "" {
		return status
	}
	if err != nil {
		status.Status = "degraded"
		return status
	}
	public := key.Public().(ed25519.PublicKey)
	now := time.Now().UTC()
	spoolErr := withMCPSpool(root, c.Binding, public, now, func(spool *mcpSpool) error {
		status.Queued, status.Gaps = len(spool.Pending), min(1<<53, spool.Dropped+intuneEvidenceGaps(root))
		status.Status = managedmcp.HookCoverage(now, spool.LastHook, false)
		return nil
	})
	online, probeErr := exchangePipe(mcpPipe, []byte(mcpProbe))
	cache, cacheErr := readMCPCache(root, c.Binding, issuer, public, now)
	if spoolErr != nil || probeErr != nil || cacheErr != nil || !bytes.Equal(online, mcpBrokerIdentity(c, issuer, key)) {
		status.Status = "degraded"
		return status
	}
	if policy, ok := cache.Policy.AuthenticatedMCPPolicyFor(issuer, c.Binding, now); ok && status.Status != "client_pending" {
		if !policy.ExpiresAt.After(now) {
			if status.Status == "active" {
				status.Status = "policy_expired"
			}
		} else {
			status.PolicyRevision = policy.Revision
		}
	}
	return status
}

func syncMCPHealth(ctx context.Context, client *http.Client, c windowsinventory.Config, key ed25519.PrivateKey, token string, status *endpointprotocol.MCPHealth) error {
	if status == nil {
		return nil
	}
	var result struct {
		Recorded bool `json:"recorded"`
	}
	path := "/devices/" + c.Binding.Device + "/mcp-health"
	if err := devicehttp.Send(ctx, client, c.Origin, "recordEndpointMCPHealth", http.MethodPost, path, token, c.Binding, key, time.Now().UTC(), status, &result); err != nil || !result.Recorded {
		return invalid
	}
	return nil
}

func syncMCP(ctx context.Context, client *http.Client, root string, c windowsinventory.Config, key ed25519.PrivateKey, token string, managedIssuer []byte) error {
	issuer, err := windowsMCPConfig(root, key, managedIssuer)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	base := "/devices/" + c.Binding.Device
	send := func(op, method, suffix string, body, output any) error {
		return devicehttp.Send(ctx, client, c.Origin, op, method, base+suffix, token, c.Binding, key, time.Now().UTC(), body, output)
	}
	type reply struct {
		Recorded bool `json:"recorded"`
	}
	public := key.Public().(ed25519.PublicKey)
	policyErr := func() error {
		online, err := exchangePipe(mcpPipe, []byte(mcpProbe))
		if err != nil || !bytes.Equal(online, mcpBrokerIdentity(c, issuer, key)) {
			return invalid
		}
		var fetched struct {
			Bundle *endpointprotocol.Signed `json:"bundle"`
		}
		if err := send("fetchEndpointMCPPolicy", http.MethodGet, "/mcp-policy-bundle", nil, &fetched); err != nil || fetched.Bundle == nil {
			return err
		}
		now := time.Now().UTC()
		cache, err := readMCPCache(root, c.Binding, issuer, public, now)
		if err != nil {
			return err
		}
		ack, updated, err := managedmcp.Admit(cache.Policy, *fetched.Bundle, issuer, c.Binding, now)
		if err != nil {
			return err
		}
		if updated {
			signed, err := managedmcp.Sign(key, ack)
			if err != nil {
				return err
			}
			cache = mcpCache{Policy: *fetched.Bundle, Ack: signed}
			raw, err := json.Marshal(cache)
			if err != nil {
				return err
			}
			if err := storeSecret(root, mcpFile("policy", c.Binding.Generation), raw); err != nil {
				return err
			}
		}
		var result reply
		if err := send("recordEndpointMCPPolicyAck", http.MethodPost, "/mcp-policy-ack", map[string]any{"ack": cache.Ack}, &result); err != nil || !result.Recorded {
			return invalid
		}
		return nil
	}()
	var pending []endpointprotocol.Signed
	if err := withMCPSpool(root, c.Binding, public, time.Now().UTC(), func(spool *mcpSpool) error {
		pending = append(pending, spool.Pending[:min(len(spool.Pending), endpointprotocol.MCPBatchMaxEvents)]...)
		return nil
	}); err != nil {
		return errors.Join(policyErr, err)
	}
	if len(pending) == 0 {
		return policyErr
	}
	post := func(batch []endpointprotocol.Signed) error {
		var result reply
		if err := send("recordEndpointMCPEvents", http.MethodPost, "/mcp-observations", map[string]any{"events": batch}, &result); err != nil {
			return err
		}
		if !result.Recorded {
			return invalid
		}
		return nil
	}
	err = post(pending)
	if errors.Is(err, devicehttp.ErrMCPEventConflict) && len(pending) > 1 {
		pending = pending[:1]
		err = post(pending)
	}
	conflict := errors.Is(err, devicehttp.ErrMCPEventConflict)
	if err != nil && !conflict {
		return errors.Join(policyErr, err)
	}
	return errors.Join(policyErr, withMCPSpool(root, c.Binding, public, time.Now().UTC(), func(spool *mcpSpool) error {
		for _, item := range pending {
			spool.remove(item)
		}
		if conflict {
			spool.drop()
		}
		return nil
	}))
}
