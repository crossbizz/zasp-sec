//go:build windows

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/zasp-ai/zasp-sec/services/endpoint-agent/internal/devicehttp"
	"github.com/zasp-ai/zasp-sec/services/endpoint-agent/internal/managedenrollment"
	"github.com/zasp-ai/zasp-sec/services/endpoint-agent/internal/windowsinventory"
	"github.com/zasp-ai/zasp-sec/services/platform/endpointprotocol"
)

const intuneBootstrapName = "intune-enrollment.json"
const intuneClaimName = "intune-enrollment.dpapi"

var employeeSID = regexp.MustCompile(`^S-1-(5-21|12-1)(-[0-9]+){4}$`)

type intuneBootstrap struct {
	Origin      string `json:"origin"`
	Group       string `json:"group_id"`
	AssignedSID string `json:"assigned_sid,omitempty"`
	Scope       string `json:"scope"`
	ProjectRoot string `json:"project_root,omitempty"`
	PolicyKey   string `json:"policy_public_key"`
	MCPKey      string `json:"mcp_policy_public_key"`
}

type intuneClaim struct {
	Bootstrap intuneBootstrap                    `json:"bootstrap"`
	Grant     endpointprotocol.ManagedEnrollment `json:"grant"`
	Token     string                             `json:"token,omitempty"`
	Pending   string                             `json:"pending,omitempty"`
	RenewAt   time.Time                          `json:"renew_at"`
	MCPGaps   uint64                             `json:"mcp_gaps,omitempty"`
}

func intuneBootstrapAt(root string) (intuneBootstrap, error) {
	var config intuneBootstrap
	raw, err := read(filepath.Join(root, intuneBootstrapName), 8192, nil)
	if err != nil {
		return config, err
	}
	if !endpointprotocol.StrictPolicyJSON(raw, &config) || !devicehttp.ValidOrigin(config.Origin) || !endpointprotocol.ManagedGroupID(config.Group) ||
		(config.AssignedSID != "" && !employeeSID.MatchString(config.AssignedSID)) {
		return intuneBootstrap{}, invalid
	}
	legacy, legacyErr := base64.StdEncoding.Strict().DecodeString(config.PolicyKey)
	mcp, mcpErr := base64.StdEncoding.Strict().DecodeString(config.MCPKey)
	if legacyErr != nil || mcpErr != nil || len(legacy) != ed25519.PublicKeySize || len(mcp) != ed25519.PublicKeySize || bytes.Equal(legacy, mcp) {
		return intuneBootstrap{}, invalid
	}
	// Reuse the inventory scope validation, including canonical project paths.
	example := config.device(endpointprotocol.Binding{Organization: "fixture", Workspace: "fixture", Environment: "fixture", Device: "fixture", Generation: 1})
	if example.AssignedSID == "" {
		example.AssignedSID = "S-1-5-21-1-2-3-4"
	}
	if !example.Valid() {
		return intuneBootstrap{}, invalid
	}
	return config, nil
}

func (c intuneBootstrap) device(binding endpointprotocol.Binding) windowsinventory.Config {
	return windowsinventory.Config{Origin: c.Origin, Binding: binding, AssignedSID: c.AssignedSID, Scope: c.Scope, ProjectRoot: c.ProjectRoot}
}

func (c intuneBootstrap) pinned(grant endpointprotocol.ManagedEnrollment) bool {
	return c.PolicyKey == base64.StdEncoding.EncodeToString(grant.PolicyKey) && c.MCPKey == base64.StdEncoding.EncodeToString(grant.MCPPolicyKey)
}

func readIntuneClaim(root string, config intuneBootstrap) (intuneClaim, error) {
	claim := intuneClaim{Bootstrap: config}
	raw, err := loadSecret(root, intuneClaimName)
	if err != nil {
		return claim, err
	}
	if !endpointprotocol.StrictPolicyJSON(raw, &claim) {
		return intuneClaim{}, invalid
	}
	prior := claim.Bootstrap
	if prior.AssignedSID == "" {
		prior.AssignedSID = config.AssignedSID
	}
	if prior != config || claim.MCPGaps > 1<<53 || (claim.Grant.Generation != 0 && (!claim.Grant.Valid(time.Time{}) || !config.pinned(claim.Grant) || claim.Token == "")) {
		return intuneClaim{}, invalid
	}
	return claim, nil
}

func saveIntuneClaim(root string, claim intuneClaim) error {
	raw, err := json.Marshal(claim)
	if err != nil {
		return err
	}
	return storeSecret(root, intuneClaimName, raw)
}

func ensureIntuneEnrollment(ctx context.Context, root string, key ed25519.PrivateKey) error {
	config, err := intuneBootstrapAt(root)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if _, err := read(filepath.Join(root, "device.json"), 8192, nil); !os.IsNotExist(err) {
		return invalid
	}
	claim, err := readIntuneClaim(root, config)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	now := time.Now().UTC()
	if claim.Grant.Valid(now) && now.Before(claim.RenewAt) {
		if claim.Bootstrap != config {
			claim.Bootstrap = config
			return saveIntuneClaim(root, claim)
		}
		return nil
	}
	claim.Bootstrap = config
	if claim.Pending == "" {
		claim.Pending, err = managedenrollment.NewCredential()
		if err != nil {
			return err
		}
		if err := saveIntuneClaim(root, claim); err != nil {
			return err
		}
	}
	chain, signer, closeCertificate, err := intuneCertificate(config.Group)
	if err != nil {
		if claim.Grant.Valid(now) {
			return nil
		}
		return err
	}
	defer closeCertificate()
	var grant endpointprotocol.ManagedEnrollment
	if claim.Grant.Generation == 0 {
		grant, err = managedenrollment.Exchange(ctx, config.Origin, config.Group, claim.Pending, chain, signer, key)
	} else {
		old := claim.Grant
		if old.Valid(now) && config.AssignedSID != "" {
			// Give the prior credential one bounded chance to flush signed events.
			flush, cancel := context.WithTimeout(ctx, 10*time.Second)
			client := devicehttp.New()
			_ = syncMCP(flush, client, root, config.device(old.Binding), key, claim.Token, old.MCPPolicyKey)
			client.CloseIdleConnections()
			cancel()
		}
		grant, err = managedenrollment.Renew(ctx, config.Origin, config.Group, claim.Pending, old.Generation, chain, signer, key)
		if err == nil && (grant.Organization != old.Organization || grant.Workspace != old.Workspace || grant.Environment != old.Environment ||
			grant.Device != old.Device || grant.Generation != old.Generation+1) {
			return invalid
		}
	}
	if err != nil {
		if claim.Grant.Valid(now) {
			return nil
		}
		return err
	}
	public := key.Public().(ed25519.PublicKey)
	if !config.pinned(grant) || bytes.Equal(grant.PolicyKey, public) || bytes.Equal(grant.MCPPolicyKey, public) {
		return invalid
	}
	oldBinding := claim.Grant.Binding
	claim.Grant, claim.Token, claim.Pending = grant, claim.Pending, ""
	claim.RenewAt = grant.ExpiresAt.Add(-min(30*time.Minute, grant.ExpiresAt.Sub(now)/5))
	if oldBinding.Generation == 0 {
		return saveIntuneClaim(root, claim)
	}
	// Commit the new binding under the same queue lock that fences callbacks.
	// A process with an old binding can no longer append after this swap.
	if err := withMCPSpool(root, oldBinding, public, time.Now().UTC(), func(spool *mcpSpool) error {
		claim.MCPGaps = min(1<<53, claim.MCPGaps+spool.Dropped+uint64(len(spool.Pending)))
		return saveIntuneClaim(root, claim)
	}); err != nil {
		return err
	}
	_ = os.Remove(filepath.Join(root, mcpFile("policy", oldBinding.Generation)))
	_ = os.Remove(filepath.Join(root, mcpFile("observations", oldBinding.Generation)))
	return nil
}

func activeWindowsDevice(root string) (windowsinventory.Config, string, []byte, error) {
	var c windowsinventory.Config
	raw, err := read(filepath.Join(root, "device.json"), 8192, nil)
	if err == nil {
		if !endpointprotocol.Strict(raw, &c) || !c.Valid() {
			return c, "", nil, invalid
		}
		return c, "", nil, nil
	}
	if !os.IsNotExist(err) {
		return c, "", nil, err
	}
	config, err := intuneBootstrapAt(root)
	if err != nil {
		return c, "", nil, err
	}
	claim, err := readIntuneClaim(root, config)
	if err != nil || !claim.Grant.Valid(time.Time{}) || len(claim.Token) < 12 || strings.ContainsAny(claim.Token, "\r\n\t ") {
		return c, "", nil, invalid
	}
	return claim.Bootstrap.device(claim.Grant.Binding), claim.Token, claim.Grant.MCPPolicyKey, nil
}

func intuneEvidenceGaps(root string) uint64 {
	if config, err := intuneBootstrapAt(root); err == nil {
		if claim, err := readIntuneClaim(root, config); err == nil {
			return claim.MCPGaps
		}
	}
	return 0
}

func syncIntuneWithoutSID(ctx context.Context, c windowsinventory.Config, key ed25519.PrivateKey, token string) error {
	client := devicehttp.New()
	defer client.CloseIdleConnections()
	var enrollment struct {
		Device     string `json:"device_id"`
		Generation uint64 `json:"credential_generation"`
		State      string `json:"state"`
	}
	now := time.Now().UTC()
	if err := devicehttp.Send(ctx, client, c.Origin, "exchangeEndpointEnrollment", http.MethodPost, "/device-enrollments/exchange", token, c.Binding, key, now, struct{}{}, &enrollment); err != nil {
		return err
	}
	if enrollment.Device != c.Binding.Device || enrollment.Generation != c.Binding.Generation || enrollment.State != "active" {
		return invalid
	}
	var result struct {
		Recorded bool `json:"recorded"`
	}
	beat := endpointprotocol.Heartbeat{Adapter: "windows_inventory", PolicyStatus: "policy_unavailable"}
	if err := devicehttp.Send(ctx, client, c.Origin, "recordEndpointHeartbeat", http.MethodPost, "/devices/"+c.Binding.Device+"/heartbeat", token, c.Binding, key, now, beat, &result); err != nil || !result.Recorded {
		return invalid
	}
	return syncMCPHealth(ctx, client, c, key, token, &endpointprotocol.MCPHealth{Client: endpointprotocol.MCPClientClaudeCode, Adapter: mcpAdapter, Status: "client_pending"})
}
