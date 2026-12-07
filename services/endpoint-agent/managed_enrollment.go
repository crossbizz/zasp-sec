package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/x509"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"time"

	"github.com/zasp-ai/zasp-sec/services/endpoint-agent/internal/devicehttp"
	"github.com/zasp-ai/zasp-sec/services/endpoint-agent/internal/managedenrollment"
	"github.com/zasp-ai/zasp-sec/services/platform/endpointprotocol"
	"golang.org/x/sys/unix"
)

const managedEnrollmentProfilePath = "/Library/Application Support/Zasp/managed-enrollment.json"
const managedEnrollmentTransportService = "ai.zasp.endpoint.transport.v1"

type managedMacProfile struct {
	Group        string `json:"group_id"`
	Origin       string `json:"origin"`
	Organization string `json:"organization_id"`
	Workspace    string `json:"workspace_id"`
	Environment  string `json:"environment_id"`
	UID          *int   `json:"allowed_uid"`
	PolicyKey    []byte `json:"policy_public_key"`
	MCPPolicyKey []byte `json:"mcp_policy_public_key"`
	Inventory    bool   `json:"inventory_enabled"`
}

type managedMacEnrollment struct {
	Grant    endpointprotocol.ManagedEnrollment `json:"grant"`
	Previous *endpointprotocol.Binding          `json:"previous,omitempty"`
	Origin   string                             `json:"origin"`
	UID      int                                `json:"allowed_uid"`
}

type managedMacAuthority struct {
	root    string
	profile managedMacProfile
	lock    *os.File
}

func openManagedMacAuthority(path string) (*managedMacAuthority, error) {
	if runtime.GOOS != "darwin" || os.Geteuid() != 0 || !filepath.IsAbs(path) || filepath.Clean(path) != path ||
		checkOwned(filepath.Dir(path), true, 0755) != nil || checkOwned(path, false, 0644) != nil {
		return nil, errInvalid
	}
	var profile managedMacProfile
	raw, err := readFile(path, 16<<10)
	if err != nil || !endpointprotocol.StrictPolicyJSON(raw, &profile) || !devicehttp.ValidOrigin(profile.Origin) ||
		!endpointprotocol.ManagedGroupID(profile.Group) || !endpointprotocol.ManagedGroupID(profile.Organization) ||
		!endpointprotocol.ManagedGroupID(profile.Workspace) || !endpointprotocol.ManagedGroupID(profile.Environment) ||
		profile.UID == nil || *profile.UID <= 0 || len(profile.PolicyKey) != 32 || len(profile.MCPPolicyKey) != 32 || bytes.Equal(profile.PolicyKey, profile.MCPPolicyKey) {
		return nil, errInvalid
	}
	parent := filepath.Join(filepath.Dir(path), "managed-endpoint")
	if err := ensureManagedDir(parent, 0700); err != nil {
		return nil, err
	}
	root := filepath.Join(parent, profile.Group)
	if err := ensureManagedDir(root, 0700); err != nil {
		return nil, err
	}
	if err := ensureManagedDir(filepath.Join(filepath.Dir(path), "run"), 0755); err != nil {
		return nil, err
	}
	lock, err := os.OpenFile(filepath.Join(root, "bootstrap.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err = unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		lock.Close()
		return nil, err
	}
	return &managedMacAuthority{root: root, profile: profile, lock: lock}, nil
}

func ensureManagedDir(path string, mode os.FileMode) error {
	if err := os.Mkdir(path, mode); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	return checkOwned(path, true, mode)
}

func (m *managedMacAuthority) keyAccount() string { return "mdm." + m.profile.Group }

func (m *managedMacAuthority) tokenAccount(generation uint64) string {
	return m.keyAccount() + "." + strconv.FormatUint(generation, 10)
}

func (m *managedMacAuthority) stateDir(generation uint64) string {
	return filepath.Join(m.root, "generation-"+strconv.FormatUint(generation, 10))
}

func (m *managedMacAuthority) checkGrant(grant endpointprotocol.ManagedEnrollment) bool {
	return grant.Valid(grant.ExpiresAt.Add(-time.Second)) && grant.Organization == m.profile.Organization && grant.Workspace == m.profile.Workspace &&
		grant.Environment == m.profile.Environment && bytes.Equal(grant.PolicyKey, m.profile.PolicyKey) && bytes.Equal(grant.MCPPolicyKey, m.profile.MCPPolicyKey)
}

func (m *managedMacAuthority) receiptPath() string {
	return filepath.Join(m.root, m.profile.Group+".json")
}

func (m *managedMacAuthority) readReceipt() (managedMacEnrollment, error) {
	var receipt managedMacEnrollment
	path := m.receiptPath()
	if _, err := os.Lstat(path); err != nil {
		return receipt, err
	}
	if checkOwned(path, false, 0600) != nil {
		return receipt, errInvalid
	}
	raw, err := readFile(path, 16<<10)
	if err != nil || !endpointprotocol.StrictPolicyJSON(raw, &receipt) || !m.checkGrant(receipt.Grant) ||
		receipt.Origin != m.profile.Origin || receipt.UID != *m.profile.UID {
		return managedMacEnrollment{}, errInvalid
	}
	if receipt.Previous != nil {
		previous := *receipt.Previous
		current := receipt.Grant.Binding
		if previous.Organization != current.Organization || previous.Workspace != current.Workspace || previous.Environment != current.Environment ||
			previous.Device != current.Device || previous.Generation+1 != current.Generation {
			return managedMacEnrollment{}, errInvalid
		}
	}
	return receipt, nil
}

func (m *managedMacAuthority) claim(ctx context.Context, previous managedMacEnrollment) (managedMacEnrollment, error) {
	if _, err := initializeDeviceKey(m.keyAccount()); err != nil {
		return managedMacEnrollment{}, err
	}
	endpointKey, err := deviceKey(configuration{KeychainAccount: m.keyAccount()})
	if err != nil {
		return managedMacEnrollment{}, err
	}
	chain, certKey, closeCert, err := macEnrollmentCertificate(m.profile.Group)
	if err != nil {
		return managedMacEnrollment{}, err
	}
	defer closeCert()
	account := m.tokenAccount(previous.Grant.Generation + 1)
	token, err := managedMacCredential(account)
	if err != nil {
		return managedMacEnrollment{}, err
	}
	var grant endpointprotocol.ManagedEnrollment
	if previous.Grant.Generation == 0 {
		grant, err = managedenrollment.Exchange(ctx, m.profile.Origin, m.profile.Group, token, chain, certKey, endpointKey)
	} else {
		grant, err = managedenrollment.Renew(ctx, m.profile.Origin, m.profile.Group, token, previous.Grant.Generation, chain, certKey, endpointKey)
	}
	if err != nil {
		return managedMacEnrollment{}, err
	}
	if !m.checkGrant(grant) || grant.Generation != previous.Grant.Generation+1 ||
		previous.Grant.Generation != 0 && grant.Device != previous.Grant.Device {
		return managedMacEnrollment{}, errInvalid
	}
	next := managedMacEnrollment{Grant: grant, Origin: m.profile.Origin, UID: *m.profile.UID}
	if previous.Grant.Generation != 0 {
		next.Previous = &previous.Grant.Binding
	}
	if err := m.writeReceipt(next); err != nil {
		return managedMacEnrollment{}, err
	}
	return next, nil
}

func (m *managedMacAuthority) writeReceipt(receipt managedMacEnrollment) error {
	temp, err := os.CreateTemp(m.root, ".claim-")
	if err != nil {
		return err
	}
	defer os.Remove(temp.Name())
	err = json.NewEncoder(temp).Encode(receipt)
	if err == nil {
		err = temp.Sync()
	}
	if closeErr := temp.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err = os.Rename(temp.Name(), m.receiptPath()); err != nil {
		return err
	}
	dir, err := os.Open(m.root)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

func (m *managedMacAuthority) configuration(receipt managedMacEnrollment) (configuration, error) {
	dir := m.stateDir(receipt.Grant.Generation)
	if err := ensureManagedDir(dir, 0700); err != nil {
		return configuration{}, err
	}
	cfg := configuration{
		Binding: Binding(receipt.Grant.Binding), UID: m.profile.UID, KeychainAccount: m.keyAccount(),
		PolicyKey: m.profile.PolicyKey, MCPPolicyKey: m.profile.MCPPolicyKey, ManagedMCP: true,
		PolicyFile: filepath.Join(dir, "legacy-policy.json"), StateDir: dir,
		Socket:  filepath.Join(filepath.Dir(filepath.Dir(m.root)), "run", "endpoint.sock"),
		Adapter: "macos_claude_pretool_v2",
		Remote:  &remoteConfig{Origin: m.profile.Origin, KeychainAccount: m.tokenAccount(receipt.Grant.Generation), Inventory: m.profile.Inventory},
	}
	if receipt.Previous != nil {
		if err := m.recordGenerationGaps(cfg, *receipt.Previous); err != nil {
			return configuration{}, err
		}
	}
	return cfg, nil
}

// The broker attempts a final signed sync before renewal. Bytes left behind
// are generation-bound and cannot safely be uploaded with the new credential.
func (m *managedMacAuthority) recordGenerationGaps(cfg configuration, previous endpointprotocol.Binding) error {
	key, err := deviceKey(cfg)
	if err != nil {
		return err
	}
	old, err := openStore(m.stateDir(previous.Generation), key.Seed(), Binding(previous))
	if err != nil {
		return err
	}
	next, err := openStore(cfg.StateDir, key.Seed(), cfg.Binding)
	if err != nil {
		return err
	}
	if _, err = os.Lstat(filepath.Join(cfg.StateDir, "state.enc")); errors.Is(err, os.ErrNotExist) {
		next.state.Gaps = old.state.Gaps + uint64(len(old.state.Decisions))
		if err = next.commit(next.state); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	if _, err = os.Lstat(filepath.Join(cfg.StateDir, managedMCPStateFile)); err == nil {
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	previousMCP, err := openManagedMCP(old)
	if err != nil {
		return err
	}
	nextMCP, err := openManagedMCP(next)
	if err != nil {
		return err
	}
	nextMCP.state.Gaps = previousMCP.state.Gaps + uint64(len(previousMCP.state.Events))
	return nextMCP.commit(nextMCP.state)
}

func managedMacCredential(account string) (string, error) {
	if value, err := keychainSecret(managedEnrollmentTransportService, account); err == nil {
		return string(value), nil
	}
	token, err := managedenrollment.NewCredential()
	if err != nil {
		return "", err
	}
	if err = createManagedMacSecret(managedEnrollmentTransportService, account, token); err != nil {
		return "", err
	}
	value, err := keychainSecret(managedEnrollmentTransportService, account)
	return string(value), err
}

func enrollManagedMac(ctx context.Context, path string) (endpointprotocol.ManagedEnrollment, error) {
	m, err := openManagedMacAuthority(path)
	if err != nil {
		return endpointprotocol.ManagedEnrollment{}, err
	}
	defer m.lock.Close()
	receipt, err := m.readReceipt()
	if errors.Is(err, os.ErrNotExist) || (err == nil && time.Until(receipt.Grant.ExpiresAt) <= 6*time.Hour) {
		receipt, err = m.claim(ctx, receipt)
	}
	return receipt.Grant, err
}

func serveManagedMac(ctx context.Context, path string) error {
	m, err := openManagedMacAuthority(path)
	if err != nil {
		return err
	}
	defer m.lock.Close()
	receipt, err := m.readReceipt()
	if errors.Is(err, os.ErrNotExist) || (err == nil && !receipt.Grant.ExpiresAt.After(time.Now())) {
		receipt, err = m.claim(ctx, receipt)
	}
	if err != nil {
		return err
	}
	for ctx.Err() == nil {
		cfg, err := m.configuration(receipt)
		if err != nil {
			return err
		}
		next, err := m.serveGeneration(ctx, cfg, receipt)
		if err != nil {
			return err
		}
		receipt = next
	}
	return nil
}

func (m *managedMacAuthority) serveGeneration(ctx context.Context, cfg configuration, receipt managedMacEnrollment) (managedMacEnrollment, error) {
	generationCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- serveEndpointConfiguration(generationCtx, cfg) }()
	nextAttempt := time.Until(receipt.Grant.ExpiresAt.Add(-6 * time.Hour))
	for {
		timer := time.NewTimer(max(nextAttempt, time.Second))
		select {
		case <-ctx.Done():
			timer.Stop()
			cancel()
			return receipt, <-done
		case err := <-done:
			timer.Stop()
			return receipt, err
		case <-timer.C:
		}
		// One bounded wake-up gives existing receipts a chance to drain before
		// the server commits a new generation. Hooks continue on the cached policy.
		if _, err := call(cfg.Socket, request{Operation: "sync-now"}); err == nil {
			wait := time.NewTimer(3 * time.Second)
			select {
			case <-ctx.Done():
				wait.Stop()
				cancel()
				return receipt, <-done
			case <-wait.C:
			}
		}
		renewed, err := m.claim(ctx, receipt)
		if err == nil {
			cancel()
			return renewed, <-done
		}
		nextAttempt = 5 * time.Minute
	}
}

// Keep these function signatures shared with the native implementation's
// signer and with the unsupported build stub.
type macEnrollmentSigner = crypto.Signer
type macEnrollmentChain = []*x509.Certificate
