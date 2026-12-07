//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zasp-ai/zasp-sec/services/endpoint-agent/internal/managedmcp"
	"github.com/zasp-ai/zasp-sec/services/platform/endpointprotocol"
)

func TestClaudeCodeNativeManagedMCP(t *testing.T) {
	claude := os.Getenv("ZASP_CLAUDE_NATIVE_PATH")
	if claude == "" {
		t.Skip("set ZASP_CLAUDE_NATIVE_PATH to the pinned Claude Code 2.1.337 executable")
	}
	version, err := exec.Command(claude, "--version").CombinedOutput()
	if err != nil || strings.TrimSpace(string(version)) != "2.1.337 (Claude Code)" {
		t.Fatalf("client pin failed: %s (%v)", version, err)
	}
	root, err := os.MkdirTemp("/tmp", "zasp-native-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	endpoint := filepath.Join(root, "endpoint")
	if output, err := exec.Command("go", "build", "-o", endpoint, ".").CombinedOutput(); err != nil {
		t.Fatalf("build endpoint: %s (%v)", output, err)
	}
	f := newFixture(t)
	f.b.managedMCP, err = openManagedMCP(f.b.store)
	if err != nil {
		t.Fatal(err)
	}
	f.b.mcpPolicyKey = f.b.policyKey
	var mu sync.Mutex
	socket := nativeHookSocket(t, root, f.b, &mu)
	const target = "mcp__fixture__update"
	for _, transport := range []string{"https", "stdio"} {
		t.Run(transport, func(t *testing.T) {
			for _, tc := range []struct {
				name, mode, outcome, post string
				dispatches, effects       int
			}{
				{"monitor", "monitor", "would_block", "completed", 1, 1},
				{"block", "enforce", "blocked", "", 0, 0},
				{"rollback", "", "attempted", "completed", 1, 1},
				{"error", "", "attempted", "client_error", 1, 0},
			} {
				t.Run(tc.name, func(t *testing.T) {
					dir := filepath.Join(root, transport+"-"+tc.name)
					if err := os.Mkdir(dir, 0700); err != nil {
						t.Fatal(err)
					}
					mu.Lock()
					binding := endpointprotocol.Binding(f.b.binding)
					previous, _ := f.b.managedMCP.state.Bundle.AuthenticatedMCPPolicyFor(f.b.mcpPolicyKey, binding, f.now)
					revision := previous.Revision + 1
					bundle := endpointprotocol.MCPPolicy{Audience: endpointprotocol.MCPPolicyAudience, Binding: binding, Revision: revision, IntentRevision: revision, IssuedAt: f.now, ExpiresAt: f.now.Add(time.Hour), Rules: []endpointprotocol.MCPSelector{}}
					if tc.mode != "" {
						bundle.Rules = append(bundle.Rules, endpointprotocol.MCPSelector{Client: endpointprotocol.MCPClientClaudeCode, Adapter: endpointprotocol.MCPAdapterSimulation, Tool: target, Mode: tc.mode})
					}
					signed, err := managedmcp.Sign(f.signer, bundle)
					if err == nil {
						err = f.b.admitManagedMCP(signed)
					}
					start := len(f.b.managedMCP.state.Events)
					mu.Unlock()
					if err != nil {
						t.Fatal(err)
					}

					ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
					defer cancel()
					cmd := exec.CommandContext(ctx, "node", "testdata/claude-native/client.mjs", "probe", claude, dir, endpoint, socket, transport, tc.name)
					cmd.WaitDelay = 3 * time.Second
					var diag bytes.Buffer
					cmd.Stderr = &diag
					output, err := cmd.Output()
					var effect struct {
						Status, Dispatches, Effects int
						EmployeeRan                 bool
					}
					if err != nil || json.Unmarshal(output, &effect) != nil || effect.Status != 0 || effect.Dispatches != tc.dispatches || effect.Effects != tc.effects {
						t.Fatalf("destination or hook merge failed: %s %s (%v)", output, diag.String(), err)
					}
					if tc.dispatches > 0 && !effect.EmployeeRan {
						t.Fatal("the preexisting employee hook did not run on a dispatch")
					}
					mu.Lock()
					events := append([]queuedMCPEvent(nil), f.b.managedMCP.state.Events[start:]...)
					ackEnvelope := f.b.managedMCP.state.Ack
					mu.Unlock()
					count := 1
					if tc.post != "" {
						count++
					}
					if len(events) != count {
						t.Fatalf("expected %d events, got %d", count, len(events))
					}
					pub := f.b.key.Public().(ed25519.PublicKey)
					pre, ok := events[0].AuthenticatedMCPEventFor(pub, binding, f.now)
					if !ok || pre.Phase != "pre" || pre.Tool != target || pre.Outcome != tc.outcome || pre.PolicyRevision != revision || pre.ServerAlias != "fixture" || pre.Transport != "unknown" {
						t.Fatalf("bad pre evidence: %+v", pre)
					}
					if count == 2 {
						post, ok := events[1].AuthenticatedMCPEventFor(pub, binding, f.now)
						if !ok || post.Phase != "post" || post.CallID != pre.CallID || post.Outcome != tc.post {
							t.Fatalf("bad post evidence: %+v", post)
						}
					}
					for _, item := range events {
						if bytes.Contains(item.Payload, []byte("zasp-native-private-canary")) || bytes.Contains(item.Payload, []byte("toolu_01ZaspNativeProbe")) || bytes.Contains(item.Payload, []byte(root)) {
							t.Fatal("signed evidence retained raw client data")
						}
					}
					ack, ok := ackEnvelope.AuthenticatedMCPAckFor(pub, binding, f.now)
					if !ok || ack.Revision != revision || ack.Digest != endpointprotocol.MCPPayloadDigest(signed.Payload) {
						t.Fatalf("invalid policy acknowledgment: %+v", ack)
					}
				})
			}
		})
	}
}

func nativeHookSocket(t *testing.T, dir string, broker *broker, mu *sync.Mutex) string {
	t.Helper()
	socket := filepath.Join(dir, "hook.sock")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: socket, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.AcceptUnix()
			if err != nil {
				return
			}
			_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
			uid, peerErr := acceptedPeer(conn)
			raw, readErr := boundedRead(conn, wireLimit+4096)
			var req request
			if peerErr == nil && readErr == nil && strictJSON(raw, &req) == nil {
				mu.Lock()
				resp := broker.process(req, uid)
				mu.Unlock()
				_ = json.NewEncoder(conn).Encode(resp)
			}
			_ = conn.Close()
		}
	}()
	return socket
}
