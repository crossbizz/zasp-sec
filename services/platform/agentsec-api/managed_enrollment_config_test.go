package main

import (
	"bytes"
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"
)

func TestManagedEnrollmentVerifierFileIsOptionalAndStrict(t *testing.T) {
	values := fixtureRuntimeEnvironment()
	load := func() (RuntimeConfig, error) {
		return loadRuntimeConfig(func(name string) string { return values[name] })
	}
	cfg, err := load()
	if err != nil || len(cfg.ManagedEnrollmentKey) != 0 {
		t.Fatal("unconfigured enrollment should stay inactive")
	}
	const env = "ZASP_MANAGED_ENROLLMENT_KEY"
	values[env] = base64.RawURLEncoding.EncodeToString(make([]byte, 31))
	if _, err := load(); err == nil {
		t.Fatal("malformed managed enrollment key accepted")
	}
	delete(values, env)
	raw := bytes.Repeat([]byte{0x58}, 32)
	secret := filepath.Join(t.TempDir(), "enrollment-key")
	if err := os.WriteFile(secret, []byte(base64.RawURLEncoding.EncodeToString(raw)), 0600); err != nil {
		t.Fatal(err)
	}
	values[env+"_FILE"] = secret
	cfg, err = load()
	if err != nil || !bytes.Equal(cfg.ManagedEnrollmentKey, raw) {
		t.Fatal("managed enrollment verifier file was not loaded")
	}
}
