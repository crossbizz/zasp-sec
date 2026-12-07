package main

import (
	"bytes"
	"encoding/base64"
	"testing"
)

func TestDiscoveryIdentityRuntimeFlags(t *testing.T) {
	for _, test := range []struct {
		name, signin, signup, mode, key string
		valid                           bool
	}{
		{name: "defaults", valid: true},
		{name: "disabled with stale secret path", key: "missing file", valid: true},
		{name: "returning only", signin: "true", signup: "false", key: "valid", valid: true},
		{name: "both", signin: "true", signup: "true", key: "valid", valid: true},
		{name: "malformed", signin: "on", key: "valid"},
		{name: "missing key", signin: "true"},
		{name: "signup alone", signup: "true", key: "valid"},
		{name: "single tenant", signin: "true", mode: "single_tenant", key: "valid"},
	} {
		t.Run(test.name, func(t *testing.T) {
			env := fixtureRuntimeEnvironment()
			env["ZASP_DISCOVERY_SIGNIN_ENABLED"] = test.signin
			env["ZASP_PUBLIC_SIGNUP_ENABLED"] = test.signup
			if test.mode != "" {
				env["ZASP_DEPLOYMENT_MODE"] = test.mode
				env["ZASP_ORGANIZATION_ID"] = "pid_11111111-1111-4111-8111-111111111111"
			}
			if test.key == "valid" {
				env["ZASP_DISCOVERY_SESSION_KEY"] = base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x27}, 64))
			}
			if test.key == "missing file" {
				env["ZASP_DISCOVERY_SESSION_KEY_FILE"] = t.TempDir() + "/missing"
			}
			config, err := loadRuntimeConfig(func(key string) string { return env[key] })
			if (err == nil) != test.valid {
				t.Fatalf("configuration validity: %v", err)
			}
			if test.valid && (config.DiscoverySignInEnabled != (test.signin == "true") || config.PublicSignupEnabled != (test.signup == "true")) {
				t.Fatal("loaded the wrong release switches")
			}
		})
	}
}
