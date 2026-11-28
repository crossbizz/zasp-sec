package main

import "testing"

func TestCoreReleaseRuntimeScope(t *testing.T) {
	for _, tc := range []struct {
		value string
		valid bool
	}{{"", true}, {"core", true}, {"Core", false}, {"unknown", false}} {
		env := fixtureRuntimeEnvironment()
		env["ZASP_RELEASE_SCOPE"] = tc.value
		cfg, err := loadRuntimeConfig(func(key string) string { return env[key] })
		if (err == nil) != tc.valid || tc.valid && cfg.ReleaseScope != tc.value {
			t.Errorf("scope %q: got %q, error %v", tc.value, cfg.ReleaseScope, err)
		}
	}
}
