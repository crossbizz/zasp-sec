//go:build !siteworker

package main

import "testing"

func TestTP04ChecksWorkerRequiresSeparateAppKeyReferences(t *testing.T) {
	fixture := workerRuntimeConfig{Mode: workerModeDiscovery, GitHubAppID: "111", GitHubFixAppID: "112", GitHubPrivateKeyReference: "ref:github/old-app-key",
		GitHubChecksReadAppID: "121", GitHubChecksReadKeyReference: "ref:github/checks/read-key", GitHubChecksWriteAppID: "122", GitHubChecksWriteKeyReference: "ref:github/checks/write-key",
		GitHubAdvisorySnapshotFile: "/var/run/fixtures/advisories.json", GitHubAdvisorySnapshotSHA256: "fixture"}
	if !validGitHubChecksWorkerConfig(workerRuntimeConfig{}) || !validGitHubChecksWorkerConfig(fixture) {
		t.Fatal("disabled or exact hosted checks configuration rejected")
	}
	for _, test := range []struct {
		name  string
		alter func(*workerRuntimeConfig)
	}{
		{"discovery writer reuse", func(config *workerRuntimeConfig) { config.GitHubChecksWriteAppID = config.GitHubAppID }},
		{"Fix writer reuse", func(config *workerRuntimeConfig) { config.GitHubChecksWriteAppID = config.GitHubFixAppID }},
		{"missing pinned snapshot", func(config *workerRuntimeConfig) { config.GitHubAdvisorySnapshotSHA256 = "" }},
		{"same secret across Apps", func(config *workerRuntimeConfig) {
			config.GitHubChecksWriteKeyReference = config.GitHubChecksReadKeyReference
		}},
		{"key outside Checks scope", func(config *workerRuntimeConfig) {
			config.GitHubChecksWriteKeyReference = "ref:github/fix/secret-fixture"
		}},
		{"unqualified deployment role", func(config *workerRuntimeConfig) { config.Mode = workerModeScheduler }},
	} {
		t.Run(test.name, func(t *testing.T) {
			candidate := fixture
			test.alter(&candidate)
			if validGitHubChecksWorkerConfig(candidate) {
				t.Fatal("overbroad Checks authority accepted")
			}
		})
	}
}
