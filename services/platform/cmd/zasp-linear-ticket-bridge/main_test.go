package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zasp-ai/zasp-sec/services/platform/connectors/lineartracker"
)

func TestTE05CommandLoadsDedicatedEnvironmentAndSecrets(t *testing.T) {
	directory := t.TempDir()
	write := func(name, value string) string {
		t.Helper()
		path := filepath.Join(directory, name)
		if err := os.WriteFile(path, []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	const environment = "pid_10000001-0000-4000-8000-000000000003"
	const fixtureToken = "test-only-linear-authorization"
	providerSecret := strings.Repeat("a", 31) + "\n"
	productSecret := strings.Repeat("b", 32)
	values := settings{
		OrganizationID: "pid_10000001-0000-4000-8000-000000000001",
		WorkspaceID:    "pid_10000001-0000-4000-8000-000000000002", EnvironmentID: environment,
		ProductOrigin: "https://zasp.example.test", LinearWorkspace: "security",
		LinearOrganizationID: "20000001-0000-4000-8000-000000000001", LinearTeamID: "20000001-0000-4000-8000-000000000002",
		LinearProjectID: "20000001-0000-4000-8000-000000000003", LinearAssigneeID: "20000001-0000-4000-8000-000000000004",
		LinearAccessTokenFile: write("oauth", fixtureToken+"\n"), LinearWebhookSecretFile: write("linear", providerSecret),
		ProductWebhookSecretFile: write("product", productSecret),
	}
	data, err := json.Marshal(values)
	if err != nil {
		t.Fatal(err)
	}
	config, err := load(write("bridge.json", string(data)))
	if err != nil {
		t.Fatal(err)
	}
	if config.Scope.EnvironmentID().String() != environment || config.LinearAccessToken != fixtureToken ||
		string(config.LinearWebhookSecret) != providerSecret || string(config.ProductWebhookSecret) != productSecret {
		t.Fatal("configured scope or exact credentials changed")
	}
	if _, err := lineartracker.New(config); err != nil {
		t.Fatal(err)
	}
	if _, err := load(write("unknown.json", `{"unexpected":true}`)); err == nil {
		t.Fatal("accepted an unknown setting")
	}
}
