//go:build siteworker

package main

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"testing"
	"time"
)

func TestSiteWorkerAdmitsInstalledRolesBeforeReadingProviderSettings(t *testing.T) {
	const child = "ZASP_SITE_WORKER_ADMISSION_TEST"
	if os.Getenv(child) == "1" {
		os.Args = os.Args[:1]
		main()
		return
	}

	for _, test := range []struct {
		mode  string
		allow bool
	}{
		{"scheduler", true}, {"discovery", true}, {"outbox", true},
		{"projection-graph", true}, {"projection-search", true}, {"projection-risk", true},
		{"projection-graph-init", true}, {"projection-search-init", true},
		{"security-agent-action", true},
		{"", false}, {"recovery", false}, {"runtime-outbox", false}, {"policy-deployment", false},
		{"security-agent", false}, {"red-team", false}, {"red-team-outbox", false},
		{"attack-lab-controller", false}, {"security-agent-test-reconciler", false},
		{"projection", false}, {"OUTBOX", false}, {"outbox ", false}, {"new-role", false},
	} {
		t.Run(test.mode, func(t *testing.T) {
			if got := siteWorkerModeAllowed(workerMode(test.mode)); got != test.allow {
				t.Fatalf("mode %q allowed = %t, want %t", test.mode, got, test.allow)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			command := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestSiteWorkerAdmitsInstalledRolesBeforeReadingProviderSettings$")
			// Every path must exit before it can open a connection. An installed
			// role reaches provider validation. Every other role exits sooner.
			command.Env = []string{child + "=1", "ZASP_WORKER_MODE=" + test.mode,
				"ZASP_ENVIRONMENT=production", "ZASP_LOCAL_CLOUD_ENDPOINT=invalid"}
			output, err := command.CombinedOutput()
			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.ExitCode() != 1 {
				t.Fatalf("unexpected exit for %q: %v\n%s", test.mode, err, output)
			}
			stage := "site-mode"
			if test.allow {
				stage = "local-cloud"
			}
			if got, want := string(output), "agentsec-worker startup refused: stage="+stage+"\n"; got != want {
				t.Fatalf("got %q, want %q", got, want)
			}
		})
	}
}
