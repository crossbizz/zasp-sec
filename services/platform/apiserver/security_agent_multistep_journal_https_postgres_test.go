package apiserver

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

var (
	orderedJournalBinaryOnce sync.Once
	orderedJournalBinaryPath string
	orderedJournalBinaryErr  error
)

// orderedJournalTestBinary compiles the redteamadapter test binary once per
// test process so cold compilation never consumes short-lived fixture leases
// or application expiry windows (such as cleanup_application_expiry's 45s TTL).
func orderedJournalTestBinary(t *testing.T) string {
	t.Helper()
	orderedJournalBinaryOnce.Do(func() {
		dir, err := os.MkdirTemp("", "zasp-ordered-journal-*")
		if err != nil {
			orderedJournalBinaryErr = fmt.Errorf("create ordered journal binary dir: %w", err)
			return
		}
		binary := filepath.Join(dir, "ordered-journal.test")
		buildCtx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
		defer cancel()
		build := exec.CommandContext(buildCtx, "go", "test", "-c", "-o", binary, "../redteamadapter")
		if output, err := build.CombinedOutput(); err != nil {
			_ = os.RemoveAll(dir)
			orderedJournalBinaryErr = fmt.Errorf("build private journal proof: %s %w", output, err)
			return
		}
		orderedJournalBinaryPath = binary
	})
	if orderedJournalBinaryErr != nil {
		t.Fatal(orderedJournalBinaryErr)
	}
	return orderedJournalBinaryPath
}

func runOrderedJournalHTTPS(t *testing.T, ctx context.Context, owner *pgx.Conn, o, w, e, child string, unknown bool, reproduced ...bool) {
	t.Helper()
	binary := orderedJournalTestBinary(t)
	command := exec.CommandContext(ctx, binary, "-test.run=^TestOrderedJournalOwnedHTTPS$", "-test.v")
	command.Env = append(os.Environ(), "ZASP_ORDERED_JOURNAL_OWNER_DSN="+owner.Config().ConnString(), "ZASP_ORDERED_ORG="+o, "ZASP_ORDERED_WORKSPACE="+w, "ZASP_ORDERED_ENVIRONMENT="+e, "ZASP_ORDERED_TEST_RUN="+child)
	var token []byte
	if err := owner.QueryRow(ctx, `SELECT lease_token FROM zasp_red_team_runs WHERE (organization_id,workspace_id,environment_id,run_id)=($1,$2,$3,$4)`, o, w, e, child).Scan(&token); err != nil {
		t.Fatal(err)
	}
	command.Env = append(command.Env, "ZASP_ORDERED_LEASE="+string(token))
	if unknown {
		command.Env = append(command.Env, "ZASP_ORDERED_UNKNOWN=1")
	}
	if len(reproduced) > 0 && reproduced[0] {
		command.Env = append(command.Env, "ZASP_ORDERED_REPRODUCED=1")
	}
	if len(reproduced) > 1 && reproduced[1] {
		command.Env = append(command.Env, "ZASP_ORDERED_MIXED=1")
	}
	output, err := command.CombinedOutput()
	if err != nil || !strings.Contains(string(output), "--- PASS: TestOrderedJournalOwnedHTTPS") {
		t.Fatalf("owned private database-to-TLS journal proof: %s %v", output, err)
	}
	t.Log(string(output))
}
