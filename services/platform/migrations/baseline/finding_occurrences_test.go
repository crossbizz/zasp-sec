package baseline

import (
	"context"
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/zasp-ai/zasp-sec/services/platform/domain"
)

func TestV8TF01FindingOccurrencesOnInstalledBaseline(t *testing.T) {
	dsn := os.Getenv("ZASP_BASELINE_RELEASE_TEST_DSN")
	if dsn == "" {
		t.Skip("ZASP_BASELINE_RELEASE_TEST_DSN is not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	connection, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close(context.Background())
	tx, err := connection.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	newID := func() string {
		t.Helper()
		id, err := domain.NewProductID()
		if err != nil {
			t.Fatal(err)
		}
		return id.String()
	}
	exec := func(statement string, arguments ...any) {
		t.Helper()
		if _, err := tx.Exec(ctx, statement, arguments...); err != nil {
			t.Fatal(err)
		}
	}
	seed := func() [3]string {
		t.Helper()
		o, w, e := newID(), newID(), newID()
		exec(`INSERT INTO public.zasp_organizations(id,name,domain) VALUES($1,'Fixture organization','test.invalid')`, o)
		exec(`INSERT INTO public.zasp_workspaces(id,organization_id,name) VALUES($1,$2,'Fixture workspace')`, w, o)
		exec(`INSERT INTO public.zasp_environments(id,organization_id,workspace_id,name,environment_class) VALUES($1,$2,$3,'Fixture environment','test')`, e, o, w)
		return [3]string{o, w, e}
	}
	// Seed only the fixture hierarchy before exercising normal storage checks.
	exec(`SET LOCAL session_replication_role=replica`)
	primary, foreign := seed(), seed()
	exec(`SET LOCAL session_replication_role=origin`)
	first := time.Now().UTC().Add(-48 * time.Hour).Truncate(time.Microsecond)
	observation := func(scope [3]string, group, identity, surface string) map[string]any {
		return map[string]any{
			"group_key": group, "observation_key": identity, "finding_type": "dependencies", "title": "Update package",
			"severity": "medium", "original_severity": "warning", "owner": "Support", "surface": surface,
			"location": "support-api/package-lock.json", "observed_at": first, "evidence_id": newID(),
			"subject_kind": "environment", "subject_id": scope[2], "revision": "first-revision",
		}
	}
	type recordedObservation struct {
		FindingID    string `json:"finding_id"`
		OccurrenceID string `json:"occurrence_id"`
	}
	apply := func(scope [3]string, items ...map[string]any) ([]recordedObservation, error) {
		t.Helper()
		encoded, err := json.Marshal(items)
		if err != nil {
			t.Fatal(err)
		}
		var data []byte
		if err = tx.QueryRow(ctx, `SELECT zasp_code_cloud.apply_observations($1,$2,$3,$4::jsonb)`, scope[0], scope[1], scope[2], encoded).Scan(&data); err != nil {
			return nil, err
		}
		var output []recordedObservation
		if err := json.Unmarshal(data, &output); err != nil {
			t.Fatal(err)
		}
		return output, nil
	}
	source, image, runtime := observation(primary, "upgrade", "source", "repository"),
		observation(primary, "upgrade", "image", "image"), observation(primary, "upgrade", "runtime", "runtime")
	group, err := apply(primary, source, image, runtime)
	if err != nil || len(group) != 3 {
		t.Fatalf("three surface observations: %#v %v", group, err)
	}
	for _, row := range group {
		if row.FindingID != group[0].FindingID {
			t.Fatalf("compatible observations split across groups: %+v", group)
		}
	}
	if replay, err := apply(primary, source, image, runtime); err != nil || len(replay) != 3 || replay[0] != group[0] || replay[1] != group[1] || replay[2] != group[2] {
		t.Fatalf("replay changed identities: %#v %v", replay, err)
	}
	independent := observation(primary, "second-lockfile", "new-locked-module", "repository")
	independent["owner"] = "Billing"
	if added, err := apply(primary, independent); err != nil || len(added) != 1 || added[0].FindingID == group[0].FindingID {
		t.Fatalf("independent corrective change was merged: %#v %v", added, err)
	}
	next := first.Add(24 * time.Hour)
	source["observed_at"], source["revision"], source["evidence_id"] = next, "new-revision", newID()
	updated, err := apply(primary, source)
	if err != nil || len(updated) != 1 || updated[0].FindingID != group[0].FindingID {
		t.Fatalf("later assessment: %#v %v", updated, err)
	}
	var clocksPreserved bool
	err = tx.QueryRow(ctx, `SELECT first_seen=$1 AND last_seen=$2 AND sla_due=$1+interval '30 days' AND original_severity='warning'
FROM zasp_code_cloud.finding_occurrences WHERE occurrence_id=$3`, first, next, updated[0].OccurrenceID).Scan(&clocksPreserved)
	if err != nil || !clocksPreserved {
		t.Fatalf("original severity or clocks changed: %v", err)
	}
	var occurrences, history, outbox int
	err = tx.QueryRow(ctx, `SELECT (SELECT count(*) FROM zasp_code_cloud.finding_occurrences WHERE finding_id=$1),
 (SELECT count(*) FROM zasp_code_cloud.finding_membership_history WHERE finding_id=$1),
 (SELECT count(*) FROM zasp_code_cloud.finding_projection_outbox WHERE finding_id=$1)`, group[0].FindingID).Scan(&occurrences, &history, &outbox)
	if err != nil || occurrences != 3 || history != 3 || outbox != 4 {
		t.Fatalf("counts occurrence=%d history=%d projection=%d error=%v", occurrences, history, outbox, err)
	}
	// Roll back the expected refusal independently so the independent scope can
	// still establish its own group using the same opaque provider identity.
	exec(`SAVEPOINT cross_scope`)
	if _, err := apply(foreign, source); err == nil {
		t.Fatal("writer accepted a subject from a different scope")
	}
	exec(`ROLLBACK TO SAVEPOINT cross_scope`)
	if separated, err := apply(foreign, observation(foreign, "upgrade", "source", "repository")); err != nil || len(separated) != 1 || separated[0].FindingID == group[0].FindingID {
		t.Fatalf("scope did not isolate stable keys: %#v %v", separated, err)
	}
	var roleIsolated bool
	err = tx.QueryRow(ctx, `SELECT NOT has_table_privilege('zasp_discovery_api','zasp_code_cloud.finding_occurrences','SELECT')
AND NOT has_function_privilege('zasp_discovery_api','zasp_code_cloud.apply_observations(text,text,text,jsonb)','EXECUTE')`).Scan(&roleIsolated)
	if err != nil || !roleIsolated {
		t.Fatalf("application role gained raw write or read access: %v", err)
	}
}
