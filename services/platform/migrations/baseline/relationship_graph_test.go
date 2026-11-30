package baseline

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// These tests exercise the shipped query against discovery's persisted record
// shapes. They isolate graph transitions from the provider HTTP fixtures.
func TestRelationshipGraphReconciliation(t *testing.T) {
	dsn := os.Getenv("TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("TEST_POSTGRES_DSN is required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(context.Background())
	tx, err := conn.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	execute := func(t *testing.T, sql string, args ...any) {
		t.Helper()
		if _, err := tx.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	execute(t, `
CREATE TEMP TABLE zasp_inventory_relationships(organization_id text,workspace_id text,environment_id text,integration_id text,source text,id text,from_entity_id text,to_entity_id text,kind text,source_native_id text,last_seen_at timestamptz);
CREATE TEMP TABLE zasp_inventory_source_observations(organization_id text,workspace_id text,environment_id text,integration_id text,source text,entity_id text);
CREATE TEMP TABLE zasp_discovery_snapshots(organization_id text,workspace_id text,environment_id text,integration_id text,source text,id text,sync_id text,generation bigint,collected_at timestamptz,complete boolean,state text,PRIMARY KEY(organization_id,workspace_id,environment_id,integration_id,source,generation));
CREATE TEMP TABLE zasp_discovery_snapshot_projection_items(organization_id text,workspace_id text,environment_id text,integration_id text,source text,snapshot_id text,section text,item_id text,payload jsonb,PRIMARY KEY(organization_id,workspace_id,environment_id,snapshot_id,section,item_id));
CREATE TEMP VIEW items AS SELECT * FROM zasp_discovery_snapshot_projection_items;
CREATE TEMP TABLE zasp_discovery_syncs(organization_id text,workspace_id text,environment_id text,integration_id text,id text,state text,last_error_code text);
CREATE TEMP TABLE zasp_discovery_generation_reservations(organization_id text,workspace_id text,environment_id text,integration_id text,source text,snapshot_id text,sync_id text,generation bigint,reserved_at timestamptz);
`)
	migration, err := os.ReadFile("feature_v3_relationship_graph.sql")
	if err != nil {
		t.Fatal(err)
	}
	_, functions, ok := strings.Cut(string(migration), "CREATE OR REPLACE FUNCTION zasp_graph.generations")
	if !ok {
		t.Fatal("missing graph functions")
	}
	functions, _, ok = strings.Cut(functions, "ALTER FUNCTION zasp_graph.generations")
	if !ok {
		t.Fatal("missing graph ownership")
	}
	execute(t, strings.NewReplacer("zasp_graph.", "pg_temp.", "public.zasp_", "pg_temp.zasp_").Replace("CREATE OR REPLACE FUNCTION zasp_graph.generations"+functions))

	for _, tc := range []struct{ provider, covered string }{{"gcp", "complete"}, {"microsoft", "eventual"}} {
		t.Run(tc.provider, func(t *testing.T) {
			// Define the expected route IDs independently of reconciliation.
			execute(t, `INSERT INTO zasp_inventory_relationships SELECT 'org','ws','env',$1,$1,id,'agent','resource','has_permission',id,now()
 FROM unnest(ARRAY['role-a','role-b','legacy']) id`, tc.provider)
			execute(t, `INSERT INTO zasp_inventory_source_observations VALUES('org','ws','env',$1,$1,'agent')`, tc.provider)
			base := time.Date(2026, 1, 20, 0, 0, 0, 0, time.UTC)
			commit := func(gen int, minutes int, coverage string, present ...string) {
				t.Helper()
				at := base.Add(time.Duration(minutes) * time.Minute)
				// Snapshot and sync IDs in the product are globally unique. This
				// fixture retains that property across the two source connections.
				execute(t, `INSERT INTO zasp_discovery_snapshots SELECT 'org','ws','env',$1,$1,$1||$2::integer::text,$1||'-run-'||$2::integer::text,$2::int,$3,true,'complete'
 ON CONFLICT DO NOTHING`, tc.provider, gen, at)
				for _, grant := range []string{"role-a", "role-b"} {
					// Each boundary has its own result, so denial on B never
					// downgrades or confirms A.
					status := tc.covered
					if grant == "role-b" {
						status = coverage
					}
					record := "GET policy/" + grant
					marker, _ := json.Marshal(map[string]any{"attributes": map[string]string{"authority_scope": grant, "coverage": status, "coverage_record": record}})
					execute(t, `INSERT INTO zasp_discovery_snapshot_projection_items VALUES('org','ws','env',$1,$1,$1||$2::integer::text,'entities',$3,$4) ON CONFLICT DO NOTHING`, tc.provider, gen, grant, marker)
				}
				for _, grant := range present {
					record := grant + "/original"
					if gen >= 7 && grant == "role-a" {
						record = grant + "/regranted"
					}
					item, _ := json.Marshal(map[string]any{"kind": "has_permission", "from_entity_id": "agent", "to_entity_id": "resource", "source_native_id": grant, "attributes": map[string]string{"record_id": record, "authority_scope": grant, "evidence_kind": "configured", "operation": "fixture.read"}})
					execute(t, `INSERT INTO zasp_discovery_snapshot_projection_items VALUES('org','ws','env',$1,$1,$1||$2::integer::text,'relationships',$3,$4) ON CONFLICT DO NOTHING`, tc.provider, gen, grant, item)
				}
			}
			assertRoute := func(id, state, change, record string, confirmedMinute int) {
				t.Helper()
				var gotState, gotChange, gotRecord, basis string
				var confirmed time.Time
				err := tx.QueryRow(ctx, `SELECT state,history->-1->>'change',record_id,evidence_kind,observed_at FROM pg_temp.relationships('org','ws','env','resource','incoming') WHERE id=$1 AND provider=$2`, id, tc.provider).Scan(&gotState, &gotChange, &gotRecord, &basis, &confirmed)
				if err != nil || gotState != state || gotChange != change || gotRecord != record || basis != "configured" || !confirmed.Equal(base.Add(time.Duration(confirmedMinute)*time.Minute)) {
					t.Fatalf("%s: got %s/%s/%s/%s at %v, err %v", id, gotState, gotChange, gotRecord, basis, confirmed, err)
				}
			}
			commit(1, 0, tc.covered, "role-a", "role-b")
			assertRoute("role-a", "present", "added", "role-a/original", 0)
			assertRoute("role-b", "present", "added", "role-b/original", 0)
			commit(2, 1, tc.covered, "role-b")
			if tc.covered == "eventual" {
				assertRoute("role-a", "unknown", "unknown", "role-a/original", 0)
			} else {
				assertRoute("role-a", "removed", "removed", "role-a/original", 1)
			}
			assertRoute("role-b", "present", "confirmed", "role-b/original", 1)
			commit(3, 12, tc.covered, "role-b")
			if tc.covered == "eventual" {
				assertRoute("role-a", "removed", "removed", "role-a/original", 12)
			}
			commit(4, 14, "denied")
			assertRoute("role-b", "unknown", "unknown", "role-b/original", 12)
			assertRoute("role-a", "removed", "confirmed", "role-a/original", 14)
			commit(6, 20, tc.covered, "role-b")
			assertRoute("role-b", "present", "confirmed", "role-b/original", 20)
			commit(7, 25, tc.covered, "role-a", "role-b")
			assertRoute("role-a", "present", "recurrence", "role-a/regranted", 25)
			commit(7, 25, tc.covered, "role-a", "role-b")
			commit(5, 16, "partial")
			assertRoute("role-a", "present", "recurrence", "role-a/regranted", 25)
			assertRoute("role-b", "present", "confirmed", "role-b/original", 25)
			// All-or-nothing provider failures can stop before a snapshot is
			// committed. A newer failed sync leaves the last evidence intact;
			// later completion restores it without claiming a recurrence.
			execute(t, `INSERT INTO zasp_discovery_syncs VALUES('org','ws','env',$1,'failed-run','failed','denied')`, tc.provider)
			execute(t, `INSERT INTO zasp_discovery_generation_reservations VALUES('org','ws','env',$1,$1,'failed-snapshot','failed-run',8,$2)`, tc.provider, base.Add(26*time.Minute))
			assertRoute("role-b", "unknown", "unknown", "role-b/original", 25)
			// Marker-only evidence is visible even without an edge on the root.
			execute(t, `INSERT INTO zasp_inventory_source_observations VALUES('org','ws','env',$1,$1,'role-b')`, tc.provider)
			assertCoverage := func(want, syncID string) {
				t.Helper()
				var coverage, run string
				err := tx.QueryRow(ctx, `SELECT coverage,sync_id FROM pg_temp.coverage('org','ws','env','role-b')`).Scan(&coverage, &run)
				if err != nil || coverage != want || run != syncID {
					t.Fatalf("coverage: got %s/%s, want %s/%s, err %v", coverage, run, want, syncID, err)
				}
			}
			assertCoverage("denied", "failed-run")
			commit(9, 30, tc.covered, "role-a", "role-b")
			assertRoute("role-b", "present", "confirmed", "role-b/original", 30)
			assertCoverage(tc.covered, tc.provider+"-run-9")

			var wrong int
			if err := tx.QueryRow(ctx, `SELECT count(*) FROM pg_temp.relationships('org','ws','env','resource','outgoing')`).Scan(&wrong); err != nil || wrong != 0 {
				t.Fatalf("wrong direction: %d / %v", wrong, err)
			}
			for _, scope := range [][]string{{"other", "ws", "env"}, {"org", "other", "env"}, {"org", "ws", "other"}} {
				if err := tx.QueryRow(ctx, `SELECT count(*) FROM pg_temp.relationships($1,$2,$3,'resource','incoming')`, scope[0], scope[1], scope[2]).Scan(&wrong); err != nil || wrong != 0 {
					t.Fatalf("cross scope: %d / %v", wrong, err)
				}
			}
			// An external change and its before-image must remain discoverable
			// even after more than one display page of unchanged readbacks.
			for generation := 10; generation <= 40; generation++ {
				commit(generation, 30+generation, tc.covered, "role-a", "role-b")
			}
			var found bool
			if err := tx.QueryRow(ctx, `SELECT jsonb_array_length(history)=25 AND history @> '[{"change":"recurrence"}]' AND history @> '[{"change":"removed"}]' AND history->-1->>'generation'='40' FROM pg_temp.relationships('org','ws','env','agent','outgoing') WHERE id='role-a' AND provider=$1`, tc.provider).Scan(&found); err != nil || !found {
				t.Fatalf("change history was lost after repeated confirmations: %v/%v", found, err)
			}

			var legacy string
			if err := tx.QueryRow(ctx, `SELECT state FROM pg_temp.relationships('org','ws','env','agent','outgoing') WHERE id='legacy' AND provider=$1`, tc.provider).Scan(&legacy); err != nil || legacy != "unknown" {
				t.Fatalf("legacy: %s / %v", legacy, err)
			}
			execute(t, `TRUNCATE zasp_discovery_syncs,zasp_discovery_generation_reservations,zasp_discovery_snapshots,zasp_discovery_snapshot_projection_items,zasp_inventory_relationships,zasp_inventory_source_observations`)
		})
	}
}
