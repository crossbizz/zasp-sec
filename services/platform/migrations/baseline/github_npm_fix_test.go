package baseline

import (
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/zasp-ai/zasp-sec/services/platform/domain"
	"github.com/zasp-ai/zasp-sec/services/platform/fixplan"
)

func TestT_F12GitHubAssessmentPublishesExactNPMFixOnInstalledBaseline(t *testing.T) {
	dsn := os.Getenv("ZASP_BASELINE_RELEASE_TEST_DSN")
	if dsn == "" {
		t.Skip("ZASP_BASELINE_RELEASE_TEST_DSN is not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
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
	exec := func(query string, arguments ...any) {
		t.Helper()
		if _, err := tx.Exec(ctx, query, arguments...); err != nil {
			t.Fatal(err)
		}
	}
	id := func() string {
		t.Helper()
		value, err := domain.NewProductID()
		if err != nil {
			t.Fatal(err)
		}
		return value.String()
	}
	o, w, e, repo := id(), id(), id(), id()
	integration, credential, owner := id(), id(), id()
	const lockPath = "service/package-lock.json"
	revision := strings.Repeat("a", 40)
	exec(`SET LOCAL session_replication_role=replica`)
	exec(`INSERT INTO public.zasp_organizations(id,name,domain) VALUES($1,'Fixture organization',$2)`, o, o[4:12]+".invalid")
	exec(`INSERT INTO public.zasp_workspaces(id,organization_id,name) VALUES($1,$2,'Fixture workspace')`, w, o)
	exec(`INSERT INTO public.zasp_environments(id,organization_id,workspace_id,name,environment_class) VALUES($1,$2,$3,'Fixture environment','test')`, e, o, w)
	exec(`INSERT INTO zasp_integrations(organization_id,workspace_id,environment_id,id,kind,connector_version,display_name,configuration,state)
VALUES($1,$2,$3,$4,'github','collector-v1','GitHub','{"authorization_mode":"github_app"}','active')`, o, w, e, integration)
	exec(`INSERT INTO zasp_integration_connections(organization_id,workspace_id,environment_id,integration_id,id,provider,connection_reference,state,verified_at)
VALUES($1,$2,$3,$4,$5,'github','ref:github/installation/123456','verified',now())`, o, w, e, integration, id())
	exec(`INSERT INTO zasp_connector_credentials(organization_id,workspace_id,environment_id,integration_id,id,provider,credential_class,credential_reference,version,metadata)
VALUES($1,$2,$3,$4,$5,'github','github_installation_reference','ref:github/installation/123456',1,'{"source":"nango","installation_id":"123456","account_id":"101"}')`, o, w, e, integration, credential)
	exec(`INSERT INTO zasp_inventory_entities(organization_id,workspace_id,environment_id,id,kind,display_name,state,first_seen_at,last_seen_at,product_kind,winning_provider)
VALUES($1,$2,$3,$4,'github_repository','fixture/service','active',now(),now(),'tool','github')`, o, w, e, repo)
	exec(`INSERT INTO zasp_inventory_source_observations(organization_id,workspace_id,environment_id,integration_id,entity_id,source,source_native_id,snapshot_id,source_state,attributes,first_seen_at,last_seen_at,provider,source_kind,stable_fields)
VALUES($1,$2,$3,$4,$5,'github','github:repository:71',$6,'present','{"default_branch":"main"}',now(),now(),'github','github_repository','{"installation_id":"123456","owner":"fixture","repository":"service"}')`, o, w, e, integration, repo, id())
	exec(`INSERT INTO zasp_code_cloud.github_selections(organization_id,workspace_id,environment_id,integration_id,repository_id,enabled,selected_by)
VALUES($1,$2,$3,$4,$5,true,$6)`, o, w, e, integration, repo, owner)
	makeJob := func(requestedAt time.Time) (string, string) {
		t.Helper()
		job, lease := id(), strings.TrimPrefix(id(), "pid_")
		exec(`INSERT INTO zasp_code_cloud.github_assessments(organization_id,workspace_id,environment_id,integration_id,repository_id,id,actor,revision,lockfile_path,credential_id,installation_id,owner_id,provider_repository_id,status,requested_at,lease,lease_expires_at)
VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,123456,101,71,'running',$11,$12::uuid,clock_timestamp()+interval '1 minute')`, o, w, e, integration, repo, job, owner, revision, lockPath, credential, requestedAt, lease)
		return job, lease
	}
	firstAt := time.Now().UTC().Add(-2 * time.Minute).Truncate(time.Millisecond)
	first, firstLease := makeJob(firstAt)
	exec(`SET LOCAL session_replication_role=origin`)
	registryEntry := func(version string) string {
		integrity := sha512.Sum512([]byte("fixture-" + version))
		return fmt.Sprintf(`{
      "version": %q,
      "resolved": "https://registry.npmjs.org/example/-/example-%s.tgz",
      "integrity": %q
    }`, version, version, "sha512-"+base64.StdEncoding.EncodeToString(integrity[:]))
	}
	oldEntry, newEntry := registryEntry("2.4.1"), registryEntry("2.4.2")
	manifest := []byte("{\n  \"dependencies\": {\n    \"example\": \"2.4.1\"\n  }\n}\n")
	lock := []byte(fmt.Sprintf(`{
  "lockfileVersion": 3,
  "packages": {
    "": {
      "dependencies": {
        "example": "2.4.1"
      }
    },
    "node_modules/example": %s
  }
}`, oldEntry))
	patch, err := fixplan.BuildPinnedNPMPatch(lockPath, manifest, lock, fixplan.NPMResolutionPair{
		Package: "example", Advisory: "ZADV-026", Current: "2.4.1", Replacement: "2.4.2", Before: json.RawMessage(oldEntry), After: json.RawMessage(newEntry),
	})
	if err != nil {
		t.Fatal(err)
	}
	receipt := fmt.Sprintf(`{"npm_coverage":"complete","advisory_snapshot":"sha256:%064x","lockfile_digest":"sha256:%x"}`, 71, sha256.Sum256(lock))
	observation := map[string]any{"group_key": "dep-026", "observation_key": "npm_fixture-026", "finding_type": "dependencies",
		"title": "Dependency advisory for example", "severity": "high", "original_severity": "high", "location": lockPath, "rule": "ZADV-026", "fix_patch": patch}
	finish := func(job, lease string, accepted bool) {
		t.Helper()
		findings, err := json.Marshal([]map[string]any{observation})
		if err != nil {
			t.Fatal(err)
		}
		exec(`SET LOCAL ROLE zasp_discovery_worker`)
		var actual bool
		err = tx.QueryRow(ctx, `SELECT zasp_code_cloud.github_finish($1,$2,$3,$4,$5::uuid,'partial',$6::jsonb,$7::jsonb)::text::bool`, o, w, e, job, lease, receipt, findings).Scan(&actual)
		if err != nil || actual != accepted {
			t.Fatalf("unexpected worker finish %t, expected %t: %v", actual, accepted, err)
		}
		exec(`RESET ROLE`)
	}
	read := func() (fixplan.Proposal, string, bool) {
		t.Helper()
		var raw []byte
		var producer string
		var grounded bool
		err := tx.QueryRow(ctx, `SELECT body,producer_assessment_id,zasp_code_cloud.fix_proposal_current(p)
FROM zasp_code_cloud.fix_proposals p WHERE (p.organization_id,p.workspace_id,p.environment_id) = ($1,$2,$3)`, o, w, e).Scan(&raw, &producer, &grounded)
		var proposal fixplan.Proposal
		if err != nil || json.Unmarshal(raw, &proposal) != nil || proposal.Validate() != nil || proposal.Source.Source.RepositoryID != repo || proposal.Source.Source.Revision != revision ||
			proposal.Dependency.Replacement != "2.4.2" || len(proposal.Source.Targets) != 1 || len(proposal.Source.Targets[0].Edits) != 5 {
			t.Fatalf("invalid stored proposal: %s, %v", raw, err)
		}
		return proposal, producer, grounded
	}
	finish(first, strings.TrimPrefix(id(), "pid_"), false)
	finish(first, firstLease, true)
	original, producer, current := read()
	if producer != first || !current {
		t.Fatal("completed worker result did not establish current proposal evidence")
	}
	second, secondLease := makeJob(firstAt.Add(time.Minute))
	if _, _, current = read(); current {
		t.Fatal("new assessment did not fence prior proposal")
	}
	finish(second, secondLease, true)
	replayed, producer, current := read()
	if replayed.ID != original.ID || producer != second || !current {
		t.Fatal("same-revision assessment changed Fix proposal identity")
	}
	third, thirdLease := makeJob(firstAt.Add(90 * time.Second))
	delete(observation, "fix_patch")
	finish(third, thirdLease, true)
	if _, _, current = read(); current {
		t.Fatal("an advisory hint without current patch evidence exposed an earlier proposal")
	}

	t.Run("T-F14 groups two qualified edits through the scoped assessment lease", func(t *testing.T) {
		nativeReceipt := `{"native_assessment":{"rule_pack":"zasp-native-rules-1","code":{"engine":"opengrep","version":"2.1.0","coverage":"complete"},"occurrences":[` +
			`{"rule":"zasp.go.tls-peer-validation-disabled","engine":"opengrep","engine_version":"2.1.0","applicability":"source_only","path":"src/service.go","line":3},` +
			`{"rule":"zasp.go.tls-peer-validation-disabled","engine":"opengrep","engine_version":"2.1.0","applicability":"source_only","path":"src/worker.go","line":3}]}}`
		const src = "package fixture\nimport \"crypto/tls\"\nvar configuration = &tls.Config{\n\tInsecureSkipVerify: true,\n}\n"
		var observations []map[string]any
		for i, name := range []string{"src/service.go", "src/worker.go"} {
			edit, err := fixplan.QualifyGoTLSPeerVerification(name, []byte(src), 3)
			if err != nil {
				t.Fatal(err)
			}
			observations = append(observations, map[string]any{"group_key": "native-tls", "observation_key": fmt.Sprintf("tls-fixture-%d", i),
				"finding_type": "code", "title": "TLS peer verification disabled", "location": name + ":3", "severity": "medium", "original_severity": "WARNING",
				"rule": "zasp.go.tls-peer-validation-disabled", "fix_edit": edit})
		}
		nativeFinish := func(at time.Time, input string) string {
			t.Helper()
			job, lease := makeJob(at)
			findings, err := json.Marshal(observations)
			if err != nil {
				t.Fatal(err)
			}
			exec(`SET LOCAL ROLE zasp_discovery_worker`)
			var accepted bool
			if err := tx.QueryRow(ctx, `SELECT zasp_code_cloud.github_finish($1,$2,$3,$4,$5::uuid,'partial',$6::jsonb,$7::jsonb)::text::bool`, o, w, e, job, lease, input, findings).Scan(&accepted); err != nil || !accepted {
				t.Fatalf("native assessment was not published: %v", err)
			}
			exec(`RESET ROLE`)
			return job
		}
		readCode := func() (fixplan.Proposal, string, bool) {
			t.Helper()
			var raw []byte
			var producer string
			var current bool
			err := tx.QueryRow(ctx, `SELECT body,producer_assessment_id,zasp_code_cloud.fix_proposal_current(p)
FROM zasp_code_cloud.fix_proposals p WHERE (p.organization_id,p.workspace_id,p.environment_id,p.category)=($1,$2,$3,'code')`, o, w, e).Scan(&raw, &producer, &current)
			var proposal fixplan.Proposal
			if err != nil || json.Unmarshal(raw, &proposal) != nil || proposal.Validate() != nil || len(proposal.Source.Targets) != 2 || proposal.Source.Source.RepositoryID != repo || proposal.Source.Source.Revision != revision {
				t.Fatalf("invalid stored code proposal: %s, %v", raw, err)
			}
			return proposal, producer, current
		}
		job := nativeFinish(firstAt.Add(100*time.Second), nativeReceipt)
		proposal, producer, current := readCode()
		if producer != job || !current {
			t.Fatal("qualified code proposal lost its assessment authority")
		}
		selected := proposal.Source.Targets[0]
		preview, err := fixplan.Select(proposal, fixplan.Selection{OccurrenceIDs: []string{selected.OccurrenceID}}, map[string]bool{selected.OccurrenceID: true})
		if err != nil || len(preview.Edits) != 1 || preview.Edits[0].Path != selected.Edits[0].Path || preview.Edits[0].Path == proposal.Source.Targets[1].Edits[0].Path {
			t.Fatalf("review did not retain only the chosen path: %#v, %v", preview, err)
		}
		replayed := nativeFinish(firstAt.Add(105*time.Second), nativeReceipt)
		replay, producer, current := readCode()
		if replay.ID != proposal.ID || producer != replayed || !current {
			t.Fatal("same-revision results replaced the existing proposal and draft identity")
		}
		nativeFinish(firstAt.Add(110*time.Second), strings.Replace(nativeReceipt, `"complete"`, `"partial"`, 1))
		if _, _, current := readCode(); current {
			t.Fatal("partial source scope kept a production proposal available")
		}
	})
}
