package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	"github.com/jackc/pgx/v5"
	"github.com/neo4j/neo4j-go-driver/v6/neo4j"
	"github.com/zasp-ai/zasp-sec/services/platform/domain"
	"github.com/zasp-ai/zasp-sec/services/platform/inventorysearch"
	"github.com/zasp-ai/zasp-sec/services/platform/inventorysearch/opensearchdriver"
)

func TestTG04CodeCloudProjectionWritesToInstalledBackends(t *testing.T) {
	configured := os.Getenv("ZASP_CODE_CLOUD_PROJECTION_E2E_DSN")
	graphURI := os.Getenv("ZASP_COMBINED_E2E_RUNTIME_GRAPH_URI")
	searchURL := os.Getenv("ZASP_CODE_CLOUD_PROJECTION_SEARCH_URL")
	if configured == "" || graphURI == "" && searchURL == "" {
		t.Skip("disposable projection services required")
	}
	u, err := url.Parse(configured)
	if err != nil || u.Hostname() != "127.0.0.1" || u.Path != "/v8_graph_backend" {
		t.Fatal("use an owned local projection fixture")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	connect := func(t *testing.T, role string) *pgx.Conn {
		t.Helper()
		uri := *u
		uri.User = url.User(role)
		conn, err := pgx.Connect(ctx, uri.String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close(context.Background()) })
		return conn
	}
	admin, operator := connect(t, "postgres"), connect(t, "zasp_operator")
	id := func() domain.ProductID {
		t.Helper()
		value, err := domain.NewProductID()
		if err != nil {
			t.Fatal(err)
		}
		return value
	}
	o, w, e, evidence := id().String(), id().String(), id().String(), id().String()
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := admin.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`SET session_replication_role=replica`)
	exec(`INSERT INTO public.zasp_organizations(id,name,domain) VALUES($1,'Projection fixture',$2)`, o, o[4:]+".invalid")
	exec(`INSERT INTO public.zasp_workspaces(id,organization_id,name) VALUES($1,$2,'Projection fixture')`, w, o)
	exec(`INSERT INTO public.zasp_environments(id,organization_id,workspace_id,name,environment_class) VALUES($1,$2,$3,'Projection fixture','test')`, e, o, w)
	exec(`SET session_replication_role=origin`)
	var ids []byte
	if err := admin.QueryRow(ctx, `SELECT zasp_code_cloud.apply_observations($1,$2,$3,jsonb_build_array(jsonb_build_object(
 'group_key','e2e','observation_key','e2e','finding_type','code','title','Review source finding','severity','medium','surface','ci','location','src/fixture.ts',
 'observed_at',transaction_timestamp(),'evidence_id',$4::text,'subject_kind','environment','subject_id',$3::text)))`, o, w, e, evidence).Scan(&ids); err != nil {
		t.Fatal(err)
	}
	var observed []struct {
		Finding    string `json:"finding_id"`
		Occurrence string `json:"occurrence_id"`
	}
	if json.Unmarshal(ids, &observed) != nil || len(observed) != 1 {
		t.Fatalf("invalid source receipt: %s", ids)
	}
	apply := func(t *testing.T, target string, writer codeCloudProjectionWriter) (codeCloudProjectionRow, codeCloudProjectionInput, [sha256.Size]byte) {
		t.Helper()
		conn := connect(t, "zasp_svc_projection_"+target)
		var row codeCloudProjectionRow
		var input codeCloudProjectionInput
		var digest [sha256.Size]byte
		var calls, acks int
		processor := codeCloudProjectionProcessor{target: target, limit: 1, leaseSeconds: 30,
			database: codeCloudProjectionDBFunc(func(ctx context.Context, sql string, args ...any) (json.RawMessage, error) {
				if sql == codeCloudProjectionAckSQL {
					acks++
					if acks == 1 {
						return nil, errors.New("interrupted after durable projection")
					}
				}
				return (graphProofDatabase{conn: conn}).QueryJSON(ctx, sql, args...)
			}), write: func(ctx context.Context, incoming codeCloudProjectionRow, data codeCloudProjectionInput) ([sha256.Size]byte, error) {
				if incoming.FindingID != observed[0].Finding || incoming.OccurrenceID != observed[0].Occurrence || incoming.EvidenceID != evidence {
					t.Fatalf("projection selected different source work: %+v", incoming)
				}
				if calls > 0 && (row != incoming || input != data) {
					t.Fatal("replay changed backend request")
				}
				row, input = incoming, data
				calls++
				var err error
				digest, err = writer(ctx, incoming, data)
				return digest, err
			}}
		if err := processor.projectCommitted(ctx); err == nil || acks != 1 {
			t.Fatalf("expected durable write before acknowledgement interruption, ack=%d: %v", acks, err)
		}
		var changed int
		if err := operator.QueryRow(ctx, `SELECT zasp_authorization80_worker.code_cloud_projection_rebuild($1,$2,$3,$4)`, o, w, e, target).Scan(&changed); err != nil || changed != 1 {
			t.Fatalf("rebuild changed=%d %v", changed, err)
		}
		if first, second := processor.projectCommitted(ctx), processor.projectCommitted(ctx); first != nil || second != nil || calls != 2 || acks != 2 {
			t.Fatalf("replay failed: %v %v calls=%d acks=%d", first, second, calls, acks)
		}
		return row, input, digest
	}
	if graphURI != "" {
		t.Run("neo4j", func(t *testing.T) {
			graph := newRuntimePipelineGraphFixture(t, ctx)
			row, _, _ := apply(t, "graph", codeCloudGraphWriter(graph))
			driver, err := neo4j.NewDriver(graphURI, neo4j.BasicAuth("neo4j", os.Getenv("ZASP_COMBINED_E2E_RUNTIME_GRAPH_PASSWORD"), ""))
			if err != nil {
				t.Fatal(err)
			}
			defer driver.Close(context.Background())
			read, err := neo4j.ExecuteQuery(ctx, driver, `MATCH (f:ZaspInventoryGraphNode)-[r:ZASP_INVENTORY_GRAPH_EDGE]->(s:ZaspInventoryGraphNode)
WHERE r.organization_id=$org AND r.workspace_id=$workspace AND r.environment_id=$env AND r.source='code_cloud' AND r.integration_id=$occ
RETURN r.edge_id AS id, f.node_id AS source, s.node_id AS target, r.kind AS kind`, map[string]any{"org": o, "workspace": w, "env": e, "occ": row.OccurrenceID}, neo4j.EagerResultTransformer)
			if err != nil || len(read.Records) != 1 {
				t.Fatalf("expected one durable scoped graph relationship: %v", err)
			}
			want := map[string]string{"id": row.EdgeID, "source": row.FindingID, "target": row.SubjectID, "kind": "observed_on"}
			for field, value := range want {
				if got, _ := read.Records[0].Get(field); got != value {
					t.Fatalf("readback %s=%v, want %s", field, got, value)
				}
			}
		})
	}
	if searchURL != "" {
		t.Run("opensearch", func(t *testing.T) {
			credentials := aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
				return aws.Credentials{AccessKeyID: "projection-fixture", SecretAccessKey: "ephemeral-fixture"}, nil
			})
			driver, err := opensearchdriver.New(opensearchdriver.Config{AllowTestLoopback: true, Endpoint: searchURL, Region: "us-east-1",
				RequestTimeout: 10 * time.Second, MaximumRequestBytes: 8 << 20, MaximumResponseBytes: 8 << 20},
				credentials, v4.NewSigner(), func() time.Time { return time.Now().UTC() })
			if err != nil {
				t.Fatal(err)
			}
			defer driver.Close()
			if err := driver.InitializeSchema(ctx); err != nil {
				t.Fatal(err)
			}
			store, err := inventorysearch.New(driver, inventorysearch.Config{MaximumDocuments: 1000, MaximumDocumentBytes: 65536, MaximumBatchBytes: 8 << 20, MaximumResults: 100})
			if err != nil {
				t.Fatal(err)
			}
			row, input, digest := apply(t, "search", codeCloudSearchWriter(store))
			page, err := store.Search(ctx, input.scope, inventorysearch.Query{IntegrationID: input.occurrence, SnapshotID: input.snapshot,
				Generation: row.Generation, InputDigest: input.digest, ContentDigest: digest, Text: "Review source finding", Kinds: []string{"code_cloud_finding"}, Limit: 10})
			if err != nil || len(page.Hits) != 1 || page.Hits[0].EntityID != input.finding {
				t.Fatalf("search readback: %+v %v", page, err)
			}
		})
	}
}
