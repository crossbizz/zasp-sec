package apiserver

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/artifactstore"
	"github.com/zasp-ai/zasp-sec/services/platform/connectors/collection"
	"github.com/zasp-ai/zasp-sec/services/platform/connectors/gcpdiscovery"
	"github.com/zasp-ai/zasp-sec/services/platform/connectors/gcpdiscovery/gcptest"
	"github.com/zasp-ai/zasp-sec/services/platform/connectors/microsoftdiscovery"
	"github.com/zasp-ai/zasp-sec/services/platform/domain"
)

const (
	graphTenant   = "0a1b2c3d-1111-2222-3333-444455556666"
	graphAgent    = "aaaaaaaa-0000-4000-8000-000000000001"
	graphResource = "bbbbbbbb-0000-4000-8000-000000000001"
	graphRoleA    = "cccccccc-0000-4000-8000-000000000001"
	graphRoleB    = "cccccccc-0000-4000-8000-000000000002"
	graphRunner   = "reader-agent@alpha-prod.iam.gserviceaccount.com"
)

// The two adapters below own the provider fixtures. The toy Entra resource
// allows GET /test-document to either application role. In the Google
// project both roles/browser and roles/viewer grant resourcemanager.projects.get.
// The expected records are declared here independently of graph construction.
type twoRouteFixture struct {
	provider                 collection.Provider
	subject                  collection.SubjectBinding
	class                    collection.CredentialClass
	reference, configuration string
	credential               []byte
	operations               [2]string
	readOperation            string
	readWithOnlyGrant        func(string, string, string) bool
	resourceNative           string
	sourceNative             string
	client                   collection.ProviderClient
	mutate                   func(firstRecord string, denied bool)
}

func newTwoRouteFixture(t *testing.T, provider collection.Provider) twoRouteFixture {
	t.Helper()
	store, err := artifactstore.New(&mcpSnapshotArtifacts{objects: map[string]artifactstore.DriverObject{}}, artifactstore.Config{OperationTimeout: time.Second, MaximumBytes: 64 << 20})
	if err != nil {
		t.Fatal(err)
	}
	result := twoRouteFixture{provider: provider}
	if provider == collection.ProviderMicrosoft {
		first := "assigned-A"
		denied := false
		path := "/v1.0/servicePrincipals/" + graphAgent + "/appRoleAssignments"
		transport := roundTripFunc(func(req *http.Request) (*http.Response, error) {
			if req.Method != http.MethodGet || req.Header.Get("Authorization") != "Bearer fixture-graph-access-token" {
				return nil, fmt.Errorf("fixture authorization")
			}
			status, doc := http.StatusOK, ""
			switch req.URL.Path {
			case "/v1.0/organization":
				doc = `{"value":[{"id":"` + graphTenant + `","displayName":"Review fixture"}]}`
			case "/v1.0/servicePrincipals/microsoft.graph.agentIdentity":
				doc = `{"value":[{"id":"` + graphAgent + `","displayName":"Document reader","accountEnabled":true}]}`
			case "/v1.0/servicePrincipals":
				doc = `{"value":[{"id":"` + graphResource + `","displayName":"Test document service","servicePrincipalType":"Application","accountEnabled":true,"appRoles":[{"id":"` + graphRoleA + `","value":"Document.Read","allowedMemberTypes":["Application"]},{"id":"` + graphRoleB + `","value":"Document.Reader","allowedMemberTypes":["Application"]}]}]}`
			case path:
				switch {
				case denied:
					status, doc = http.StatusForbidden, `{}`
				case first != "" && req.URL.Query().Get("$skiptoken") == "":
					doc = `{"@odata.nextLink":"https://graph.microsoft.com` + path + `?$skiptoken=page2","value":[{"id":"` + first + `","resourceId":"` + graphResource + `","principalId":"` + graphAgent + `","appRoleId":"` + graphRoleA + `"}]}`
				default:
					doc = `{"value":[{"id":"assigned-B","resourceId":"` + graphResource + `","principalId":"` + graphAgent + `","appRoleId":"` + graphRoleB + `"}]}`
				}
			default:
				return nil, fmt.Errorf("unexpected Graph read %s", req.URL.Path)
			}
			return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(doc)), Request: req}, nil
		})
		api, err := microsoftdiscovery.NewMicrosoftCollectionAPI(microsoftdiscovery.CollectionAPIConfig{ReadAppRoleAssignments: true, Transport: transport, Timeout: time.Second})
		if err != nil {
			t.Fatal(err)
		}
		result.client, err = microsoftdiscovery.NewMicrosoftCollectionClient(api, store, microsoftdiscovery.CollectionClientConfig{CollectorVersion: "collector_v1", ParserVersion: "parser_v1", ToolVersion: "tool_v1", Clock: func() time.Time { return time.Now().UTC() }})
		if err != nil {
			t.Fatal(err)
		}
		result.subject = collection.SubjectBinding{Kind: "microsoft_tenant", ID: graphTenant}
		result.configuration = saasMicrosoftConfiguration
		result.reference, result.class = "ref:microsoft/connection/customer-0001", collection.CredentialMicrosoftClient
		result.credential = []byte(`{"graph_token":"fixture-graph-access-token"}`)
		result.operations = [2]string{graphRoleA, graphRoleB}
		result.resourceNative = "microsoft:app_role_resource:" + graphResource
		result.sourceNative = "microsoft:agent_identity:" + graphAgent
		result.readOperation = "GET /test-document"
		// The destination API accepts either mapped application role on the
		// one resource. A stale/missing assignment cannot supply that role.
		result.readWithOnlyGrant = func(resource, operation, role string) bool {
			if resource != "microsoft:app_role_resource:"+graphResource || operation != "GET /test-document" {
				return false
			}
			return role == graphRoleB || role == graphRoleA && first != ""
		}
		result.mutate = func(record string, refused bool) { first, denied = record, refused }
		return result
	}
	google := gcptest.NewGoogle(t)
	const crm = "cloudresourcemanager.googleapis.com"
	const project = "/v3/projects/alpha-prod"
	google.OK(crm, project, `{"name":"projects/111","projectId":"alpha-prod","state":"ACTIVE","displayName":"Test project"}`)
	google.OK("iam.googleapis.com", "/v1/projects/alpha-prod/serviceAccounts", `{"accounts":[{"email":"`+graphRunner+`"}]}`)
	google.OK("aiplatform.googleapis.com", "/v1/projects/alpha-prod/locations", `{"locations":[{"locationId":"us-central1"}]}`)
	google.OK("us-central1-aiplatform.googleapis.com", "/v1/projects/alpha-prod/locations/us-central1/reasoningEngines", `{"reasoningEngines":[{"name":"projects/111/locations/us-central1/reasoningEngines/1001","displayName":"Project reader","spec":{"serviceAccount":"`+graphRunner+`"}}]}`)
	api, err := gcpdiscovery.NewGCPCollectionAPI(gcpdiscovery.CollectionAPIConfig{Transport: google, Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	result.client, err = gcpdiscovery.NewGCPCollectionClient(api, store, gcpdiscovery.CollectionClientConfig{CollectorVersion: "collector_v1", ParserVersion: "parser_v1", ToolVersion: "tool_v1", Clock: func() time.Time { return time.Now().UTC() }})
	if err != nil {
		t.Fatal(err)
	}
	result.subject = collection.SubjectBinding{Kind: "gcp_scope", ID: "projects/alpha-prod"}
	result.reference, result.class = "ref:gcp/workload-identity/acme-security/zasp-reader", collection.CredentialGCPAccessToken
	result.configuration = gcpProviderFederation
	result.credential, _ = gcpdiscovery.EncodeCredential([]byte(gcptest.AccessToken))
	result.operations = [2]string{"roles/browser", "roles/viewer"}
	result.resourceNative = "gcp:project:alpha-prod"
	result.sourceNative = "gcp:service_account:" + graphRunner
	// A minimal independent role definition for the harmless project metadata
	// read. The IAM reader's permission does not enter this decision.
	roleDefinitions := map[string]map[string]bool{"roles/browser": {"resourcemanager.projects.get": true}, "roles/viewer": {"resourcemanager.projects.get": true}}
	memberRoles := map[string]bool{"roles/browser": true, "roles/viewer": true}
	result.readOperation = "resourcemanager.projects.get"
	result.readWithOnlyGrant = func(resource, operation, role string) bool {
		return resource == "gcp:project:alpha-prod" && memberRoles[role] && roleDefinitions[role][operation]
	}
	result.mutate = func(record string, denied bool) {
		memberRoles["roles/browser"] = record != ""
		if denied {
			google.Denied(crm, project+":getIamPolicy")
			return
		}
		first := ""
		if record != "" {
			first = `{"role":"roles/browser","members":["serviceAccount:` + graphRunner + `"]},`
		}
		google.OK(crm, project+":getIamPolicy", `{"version":3,"bindings":[`+first+`{"role":"roles/viewer","members":["serviceAccount:`+graphRunner+`"]}]}`)
	}
	return result
}

func relationshipFixtureID(t *testing.T, n int) domain.ProductID {
	t.Helper()
	id, err := domain.ParseProductID(fmt.Sprintf("pid_7b000001-0000-4000-8000-%012d", n))
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func (f twoRouteFixture) collect(t *testing.T, ctx context.Context, scope domain.Scope, integration domain.ProductID, n int, at time.Time) collection.CompleteResult {
	t.Helper()
	req := collection.Request{Scope: scope, IntegrationID: integration, ConnectionID: relationshipFixtureID(t, 100), JobID: relationshipFixtureID(t, 1000+n), Attempt: 1, Provider: f.provider, CollectorVersion: "collector_v1", ParserVersion: "parser_v1", ToolVersion: "tool_v1", CredentialClass: f.class, CredentialReference: f.reference, ExpectedSubject: f.subject, ObservationTime: at, Bounds: collection.Bounds{MaxPages: 100, MaxItems: 1000, MaxRawBytes: 64 << 20, Timeout: 10 * time.Second}}
	out, err := f.client.CollectWithCredential(ctx, req, bytes.Clone(f.credential))
	complete, ok := out.(collection.CompleteResult)
	if err != nil || !ok {
		t.Fatalf("normal %s sync %d = %T, %v", f.provider, n, out, err)
	}
	return complete
}

func TestTwoRouteProviderCollection(t *testing.T) {
	for _, provider := range []collection.Provider{collection.ProviderMicrosoft, collection.ProviderGCP} {
		t.Run(string(provider), func(t *testing.T) {
			f := newTwoRouteFixture(t, provider)
			scope := fixtureRequestIdentity(t).Scope
			for n, step := range []struct {
				first string
				deny  bool
				count int
			}{{"assigned-A", false, 2}, {"", false, 1}, {"", true, 0}, {"", false, 1}, {"new-A", false, 2}} {
				f.mutate(step.first, step.deny)
				for i, role := range f.operations {
					wantRead := i == 1 || step.first != ""
					if got := f.readWithOnlyGrant(f.resourceNative, f.readOperation, role); got != wantRead {
						t.Fatalf("fixture grant %s alone gives %s on %s = %t, want %t", role, f.readOperation, f.resourceNative, got, wantRead)
					}
					if f.readWithOnlyGrant(f.resourceNative, "delete", role) || f.readWithOnlyGrant("outside-fixture", f.readOperation, role) {
						t.Fatalf("expected read scoped to fixture resource: %s", role)
					}
				}
				candidate := f.collect(t, context.Background(), scope, relationshipFixtureID(t, 1), n, time.Now().UTC().Truncate(time.Second)).Snapshot()
				var links []struct {
					Kind       string
					Attributes map[string]string
				}
				if err := json.Unmarshal(candidate.Relationships(), &links); err != nil {
					t.Fatal(err)
				}
				found := map[string]string{}
				for _, link := range links {
					if link.Kind == "has_permission" {
						if link.Attributes["evidence_kind"] != "configured" || link.Attributes["authority_scope"] == "" {
							t.Fatal(link)
						}
						found[link.Attributes["operation"]] = link.Attributes["record_id"]
					}
				}
				if len(found) != step.count || step.count > 0 && found[f.operations[1]] == "" || step.count == 2 && found[f.operations[0]] == "" {
					t.Fatalf("stage %d: grants = %v", n, found)
				}
				if provider == collection.ProviderMicrosoft && step.first != "" && !strings.HasSuffix(found[f.operations[0]], "/"+step.first) {
					t.Fatalf("wrong exact assignment: %v", found)
				}
				if step.deny && !bytes.Contains(candidate.Entities(), []byte(`"coverage":"denied"`)) {
					t.Fatalf("stage %d: no denied scope", n)
				}
				if !bytes.Contains(candidate.Entities(), []byte(f.resourceNative)) {
					t.Fatalf("independently readable resource absent in stage %d", n)
				}
			}
		})
	}
}

func TestTwoRouteProviderReconciliationPostgres(t *testing.T) {
	tenant := startInstalledV2Baseline(t)
	reviewer := tenant.member("read_only_viewer", "view")
	admin := tenant.member("organization_admin", "manage_identity", "view")
	ctx, connection, scope := tenant.ctx, tenant.admin, tenant.scope
	o, w, e := tenant.o, tenant.w, tenant.e
	handler, err := newRiskHTTPHandler(&PostgresRepository{database: tenant.product}, []byte("read-only-fixture-relationship-cursor"), nil, &findingTicketCreatorStub{})
	if err != nil {
		t.Fatal(err)
	}
	read := func(t *testing.T, root, direction string) []relationshipGraphEdge {
		t.Helper()
		response := tenant.serve(handler, reviewer, "getRelationshipGraph", http.MethodGet,
			"/api/v1/relationship-graph?limit=100&root_id="+root+"&direction="+direction, nil, "", nil)
		var page struct {
			Items []relationshipGraphEdge `json:"items"`
			Total int                     `json:"total_count"`
		}
		if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &page) != nil || len(page.Items) != page.Total {
			t.Fatalf("reviewer graph %d: %s", response.Code, response.Body.String())
		}
		return page.Items
	}
	for p, provider := range []collection.Provider{collection.ProviderMicrosoft, collection.ProviderGCP} {
		t.Run(string(provider), func(t *testing.T) {
			f := newTwoRouteFixture(t, provider)
			integration := relationshipFixtureID(t, p+1)
			if _, err := connection.Exec(ctx, postgresDiscoveryCreateIntegrationSQL, o, w, e, integration.String(), string(provider), "1.0.0", "Two route fixture", f.configuration, ""); err != nil {
				t.Fatal(err)
			}
			if _, err := connection.Exec(ctx, postgresDiscoveryTransitionIntegrationSQL, o, w, e, integration.String(), int64(1), "active"); err != nil {
				t.Fatal(err)
			}
			start := time.Now().UTC().Truncate(time.Second).Add(-2 * time.Hour)
			var resource, source string
			var older []any
			var lastConfirmed time.Time
			for n, step := range []struct {
				first  string
				denied bool
				a, b   string
			}{
				{"assigned-A", false, "present", "present"}, {"", false, "removed", "present"}, {"", false, "removed", "present"},
				{"", true, "", "unknown"}, {"", false, "", "present"}, {"new-A", false, "present", "present"},
			} {
				gen := n + 1
				at := start.Add(time.Duration(n) * 15 * time.Minute)
				f.mutate(step.first, step.denied)
				complete := f.collect(t, ctx, scope, integration, p*100+n, at)
				snapshot := complete.Snapshot()
				desc := complete.Manifest().Descriptor()
				checksum := desc.Checksum()
				key := fmt.Sprintf("two-route-%s-%03d", provider, gen)
				syncID, snapshotID := relationshipFixtureID(t, 2000+p*100+n).String(), relationshipFixtureID(t, 3000+p*100+n).String()
				requestDigest := sha256.Sum256([]byte(key))
				if _, err := connection.Exec(ctx, `INSERT INTO zasp_discovery_syncs(organization_id,workspace_id,environment_id,id,integration_id,idempotency_key,request_digest,trigger_kind,principal_id,parser_version,tool_version) VALUES($1,$2,$3,$4,$5,$6,$7,'manual',$8,'parser_v1','tool_v1')`, o, w, e, syncID, integration.String(), key, requestDigest[:], admin.identity.PrincipalID.String()); err != nil {
					t.Fatal(err)
				}
				args := []any{o, w, e, integration.String(), syncID, snapshotID, int64(gen), string(provider), desc.ObjectReference(), checksum[:], at, string(provider), complete.NextCursor().Value, string(snapshot.Entities()), string(snapshot.Relationships()), string(snapshot.Evidence())}
				if _, err := connection.Exec(ctx, postgresDiscoveryApplySnapshotSQL, args...); err != nil {
					t.Fatalf("apply stage %d: %v", n, err)
				}
				if n == 2 {
					older = args
				}
				if n == 5 {
					// Replay both an identical delivery and a previously accepted older snapshot.
					// The reviewer must still see stage 5 and exactly six observations.
					for _, replay := range [][]any{args, older} {
						if _, err := connection.Exec(ctx, postgresDiscoveryApplySnapshotSQL, replay...); err != nil {
							t.Fatalf("replay: %v", err)
						}
					}
				}
				if resource == "" {
					resource = tenant.text(`SELECT entity_id FROM zasp_inventory_source_observations WHERE (organization_id,workspace_id,environment_id,integration_id,source_native_id)=($1,$2,$3,$4,$5)`, o, w, e, integration.String(), f.resourceNative)
					source = tenant.text(`SELECT entity_id FROM zasp_inventory_source_observations WHERE (organization_id,workspace_id,environment_id,integration_id,source_native_id)=($1,$2,$3,$4,$5)`, o, w, e, integration.String(), f.sourceNative)
				}
				routes := map[string]relationshipGraphEdge{}
				for _, edge := range read(t, resource, "incoming") {
					if edge.EvidenceKind == "configured" && edge.Operation != "" {
						routes[edge.Operation] = edge
					}
				}
				a, b := routes[f.operations[0]], routes[f.operations[1]]
				wantA := step.a
				if provider == collection.ProviderMicrosoft && n == 1 {
					wantA = "unknown"
				}
				if len(routes) != 2 || wantA != "" && a.State != wantA || b.State != step.b || b.RecordID == "" || b.Scope == "" || b.CheckedAt.Before(at) || b.ObservedAt == nil {
					t.Fatalf("stage %d: route A=%+v B=%+v", n, a, b)
				}
				if len(a.History) != gen || len(b.History) != gen || b.History[gen-1].SyncID != syncID || !b.History[gen-1].ObservedAt.Equal(at) {
					t.Fatalf("stage %d: reviewer could not identify this sync in the route history", n)
				}
				if step.denied {
					if !b.ObservedAt.Equal(lastConfirmed) {
						t.Fatalf("denial replaced last confirmation %s with %s", lastConfirmed, b.ObservedAt)
					}
					// Independently read directory membership / workload identity stays current.
					unrelated := false
					for _, edge := range read(t, source, "both") {
						if edge.EvidenceKind == "inventory" && edge.State == "present" && edge.ObservedAt != nil && edge.ObservedAt.Equal(at) {
							unrelated = true
							break
						}
					}
					if !unrelated {
						t.Fatal("independent inventory route stopped updating when the grant read was denied")
					}
				} else if !b.ObservedAt.Equal(at) {
					t.Fatalf("independent read at %s recorded %s", at, b.ObservedAt)
				}
				lastConfirmed = *b.ObservedAt
				if n == 5 && a.History[gen-1].Change != "recurrence" {
					t.Fatalf("missing regrant history: %+v", a.History)
				}
				if n == 5 && provider == collection.ProviderMicrosoft && !strings.HasSuffix(a.RecordID, "/new-A") {
					t.Fatalf("regrant record = %s", a.RecordID)
				}
			}
		})
	}
}
