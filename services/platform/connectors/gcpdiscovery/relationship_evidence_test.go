package gcpdiscovery

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/connectors/collection"
)

func TestCloudRunReadsServingAndTaggedRevisionIdentitiesIndependently(t *testing.T) {
	const (
		project = "alpha-prod"
		service = "projects/alpha-prod/locations/us-central1/services/reviewer"
		current = "current@alpha-prod.iam.gserviceaccount.com"
		older   = "older@alpha-prod.iam.gserviceaccount.com"
	)
	fake := newFakeGoogle(t)
	fake.ok(gcpResourceManagerHost, "/v3/projects/"+project, `{"name":"projects/111","projectId":"alpha-prod","state":"ACTIVE","displayName":"Review"}`)
	fake.ok(gcpIAMHost, "/v1/projects/"+project+"/serviceAccounts", `{"accounts":[{"email":"`+current+`"},{"email":"`+older+`"}]}`)
	fake.ok(gcpRunHost, "/v1/projects/"+project+"/locations", `{"locations":[{"locationId":"us-central1"}]}`)
	fake.ok(gcpRunHost, "/v2/projects/alpha-prod/locations/us-central1/services", `{"services":[{"name":"`+service+`","functionalType":"FUNCTIONAL_TYPE_AGENT","template":{"serviceAccount":"`+current+`"},"trafficStatuses":[{"revision":"reviewer-r2","percent":100},{"revision":"`+service+`/revisions/reviewer-r1","tag":"diagnostics"},{"revision":"reviewer-inactive"}]}]}`)
	paths := map[string]string{"reviewer-r1": older, "reviewer-r2": current}
	for revision, account := range paths {
		fake.ok(gcpRunHost, "/v2/"+service+"/revisions/"+revision, `{"name":"`+service+`/revisions/`+revision+`","serviceAccount":"`+account+`"}`)
	}
	api, err := NewGCPCollectionAPI(CollectionAPIConfig{Transport: fake, Timeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	for attempt := 0; attempt < 2; attempt++ {
		if attempt == 1 {
			fake.denied(gcpRunHost, "/v2/"+service+"/revisions/reviewer-r1")
		}
		entities, links, _ := collectGCPPages(t, api, collection.SubjectBinding{Kind: "gcp_scope", ID: "projects/" + project})
		for revision, account := range paths {
			row := entities["gcp:"+service+"/revisions/"+revision]
			coverage := "complete"
			if attempt == 1 && revision == "reviewer-r1" {
				coverage = "denied"
			}
			if row.Kind != "gcp_cloud_run_revision" || row.Attributes["coverage"] != coverage {
				t.Fatalf("revision %s = %+v", revision, row)
			}
			if revision == "reviewer-r1" && row.Attributes["traffic"] != "0% tag diagnostics" {
				t.Fatal(row.Attributes)
			}
			if coverage == "complete" && row.Attributes["service_account"] != account {
				t.Fatal(row.Attributes)
			}
		}
		agent := entities["gcp:"+service]
		for _, link := range links {
			if link["from_entity_id"] == agent.ID && link["kind"] == "uses_identity" {
				t.Fatalf("template identity attributed directly to serving traffic: %v", link)
			}
			if target := entities["gcp:"+service+"/revisions/reviewer-r1"]; attempt == 1 && link["from_entity_id"] == target.ID && link["kind"] == "uses_identity" {
				t.Fatalf("denied read yielded an identity: %v", link)
			}
		}
		if _, exists := entities["gcp:"+service+"/revisions/reviewer-inactive"]; exists {
			t.Fatal("included an untagged, non-serving revision")
		}
	}
}

func TestProjectPolicySeparationIncludesConditionAndCoverage(t *testing.T) {
	const email = "fixture@alpha-prod.iam.gserviceaccount.com"
	const role = "roles/browser"
	subject := collection.SubjectBinding{Kind: "gcp_scope", ID: "projects/alpha-prod"}
	project := gcpProject{ID: "alpha-prod", Number: "111"}
	var bindings []gcpBinding
	if err := json.Unmarshal([]byte(`[
		{"role":"roles/browser","members":["serviceAccount:fixture@alpha-prod.iam.gserviceaccount.com"]},
		{"role":"roles/browser","members":["serviceAccount:fixture@alpha-prod.iam.gserviceaccount.com"],"condition":{"title":"daylight","expression":"request.time < timestamp('2026-12-01T00:00:00Z')"}},
		{"role":"roles/browser","members":["serviceAccount:unread@another.iam.gserviceaccount.com"]}]`), &bindings); err != nil {
		t.Fatal(err)
	}
	links, coverage := projectIAMRelationships(subject, project, gcpIdentities{bindings: bindings, policyCoverage: "complete"}, func(id string) bool {
		return id == gcpInventoryID(subject, "gcp_service_account", "gcp:service_account:"+email)
	}, "project-id", "projects/alpha-prod:getIamPolicy/serviceAccount")
	if len(links) != 2 || coverage != "partial" {
		t.Fatalf("coverage %s with %d emitted grant records", coverage, len(links))
	}
	types := map[string]string{}
	for _, raw := range links {
		var record struct {
			Attributes map[string]string `json:"attributes"`
		}
		if err := json.Unmarshal(raw, &record); err != nil {
			t.Fatal(err)
		}
		attrs := record.Attributes
		if attrs["operation"] != role || attrs["evidence_kind"] != "configured" {
			t.Fatal(attrs)
		}
		types[attrs["type"]] = attrs["record_id"]
	}
	if types["project_iam_binding"] == "" || !strings.HasPrefix(types["conditional_project_iam_binding"], types["project_iam_binding"]+"/condition-sha256/") {
		t.Fatalf("binding selectors: %v", types)
	}
}
