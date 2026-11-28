package apiserver

import (
	"encoding/json"
	"fmt"
	"testing"
)

// The last slot belongs to only one writer, including when both writers carry
// valid grants for the same organization on independent API connections.
func TestFrameworkImportQuotaOnInstalledBaselinePostgres(t *testing.T) {
	b := startInstalledV2Baseline(t)
	member := b.member("organization_admin", "view", "manage_identity")
	b.exec(`INSERT INTO public.zasp_custom_framework_editions(organization_id,framework,edition,name,source_url,license,controls,source_digest)
SELECT $1,'custom_quota',i::text,'Quota fixture','https://example.org/','Internal','[{"id":"A","title":"Example"}]','sha256:'||repeat('1',64) FROM generate_series(1,63) AS i`, b.o)

	type result struct {
		state   string
		created bool
		err     error
	}
	results := make(chan result, 2)
	start := make(chan struct{})
	for _, edition := range []string{"alpha", "beta"} {
		database := b.database("zasp_svc_api")
		if err := database.RequireCurrentAuthorization(); err != nil {
			t.Fatal(err)
		}
		ctx, err := b.checked(member, RoutedOperation{OperationID: "importComplianceEdition", PathParameters: map[string]string{}})
		if err != nil {
			t.Fatal(err)
		}
		pack := fmt.Sprintf(`{"key":"custom_quota","name":"Quota fixture","edition":%q,"source_url":"https://example.org/","license":"Internal","controls":[{"id":"A","title":"Example"}]}`, edition)
		auditID := b.id()
		go func() {
			<-start
			payload, err := database.QueryJSON(ctx, importFrameworkEditionSQL, b.o, b.w, b.e, member.identity.PrincipalID.String(), pack, auditID)
			var response struct {
				State   string `json:"_mutation_state"`
				Created bool   `json:"created"`
			}
			if err == nil {
				err = json.Unmarshal(payload, &response)
			}
			results <- result{response.State, response.Created, err}
		}()
	}
	close(start)
	var created, refused int
	for range 2 {
		got := <-results
		switch {
		case got.err != nil:
			t.Errorf("concurrent import: %v", got.err)
		case got.created && got.state == "":
			created++
		case !got.created && got.state == "quota_exceeded":
			refused++
		default:
			t.Errorf("unexpected result: %+v", got)
		}
	}
	if created != 1 || refused != 1 {
		t.Fatalf("last organization slot: %d created, %d refused", created, refused)
	}
	if got := b.text("SELECT count(*)::text FROM public.zasp_custom_framework_editions WHERE organization_id=$1", b.o); got != "64" {
		t.Fatalf("stored editions: %s", got)
	}
	if got := b.text("SELECT count(*)::text FROM public.zasp_admin_audit WHERE organization_id=$1 AND action='compliance.framework.import'", b.o); got != "1" {
		t.Fatalf("successful import audit events: %s", got)
	}
}
