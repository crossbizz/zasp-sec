package microsoftdiscovery

import (
	"context"
	"net/http"
	"testing"
	"time"
)

func TestAssignmentListKeepsFirstPageWhenContinuationIsDenied(t *testing.T) {
	const principal = "aaaaaaaa-0000-4000-8000-000000000001"
	const path = "/v1.0/servicePrincipals/" + principal + "/appRoleAssignments"
	transport := &microsoftRoundTripper{responses: []microsoftHTTPResponse{
		microsoftOK(`{"value":[{"id":"first-record","principalId":"` + principal + `","resourceId":"bbbbbbbb-0000-4000-8000-000000000002","appRoleId":"cccccccc-0000-4000-8000-000000000003"}],"@odata.nextLink":"https://graph.microsoft.com` + path + `?$skiptoken=next"}`),
		{status: http.StatusForbidden, body: `{}`},
	}}
	api, err := newMicrosoftCollectionAPI(transport, time.Second, microsoftTestClock)
	if err != nil {
		t.Fatal(err)
	}
	rows, coverage := api.assignments(context.Background(), []byte(microsoftTestGraphToken), principal, path, 100)
	if coverage != "partial" || len(rows) != 1 || rows[0].ID != "first-record" || transport.calls() != 2 {
		t.Fatalf("partial second page = %v / %s", rows, coverage)
	}
}
