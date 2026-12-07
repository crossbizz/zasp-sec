package managedmdm

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
)

const (
	groupUUID  = "f88ce800-61a3-41b3-9a51-bddaeab581fb"
	firstUUID  = "f88ce800-61a3-41b3-9a51-bddaeab581fc"
	secondUUID = "f88ce800-61a3-41b3-9a51-bddaeab581fd"
)

func TestJamfSnapshotResolvesOnlyAssignedManagedComputers(t *testing.T) {
	throttled := false
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer fake-read-token" {
			t.Errorf("missing worker-scoped authorization")
		}
		switch r.URL.Path {
		case "/api/v3/computer-groups/smart-group-membership/47":
			fmt.Fprint(w, `{"computerIds":["9","17"]}`)
		case "/api/v1/computers/inventory/9":
			fmt.Fprintf(w, `{"id":"9","general":{"managementId":%q,"remoteManagement":{"managed":true}}}`, firstUUID)
		case "/api/v1/computers/inventory/17":
			if throttled {
				w.WriteHeader(429)
				return
			}
			fmt.Fprintf(w, `{"id":"17","general":{"managementId":%q,"remoteManagement":{"managed":true}}}`, secondUUID)
		default:
			t.Errorf("unexpected request %s", r.URL.Path)
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	roster, err := JamfSmartGroup(context.Background(), srv.Client(), srv.URL, "47", "fake-read-token")
	if err != nil || !reflect.DeepEqual(roster, []string{firstUUID, secondUUID}) {
		t.Fatalf("read complete roster %v: %v", roster, err)
	}
	throttled = true
	if roster, err = JamfSmartGroup(context.Background(), srv.Client(), srv.URL, "47", "fake-read-token"); err == nil || roster != nil {
		t.Fatalf("partial snapshot could replace the last good roster: %v %v", roster, err)
	}
}

func TestIntuneDirectGroupRequiresCompleteMembershipAndVerifiedIntuneRecord(t *testing.T) {
	var endpoint string
	nextPath := "/v1.0/groups/" + groupUUID + "/members/microsoft.graph.device"
	breakPage := false
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case nextPath:
			switch {
			case r.URL.Query().Get("$skiptoken") == "fixture":
				if breakPage {
					w.WriteHeader(503)
					return
				}
				fmt.Fprintf(w, `{"value":[{"deviceId":%q}]}`, secondUUID)
			default:
				fmt.Fprintf(w, `{"@odata.count":2,"@odata.nextLink":%q,"value":[{"deviceId":%q}]}`, endpoint+nextPath+"?$skiptoken=fixture", firstUUID)
			}
		case "/v1.0/deviceManagement/managedDevices":
			if r.URL.Query().Get("$filter") == "azureADDeviceId eq '"+firstUUID+"'" {
				fmt.Fprintf(w, `{"value":[{"id":%q,"azureADDeviceId":%q,"operatingSystem":"Windows"}]}`, groupUUID, firstUUID)
			} else {
				fmt.Fprintf(w, `{"value":[]}`)
			}
		default:
			t.Errorf("unexpected request %s", r.URL.Path)
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	endpoint = srv.URL
	roster, err := IntuneDirectGroup(context.Background(), srv.Client(), srv.URL, groupUUID, "fake-read-token")
	if err != nil || !reflect.DeepEqual(roster, []string{firstUUID}) {
		t.Fatalf("read complete roster %v: %v", roster, err)
	}
	breakPage = true
	if roster, err = IntuneDirectGroup(context.Background(), srv.Client(), srv.URL, groupUUID, "fake-read-token"); err == nil || roster != nil {
		t.Fatalf("partial Graph response could authorize removals: %v %v", roster, err)
	}
}
