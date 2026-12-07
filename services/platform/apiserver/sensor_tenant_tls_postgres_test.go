package apiserver

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/authorization"
	"github.com/zasp-ai/zasp-sec/services/platform/runtimeevent"
	"github.com/zasp-ai/zasp-sec/services/platform/runtimelineage"
	"github.com/zasp-ai/zasp-sec/services/platform/sensor"
	"github.com/zasp-ai/zasp-sec/services/platform/sensoradapter"
)

// Both organizations enroll over HTTPS against a disposable, sealed baseline.
// The signed-in browser sessions, OpenFGA decisions, Tetragon observation, and
// artifact store are local fixtures.
func TestRuntimeAcceptanceSensorHTTPSPreservesEnrolledTenant(t *testing.T) {
	ctx, admin := startBaselineDatabase(t)
	tenantA := newInstalledBaselineFixture(t, ctx, admin, false)
	tenantB := newInstalledBaselineFixture(t, ctx, admin, false)
	if err := tenantA.product.RequireCurrentAuthorization(); err != nil {
		t.Fatal(err)
	}
	product, err := NewPostgresRepository(tenantA.product)
	if err != nil {
		t.Fatal(err)
	}
	sensors, err := NewSensorPublicRepository(tenantA.product)
	if err != nil {
		t.Fatal(err)
	}
	sensorAPI, err := NewSensorPublicHTTPHandler(sensors, bytes.Repeat([]byte{0x35}, 32))
	if err != nil {
		t.Fatal(err)
	}
	var operations []Operation
	for _, name := range []string{"createSensorEnrollment", "getSensor"} {
		policy, err := authorization.LookupOperation(name)
		if err != nil {
			t.Fatal(err)
		}
		operations = append(operations, Operation{
			Method: policy.Method, Pattern: policy.Path, OperationID: name, Permission: policy.Permission,
			Security: []CredentialKind{CredentialBrowserSession}, RequireCSRF: policy.Method == http.MethodPost,
			RequireFreshAuth: policy.FreshAuth, Handler: sensorAPI,
		})
	}
	router, err := NewRouter(operations)
	if err != nil {
		t.Fatal(err)
	}
	router.(*operationRouter).authorizer = tenantA.authorizer
	apiServer := httptest.NewUnstartedServer(nil)
	t.Cleanup(apiServer.Close)
	origin := "https://" + apiServer.Listener.Addr().String()
	apiServer.Config.Handler, err = NewProductMiddleware(ProductSecurity{
		PublicOrigin: origin, MaximumBodyBytes: 16384, Authenticate: product.Authenticate,
		GenerateCorrelationID: func() string { return fallbackCorrelationID },
	}, router)
	if err != nil {
		t.Fatal(err)
	}
	apiServer.StartTLS()

	productCall := func(actor installedPrincipal, method, path, body string) (int, []byte) {
		t.Helper()
		request, err := http.NewRequestWithContext(ctx, method, apiServer.URL+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		request.AddCookie(&http.Cookie{Name: browserSessionCookie, Value: "session-secret-" + actor.identity.PrincipalID.String()})
		request.Header.Set(expectedScopeHeader, expectedScopeValue(actor.identity.Scope))
		if method == http.MethodPost {
			request.Header.Set("Content-Type", "application/json")
			request.Header.Set("Origin", origin)
			request.Header.Set("X-CSRF-Token", actor.identity.CSRFToken)
			request.Header.Set("X-Zasp-Fresh-Auth", "confirmed")
			request.Header.Set("X-Zasp-Sensor-Enrollment-Schema", "enrollment-binding-v1")
			request.Header.Set("Idempotency-Key", "tls-sensor-tenant-enrollment")
		}
		response, err := apiServer.Client().Do(request)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		raw, err := io.ReadAll(io.LimitReader(response.Body, 16385))
		if err != nil || len(raw) > 16384 || response.Header.Get("Cache-Control") != "no-store" {
			t.Fatal("invalid product response", response.StatusCode, err)
		}
		return response.StatusCode, raw
	}
	enroll := func(actor installedPrincipal) sensorEnrollment {
		t.Helper()
		status, raw := productCall(actor, http.MethodPost, "/api/v1/sensors", `{"name":"Tenant runtime proof","kind":"tetragon","mode":"metadata_only"}`)
		defer clear(raw)
		var result sensorEnrollment
		if status != http.StatusCreated || json.Unmarshal(raw, &result) != nil || result.ID == "" || result.Token == "" || result.EnrollmentBinding == "" {
			t.Fatal("sensor enrollment did not return a bound credential", status)
		}
		return result
	}
	memberA := tenantA.member("security_admin", "manage_workflows", "view")
	memberB := tenantB.member("security_admin", "manage_workflows", "view")
	enrollmentA, enrollmentB := enroll(memberA), enroll(memberB)
	if enrollmentA.ID == enrollmentB.ID || enrollmentA.Token == enrollmentB.Token || enrollmentA.EnrollmentBinding == enrollmentB.EnrollmentBinding {
		t.Fatal("organizations did not receive independent sensor enrollments")
	}
	for _, identity := range []struct {
		member installedPrincipal
		own    string
		other  string
	}{{memberA, enrollmentA.ID, enrollmentB.ID}, {memberB, enrollmentB.ID, enrollmentA.ID}} {
		status, _ := productCall(identity.member, http.MethodGet, "/api/v1/sensors/"+identity.own, "")
		if status != http.StatusOK {
			t.Fatal("tenant could not read its own enrollment", status)
		}
		status, _ = productCall(identity.member, http.MethodGet, "/api/v1/sensors/"+identity.other, "")
		if status != http.StatusNotFound && status != http.StatusForbidden {
			t.Fatal("product API exposed a foreign enrollment", status)
		}
	}

	repository, err := runtimeevent.NewPostgresCurrentRuntimeIngestRepository(tenantA.database("zasp_svc_ingest"))
	if err != nil {
		t.Fatal(err)
	}
	otherCredential, err := sensor.ParseTokenCredential(enrollmentB.Token)
	if err != nil {
		t.Fatal("the second enrollment token was malformed")
	}
	otherAuthority, err := repository.Authenticate(ctx, otherCredential)
	otherCredential.Destroy()
	if err != nil || otherAuthority.Scope != tenantB.scope || otherAuthority.SensorID.String() != enrollmentB.ID {
		t.Fatal("the second bearer was not valid for its own enrollment", err)
	}
	artifacts := &installedSensorArtifacts{}
	now := time.Now().UTC().Truncate(time.Millisecond)
	clock := func() time.Time { return now }
	receiver, err := runtimeevent.NewPreciseProductionIngestHandler(runtimeevent.ProductionIngestConfig{
		Repository: repository, Artifacts: artifacts, MaximumBytes: 1 << 20, Clock: clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	ingestServer := httptest.NewTLSServer(receiver)
	t.Cleanup(ingestServer.Close)
	preciseEvent := sensoradapter.PreciseRuntimeEvent{
		RuntimeEvent: sensoradapter.RuntimeEvent{
			EventID: "tetragon:" + strings.Repeat("a", 64), Class: "process", Action: "exec",
			WorkloadID: "k8s:" + strings.Repeat("b", 64), EventTime: now.Format("2006-01-02T15:04:05.000Z"),
			EvidenceID: tenantA.id(),
		},
		ObservedLineage: runtimelineage.PreciseObservation{
			Observation: runtimelineage.Observation{
				Profile: "kubernetes-container-v2", ClusterUID: "12345678-1234-1234-1234-123456789001",
				NodeUID: "12345678-1234-1234-1234-123456789002", BootID: "12345678-1234-1234-1234-123456789003",
				PodUID: "12345678-1234-1234-1234-123456789004", ContainerID: "containerd://" + strings.Repeat("a", 64),
				ProcessID: "42", ProcessStartTime: now.Add(-time.Second).Format(time.RFC3339Nano), CgroupID: "12345",
			},
			SourceEventTime: now.Format(time.RFC3339Nano),
		},
	}
	defaultEvent := preciseEvent.RuntimeEvent
	defaultEvent.EventID = "tetragon:" + strings.Repeat("c", 64)
	defaultEvent.EvidenceID = tenantA.id()
	defaultEvent.ObservedLineage = preciseEvent.ObservedLineage.Observation
	defaultEvent.ObservedLineage.Profile = "kubernetes-container-v1"
	send := func(t *testing.T, schema, binding, token string) (int, error) {
		t.Helper()
		var status int
		client, err := sensoradapter.NewProductionClient(sensoradapter.ProductionClientConfig{
			BaseURL: ingestServer.URL, EnrollmentBinding: binding, Now: clock,
			Token: func() ([]byte, error) { return []byte(token), nil },
			Do: func(request *http.Request) (*http.Response, error) {
				if request.Header.Get("X-Zasp-Runtime-Schema") != schema {
					return nil, errors.New("unexpected sensor transport schema")
				}
				response, err := ingestServer.Client().Do(request)
				if response != nil {
					status = response.StatusCode
				}
				return response, err
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if schema == "runtime-event-enrollment-v1" {
			envelope, err := client.PrepareEnvelope([]sensoradapter.RuntimeEvent{defaultEvent})
			if err != nil {
				t.Fatal(err)
			}
			defer clear(envelope.Body)
			err = client.IngestEnvelope(ctx, envelope)
			return status, err
		}
		envelope, err := client.PreparePreciseEnvelope([]sensoradapter.PreciseRuntimeEvent{preciseEvent})
		if err != nil {
			t.Fatal(err)
		}
		defer clear(envelope.Body)
		err = client.IngestPreciseEnvelope(ctx, envelope)
		return status, err
	}
	for index, transport := range []struct {
		profile, wireSchema, archiveSchema string
	}{
		{"tetragon-local-stream-v2", "runtime-event-enrollment-v1", "runtime-event-v1"},
		{"tetragon-local-stream-v3", "runtime-event-enrollment-v2", "runtime-event-v2"},
	} {
		t.Run(transport.profile, func(t *testing.T) {
			for _, mismatched := range [][2]sensorEnrollment{{enrollmentA, enrollmentB}, {enrollmentB, enrollmentA}} {
				status, err := send(t, transport.wireSchema, mismatched[0].EnrollmentBinding, mismatched[1].Token)
				if status != http.StatusForbidden || !errors.Is(err, sensoradapter.ErrClientDenied) {
					t.Fatal("crossed enrollment binding and bearer were not rejected", status, err)
				}
			}
			if artifacts.count() != index {
				t.Fatal("crossed enrollment wrote an artifact")
			}
			status, err := send(t, transport.wireSchema, enrollmentA.EnrollmentBinding, enrollmentA.Token)
			if status != http.StatusAccepted || err != nil {
				t.Fatal("the authorized event was not accepted", status, err)
			}
			var accepted, total int
			err = admin.QueryRow(ctx, `SELECT
				count(*) FILTER (WHERE (organization_id,workspace_id,environment_id,sensor_id,source_kind,payload_schema_version,state,event_count)=($1,$2,$3,$4,'tetragon',$5,'queued',1)),
				count(*) FROM zasp_runtime_batch_authorities`, tenantA.o, tenantA.w, tenantA.e, enrollmentA.ID, transport.archiveSchema).Scan(&accepted, &total)
			artifacts.mu.Lock()
			artifactScope := artifacts.latest.scope
			artifacts.mu.Unlock()
			if artifactCount := artifacts.count(); err != nil || accepted != 1 || total != index+1 || artifactCount != index+1 || artifactScope != tenantA.scope {
				t.Fatal("the accepted batch was not exclusive to the enrolled tenant", accepted, total, artifactCount, err)
			}
			if transport.wireSchema == "runtime-event-enrollment-v1" {
				archive, err := runtimeevent.DecodeArchivedBatch(artifactScope, artifacts.body())
				if err != nil || archive.Source != "tetragon" || len(archive.Records) != 1 ||
					archive.Records[0].Scope != tenantA.scope || archive.Records[0].SourceEventID != defaultEvent.EventID ||
					archive.Records[0].ObservedLineage != defaultEvent.ObservedLineage {
					t.Fatal("the default archive did not preserve the accepted event's tenant and lineage", err)
				}
				return
			}
			archive, err := runtimeevent.DecodePreciseArchivedBatch(artifactScope, artifacts.body())
			if err != nil || archive.Source != "tetragon" || len(archive.Records) != 1 ||
				archive.Records[0].Scope != tenantA.scope || archive.Records[0].SourceEventID != preciseEvent.EventID ||
				archive.Records[0].ObservedLineage != preciseEvent.ObservedLineage {
				t.Fatal("the precise archive did not preserve the accepted event's tenant and lineage", err)
			}
		})
	}
}
