package apiserver

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/domain"
)

type findingTicketProviderFixture struct {
	receipts    map[string]string
	destination string
	lastID      string
	loseAck     bool
	calls       int
}

func (provider *findingTicketProviderFixture) DeliverFindingTicket(_ context.Context, destination, _, _, delivery string, _ []byte) (string, error) {
	provider.calls++
	provider.destination, provider.lastID = destination, delivery
	provider.receipts[delivery] = "CASE-42"
	if provider.loseAck {
		return "", errors.New("synthetic provider acknowledgement timeout")
	}
	return provider.receipts[delivery], nil
}

func TestV3FindingTicketResumeOnInstalledBaseline(t *testing.T) {
	b := startInstalledV2Baseline(t)
	owner := b.member("security_admin", "view")
	peer := b.member("security_admin", "view")
	if err := b.product.RequireCurrentAuthorization(); err != nil {
		t.Fatal(err)
	}
	repo, err := NewPostgresRepository(b.product)
	if err != nil {
		t.Fatal(err)
	}
	finding, delivery := b.id(), b.id()
	const key = "finding-ticket-before-upgrade"
	b.seed(func() {
		b.exec(`INSERT INTO zasp_risk_findings(organization_id,workspace_id,environment_id,id,source,title,severity,status) VALUES($1,$2,$3,$4,'posture','Evidence review','high','open')`, b.o, b.w, b.e, finding)
		b.exec(`INSERT INTO zasp_risk_finding_evidence(organization_id,workspace_id,environment_id,finding_id,position,evidence_id) VALUES($1,$2,$3,$4,1,$5)`, b.o, b.w, b.e, finding, b.id())
		b.exec(`INSERT INTO zasp_finding_ticket_deliveries(organization_id,workspace_id,environment_id,delivery_id,principal_id,finding_id,expected_version,idempotency_key,correlation_id,payload,payload_digest,destination_url,secret_reference,state) VALUES($1,$2,$3,$4,$5,$6,1,$7,$8,'{}',decode(repeat('ab',32),'hex'),'https://example.invalid/tickets','secret_ref_review_test','retryable')`, b.o, b.w, b.e, delivery, owner.identity.PrincipalID.String(), finding, key, b.id())
	})
	read := func(actor installedPrincipal, ticket, pending string) {
		t.Helper()
		ctx, err := b.checked(actor, RoutedOperation{OperationID: "getFinding", PathParameters: map[string]string{"id": finding}})
		if err != nil {
			t.Fatal(err)
		}
		value, err := repo.GetRiskFinding(ctx, b.scope, finding)
		if err != nil || value.CurrentTicketID != ticket || value.PendingTicketKey != pending {
			t.Fatalf("ticket %q, pending %q, error %v", value.CurrentTicketID, value.PendingTicketKey, err)
		}
	}
	read(owner, "", key)
	read(peer, "", "")
	b.seed(func() {
		b.exec(`UPDATE zasp_finding_ticket_deliveries SET state='completed',ticket_id='CASE-42',completed_at=now() WHERE delivery_id=$1`, delivery)
	})
	read(owner, "CASE-42", "")
	read(peer, "", "")
	b.seed(func() { b.exec(`UPDATE zasp_risk_findings SET version=version+1 WHERE id=$1`, finding) })
	read(owner, "", "")
}

func TestE02FindingTicketClosureOnInstalledBaselinePostgres(t *testing.T) {
	b := startInstalledV2Baseline(t)
	owner := b.member("security_admin", "view")
	peer := b.member("security_admin", "view")
	if err := b.product.RequireCurrentAuthorization(); err != nil {
		t.Fatal(err)
	}
	repo, err := NewPostgresRepository(b.product)
	if err != nil {
		t.Fatal(err)
	}
	finding, delivery, integration := b.id(), b.id(), b.id()
	b.seed(func() {
		b.exec(`INSERT INTO zasp_risk_findings(organization_id,workspace_id,environment_id,id,source,title,severity,status) VALUES($1,$2,$3,$4,'posture','Evidence review','high','open')`, b.o, b.w, b.e, finding)
		b.exec(`INSERT INTO zasp_risk_finding_evidence(organization_id,workspace_id,environment_id,finding_id,position,evidence_id) VALUES($1,$2,$3,$4,1,$5)`, b.o, b.w, b.e, finding, b.id())
		b.exec(`INSERT INTO zasp_workflow_records(organization_id,workspace_id,environment_id,kind,id,body) VALUES($1,$2,$3,'integration',$4::text,jsonb_build_object('id',$4::text,'connector_key','generic-webhook','name','Ticket webhook','configuration',jsonb_build_object('destination_url','https://tickets.example.test/zasp','signing_secret_reference','secret_ref_review_test'),'status','configured'))`, b.o, b.w, b.e, integration)
		b.exec(`INSERT INTO zasp_finding_ticket_deliveries(organization_id,workspace_id,environment_id,delivery_id,principal_id,finding_id,expected_version,idempotency_key,correlation_id,payload,payload_digest,destination_url,secret_reference,state,ticket_id,created_at,completed_at) VALUES($1,$2,$3,$4,$5,$6,1,'prior-ticket-identity',$7,'{}',decode(repeat('ab',32),'hex'),'https://tickets.example.test/zasp','secret_ref_review_test','completed','CASE-42',now()-interval '5 minutes',now()-interval '4 minutes')`, b.o, b.w, b.e, delivery, owner.identity.PrincipalID.String(), finding, b.id())
	})
	secrets := &findingTicketSecretResolverStub{}
	service, err := NewFindingTicketService(FindingTicketServiceConfig{
		Repository: repo, Secrets: secrets, Webhook: &findingTicketWebhookStub{}, LeaseSeconds: 15,
		NewDeliveryID: func(domain.Scope, string) (string, error) { return b.id(), nil },
		NewLeaseToken: func() (string, error) { return strings.Repeat("a", 64), nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	hook, err := NewFindingTicketClosureWebhook(b.product, service, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	closedAt := time.Now().UTC().Truncate(time.Microsecond)
	body := fmt.Sprintf(`{"version":1,"event":"finding.ticket.closed","delivery_id":%q,"ticket_id":"CASE-42","closed_at":%q}`, delivery, closedAt.Format(time.RFC3339Nano))
	const key = "synthetic installed ticket closure fixture"
	send := func(signingKey string) int {
		t.Helper()
		secrets.material = []byte(key)
		digest := sha256.Sum256([]byte(body))
		mac := hmac.New(sha256.New, []byte(signingKey))
		_, _ = mac.Write([]byte(body))
		request := httptest.NewRequest(http.MethodPost, FindingTicketClosurePath, strings.NewReader(body))
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("X-Zasp-Delivery-ID", delivery)
		request.Header.Set("X-Zasp-Payload-Digest", "sha256:"+hex.EncodeToString(digest[:]))
		request.Header.Set("X-Zasp-Signature", "sha256="+hex.EncodeToString(mac.Sum(nil)))
		response := httptest.NewRecorder()
		hook.ServeHTTP(response, request)
		return response.Code
	}
	read := func(actor installedPrincipal, wantTicket bool, wantStatus string, wantVersion int64) {
		t.Helper()
		ctx, err := b.checked(actor, RoutedOperation{OperationID: "getFinding", PathParameters: map[string]string{"id": finding}})
		if err != nil {
			t.Fatal(err)
		}
		value, err := repo.GetRiskFinding(ctx, b.scope, finding)
		if err != nil || value.Status != wantStatus || value.Version != wantVersion || (value.TicketVerification != nil) != wantTicket {
			t.Fatalf("risk or current ticket changed: status=%q version=%d receipt=%+v error=%v", value.Status, value.Version, value.TicketVerification, err)
		}
		if wantTicket && (value.CurrentTicketID != "CASE-42" || value.TicketVerification.DeliveryID != delivery || !value.TicketVerification.ClosedAt.Equal(closedAt)) {
			t.Fatalf("wrong current request: ticket=%q receipt=%+v", value.CurrentTicketID, value.TicketVerification)
		}
	}
	if status := send("incorrect synthetic ticket closure fixture"); status != http.StatusUnauthorized {
		t.Fatalf("invalid signature status=%d", status)
	}
	read(owner, false, "open", 1)
	for i := 0; i < 2; i++ {
		if status := send(key); status != http.StatusNoContent {
			t.Fatalf("authorized closure attempt %d returned %d", i, status)
		}
	}
	read(owner, true, "open", 1)
	read(peer, false, "open", 1)
	if count := b.text(`SELECT count(*)::text FROM zasp_code_cloud.ticket_verification_requests WHERE delivery_id=$1`, delivery); count != "1" {
		t.Fatalf("closure created %s receipts", count)
	}
	b.seed(func() { b.exec(`UPDATE zasp_workflow_records SET deleted_at=now() WHERE id=$1`, integration) })
	if status := send(key); status != http.StatusUnauthorized {
		t.Fatalf("removed route status=%d", status)
	}
	read(owner, true, "open", 1)
	b.seed(func() { b.exec(`UPDATE zasp_risk_findings SET version=2,status='under_review' WHERE id=$1`, finding) })
	read(owner, false, "under_review", 2)
}

func TestE02FindingTicketOutboundResumeOnInstalledBaselinePostgres(t *testing.T) {
	b := startInstalledV2Baseline(t)
	owner := b.member("security_admin", "view", "manage_findings")
	peer := b.member("security_admin", "view", "manage_findings")
	if err := b.product.RequireCurrentAuthorization(); err != nil {
		t.Fatal(err)
	}
	repo, err := NewPostgresRepository(b.product)
	if err != nil {
		t.Fatal(err)
	}
	finding, route, otherRoute := b.id(), b.id(), b.id()
	b.seed(func() {
		b.exec(`INSERT INTO zasp_risk_findings(organization_id,workspace_id,environment_id,id,source,title,severity,status) VALUES($1,$2,$3,$4,'posture','Evidence review','high','open')`, b.o, b.w, b.e, finding)
		b.exec(`INSERT INTO zasp_risk_finding_evidence(organization_id,workspace_id,environment_id,finding_id,position,evidence_id) VALUES($1,$2,$3,$4,1,$5)`, b.o, b.w, b.e, finding, b.id())
	})
	addRoute := func(id, destination, reference string) {
		b.exec(`INSERT INTO zasp_workflow_records(organization_id,workspace_id,environment_id,kind,id,body) VALUES($1,$2,$3,'integration',$4::text,jsonb_build_object('id',$4::text,'connector_key','generic-webhook','name','Ticket webhook','configuration',jsonb_build_object('destination_url',$5::text,'signing_secret_reference',$6::text),'status','configured'))`, b.o, b.w, b.e, id, destination, reference)
	}
	secrets := &findingTicketSecretResolverStub{}
	provider := &findingTicketProviderFixture{receipts: make(map[string]string), loseAck: true}
	service, err := NewFindingTicketService(FindingTicketServiceConfig{
		Repository: repo, Secrets: secrets, Webhook: provider, LeaseSeconds: 15,
		NewDeliveryID: func(domain.Scope, string) (string, error) { return b.id(), nil },
		NewLeaseToken: func() (string, error) { return strings.Repeat("a", 64), nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	operation := RoutedOperation{OperationID: "createFindingTicket", PathParameters: map[string]string{"id": finding}}
	command := FindingTicketCommand{Identity: owner.identity, FindingID: finding, ExpectedVersion: 1, IdempotencyKey: "same-fixed-ticket-intent", CorrelationID: b.id()}
	attempt := func() (FindingTicket, error) {
		t.Helper()
		ctx, err := b.checked(owner, operation)
		if err != nil {
			t.Fatal(err)
		}
		secrets.material = []byte("synthetic fixture material for ticket routing")
		return service.CreateFindingTicket(ctx, command)
	}
	if _, err := attempt(); !errors.Is(err, ErrRepositoryUnavailable) || provider.calls != 0 {
		t.Fatalf("unconfigured route: provider=%d error=%v", provider.calls, err)
	}
	const destination = "https://tickets.example.test/owner-team"
	b.seed(func() { addRoute(route, destination, "secret_ref_review_test") })
	if _, err := attempt(); !errors.Is(err, ErrRepositoryUnavailable) || provider.calls != 1 || provider.destination != destination {
		t.Fatalf("lost provider acknowledgement: provider=%+v error=%v", provider, err)
	}
	firstDelivery := provider.lastID
	if state := b.text(`SELECT state FROM zasp_finding_ticket_deliveries WHERE delivery_id=$1`, firstDelivery); state != "retryable" {
		t.Fatalf("delivery after lost acknowledgement=%q", state)
	}
	peerContext, err := b.checked(peer, operation)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := repo.CompleteFindingTicket(peerContext, b.scope, firstDelivery, strings.Repeat("a", 64), "sha256:"+strings.Repeat("a", 64), "CASE-42"); err == nil {
		t.Fatal("unrelated authorized reviewer completed someone else's delivery")
	}
	b.seed(func() {
		b.exec(`UPDATE zasp_workflow_records SET deleted_at=now() WHERE id=$1`, route)
		addRoute(otherRoute, "https://tickets.example.test/another-team", "secret_ref_other_team")
	})
	if _, err := attempt(); !errors.Is(err, ErrRepositoryUnavailable) || provider.calls != 1 || secrets.calls != 1 {
		t.Fatalf("revoked route retargeted to another project: provider=%d secrets=%d error=%v", provider.calls, secrets.calls, err)
	}
	if state := b.text(`SELECT state||':'||attempt FROM zasp_finding_ticket_deliveries WHERE delivery_id=$1`, firstDelivery); state != "retryable:1" {
		t.Fatalf("revoked route changed the retained delivery: %q", state)
	}
	b.seed(func() { b.exec(`UPDATE zasp_workflow_records SET deleted_at=NULL WHERE id=$1`, route) })
	provider.loseAck = false
	if ticket, err := attempt(); err != nil || ticket.TicketID != "CASE-42" || provider.calls != 2 || provider.destination != destination || provider.lastID != firstDelivery || len(provider.receipts) != 1 {
		t.Fatalf("retry did not reuse the exact delivery: ticket=%+v provider=%+v error=%v", ticket, provider, err)
	}
	b.seed(func() { b.exec(`UPDATE zasp_workflow_records SET deleted_at=now() WHERE id=$1`, route) })
	if ticket, err := attempt(); err != nil || ticket.TicketID != "CASE-42" || provider.calls != 2 {
		t.Fatalf("completed replay lost its acknowledgement: ticket=%+v provider=%d error=%v", ticket, provider.calls, err)
	}
}
