package apiserver

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/authorization"
)

func TestTG08bSourceLinkReviewOnInstalledBaselinePostgres(t *testing.T) {
	b := startInstalledV2Baseline(t)
	if err := b.product.RequireCurrentAuthorization(); err != nil {
		t.Fatal(err)
	}
	admin := b.member("security_admin", "manage_findings", "view")
	viewer := b.member("read_only_viewer", "view")
	workload, repository, otherRepository := b.id(), b.id(), b.id()
	integration, snapshot := b.id(), b.id()
	seed := func(id, kind, provider, sourceKind, displayName, fields string) {
		t.Helper()
		b.seed(func() {
			b.exec(`INSERT INTO public.zasp_inventory_entities(organization_id,workspace_id,environment_id,id,kind,display_name,state,first_seen_at,last_seen_at,product_kind,winning_provider,winning_source,winning_integration_id)
VALUES($1,$2,$3,$4,$5,$6,'active',now(),now(),$5,$7,$7,$8)`, b.o, b.w, b.e, id, kind, displayName, provider, integration)
			b.exec(`INSERT INTO public.zasp_inventory_source_observations(organization_id,workspace_id,environment_id,
integration_id,source,entity_id,source_native_id,snapshot_id,source_state,first_seen_at,last_seen_at,source_kind,stable_fields,evidence_id,observed_at,fresh_until)
VALUES($1,$2,$3,$4,$5,$6,$6,$7,'present',now(),now(),$8,$9::jsonb,$10,now(),now()+interval '1 hour')`,
				b.o, b.w, b.e, integration, provider, id, snapshot, sourceKind, fields, b.id())
		})
	}
	seed(workload, "runtime", "kubernetes", "kubernetes_workload", "batch-export", `{"name":"batch-export"}`)
	seed(repository, "tool", "github", "github_repository", "northstar-labs/batch-export", `{"repository":"batch-export"}`)
	seed(otherRepository, "tool", "github", "github_repository", "other-labs/unrelated", `{"repository":"unrelated"}`)

	check := b.authorizer.Checker
	var withheld string
	b.authorizer.Checker = authorizationDecisionFunc(func(ctx context.Context, request authorization.CheckRequest) (authorization.Decision, error) {
		if request.ResourceID == withheld || request.Permission == "manage_findings" && request.PrincipalID == viewer.identity.PrincipalID.String() {
			return authorization.Decision{Allowed: false, ModelID: installedModel}, nil
		}
		return check.Check(ctx, request)
	})
	store, err := NewPostgresRepository(b.product)
	if err != nil {
		t.Fatal(err)
	}
	handler, err := newRiskHTTPHandler(store, []byte(strings.Repeat("g", 32)), time.Now, FindingTicketCreatorFunc(func(context.Context, FindingTicketCommand) (FindingTicket, error) {
		return FindingTicket{}, ErrRepositoryUnavailable
	}))
	if err != nil {
		t.Fatal(err)
	}
	read := func(actor installedPrincipal) []advisoryInventoryRow {
		t.Helper()
		res := b.serve(handler, actor, "listAdvisoryImpact", http.MethodGet, "/api/v1/advisory-impact?advisory=ZADV-026", nil, "", nil)
		var page advisoryInventoryPage
		if res.Code != http.StatusOK || json.Unmarshal(res.Body.Bytes(), &page) != nil {
			_, nativeErr := b.fenced("zasp_svc_api", actor, RoutedOperation{OperationID: "listAdvisoryImpact"}, advisoryInventorySQL, b.o, b.w, b.e, "ZADV-026", "", 25)
			t.Fatalf("read advisory inventory: %d %s (native %v)", res.Code, res.Body, nativeErr)
		}
		return page.Items
	}
	parameters := map[string]string{"workloadId": workload, "repositoryId": repository}
	route := RoutedOperation{OperationID: "reviewAdvisorySourceLink", PathParameters: parameters}
	path := "/api/v1/advisory-impact/" + workload + "/source-links/" + repository + "/review"
	assertDenied := func(actor installedPrincipal) {
		t.Helper()
		if _, err := b.checked(actor, route); !errors.Is(err, ErrAuthorizationDenied) {
			t.Fatalf("expected exact denied review grant, got %v", err)
		}
	}
	assertDenied(viewer)
	withheld = workload
	assertDenied(admin)
	if rows := read(admin); len(rows) != 0 {
		t.Fatalf("restricted workload leaked: %+v", rows)
	}
	withheld = repository
	assertDenied(admin)
	if rows := read(admin); len(rows) != 1 || rows[0].SourceLink != nil {
		t.Fatalf("restricted repository suggestion leaked: %+v", rows)
	}
	withheld = ""
	initial := read(admin)
	if len(initial) != 1 || initial[0].Impact != "unknown" || initial[0].Evidence != nil || initial[0].SourceLink == nil ||
		initial[0].SourceLink.Kind != "suggestion" || initial[0].SourceLink.RepositoryID != repository {
		t.Fatalf("expected exact weak suggestion, comprehensive impact unknown: %+v", initial)
	}
	link := initial[0].SourceLink
	const reason = "The Platform team maintains this job."
	submit := func(expected, key, digest, why string) (int, string) {
		t.Helper()
		body, err := json.Marshal(advisorySourceLinkReview{BasisDigest: digest, Reason: why})
		if err != nil {
			t.Fatal(err)
		}
		res := b.serve(handler, admin, route.OperationID, http.MethodPost, path, parameters, string(body),
			map[string]string{"If-Match": expected, "Idempotency-Key": key})
		return res.Code, res.Body.String()
	}
	if status, payload := submit("", "source-link-review-0000", link.BasisDigest, reason); status != http.StatusPreconditionRequired {
		t.Fatalf("missing CAS accepted: %d %s", status, payload)
	}
	if status, payload := submit(`"1"`, "source-link-review-0001", "sha256:"+strings.Repeat("a", 64), reason); status != http.StatusConflict {
		t.Fatalf("stale name-match basis accepted: %d %s", status, payload)
	}
	status, reference := submit(`"1"`, "source-link-review-0002", link.BasisDigest, reason)
	var receipt advisorySourceLink
	if status != http.StatusOK || json.Unmarshal([]byte(reference), &receipt) != nil || !receipt.valid(workload) ||
		receipt.Kind != "human_source_association" || receipt.RepositoryID != repository ||
		receipt.ReviewerID != admin.identity.PrincipalID.String() || receipt.Reason != reason {
		_, nativeErr := b.fenced("zasp_svc_api", admin, route, advisorySourceLinkReviewSQL,
			b.o, b.w, b.e, admin.identity.PrincipalID.String(), workload, repository, int64(1), "source-link-review-0002", link.BasisDigest, reason)
		t.Fatalf("signed source link: %d %s (native %v)", status, reference, nativeErr)
	}
	if status, replay := submit(`"1"`, "source-link-review-0002", link.BasisDigest, reason); status != http.StatusOK || replay != reference {
		t.Fatalf("source association replay changed: %d %s", status, replay)
	}
	if status, changed := submit(`"1"`, "source-link-review-0002", link.BasisDigest, "Different route"); status != http.StatusConflict {
		t.Fatalf("changed replay accepted: %d %s", status, changed)
	}
	if status, changed := submit(`"1"`, "source-link-review-0003", link.BasisDigest, reason); status != http.StatusConflict {
		t.Fatalf("new write replaced the retained receipt: %d %s", status, changed)
	}
	final := read(viewer)
	if len(final) != 1 || final[0].Impact != "unknown" || final[0].Evidence != nil || final[0].SourceLink == nil ||
		final[0].SourceLink.ReceiptID != receipt.ReceiptID {
		t.Fatalf("receipt failed to round trip independently of affected evidence: %+v", final)
	}
	withheld = repository
	assertDenied(admin)
	if rows := read(viewer); len(rows) != 1 || rows[0].SourceLink != nil {
		t.Fatalf("restricted repository receipt leaked: %+v", rows)
	}
}
