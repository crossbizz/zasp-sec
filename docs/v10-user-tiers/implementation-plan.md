# V10 Signup and Organization Plans Implementation Plan

> **For agentic workers:** Use `superpowers:subagent-driven-development` or `superpowers:executing-plans` to implement this plan task by task. Where those skills are unavailable, keep the same test, review, and verification gates. Checkboxes track implementation, which has yet to start.

**Goal**  Let people sign up for Free, join or select organizations, and use the plan each organization has purchased.

**Architecture**  Stytch B2B Discovery verifies the person. Zasp issues an organization-scoped session and uses existing permissions to authorize actions. PostgreSQL owns grants, resource reservations, and worker admission. Read and enforce plans in Zasp so billing availability has no bearing on request authorization.

**Tech stack**  Go 1.26, sealed PostgreSQL schema, existing OpenFGA and Temporal paths, Next.js/React, OpenAPI, generated TypeScript client, Vitest, and Fern.

**Spec**  [Product and API contract](design.md) · [Mocks and release checks](verification.md)

## Global constraints

- Free is $0. Startup is $5,000 per organization per year. Enterprise starts at $20,000 per organization per year. Treat [the plan matrix](design.md#what-each-plan-includes) as the exact defaults, including 0/5/20 connections, 1/1/3 workspaces, 3/3/9 environments, 30/90-day paid history, and one paid sync per source per rolling 24 hours at base price.
- Preserve invitations, tenant authorization, existing hosted routes, and single-tenant sign-in. Create one new Free organization per verified self-signup. Only the platform operator can assign a paid plan or override its limits.
- Keep API contracts ahead of UI. Enforce limits at the server and the worker. Keep PostgreSQL access through the existing authority/role patterns. Use real PostgreSQL for races and atomicity. Use provider mocks for routine tests and a disposable Stytch project for the live qualification.
- Feature flags start off for public signup and Discovery returning sign-in. Use `ZASP_DISCOVERY_SIGNIN_ENABLED` and `ZASP_PUBLIC_SIGNUP_ENABLED` as one consistent pair across API, web, and deploy configuration. Signup requires Discovery and shared SaaS. Turning off new signup leaves returning Discovery sign-in available.
- Use [current `main`](https://github.com/crossbizz/zasp-sec/commit/67fadc95) as the reference and refresh it in an isolated working tree before implementation. The user's existing tree has local changes. Keep changes task-sized. Run each focused test red, implement, run green, and review the diff before proceeding.

## Files and order

| Area | Main source paths |
| --- | --- |
| Public contract | `openapi/openapi.yaml`, `openapi/*.test.mjs`, generated `apps/web/api/generated.ts` |
| Tenant state | `services/platform/migrations/baseline/`, new `services/platform/orgplan/`, bootstrap, authorization and schema upgrade paths |
| Discovery identity | `services/platform/apiserver/` session and Stytch adapters, `services/platform/agentsec-api/` runtime, and the hosted and site Helm profiles |
| Enforcement | Native integration and hierarchy SQL, discovery API/Temporal paths, existing entitlement consumers and role checks |
| UI | `app/sign-in/`, new `app/sign-up/`, new `app/auth/discovery/callback/`, session provider, app shell, and new plan page |
| Docs | Fern navigation/reference, product user and administrator guides, optional staged change in the separate marketing repo |

Complete tasks 1–4 before exposing sign-up. Complete tasks 5–7 before enabling paid limits. Connect the UI in task 8, then validate docs and release in tasks 9–10. Tasks 3 and 5 can proceed independently after the contract and grant interfaces settle.

### Task 1. Write the contract and generated clients

**Files**  `openapi/openapi.yaml`, `openapi/identity-admin.test.mjs`, `openapi/openapi.test.mjs`, `apps/web/api/generated.ts`, `fern/scripts/build-openapi-overrides.mjs`.

**Produces**  The six operations, request/response types, and status codes in [the API contract](design.md#api-contract-to-write-first). Define concrete `DiscoveryMode`, `DiscoveryFlow`, `DiscoveryCompletion`, `OrganizationPlan`, `OrganizationPlanLimits`, `OrganizationPlanUsage`, and `PlanCapability` schemas. `DiscoveryFlow` can also report `ready` after provisioning, without returning a credential. New browser calls use the current problem envelope and same-origin session conventions. The six new operations stay out of token SDK audiences.

- [ ] Add contract tests that check operation IDs, exact paths and methods, statuses, browser/public audiences, `Idempotency-Key` on completion, and `Retry-After` on the affected sync route. Assert `create` and `organization_id` are mutually exclusive, team name is required for Team, and create has no plan field.
- [ ] Define the schemas, regenerate the TypeScript client, and group Discovery operations under Browser Session and the read endpoint under Organization for Fern. Keep the existing session routes and response shapes.
- [ ] Run `npm run openapi:generate && npm run openapi:test && npm run openapi:lint && npm run openapi:check`. Record the successful run before adding UI consumers.

**Acceptance**  The OpenAPI contract is the source for the web types, describes errors that affect UI actions, and leaves existing SDK token routes intact.

### Task 2. Add organization grants and the operator workflow

**Files**  New `services/platform/orgplan/catalog.go` and `catalog_test.go`; new ordered `services/platform/migrations/baseline/feature_v10_org_plans.sql` integrated via the existing baseline generator and predecessor registration (`generate.sh`, `upgrade.go`, `baseline.go`, artifact and checksum); new `services/platform/cmd/zasp-plan/`; reuse `services/platform/bootstrap/postgres.go`, production API/worker role bindings, and `deploy/production/api.Dockerfile` for any shipped operator binary.

**Produces**  Versioned `OrgPlan` grants, typed `Limits` and feature grants keyed by Organization ID, an authenticated plan read authority, and operator commands `zasp-plan show` and `zasp-plan set`. Pass `--organization-id`, `--tier`, `--starts-at`, `--ends-at` for paid terms, `--reference`, `--reason`, `--expected-revision`, and only validated named overrides. Free grants written during signup use the default catalog with no paid override. Keep one source for tier defaults, with Go/read contract tests checking the actual installed database values.

- [ ] Write installed-schema tests for upgrade parity, explicit grants for existing organizations, defaults for new Free, and operator-only paid assignment. Create separate API, scheduler, and operator connections. Assert application roles cannot modify grant history or borrow the migration operator's authority.
- [ ] Add the schema and narrowly granted operations. Record revision, timestamps, actor, and reason. Lock the grant on write. Reject overlapping/current competing grants and stale expected revisions. Store contract reference and status, without requiring an API key for payments.
- [ ] Add the scoped `GET /api/v1/organization/plan` handler in `services/platform/apiserver/`, bind it in `composition.go`, and authorize with the existing browser organization `view`. Serialize a matching plan and usage snapshot. Expose `legacy` compatibility only for preexisting rows.
- [ ] Run `go test -C services/platform -race -count=1 ./orgplan ./migrations/baseline ./cmd/zasp-plan`; run targeted installed API/worker-role tests from [verification](verification.md#postgresql-and-live-service-mocks). Use `scripts/test-feature-v2-upgrade.sh` as the disposable installed-upgrade harness pattern. Test the exact current seal and fresh install plus the supported predecessor paths.

**Acceptance**  Putting the same active user's browser session in two allowed organizations returns the right plan for each. An upgrade preserves existing working configurations. Operator changes are audited and repeatable. Application users cannot self-upgrade.

### Task 3. Verify Discovery with the provider

**Files**  New `services/platform/apiserver/discovery_identity_provider.go` and `_test.go`, `services/platform/apiserver/stytch_authenticator.go`, `services/platform/apiserver/callback_provider.go`, `services/platform/agentsec-api/{runtime.go,production_runtime.go}`, hosted and site chart values/schema and workload templates. Keep provider configuration out of browser bundles except the existing allowed public Stytch token used in the redirect.

**Produces**  A small provider adapter with `StartURL`, `AuthenticateDiscovery`, `ExchangeOrganization`, `CreateOrganization`, and `FindReservedOrganization`. Authenticate returned full sessions through the existing identity adapter. State MACs, sealed intermediate sessions, browser handles, and canonical return validation stay on the server. The fixtures nicknamed `DISC-O0` to `DISC-O7` are defined in [verification](verification.md#provider-and-browser-fixtures).

- [ ] Write `httptest.Server` tests for the exact methods and response shapes in the provider docs, including provider 429, timeout, wrong organization/member, unknown results, and required MFA/primary authentication.
- [ ] Implement Discovery Start and Verify with server-owned state, verified identity, exact membership mapping, and neutral failures. Add missing/expired/mismatched state, bad origin, throttling, disallowed return path, duplicate verification, and no-secret log assertions. Pending and domain-eligible provider candidates never create a Zasp membership.
- [ ] Wire feature switches only to supported SaaS profiles. Test flag off, single tenant, and invocations that must keep the current legacy callback and verifier configuration. Choose existing approved secret handling for encryption and reject enabled configs missing the required keys.
- [ ] Run `go test -C services/platform -race -count=1 ./apiserver ./agentsec-api -run 'DiscoveryIdentity|DiscoverySession|IdentityAdapter'`. Ensure the new test names match this filter and the test report contains them.

**Acceptance**  A verified browser can read a sanitized organization chooser state. An unverified browser cannot read organization names or obtain a real session. A flagged-off deployment retains its existing flows.

### Task 4. Create Free organizations and finish sessions

**Files**  New `services/platform/apiserver/signup_handler.go`, `signup_repository.go`, and installed signup tests; bootstrap and identity admission source `services/platform/bootstrap/{bootstrap.go,postgres.go}` and `services/platform/apiserver/{identity_lifecycle_admission.go,identity_post_login.go,session_intent.go,composition.go}`. Add ordered enrollment/provisioning SQL to the same sealed baseline path from task 2. Keep the directory bootstrap mock intact.

**Consumes**  Verified Discovery intents and the Free plan from tasks 2–3. **Produces**  A new organization, initial Free grant and owner, a durable provisioning result, and a normal scoped browser session. Reuse the existing pending-authorization response before the projection is ready.

- [ ] Write failing installed tests for one-click signup, concurrent attempts with different request IDs, provider success followed by a lost response, database commit followed by a lost response, and abort after provider reservation. Count organizations, provider bindings, admin memberships, plans, seeded default resources, and projection requests.
- [ ] Reserve external ID/slug, verify provider full session, then call the restricted finalization authority. Keep provider calls outside the DB transaction. Treat `provisioning` as resumable. Reconciliation must look up the exact reserved external ID; re-authenticate and exchange fresh proof before minting or reissuing a session after a lost response.
- [ ] Wire signed-in organization switching through the fresh Discovery path. Retain the old session on failure. After success issue the new session and revoke only the old browser session. Keep `/api/v1/session/scope` intra-organization and preserve the invitation acceptance button for old magic links.
- [ ] Run `go test -C services/platform -race -count=1 ./apiserver -run 'Signup|DiscoverySession|IdentityVerifiedProvider|Invitation|SessionScope'`, then the provider fake and installed scenarios in [verification](verification.md#provider-and-browser-fixtures).

**Acceptance**  Retrying creates exactly one Free organization, owner, plan, workspace, and three environments. A person can return to and switch between their own Free organization and an invited paid one. The provider does not decide product role or tier.

### Task 5. Enforce connection, workspace, and environment counts

**Files**  Trace `services/platform/apiserver/{workflow_repository.go,administration_repository.go,connector_handler.go,connector_repository.go,connector_reconciler.go,saas_sign_in.go}` and the exact authority functions defined via `services/platform/migrations/sql/0080_authorization_integration_mutations.sql` and `0080_authorization_hierarchy_create.sql`. Ship updates through the ordered baseline feature SQL, making the current release authority the source for fresh and upgraded databases. Extend `authorization_integration_mutations_postgres_test.go` and `authorization_hierarchy_create_postgres_test.go`.

**Consumes**  The effective organization grant. **Produces**  Transactional source reservation and hierarchy admission for both direct/API and browser-originated work. Use the existing stable idempotency keys and request authorization.

- [ ] Use two independent DB sessions and a barrier to race two last-slot creates across environments in Startup, then across workspaces in Enterprise. Assert exactly one `409 plan_limit_reached` and exactly one new active/reserved slot in each race. Repeat for workspace creation and the implied initial Environment in its transaction. Free's attempt must leave zero DB/provider/outbox effects.
- [ ] Enforce count before enabling, reconnecting to a new source, or calling OAuth provider start. Completion, reconciliation, and re-enable check the current plan and reserved slot. Repeating the same connection reuses its slot. Disabling/expiry invalidates only the specific reservation and removes job authority before releasing it. Keep pure destinations out of the discovery count and gate their capability separately.
- [ ] Run `go test -C services/platform -race -count=1 ./apiserver -run 'OrganizationPlan|PlanCapacity|AuthorizationIntegration|HierarchyCreate|ConnectorOAuth'` with the installed test dependencies. Test browser and any existing product token that is otherwise authorized for the affected operation.

**Acceptance**  Every creation path enforces the same organization-wide total. Replays and reconnects work under capacity pressure. Reads and connector removal still work for an organization already over its new cap.

### Task 6. Apply the sync allowance and history window

**Files**  `services/platform/apiserver/{discovery_public_handler.go,discovery_public_repository.go,authorization_discovery_statement.go}`, `services/platform/agentsec-worker/{discovery_temporal_product.go,discovery_temporal_schedules.go}`, and native Temporal functions in `services/platform/migrations/sql/0072_production_temporal_discovery.up.sql` through the v10 baseline patch. Test beside `automatic_discovery_scheduler_postgres_test.go` and installed discovery worker tests.

At `67fadc95`, the production repository selects the native Temporal functions when the sealed catalog is available. Their installed definitions include the authorization proof checks from migration 0080. GitHub installation events also call the same native admission function. The V10 baseline patch extends those installed definitions and keeps the existing proof checks. [Repository capability selection](../../services/platform/apiserver/discovery_temporal_capability.go) · [Installed authorization changes](../../services/platform/migrations/sql/0080_authorization_worker_discovery_catalog.sql) · [GitHub event authority](../../services/platform/migrations/baseline/feature_v8_github_events.sql)

**Consumes**  Paid discovery entitlement, effective cadence override, and valid source slot. **Produces**  One durable admission per rolling window, shared by `public_request_sync` and `scheduled_admit`, with worker entitlement recheck and bounded history/detail reads.

- [ ] Write installed tests for a manual/scheduled race, first and boundary starts, identical job replay while capped, downtime with no catch-up burst, and a queued job whose organization becomes Free. Seed timestamps against the database clock. Assert exactly one committed job and outbox record for the race, and no provider call when the job is blocked before start.
- [ ] Keep exact replay before new allowance checks. The manual wrapper must handle a typed capped outcome before reading persisted sync details. The scheduler advances/defer-aligns the schedule without generating a hot retry loop. Use the existing discovery execution concurrency setting to start Startup at one active job. Keep it independent of the 24-hour allowance. Return `429 plan_sync_cooldown` with `Retry-After` to manual callers. Recheck current grant at the first provider effect boundary.
- [ ] Apply the configured history cutoff to both cursor pages and direct sync detail. Keep current inventory, open findings, last-good summary, and unchanged cleanup policy. Remove any client-side expectation that plan history determines data deletion.
- [ ] Run `go test -C services/platform -race -count=1 ./apiserver ./agentsec-worker -run 'PlanSync|PlanHistory|AutomaticDiscovery|DiscoveryExecution|DiscoveryTemporal'`.

**Acceptance**  No new provider job starts as Free. Retry produces the original receipt and consumes no additional slot. At the exact 24-hour boundary an otherwise eligible request starts. Closed sync history uses the correct tier's time window, and current findings remain readable.

### Task 7. Gate capabilities and handle contract changes

**Files**  `services/platform/apiserver/composition.go` and the existing authority paths it registers for invitations, evidence, SSO/SCIM, hosted gateway setup, testing and schedules, endpoint enrollment, and assessments; add `services/platform/apiserver/organization_plan_capabilities_postgres_test.go`. Keep existing dependency capabilities and OpenFGA role checks in place. Review `fern/docs/pages/concepts/{compliance,guardrails-and-gateway}.mdx` for the release qualifications.

**Consumes**  Organization grant plus existing role permissions and deployment readiness. **Produces**  Consistent feature admission and an audited operator transition. Add cheap tests for paid grants that represent real feature availability and hard cases for legacy/expired contracts.

- [ ] Give Free a usable signed-in account surface. Gate outgoing invitations and all live customer-data admission. Cover integration connect, scan upload or submission, job scheduling and run, endpoint enrollment, route/token setup for enforcement, and assessment intake. Keep existing paid members' invitation acceptance and cleanup functionality.
- [ ] Give Startup posture, normal invites, ownership and per-agent AI bill of materials. Enforce Enterprise-only evidence and admin features at the server. Allow corporate SSO setup only on eligible Enterprise grants after its live callback milestone. Keep the existing SSO and SCIM list/removal behavior for authorized cleanup on a downgraded or legacy organization. Enterprise runtime, endpoint, hosted assessment, and scheduled test work require explicit qualified grants with contractual capacity. Keep base grants for these at zero. Do not expose or promise them just from an Enterprise badge.
- [ ] Test downgrade and expiry with existing usage greater than the new cap, authorized read and cleanup, pending OAuth, already admitted jobs, and an enforcement route. Plan transition cannot silently disable the operating guardrail or fail open. Use an explicit operator-managed route transition. Test that a role lacking permission is denied even when the tier includes the feature.
- [ ] Run `go test -C services/platform -race -count=1 ./apiserver ./agentsec-worker -run 'OrganizationPlan|PlanCapability|PlanDowngrade|PlanExpiry'`. Audit each existing ingress in the [service checks](verification.md#release-acceptance) before declaring it gated.

**Acceptance**  The organization plan gates access and new spend consistently. Paid entitlement never overrides a member's role. Existing enforcement and historical reads have a documented transition. Corporate SSO stays marked unavailable until the separate provider qualification succeeds.

**Enterprise SAML follow-on**  Run this as a separate gated change before promoting SSO to an Enterprise selling point. Start SSO only for the configured connection of a qualified Enterprise organization. Verify the callback server-side with Stytch `POST /v1/b2b/sso/authenticate`, then validate the full session, connection, member, and exact Zasp organization through the existing identity admission. Write tests for a successful authorized member, a different connection, a deactivated member, missing required factor, and downgraded organization. Run the live SSO release check and update Fern only after it passes. [Stytch SSO API flow](https://stytch.com/lp/sso)

### Task 8. Build signup, the organization chooser, and Plan & usage

**Files**  New `app/sign-up/page.tsx`, `app/auth/discovery/callback/page.tsx`, `app/features/identity/OrganizationPlanView.tsx`, `app/auth/discovery-flow.ts` and tests; update `app/sign-in/page.tsx`, `app/components/AuthPage.tsx`, `app/components/ZaspProductionApp.tsx`, `app/auth/SessionProvider.tsx`, `app/auth/browser-flow.ts`, `app/api/APIProvider.tsx`, and `apps/web/api/decoders.ts` as needed. Use the current UI navigation patterns in `app/features/identity/IdentityAccessView.tsx` and `ScopeOnboardingView.tsx`.

**Consumes**  Generated API types and server states. **Produces**  Public signup, a signed-in Free landing, an organization chooser, scoped plan display, and actionable errors.

- [ ] Write React tests with deferred responses for loading, disabled double-submit, empty and multiple organization choices, Personal/Team creation, provisioning, restart, and revoked membership. Write tests for stale plan responses during organization switch and for the 409/429 UI states.
- [ ] Reuse the sign-in layout with **Create free account** and **Continue with Google**. Show Personal name by default and a labeled **Organization name** field for Team. Use heading/field focus, a status region for background steps, and clear retry after expiry. Keep the fallback invitation and legacy sign-in paths reachable. Free home links to **Run a local scan**, **Explore sample data**, and **Plan & usage**.
- [ ] Show tier, term, active/reserved connections, limits, usage, and **Contact sales** from the active organization's API response. Use `4 of 5 connections used` and a refresh time where returned. Release or disable a connection from the existing UI. A client cannot reset the quota, change the plan, or fetch from the old tenant after a switch. Keep the new callback path outside analytics capture.
- [ ] Run `npx vitest run app/auth app/features/identity app/components/ProductionGlobalSearch.test.tsx`, `npm run ui-api:check`, `npm run typecheck`, and the mounted browser flows in [verification](verification.md#browser-checks).

**Acceptance**  A first-time user reaches a useful Free home without landing on a blank or missing-capabilities screen. A returning member sees the right plan after an organization switch. Signup, retries, and plan limits work with keyboard navigation and on mobile.

### Task 9. Update Fern and customer-facing guides

**Files**  `fern/docs.yml`, new `fern/docs/pages/getting-started/sign-up.mdx` and `fern/docs/pages/concepts/organization-plans.mdx`, existing `fern/docs/pages/getting-started/quickstart.mdx`, `fern/docs/pages/api/overview.mdx`, `fern/docs/pages/concepts/inventory-model.mdx`, `fern/scripts/build-openapi-overrides.mjs`, generated `fern/openapi-overrides.yml`, `docs/getting-started/{user,administrator}.md`, and `docs/operations/first-organization-bootstrap.md`.

- [ ] Document first signup and return, invitations, Personal versus Team, switching, standard sign-in and the qualified SSO boundary, Free local scanner and signed download status, limits and cooldowns, and the operator's grant flow. Use the same labels as the UI. Explain that a connection counts once per environment and that history visibility differs from deletion. Document existing plans and over-limit handling for assisted migrations.
- [ ] Link API sections to the generated groups and disclose browser-only auth and rollout states. Keep public Stytch details at the trust-boundary level. Run `npm run docs:overrides && npm run docs:check`. Preview changed routes with `npm run docs:preview` when the preview environment is available.

**Acceptance**  The quickstart and plan docs match the UI and contract, and generated CLI/API references remain coherent. The admin guide can provision and reconcile a test grant without guessing where limits are stored.

### Task 10. Release safely and switch the Free CTA

**Files**  Hosted/site chart and operational rollout docs, the browser mock/E2E runner, and a separate change in `crossbizz/zasp-sec-web` if the marketing CTA is enabled. Website files are `src/pages/pricing/index.astro`, `src/lib/site.ts`, and `tests/browser/site.test.ts` in that repo.

- [ ] Run the full [release acceptance](verification.md#release-acceptance), including installed schema, legacy auth, two organizations in Stytch Test, mock disconnect/failure, real mobile UI, disabled and enabled sign-up, and a 5,000-record inventory smoke. The current 10,000-row list error remains a stated technical bound. Publish no unlimited-scale claim. If the representative 5,000-record check fails, replace the full-list fetch with server cursor pagination and re-run it before exposing that scale.
- [ ] Rehearse restore on the sealed predecessor, apply the additive schema and operator grant migration, and roll with public signup disabled. Enable Discovery and signup in staging and then in a canary. Verify actual signup, correct organization switching, one existing invitation, and no unauthorized provider effects. Use the signup flag as the primary rollback. Keep Discovery sign-in on for users already created through it.
- [ ] After the canary, update the Free card to the product `/sign-up` URL and leave paid contact paths in place. Scope that to a separate website change. Run `npm run build && npm run test:browser` in the website repo. Update the Free CTA only where the product route is available.

**Acceptance**  A newly verified Free user can sign up without an operator call, invitation/returning sign-in still works, and the pricing page points to a live flow. Every paid quote maps to a tested plan grant. Freeze new signup independently of an existing customer's sign-in and cleanup.
