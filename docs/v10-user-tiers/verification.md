# Mocks, tests, and release checks

The tests must establish three things independently. Stytch verifies the member. Zasp authorizes the selected organization. That organization's plan controls capacity even when the browser is bypassed. Mock only provider and connector boundaries in the installed tests. Run real Zasp API handlers, PostgreSQL, and the authorization and scheduler components needed by each case.

## Provider and browser fixtures

Extend the mounted identity fixture in `scripts/production-combined-e2e.mjs` or extract a shared scenario adapter near that harness and add it to the existing combined test script. Use Go `httptest.Server` for provider adapter tests. Do not change `deploy/zasp/testing/fake-identity-provider.mjs` into an authentication provider. It currently proves directory bootstrap only. Use fixture keys, synthetic names, addresses in `example.test`, and temporary isolated credentials. Neither the test runner nor the production image enables the fake as a production Stytch host.

| ID | Mock response or event | Required assertion |
| --- | --- | --- |
| **DISC-O0** | Valid Google Discovery token, verified `alex@example.test`, zero current organization candidates. Create returns exact reserved organization, active member, and valid full session. | Signup shows Personal/Team creation and reaches Free home. Exactly one organization, owner, Free grant, projection request, Default workspace, and three environments exist. |
| **DISC-O1** | Same person can enter **Alex Personal** (Free), **Northstar** (Startup), and **Field Team** (Enterprise) as differently scoped roles. Discovered list also has a domain-eligible and an unmapped provider organization. A second switch selects a different Google identity. | Show only authorized Zasp memberships. Switching Free → Startup → Enterprise picks the right counts and tier. Old tabs and delayed API responses cannot display the previous tenant's data. On identity mismatch, keep the old session and offer separate sign-in. |
| **DISC-O2** | An invited user follows an existing invitation. A deactivated member and one stale provider membership are also present in the Discovery response. | Invitation still needs explicit confirmation before redemption. Existing effective tier remains. Deactivated and unverified candidates yield no session. |
| **DISC-O3** | Provider needs primary authentication or MFA, a signature is invalid, or a full session names a different organization/member from the selected one. | Stop before product session creation. Show a useful sign-in recovery path with no organization names leaked to an unverified browser. |
| **DISC-O4** | Provider create commits, returns a timeout, and the intermediate session is spent. The exact reserved external ID is recoverable, with the original trusted provisioning metadata. | Reuse the reservation after fresh verification and full exchange. No second provider create succeeds. If the external ID exists with unrelated metadata, refuse it. |
| **DISC-O5** | Database transaction rolls back after the provider replies, then succeeds. A second variant commits and the client loses the response. Two requests race with the same verified email. | Rollback leaves zero partial product rows. Retry converges on a single result. Duplicate browser requests never reassign admin. Expired proof requires new verification. |
| **DISC-O6** | Provider 429, 5xx, timeout, bad state/cookie, stale redirect, wrong browser, or duplicate token after old session was completed. | Return documented errors and deterministic retry/restart behavior. Accept only safe return paths. Inspect logs, redirection/referrer behavior, and browser telemetry for secrets, callback URLs, and addresses. |
| **DISC-O7** | Public signup disabled, existing organization-pinned login enabled. Separate single-tenant fixture uses same pinned flow. | Signup path is unavailable and invitation/legacy login still works. With Discovery sign-in enabled and signup disabled, an already-created Free organization can sign in again. |

Example synthetic plan fixture after organization selection. The browser mock should emit the exact generated API response, using the normal application response envelope. UI tests may use the same mock without starting PostgreSQL. The mounted suite must query the live API and check the database effects.

```text
Northstar  startup, 5 slots, 4 active + 1 reserved, 30 visible history days
Field Team enterprise, 20 slots, 7 active, 90 visible history days
Alex Personal free, 0 slots, 0 active, local scanner and sample data only
5th connection reserved, 6th returns 409 plan_limit_reached
repeat known connection returns existing slot
manual sync in shared window returns 429 plan_sync_cooldown, Retry-After: 120
```

Fixtures must also record which external methods were called. An authorization or quota denial with a side effect is a failed test even if the HTTP response is correct.

## PostgreSQL and live service mocks

Use the disposable database pattern in `services/platform/apiserver/postgres_integration_test.go`, the signed membership fixture in `identity_verified_provider_postgres_test.go`, and the activity registration patterns in `automatic_discovery_scheduler_postgres_test.go`. Use `authorization_integration_mutations_postgres_test.go` and `authorization_hierarchy_create_postgres_test.go` for DB authority tests. Include both installed `main` predecessor and new fresh-sealed databases. Where the suite uses `ZASP_P7_MODEL_TEST=1`, supply its disposable local OpenFGA and fixture configuration. An intentionally skipped case is recorded as skipped and does not satisfy its release criterion. Use a fake provider server or connector sink that counts calls and records only operation identities.

| Test group | Fixtures and assertions |
| --- | --- |
| **Schema and authorities** | Install fresh, upgrade populated predecessor, run again, and verify identical expected catalog seal and minimal grants. Add an app-role negative test for plan mutation and operator credential access. Run exact v10 tests with actual service roles. |
| **Tenant and roles** | Use two organizations with overlapping resource names. Owner, member, viewer, revoked member, browser session and product token where allowed. Caller can see only active scope. Neither a forged organization ID nor a paid tier changes existing RBAC. |
| **Atomic capacity** | Run the fifth slot race across two permitted scope contexts and connections with a barrier. Assert one admission, one `409`, no extra provider call or job. Count pending OAuth reservations, reconnect, abort and expiry. Verify the workspace creation and its initial environment are atomic for the 1-workspace/3-environment and 3-workspace/9-environment limits. |
| **Cadence and worker lifecycle** | Set the previous admission time deterministically with the test database clock. Test at one second before and exactly at the boundary. Race native manual and scheduled admission. Verify replay identity, job/outbox counts, no catch-up burst, and no provider call on a queued job after downgrade. |
| **History and evidence** | Seed syncs on each side of the exact 30/90-day cutoffs. Check first page, subsequent page, direct detail, and forbidden cross-organization cases. Check last-good freshness remains visible when outside the history window. Current inventory and open findings survive. Verify per-agent allowed download and Enterprise generated evidence. |
| **Contract lifecycle** | Fake order reference in operator CLI, versioned renewal, expiry, Legacy migration, downgrade with excess connections, and cap increase. Keep evidence and authorized disconnect/delete available. Keep already-approved live guardrails operating until their explicit transition. No payment provider is needed for the test. |
| **Cost boundaries** | Count zero paid effects from Free across connector start, scanner uploads, endpoint enroll, API token/workflow entry as applicable, gateway setup, assessments, testing and queued work. Unavailable features stay unavailable on a paid-but-unqualified environment. Keep the documented active-route cleanup path. |

For races use two real database connections and a barrier. Don't replace transactional assertions with mock repository counters. Replay is one admitted operation and one set of side effects even if an HTTP request is repeated several times. A same-key replay with a changed payload must return the existing idempotency conflict.

```bash
go test -C services/platform -race -count=1 ./orgplan ./migrations/baseline ./cmd/zasp-plan
go test -C services/platform -race -count=1 ./apiserver ./agentsec-api ./agentsec-worker -run 'Signup|DiscoverySession|OrganizationPlan|PlanCapacity|PlanSync|PlanHistory|PlanCapability|PlanDowngrade|PlanExpiry'
npm run openapi:test && npm run openapi:lint && npm run openapi:check
npm run ui-api:check && npm run typecheck
```

The first command expects the new packages after task 2. Require the test output to show the relevant cases. If an installed test needs a separate opt-in, add a release job that sets it and provisions its disposable dependencies. Record checks as incomplete when infrastructure is unavailable.

## Browser checks

Extend the real Chrome CDP suite in `scripts/production-combined-e2e.mjs`. Reuse `app/auth/browser-flow.test.tsx` and `SessionProvider.test.tsx` for fast React coverage. Test the product using the built app and mounted API, including the following at desktop and **375 × 812** mobile viewport:

1. From sign-in, select **Create free account** → **Continue with Google** → choose **Personal** → **Create organization**. Confirm **Plan & usage** shows Free. Repeat with Team and a labeled organization name. Verify there is no billing form or provider call to billing.
2. Verify empty and duplicate navigation states, a failed callback, reloading the chooser, losing queued progress temporarily, and starting again. A pending button prevents duplicate submits. Focus errors, status changes, and first input with a visible keyboard focus indicator. No horizontal overflow, focus trap, or console error.
3. Sign out and return to a Free organization. Use an existing invitation for a paid organization, then use the organization switcher. Make the old plan response arrive late and ensure the page still shows the current plan. Check that browser back does not reveal the prior tenant or a spent credential.
4. Fill the fifth slot with a pending connection. Confirm the action shows `5 of 5` including the reservation and explains how to free capacity. Exercise 409 at the API as well. Open sync history, receive a 429 with the next refresh time, and confirm open risks remain clickable while the new sync is unavailable.
5. Repeat the legacy/pinned OAuth and invitation requests with public signup turned off. Verify plan data does not leak into the pre-auth selector or telemetry. Test the frozen-signup case with an existing self-signup member returning through Discovery.

```bash
npx vitest run app/auth app/features/identity
npm run production:combined-e2e:test
npm run build && npm run production:signup-e2e:test
npm run production:inventory-scale-e2e:test
npm run docs:overrides && npm run docs:check
```

The signup mode of the combined harness uses the built web application, system Chrome or Chromium, disposable PostgreSQL with `pgcrypto`, local OpenFGA and Temporal, and a loopback Stytch fixture. It installs the current seal and runs the API with the normal service credentials. The harness removes its test resources and records successful synthetic screenshots separately.

The paid inventory mode uses the same installed services and seeds 5,000 active agents with linked posture findings. It checks agent cursor continuity, paged and exact finding reads, and both collection screens in Chrome with the standard API request deadline. It writes the receipt and screenshots before cleaning up the fixture.

## Release acceptance

- [ ] **Live identity**  In an isolated Stytch Test project, prove Google Discovery callback/redirect state, create, exchange, re-entry and switch between two product organizations, plus an existing invitation and pinned sign-in. Use the gated pattern in `stytch_session_live_test.go`. Verify sensitive values stay out of analytics and request logs. Record the live evidence alongside the mock test results.
- [ ] **Plan and permissions**  An operator-granted Free, Startup and Enterprise record exists. The usage view agrees with the SQL/API snapshot. Signed browser and authorized token calls can neither exceed the caps nor cross organizations. Renew, expire and downgrade without deleting records or weakening existing enforcement.
- [ ] **Workers and coverage**  Exercise manual, scheduled, replay, connector callback and queued work on an installed baseline. Tests cover concurrent writes, failed writes, credential cleanup, and exactly one admitted provider job. Free has zero hosted jobs. Test a synthetic paid inventory with 5,000 agents and its associated findings through normal UI and API paths.
- [ ] **SSO claim**  Corporate SSO stays unavailable in the offer until an explicitly enrolled Enterprise SAML connection completes the existing role, callback and membership checks in a real Stytch test. Validate wrong connection, wrong tenant, and required-factor states. This is an optional published Enterprise capability and does not hold Free signup.
- [ ] **Docs and UI**  Generated client, API lint/tests, UI coverage, type checking, mounted browser flows, and Fern links and label checks pass. Capture desktop signup, mobile signup, Free home, organization switch, and Startup at capacity using synthetic data.
- [ ] **Canary and rollback**  Restore rehearsal and sealed upgrade succeed. Start with public signup off, enable in staging, then canary. Observe signup starts/completions, provider errors, provisioning duration, stuck reservations, denial counts, and scaled route latency with no sensitive identifiers. Disable new signup during a rehearsed rollback and confirm existing users can still return. Change the website CTA only after the public route works.


## Discovery deployment settings

Keep `ZASP_DISCOVERY_SIGNIN_ENABLED` and `ZASP_PUBLIC_SIGNUP_ENABLED` false in the hosted chart until the relevant canary passes. For Discovery sign-in, use the existing secret store and the hosted chart setting `secrets.discoverySessionKeyObjectName`. The secret's value is the unpadded base64url encoding of 64 independent random bytes. Supply the same value to each API replica. The browser receives the switches through the web deployment.

The first 32 bytes encrypt short-lived browser intent state. For a coordinated encryption rotation, drain existing API replicas and let the ten-minute intents expire. Preserve the last 32 bytes across environments that share the same provider project and installation, including rollouts and rollbacks. This half supplies the stable fingerprint for deduplicating verified signup identities. Replacing it requires a migration of existing deduplication records before new signup resumes.

Verify the exact browser callback route with the disposable Stytch Test project. The hosted nginx route disables access logging for the callback during both normal operation and flag rollback. Confirm upstream proxies and log exports omit its query, and confirm the browser removes the query before loading application analytics.
