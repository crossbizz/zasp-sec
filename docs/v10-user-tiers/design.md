# Signup, plans, and the API

## What each plan includes

Prices are annual, in USD, per organization. A person may belong to several organizations at once. Each organization has its own plan, usage, history, authorization, and contract. Changing the active organization changes the effective plan. The user record carries no tier.

| | Free | Startup | Enterprise |
| --- | --- | --- | --- |
| Annual price | $0 | $5,000 | From $20,000 |
| Organization | One self-created Personal or Team organization per verified signup identity. Joining existing organizations uses invitations. | Shared SaaS, 1 workspace and 3 environments total | Shared SaaS, 3 workspaces and 9 environments total at the starting price |
| Free hosted scope | Personal or Team account home, plan details, local scanner instructions, and clearly labeled synthetic examples | All Free entry points plus live inventory and posture | All Startup entry points plus expanded scope and governance |
| Active discovery connections | 0 | 5 across the organization | 20 across the organization at the starting price |
| Full discovery sync | 0 hosted jobs | 1 admitted sync per source per rolling 24 hours. Initial, manual, and scheduled starts share the allowance | Same at the starting price. Operator may set a shorter agreed interval within the collector's supported bounds |
| Sync history visible | None | 30 days | 90 days at the starting price |
| Findings and evidence | Local `zaspctl` reports, independently of sign-in | Inventory, ownership, evidence-backed findings, supported attack paths, and per-agent CycloneDX JSON AI bill of materials | Adds framework and audit views and generated per-agent evidence packs in JSON and Markdown |
| Membership and sign-in | Creator is the initial member. Outbound invitations unlock with a paid plan. Inbound invitations to other organizations work as usual | Invite colleagues with standard sign-in and existing roles | Standard sign-in and roles. Corporate SSO is eligible once the separate provider release check passes |
| Other hosted processing | 0 | Posture only at base price | Managed endpoints, hosted runtime enforcement, code assessments beyond discovery, and scheduled tests each require an explicit qualified grant and a contracted scope. Base allowances for those workloads are zero |
| Delivery | Local instructions and sample walkthrough | Connection setup instructions and email support | Guided onboarding and contracted scope for any private deployment |

The bootstrap creates a Default workspace and three standard environments for each new organization, including Free. Free has zero customer-data connections and workloads. Use the existing scope for sign-in and profile settings, with a Free home that has useful next actions. Sample data has a separate read-only/demo path. Don't create a demo connector or store customer scan bytes for Free. Free's local CLI still works without an account.

A connection is one active or reserved **discovery integration in one environment**. An AWS account, GitHub organization, or Kubernetes cluster is a typical unit. A second integration for the same provider scope in another environment is a second slot because it performs its own reads. Reconnect uses the same integration. Pure ticket and delivery destinations use their own feature grants. If a provider connection covers several accounts or projects, its allowed scope comes from the enrolled credential and the order form. No agent or employee billing cap. Provider bounds and coverage gaps remain visible. [Existing source model](../../fern/docs/pages/concepts/agentless-discovery.mdx)

Current inventory, open findings, and last successful sync freshness remain accessible to authorized readers. The 30- and 90-day windows apply to sync history views and their detail API. Retention and deletion continue through their existing data-control policies. A smaller tier never deletes old records just to reach its resource limits. Bulk inventory CSV is outside this release. Signed CLI binaries need a separate release cut and manifest before the Free page points to a download.

## Signup and sign-in

Use the configured Google identity provider through **Stytch B2B Discovery** on shared SaaS. Reuse the product's Go identity and session adapters. The signed-out page offers **Create free account** and **Sign in**. Signup begins with provider verification. After verification, show Zasp organizations the person is authorized to enter and the option to create a Personal or Team organization when eligible. Personal is suggested for individual use. A returning sign-in offers the known organizations, with one eligible organization selectable automatically or through a single **Continue** action. With no eligible organization, show **Create free account** or instructions to use an invitation. Keep the existing stateless invitation confirmation and organization-pinned deployment sign-in available. [Stytch Google Discovery start](https://stytch.com/docs/api-reference/b2b/api/oauth/discovery/start-google) · [Discovery authentication](https://stytch.com/docs/api-reference/b2b/api/oauth/discovery/authenticate)

1. At start, persist an opaque, browser-bound intent with mode, an allowed first-party return path, a one-time state, and a short expiry. Use a `Secure`, `HttpOnly`, `SameSite=Lax` host-only cookie with a random handle. Attach the state to the approved Discovery redirect for the separate `/auth/discovery/callback` page. Accept only the configured provider and exact callback origin. Use an attempt lifetime of at most 10 minutes, further bounded by the provider token lifetime. Public calls accept same-origin browser requests. Start with 10 Discovery starts per trusted ingress client address per 15 minutes and at most five failed verifications per intent. Count across API replicas and expire stale records. Use `Cache-Control: no-store` and `Referrer-Policy: no-referrer` on the callback. Drop the query from ingress logs, keep the callback out of analytics, and scrub its URL before normal app code mounts. Never log raw provider tokens, state, email, or cookies.
2. Exchange the token on the server. Keep the intermediate token server-side, encrypted using the established deployment secret mechanism or in a shared encrypted store, with expiry and cleanup. The browser receives only the application-owned organization IDs and names it may choose. Resolve against existing provider org and member bindings. Provider suggestions based on a domain, email, or OAuth tenant confer no Zasp membership. Invited users must take the existing invitation path. An incomplete primary factor or MFA requirement does not mint a Zasp session. Return a supportable next step without weakening the organization's authentication methods. [Stytch session exchange](https://stytch.com/docs/api-reference/b2b/api/discovery/exchange-intermediate-session)
3. For create, reserve one stable product organization ID and one matching provider external ID and slug before calling Stytch. Serialize self-creation by a keyed hash of the normalized **verified** email within the provider project. Use the fingerprint to deduplicate creation only. Never resolve membership using it. Persist provider state sufficient to reconcile an unknown result and require exact reserved ID and server-set trusted metadata before resuming. Use a synthetic `.invalid` domain if the product schema requires one. A Team name is a display name and certifies no domain ownership. Explicitly disable provider domain/OAuth/SSO just-in-time joining for these organizations. On duplicate creation, return the known organization or continue the same reservation. On a spent intermediate token, restart verification and resume the existing reservation from the same verified identity. [Create in Discovery](https://stytch.com/docs/api-reference/b2b/api/discovery/create-organization-via-discovery) · [Retrieve by reserved external ID](https://stytch.com/docs/api-reference/b2b/api/organizations/get-organization)
4. Before finalizing, independently validate the full Stytch session through Zasp's verified adapter. Match provider project, organization, and member to the verified intent or existing active membership and check required factors. In one restricted PostgreSQL transaction create the organization, Free plan, workspace, environments and metadata-only controls, initial membership, and authorization projection request. Reuse bootstrap semantics and the existing session issuance path. Keep the migration/operator DSN out of the API. Show a provisioning state until authorization is ready. A timeout or repeated click can't mint an extra organization or reassign an existing admin.
5. To switch organizations, the signed-in member starts an authenticated, CSRF-protected Discovery intent tied to their current session. Check continuity against the current member's independently verified provider identity. Where the provider has only per-organization member IDs, match the verified address as a continuity check and still require the exact target provider organization/member binding. If the person chooses a different Google identity, offer separate sign-in and keep the old browser session. On a valid switch, complete fresh provider exchange for the selected membership, rotate the Zasp browser session, and invalidate that browser's previous product session. Use `/api/v1/session/scope` only for workspace and environment changes inside the same organization. Clear scoped queries, including plan and usage, before rendering the new organization. Refresh or late responses from the old organization can't update the new screen.

Use separate rollout switches for Discovery sign-in and public signup. The existing configured Stytch organization remains the verifier's legacy audience anchor until a distinct migration proves a different binding. Disabling signup hides its CTA and rejects both start and create server-side. A flag rollback leaves existing invitations, legacy sign-in, and signed-in access in place. Public signup stays off for single-tenant deployments. [Current bootstrap and sign-in](../operations/first-organization-bootstrap.md)

## API contract to write first

Add these operations to `openapi/openapi.yaml`. Use the existing response and problem envelopes, cookie/session conventions, generated web client, scope-binding checks, and request ID behavior. The paths below are the v10 contract. Public Discovery operations use the pre-auth cookie and same-origin checks, with CSRF on authenticated operations as applicable. A successful verify request consumes the provider token once. A cookie-bound flow reads sanitized server state on reload.

| Method and path | Operation ID | Audience and result |
| --- | --- | --- |
| `POST /api/v1/session/discovery/start` | `startDiscoverySession` | Public SaaS browser. `{mode: signup or signin, return_to?: string}` returns `200 {redirect_url}` and the pre-auth cookie. For this new route accept one allowed first-party path. |
| `POST /api/v1/session/discovery/verify` | `verifyDiscoverySession` | Pre-auth browser. `{token, state}` returns `200` with the sanitized flow view after provider verification. |
| `GET /api/v1/session/discovery` | `getDiscoverySession` | Pre-auth browser. Returns the sanitized `verify`, `choose_organization`, `provisioning`, or `ready` state. `ready` means the original completion can be repeated to issue the session. Apply `Cache-Control: no-store`. No matching browser intent returns an expired-flow error. |
| `POST /api/v1/session/discovery/complete` | `completeDiscoverySession` | Verified pre-auth browser. `{organization_id}` or `{create: {kind: personal or team, name?: string}}`, with `Idempotency-Key`. Team name required, Personal default name generated. Returns `200 {status: ready, next_path}` and session cookies, or `202 {status: provisioning, retry_after_seconds}`. Poll flow for readiness or repeat the same completion with the same key. Changing the input with the same key returns the existing idempotency conflict. |
| `POST /api/v1/session/organization-switch/start` | `startOrganizationSwitch` | BrowserSession and CSRF. `{return_to?: string}` returns `200 {redirect_url}` and a pre-auth cookie. Only existing organizations may be selected. |
| `GET /api/v1/organization/plan` | `getOrganizationPlan` | BrowserSession with existing organization `view` authorization. Returns effective tier, status, capabilities, limits and usage for the current organization. No organization ID in a caller-controlled query. Plan changes are operator-only. |

Example Startup plan response body inside the existing data envelope. `starts_at` and `ends_at` may be null where the contract is open-ended. An existing grandfathered organization uses `status: legacy` and a nullable `tier` until an operator assigns the agreed tier. The UI displays **Existing agreement** for that state. Organizations in an expired contract transition use `status: expired`, with the effective limits from the recorded transition. `sync_interval_seconds` and `sync_history_days` are zero for Free. Return an explicit disabled reason for gated capabilities rather than hiding why an action is unavailable.

```json
{
  "organization_id": "pid_71000000-0000-4000-8000-000000000001",
  "tier": "startup",
  "status": "active",
  "starts_at": "2026-12-01T00:00:00Z",
  "ends_at": "2027-12-01T00:00:00Z",
  "limits": {
    "discovery_connections": 5,
    "workspaces": 1,
    "environments": 3,
    "sync_interval_seconds": 86400,
    "sync_history_days": 30
  },
  "usage": {"active_connections": 3, "reserved_connections": 1, "workspaces": 1, "environments": 3},
  "capabilities": {
    "discovery": {"enabled": true},
    "outbound_invitations": {"enabled": true},
    "corporate_sso": {"enabled": false, "reason": "plan_required"},
    "generated_evidence_packs": {"enabled": false, "reason": "plan_required"}
  }
}
```

The complete `capabilities` object also defines `posture`, `framework_views`, `audit_views`, `managed_endpoints`, `hosted_runtime`, `scheduled_testing`, and `hosted_code_assessment`. Use stable reason values `plan_required`, `scope_not_configured`, and `release_unavailable`. Role-specific action affordances may use existing authorization. The UI cannot confer permissions by showing an enabled feature. The flow view uses `status`, `organizations: [{id,name}]`, `can_create`, and `retry_after_seconds` when provisioning. Clear flow state when finished, expired, or explicitly restarted.

| Result | HTTP status and stable code |
| --- | --- |
| Authorized organization lacks a capability | `403 plan_required` |
| Organization has no remaining connection/workspace/environment slots | `409 plan_limit_reached`. Include safe resource, limit, and use for the caller's organization |
| New manual sync falls inside its shared window | `429 plan_sync_cooldown` with `Retry-After` and `next_eligible_at` |
| Discovery start or verify is throttled | `429 discovery_rate_limited` with `Retry-After` or a restart instruction if the intent is no longer eligible |
| Organization or scope is unauthorized | Existing `401`/`403`/`404` behavior. Run authorization before returning plan metadata |
| Discovery expired, mismatched, or replayed without the verified browser cookie | `400 discovery_invalid` or `410 discovery_expired`, with neutral copy and restart action |
| Provider proof incomplete or provider unavailable | `403 discovery_authentication_required` or `503 discovery_unavailable`. Begin again or continue through the organization's approved sign-in path |
| Signup disabled for deployment | `404` for signup start/creation, with the public CTA hidden |

## How the limits are enforced

Use versioned PostgreSQL plan grants keyed by existing `organization_id`, with effective start/end, source of grant, closed set of entitlement overrides, actor, reason and change history. A platform operator applies an agreed tier with an audited CLI. Customers cannot edit plan state. A recurring-payment integration may post the same operation later. Store no card details and require no billing credentials in this release. At term end the effective capacity falls to Free limits by default, with `expired` status and separately retained transition access for historical reads and cleanup. An operator may set a contracted transition in advance.

Every write still requires tenant authorization. For new admissions, acquire the organization plan lock before any capacity or source-window lock so grant changes, workspace creation, and connector/sync admission use one lock order. Count enabled and pending reservations across all workspaces. Use existing integration identity and idempotency to reuse an existing reservation. Release a cancelled/failed reservation only after credential and job authority are safely removed. Starting external OAuth, re-enabling a source, completing a callback after expiry, creating a workspace and its default environment, and direct API changes all pass the same limits. Reject only net-new capacity on organizations over the new limit. Keep authorized historical reads and existing export downloads, credential cleanup, and disabling paths available.

Manual and scheduled discovery share a durable admission record keyed by organization and source, with a stable operation ID for replay. Check the existing job result first. Use a row lock or transactional lock for the organization/source window. Read time from PostgreSQL. A new job, its admission, and its outbox entry commit together, or none do. Recheck effective entitlement before new provider work. A cancelled plan stops new hosted discovery and other newly queued paid jobs, keeping previously authorized reads and cleanup available. Existing enforcement routes keep their approved policy until the documented operator-controlled transition. Invoice checks never make existing guardrails fail open.

For existing organizations, create explicit compatibility grants during the migration to preserve current contracts and operational coverage, with operator reconciliation to a named tier. Restrict that grant state to rows present at migration. New signup always writes Free. A missing or invalid grant for a new organization refuses paid admission and presents recovery information. No blanket paid fallback. The contract term controls expiry; delayed or duplicate operator submissions cannot overwrite a newer grant revision.
