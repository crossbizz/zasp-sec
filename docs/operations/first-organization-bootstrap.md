# First Organization bootstrap

A new deployment has no Organization and no member. `zasp-bootstrap` creates the first Organization and invites its first Organization Admin. An administrator with invitation permission and an eligible plan can invite colleagues from **Settings → Identity & Access → Invite member**. Each invitation binds a role and initial environment to the invited provider identity.

The command ships in the API image at `/app/zasp-bootstrap`, next to `agentsec-migrate`.

## What it does

Given a customer name, email domain and the first administrator's email address, it:

1. Resolves the Stytch Organization for the domain, or creates it. The Organization slug is the domain itself. A new Organization allows invitations only (nobody joins by holding an address in the domain) and is stamped in its trusted metadata as created by this command. An existing Organization is used only if it carries that stamp, the requested name and the requested domain; anything else is refused, never adopted.
2. Resolves the Stytch member for the administrator's address, or sends a Stytch invitation. No password is created. The invitation link returns the administrator to `<public origin>/auth/callback`.
3. In one database transaction, writes the product Organization, a `Default` Workspace, `Production`, `Staging` and `Development` Environments with metadata-only data controls, the administrator's `organization_admin` membership, and that administrator's scopes in all three Environments. `Production` is the default scope.
4. Binds the Organization's permission projection to the deployment's authorization store and model, when both are configured, and activates approval-notification delivery for the Organization against that store and model. The administrator sees **Logging in** while the projector applies the permissions and the page retries automatically. If **Session unavailable** appears after those retries, choose **Retry**.

It prints one JSON object with the product and provider identifiers. It prints no credential.

After bootstrap on V10, apply the organization’s agreed plan with the operator CLI. An organization created through public signup receives its Free grant during provisioning. [Assign or renew an organization plan](../getting-started/administrator.md#assign-or-renew-an-organization-plan)

## Running it

Run it as the migration operator, after the schema and verifier registrations are installed:

```bash
/app/zasp-bootstrap -organization-name "Acme Security" -domain acme.com -admin-email admin@acme.com
```

| Setting | Meaning |
| --- | --- |
| `ZASP_POSTGRES_DSN` | Operator DSN: the `zasp_operator` role that [installed the schema](baseline-schema-install.md). It needs `BYPASSRLS`, because `zasp_data_controls` forces row security. |
| `ZASP_PUBLIC_ORIGIN` | The deployment's HTTPS origin. The invitation returns to its `/auth/callback`. |
| `ZASP_DEPLOYMENT_MODE` | `saas` or `single_tenant`. |
| `ZASP_ORGANIZATION_ID` | Required in `single_tenant` mode and empty in `saas` mode, exactly as for the API. |
| `ZASP_STYTCH_BASE_URL`, `ZASP_STYTCH_PROJECT_ID`, `ZASP_STYTCH_SECRET` | The deployment's Stytch project. |
| `ZASP_OPENFGA_STORE_ID`, `ZASP_OPENFGA_MODEL_ID` | Optional, but set both or neither. When set, the command binds the permission projection. |

In `single_tenant` mode the command provisions only the configured Organization. `-organization-id` may repeat that ID; any other value is refused. Once that Organization is bound to a Stytch Organization, through an earlier run or through `ZASP_STYTCH_ORGANIZATION_ID`, the command resolves only that Stytch Organization and never creates another, so a mistyped domain is refused before anything is written or sent.

In `saas` mode a new Organization receives a generated ID and `-organization-id` is refused.

## Running it again

Every step is idempotent. A second run with the same arguments changes nothing, sends no second invitation, and prints the same identifiers with `organization_created` and `admin_created` set to `false`. A run interrupted after any step is safe to repeat.

Running it with a different administrator address for the same domain adds a second Organization Admin to the same Organization. Default Workspaces and Environments are created only with the Organization. A later run grants the administrator scopes in the Environments that exist and never recreates a default the customer renamed.

The command does not re-send an invitation to a member who already exists. If an invitation expires unused, re-send it from the Stytch dashboard.

## Refusals

A refusal prints one line, `bootstrap refused: stage=<stage>`, and exits with status 1.

| Stage | Cause |
| --- | --- |
| `arguments` | A flag is missing or malformed. Names, domains and addresses must be lower case where the identity model requires it. |
| `configuration` | A setting above is missing or inconsistent with the deployment mode. |
| `database` | The operator database is unreachable. |
| `identity-provider` | Stytch refused, or returned an Organization or member that does not match the request. See the provider prerequisites below. |
| `existing-records` | Product records already exist and disagree with the request. Nothing was written. Examples: the membership was deactivated or its role changed, the provider Organization is already linked to a different product Organization, or the pinned ID belongs to another Organization. |
| `product-records` | The product records could not be written. |
| `authorization-binding` | The permission projection is not installed, refused the store and model, the Organization is already bound to a different store or model, or approval-notification delivery could not be activated for it. |

The command never reactivates, moves or promotes an existing membership. Those are identity administration decisions.

## Provider prerequisites

These are settings in the Stytch dashboard for the project. The project API credentials cannot change them.

- **Redirect URLs.** Register `<public origin>/auth/callback?state={}` for Login and Signup, and `<public origin>/auth/callback` for Invite. Without the `state={}` wildcard Stytch rejects sign-in start with `query_params_do_not_match`.
- **Email sending.** Until billing is verified, a Stytch account can send email only to addresses on the account owner's own domain. An invitation to any other address fails with `billing_not_verified_for_email` and the command reports `identity-provider`.
- **An OAuth provider** (Google, Microsoft, GitHub, Slack or HubSpot) enabled for returning members. `ZASP_STYTCH_AUTHORIZE_URL` selects one.

## Signing in afterwards

The invited administrator follows the Stytch invitation. Stytch returns them to `/auth/callback` with an invitation token and no product state. The page asks them to accept, so that a mail scanner opening the link does not spend the single-use token, and then exchanges it for a product session. This is the only exchange the API accepts without the state it issues at sign-in start.

Stytch redeems invitation links and ordinary email sign-in links through the same exchange, so the API cannot tell them apart. The product never sends email sign-in links. Keep the Stytch frontend SDK disabled for the project, or restrict each Organization's allowed authentication methods, if members must not be able to sign in by email link.

Returning members use sign-in start, which redirects to the configured OAuth provider.

## Shared SaaS Discovery rollout

Keep the existing pinned OAuth and invitation redirect registrations when adding Google Discovery. For the approved SaaS canary, configure Google Discovery in a Stytch Test project and register the separate `<public origin>/auth/discovery/callback?state={}` redirect with Stytch. Preserve the existing configured Stytch organization for the pinned login and token audience. The shared SaaS Discovery flow can offer an existing membership or provision one Free organization for a verified signup identity. It provisions default resources and waits for the permission projection before establishing a product session.

Enable `ZASP_DISCOVERY_SIGNIN_ENABLED` before `ZASP_PUBLIC_SIGNUP_ENABLED`, with the same settings on the API and web. The public signup switch stays off for single-tenant deployments. Supply `ZASP_DISCOVERY_SESSION_KEY` to the API through the protected deployment secret. It encodes 64 random bytes as unpadded base64url. Preserve the last 32 bytes across deployments so a returning identity keeps the same signup reservation. Redact the Discovery callback query from ingress access logs and exclude that route from analytics. Confirm from synthetic account tests that the callback URL and provider proof stay out of telemetry.

To pause signup, turn off `ZASP_PUBLIC_SIGNUP_ENABLED`. Keep Discovery sign-in available for previously created organizations, and confirm their members can return. The separate legacy and invitation flows remain available. [Plan grant workflow](../getting-started/administrator.md#assign-or-renew-an-organization-plan) · [Release acceptance](../v10-user-tiers/verification.md#release-acceptance)

## Known limits

- Pinned sign-in is bound to the Stytch Organization in `ZASP_STYTCH_ORGANIZATION_ID`. On shared SaaS, use Discovery sign-in for other eligible organizations when it is enabled.
- The bootstrap invitation creates the administrator’s membership before first sign-in. Additional members receive their initial grant when their verified identity matches a pending product invitation.
- Corporate SSO requires its own verified provider release before customers can use it to sign in.

These are open launch requirements, tracked in `docs/internal/implementation_status_v1.5.md`.
