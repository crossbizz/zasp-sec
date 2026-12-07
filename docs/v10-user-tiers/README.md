# V10 signup and organization plans

Implement Free signup and enforce Free, Startup, and Enterprise at the organization boundary. Use Stytch for sign-in, existing Zasp authorization for member permissions, and PostgreSQL for plans and usage. A metering product is unnecessary for these limits. The implementation needs no payment provider to provision Free or enforce a paid plan.

| Start here | What it covers |
| --- | --- |
| [Product and API contract](design.md) | Signup, organization selection, plan limits, API contracts, and lifecycle behavior |
| [Implementation plan](implementation-plan.md) | Sequenced, testable tasks with source paths, test commands, and acceptance criteria |
| [Mocks and release checks](verification.md) | Provider fixtures, real PostgreSQL checks, browser flows, API contracts, and canary criteria |
| [Copy-ready AI implementation prompt](implementation-prompt.md) | Instructions to hand the entire package to a coding tool |

## What ships first

1. Free users sign up with Google, verify their identity through the existing Stytch project, and create one Personal or Team organization. They can sign in again and see their Free plan, CLI setup, and sample experience.
2. Existing members keep their sign-in and invitation access. A person may belong to a Free organization and an invited Startup or Enterprise organization. The active organization determines the tier. The active member's role determines what that person can do there.
3. An authorized platform operator activates paid plans from an agreed order or invoice. Customers see their plan and limits in Zasp. The API and workers enforce the same limits. Stripe and marketplace automation can use the operator grant model later.
4. Startup includes five connected discovery sources at $5,000 per organization per year. Enterprise includes 20 at a starting price of $20,000. Neither price uses the number of discovered agents or employees. [Full plan matrix](design.md#what-each-plan-includes)

## Source baseline

The plan uses remote `main` at `67fadc95`. The local checkout was at `c162d537` with in-progress UI and telemetry edits. Implement on current `main` in an isolated checkout or worktree, preserving the work already in the local checkout. The existing `zasp-bootstrap` operator command, organization-scoped authorization, discovery syncs, and evidence views are starting points. Public signup, multi-organization sign-in, and commercial limits are new work. [Existing bootstrap](../operations/first-organization-bootstrap.md) · [Public integration guide](../../fern/docs/pages/integrations/overview.mdx)

Enterprise corporate SSO remains explicitly gated until the product callback and a real test connection are proven. The launch also excludes automatic subscription billing, per-request charges, and new promises for dedicated hosting or retained compliance workers. The web marketing CTA changes only once public signup is available, in the website repository's own release.
