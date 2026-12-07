# V10 implementation and verification

The branch starts at `67fadc95`. Its predecessor seal records the SHA-256 `4f53c4f4bdddead836d985d17aac8e24ce9717ebb11c1f9af363440c3b6c3643` for the uncompressed baseline artifact. The isolated checkout keeps the original `work` checkout at `eed559f2`.

## Active source authorities

| Area | Authority at the starting revision |
| --- | --- |
| API fields and browser audience | [OpenAPI paths and schemas](../../openapi/openapi.yaml), the [API composition](../../services/platform/apiserver/composition.go), and the matching [authorization operations](../../services/platform/authorization/operations.json) |
| Installed schema changes | [Baseline generator](../../services/platform/migrations/baseline/generate.sh) and [supported predecessor upgrades](../../services/platform/migrations/baseline/upgrade.go) |
| Connector OAuth and SaaS reconciliation | The installed connector and SaaS sections in [completion.sql](../../services/platform/migrations/baseline/completion.sql) supply the current authorities on top of the historical authorization migration. |
| Workspace and environment creation | The browser's checked writes use [the native hierarchy functions](../../services/platform/migrations/sql/0080_authorization_hierarchy_create.sql). Those functions also create the default scope and data controls. |
| Discovery cadence | The native manual and scheduled admissions start from [Temporal discovery](../../services/platform/migrations/sql/0072_production_temporal_discovery.up.sql). The mounted API uses the fenced [discovery repository](../../services/platform/apiserver/discovery_public_repository.go). |
| Signup provisioning | The existing [bootstrap semantics](../../services/platform/bootstrap/postgres.go), [native session proof and issuer](../../services/platform/apiserver/identity_lifecycle_admission.go), and [authorization projector](../../services/platform/authorization/projection_postgres.go) establish product scope. |
| Production deployment | [Production CD](../../.github/workflows/production-cd.yml) requires passing same-commit main CI and the [production acceptance workflow](../../.github/workflows/production-core-acceptance.yml). |

The plan grants live in PostgreSQL. Public signup and Discovery sign-in begin disabled. Corporate SSO remains behind its separate provider acceptance. The repository contains the product feature and its acceptance fixtures. Use the [release checks](verification.md#release-acceptance) for staging and canary promotion.

## Verification evidence

| Check | Observed result |
| --- | --- |
| OpenAPI, TypeScript bindings, and SDK audience | 74 OpenAPI tests passed. Lint passed with 45 existing warnings. The generated client and the UI/API map passed with 313 public operations. |
| Fern | Override generation, documentation checks, the UI label check, and link validation passed. Fern reported six warnings. |
| React and TypeScript | The final focused Vitest run passed 123 tests in 14 files, including persisted completion keys and stale plan response suppression. The workflow suite passed 15 tests, including connection-limit and sync-cooldown feedback. TypeScript and the production app build passed. |
| PostgreSQL plan operations | On final artifact `dd41fd0963a0756eb578f2b5f2034e37d480ad424e3e39dcbff98b28a2b7753d`, fresh installation, populated predecessor upgrade after a backup and restore, an injected verification rollback, and repeat upgrade passed on local PostgreSQL 18. Native application and scheduler roles could not change plan grants. Competing operator revisions produced one successful write. Fresh and upgraded catalogs matched at `edbf4bb5e4dbe23c06c0390aa29cc24a32f7905c66575328d440243bf9924d1a`. |
| Atomic capacity | Two independent connections competed for the final Startup and Enterprise slots. One reservation committed and the other was denied. An injected failure rolled back the workspace and its initial environment. The Free API denial left provider, secret, and reservation counters at zero. |
| Discovery scheduling and history | Local service-role SQL probes admitted one scheduled run per rolling window and returned the same receipt on replay. PostgreSQL returned the expected Startup and Enterprise cutoffs and preserved last-good freshness. A paid job downgraded while queued reached the native worker and made zero provider calls. |
| Verified identity and deduplication | A signed provider fixture and the real API role created one Free grant, owner, workspace, projection request, and three environments. Two connections racing the same verified fingerprint produced one claimed reservation. An exact retry reused the result. |
| Mounted signup and accessibility | Built Chrome exercised desktop Personal and 375 × 812 Team signup, keyboard focus, chooser reload, callback recovery, the Free landing, and Plan & usage on real disposable PostgreSQL and OpenFGA. The identity provider used synthetic scenarios. The mounted run passed on the final intact seal and verified wrong-identity recovery, Free → Startup → Enterprise selection, prior-cookie revocation, stale-scope rejection, signup rollback, and explicit invitation confirmation. |

The legacy combined suite’s final attempt passed 192 tests, failed one harness test, and skipped two opt-in tests. Its blocking shutdown fixture first required a built web app. With that prerequisite and the pinned PostgreSQL image available, the rootless Docker harness still exceeded its five-second container-create deadline. The legacy mounted phase remains unverified in this environment.

## Release status

The live Google Discovery, corporate SSO, and staging and production canary checks use their approved release workflows. A candidate can record contracted Enterprise workload terms. Production admission for managed endpoints, hosted runtime, scheduled testing, and hosted code assessment awaits enforcement of their contracted scopes and capacities. Existing approved enforcement routes retain their current authority.

The marketing Free CTA follows a successful public product canary. The mounted inventory smoke with 5,000 synthetic agents is a release check before making that scale claim.

## Verification commands

Run the installed Go checks with the disposable PostgreSQL, OpenFGA, and scheduler inputs described in [verification.md](verification.md#postgresql-and-live-service-mocks).

```bash
go test -C services/platform -race -count=1 ./orgplan ./migrations/baseline ./cmd/zasp-plan
go test -C services/platform -race -count=1 ./apiserver ./agentsec-api ./agentsec-worker -run 'Signup|DiscoveryIdentity|DiscoverySession|OrganizationPlan|PlanCapacity|PlanSync|PlanHistory|PlanCapability|PlanDowngrade|PlanExpiry|CoreCompositionMatchesPublicOpenAPI'
npm run openapi:test && npm run openapi:lint && npm run openapi:check
npm run ui-api:check && npm run typecheck
npx vitest run app/auth app/features/identity app/components/ProductionGlobalSearch.test.tsx app/features/workflows/ProductionWorkflowDiscovery.test.tsx --maxWorkers=1
npm run build
npm run production:signup-e2e:test
npm run production:combined-e2e:test
npm run docs:overrides && npm run docs:check
```
