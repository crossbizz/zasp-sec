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
| PostgreSQL plan operations | On local PostgreSQL 18, fresh installation and a populated predecessor upgrade after backup and restore matched on artifact `ec8644dfe1d96435a0845bfc7dbef25d6442cb6d0250633d507e7b1ebf56b9f1` with catalog `b8b60218c379757b253b0a1d3eaddf39597de1e47646ffd8e736db425266e641`. The focused race suite passed, including injected verification rollback and repeat upgrade. Native API and scheduler roles could not change plan grants. Competing operator revisions produced one successful write. |
| Atomic capacity | Two independent connections competed for the final Startup and Enterprise slots. One reservation committed and the other was denied. An injected failure rolled back the workspace and its initial environment. The Free API denial left provider, secret, and reservation counters at zero. |
| Discovery scheduling and history | Local service-role SQL probes admitted one scheduled run per rolling window and returned the same receipt on replay. PostgreSQL returned the expected Startup and Enterprise cutoffs and preserved last-good freshness. A paid job downgraded while queued reached the native worker and made zero provider calls. |
| Verified identity and deduplication | A signed provider fixture and the real API role created one Free grant, owner, workspace, projection request, and three environments. Two connections racing the same verified fingerprint produced one claimed reservation. An exact retry reused the result. |
| Mounted signup and accessibility | Built Chrome exercised desktop Personal and 375 × 812 Team signup, keyboard focus, chooser reload, callback recovery, the Free landing, and Plan & usage on real disposable PostgreSQL and OpenFGA. The identity provider used synthetic scenarios. The mounted run passed on the final intact seal and verified wrong-identity recovery, Free → Startup → Enterprise selection, prior-cookie revocation, stale-scope rejection, signup rollback, and explicit invitation confirmation. |
| Inventory and findings authorization | Agents and raw legacy findings use bounded PostgreSQL keyset reads. Mixed Code Cloud collections retain their occurrence and evidence authorization. Grouped Findings accepts streamed OpenFGA allows for exact scoped targets and checks every unmatched target. Go tests passed for denied candidates, visible lookahead, and cursor rejection across credentials and revisions. Exact sealed PostgreSQL tests excluded denied findings from results and summaries and preserved Code Cloud visibility. The scale-focused UI suite passed 91 tests in six files. |
| Paid inventory scale | The mounted Startup fixture contained 5,000 active agents and 5,000 linked posture findings. The Agents API returned all 5,000 unique records across 50 pages, with the first page in 1.03 seconds. The first two raw findings pages returned 200 verified linked records, with the first page in 0.41 seconds. The grouped API reported 5,000 visible groups, and its search found the exact linked record at the end of the dataset. Built Chrome advanced from the first to the second Agents page, opened the last agent through scope-wide search, displayed all 5,000 findings, and opened the exact finding both directly and from filtered results. The run passed with zero JavaScript exceptions and the standard 10-second per-request deadline. |

The legacy combined suite’s final attempt passed 192 tests, failed one harness test, and skipped two tests that require `ZASP_RUNTIME_PIPELINE_SIGNAL_TEST` or `ZASP_RED_TEAM_RUNTIME_SIGNAL_TEST`. With the built web app and pinned PostgreSQL image available, the rootless Docker harness exceeded its five-second container-create deadline. The same create took 21.3 seconds on the warm local VFS daemon. A faster isolated daemon could create the container but could not start it without writable cgroup delegation. The legacy mounted phase remains unverified in this environment.

## V9 production predecessor

The V10 release candidate incorporates deployed `main` at `e84df7b0`. The reconciled OpenAPI contract has 326 operations. On artifact `addad32b3b8ba860800118aa86faa98f5fb9eff4b0e203ef905386933a1fcff5`, the fresh install, restored populated V9 upgrade, and cold V8 upgrade matched catalog `a53b547b78f6ce136d11e16725c24666db44f265dafdf51d4f12de75352bec2f`. The PostgreSQL race, rollback, repeated upgrade, and operator CLI tests passed. Existing V9 organizations receive Legacy grants. The plan check also covers the V9 native paths for admitting new managed deployments and devices.

## Release status

The live Google Discovery, corporate SSO, and staging and production canary checks use their approved release workflows. A candidate can record contracted Enterprise workload terms. Production admission for managed endpoints, hosted runtime, scheduled testing, and hosted code assessment awaits enforcement of their contracted scopes and capacities. Existing approved enforcement routes retain their current authority.

The marketing Free CTA follows a successful public product canary. The mounted scale check covered 5,000 synthetic agents and linked posture findings. The existing 10,000-candidate limits still apply to the broader collection checks.

## Verification commands

Run the installed Go checks with the disposable PostgreSQL, OpenFGA, and scheduler inputs described in [verification.md](verification.md#postgresql-and-live-service-mocks).

```bash
go test -C services/platform -race -count=1 ./orgplan ./migrations/baseline ./cmd/zasp-plan
go test -C services/platform -race -count=1 ./authorization
go test -C services/platform -race -count=1 ./apiserver ./agentsec-api ./agentsec-worker -run 'Signup|DiscoveryIdentity|DiscoverySession|OrganizationPlan|PlanCapacity|PlanSync|PlanHistory|PlanCapability|PlanDowngrade|PlanExpiry|CoreCompositionMatchesPublicOpenAPI|Authorization(Agent|Finding)Page|AuthorizerChecksLargeCollections|FindingDispositionOnInstalledBaseline'
npm run openapi:test && npm run openapi:lint && npm run openapi:check
npm run ui-api:check && npm run typecheck
npx vitest run app/auth app/features/identity app/components/ProductionGlobalSearch.test.tsx app/features/workflows/ProductionWorkflowDiscovery.test.tsx --maxWorkers=1
npm run build
npm run production:signup-e2e:test
npm run production:inventory-scale-e2e:test
npm run production:combined-e2e:test
npm run docs:overrides && npm run docs:check
```
