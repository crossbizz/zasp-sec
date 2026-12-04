# Zasp v8 progress

Release pending. Record fixture results and live partner receipts independently. A row remains pending until its applicable tests and evidence are recorded. Development branch `v8-sast` derives from plan commit `78ac703b61f8c572c0b07a6827be1399de3b4425`.

## Progress log

- December 3, 2026. Read the product requirements, implementation plan and demo. The starting branch contains the three planning references. Implementation started on the selected-revision assessment, Findings and Fix production views, verification evidence and independent CI imports. The designated partner environment and buyer decisions remain unidentified.
- December 3, 2026. Signed report fixtures passed for the exact producer and subject, tampering, retry identity, redacted SARIF and digest-bound CycloneDX. The normal private handoff authorizes the web, API and site-worker images. Durable changes to the sealed PostgreSQL catalog require a separate operator baseline upgrade. GitHub, Slack and Drive searches returned no designated pilot information.
- December 3, 2026. The release requester confirmed there is no designated partner environment and authorized mocks and LocalStack. Provider fixture results will be reported as such. The exact-SHA production deployment receipt still requires the private Helm workflow.
- December 3, 2026. Implemented the scoped Findings, Fix and Repositories views, GitHub discovery and selected-commit assessment components, exact-digest ECR and Kubernetes readers, independent rollout and permission models, and the MCP finding read. The original M1 vertical slice still requires durable setup, assessment ingest, group and owner routing. Opened [draft PR #85](https://github.com/crossbizz/zasp-sec/pull/85).
- December 3, 2026. Local fixtures passed for the pinned Betterleaks engine, Nango OAuth and proxy contracts, scope-aware Findings and Fix, ECR and SBOM digest binding, and Kubernetes rollout verification. The branch was pushed with the pre-merge acceptance marker. A queued acceptance job does not satisfy the release gate.
- December 3, 2026. Fixed the Findings test typing reported by the hosted Approval run navigation check. Bound rollout receipts to the exact service and container and reran the race-enabled provider and verification fixtures. [Earlier CI failure](https://github.com/crossbizz/zasp-sec/actions/runs/47243347493/job/144739449224)
- December 3, 2026. The corrected typecheck and normal standalone build passed. Chromium verified the Findings interactions on fixture data at 390 and 1440 pixels in light and dark themes. The full local browser-suite attempt had failures while running concurrently with large Go builds. One recovery fixture reproduced the failure on the original `main` checkout and passed in isolation on the v8 checkout.
- December 3, 2026. The focused Go Findings and MCP API fixtures passed. The repository's pinned PostgreSQL image installed the sealed baseline, then passed the relationship-graph authorization and ticket-resume tests. The shell suite passed 62 tests with a local timeout override. The mocked IAM suite passed. The optional LocalStack image failed to register on the local VFS storage. The full local schema suite timed out in the ordered checkpoint test.
- December 3, 2026. The native signed PostgreSQL fixture passed. A denied finding contributed to neither rows nor counts. The console layout audit caught a Findings button color override. The production palette fix passed the same layout checks for Findings at 390, 1024, 1440 and 1920 pixels in both themes. The earlier full Vitest attempt reported 3,222 passes and 20 failures. The focused Findings, Fix and run-history rerun passed all 29 tests.

## Release gates

| Gate | Result and evidence |
| --- | --- |
| M1 useful repository | Pending. Require a real Nango GitHub installation, selected-revision npm and redacted secret coverage, owner handoff, scoped Findings and four Fix categories, and a record of ECR and EKS reader results. |
| M2 verified production remediation | Pending. Require partner draft, CI/rescan, exact-digest ECR/EKS rollout with mixed, complete, stale and rollback read-back, independent CRM read, and warn-only check. |
| M3 repeatable workflow | Pending. Require partner qualification for each promoted writer, tracker and branch ruleset, trusted provenance, scoped MCP reads, and CRM permission regression. |
| M4 coverage and enterprise evidence | Pending. Require a reproducible period export, external delivery/recovery receipt, and a buyer decision on incumbent retirement. |
| Final-head branch acceptance | Awaiting the run from the branch-head commit with `[verify-production-cd]`. Confirm the reusable jobs run and succeed for that exact SHA. [Branch Actions](https://github.com/crossbizz/zasp-sec/actions?query=branch%3Av8-sast) |
| Final PR CI and review | Pending. Verify Runnable UI, Platform Go packages, Infrastructure providers, Agent security V2, Production core acceptance, Defensive API shards, and any applicable path-triggered suites alongside review and mergeability. [PR checks](https://github.com/crossbizz/zasp-sec/pull/85/checks) |
| Same-SHA production CD | Pending. Record merge SHA, push CI runs, CD run, core acceptance, published web/API/site-worker digests, site-worker receipt, private run and ready/canary evidence. |

Historical production baseline is `90b1c97daf0ac5cfc156108229e41ca6640cca7a`. Its public deployment and private exact-digest rollout succeeded. [Public CD](https://github.com/crossbizz/zasp-sec/actions/runs/46589973999) · [Private Helm run](https://github.com/crossbizz/zasp-deploy/actions/runs/46596515137)

## M1 · First useful repository

| Task | Implementation commit | Named tests | Fixture result | Live result or missing evidence | Applicability |
| --- | --- | --- | --- | --- | --- |
| **R01** Start GitHub setup | `00ef51c8` | T-R01 | Mock Nango session checks scoped tags and browser redirect. Production onboarding, actor authorization and saved-attempt resume pending. | — | Applicable |
| **R02** Bind the installation | `00ef51c8` | T-R02 | Mock Nango read-back verifies scoped tags and integration identity. Independent installer proof and durable installation binding pending. | Pending. Designated private GitHub organization and repository, Nango discovery integration, member and administrator participation, verified installation and binding receipt. | Applicable |
| **R03** Reconcile authorized repositories | `00ef51c8` | T-R03 | Signed provider delivery and replay identity fixtures pass. Durable repository reconciliation and revocation scheduling pending. | — | Applicable |
| **R04** Fetch a scoped snapshot | `00ef51c8`, `ebf4d6ee`, `3b8eab16` | T-R04 | Mock selected-commit, file hash, size, deadline and revocation fixtures pass using the documented GitHub repository membership endpoint. Archive intake and installed job wiring pending. | — | Applicable |
| **R05** Scan npm dependencies | `00ef51c8` | T-R05 | Npm lockfile golden tests pass for advisory matches, scoped no-match, unknown and replay. Pinned production feed and persistence pending. | — | Applicable |
| **R06** Scan and redact secrets | `00ef51c8`, `ebf4d6ee` | T-R06 | Pinned Betterleaks v1.10.1 ran offline against a synthetic marker. Scoped fingerprint, raw-value redaction and repeat scan passed. Worker image integration, persistence and rotation receipt pending. | — | Applicable |
| **R07** Authenticate CI intake | `014313c0` | T-R07 | Component fixtures pass for scoped signing, rejection and retry identity. Private API intake and transactional persistence pending. | No live producer. | Applicable |
| **R08** Normalize CI results | `014313c0` | T-R08 | Component fixtures pass for SARIF 2.1.0 and digest-bound CycloneDX npm metadata. Product ingestion pending. | No live producer. | Applicable |
| **R09** Render first-use coverage and ownership | — | T-R09 | Pending | — | Applicable |
| **R10** Connect the pilot AWS account | `61a0b2d4`, `5a640bae` | T-R10 | ECR exact-manifest and independent Kubernetes read-back fixtures pass. AWS onboarding and production reader binding pending. | Pending. Designated AWS account and region, approved read-only posture, ECR and EKS grants, and scoped reader receipts. | Applicable |
| **G01** Migrate repository identities | `fc0a4f97` | T-G01-a, T-G01-b | Both Repositories browser-component cases passed for route compatibility, rename or replay inputs, and direct denial. Forward migration and installed replay pending. | — | Applicable |
| **G02** Preserve original severity | `533c9e60` | T-G02-a, T-G02-b | Queue keeps original severity separate from contextual priority. Forward migration and scanner-worker compatibility pending. | — | Applicable |
| **G03** Bind applications, assets and owners | — | T-G03-a, T-G03-b | Pending | — | Applicable |
| **G04** Project evidence transactionally | — | T-G04-a, T-G04-b | Pending | — | Applicable |
| **G05** Scope graph reads and exports | — | T-G05-a, T-G05-b | Baseline tenant RLS, Neo4j and installed PostgreSQL relationship-graph authorization tests pass. Application graph traversal, paged fan-out and export parity pending. | — | Applicable |
| **G06** Qualify the partner cloud readers | `5a640bae` | T-G06-a, T-G06-b | Provider denial fixture identifies the missing Kubernetes permission. No live workload comparison. | Pending. Designated ECR repository and EKS cluster, namespace and workload, independent inventory comparison and dated redacted reader receipt. | Applicable |
| **F01** Group observations and keep SLA history | — | T-F01 | Pending | — | Applicable |
| **F02** Explain priority and refinement | `533c9e60` | T-F02 | Versioned reasons and legacy data handling implemented. Production linkage, evidence quality qualification and owner review pending. | — | Applicable |
| **F03** Reconcile counts and time windows | `533c9e60`, `fc0a4f97` | T-F03 | Summary and discovery filters implemented with mapped API and UI fixtures. OpenAPI contract suite passed 65 tests. | — | Applicable |
| **F04** Compose independent filters | `fc0a4f97`, `23fad256`, `72d1473e`, `08f2e34f` | T-F04 | Focused browser-component fixtures and standalone Chromium pass for independent lens, date and other filters, grouped and occurrence rows, and scoped empty/search states. The Findings layout check passes at four widths in both themes. Connected source assessment status pending. | — | Applicable |
| **F05** Connect Findings and Fix navigation | `fc0a4f97`, `23fad256` | T-F05 | Authenticated shell fixture passed for scoped Finding-to-Fix navigation, Back, and restored filters, scroll and focus. Full installed browser acceptance pending. | — | Applicable |
| **F06** Restore individual auto-ignored occurrences | — | T-F06 | Pending | — | Applicable |
| **F07** Review time-bound risk exceptions | — | T-F07 | Pending | — | Applicable |
| **F08** Copy a scoped developer handoff | `fc0a4f97` | T-F08 | Authorized previews and copy of redacted handoff instructions passed browser-component fixture. Live partner walkthrough pending. | — | Applicable |
| **F09** Enforce team access and accessible navigation | `533c9e60`, `fc0a4f97` | T-F09 | Direct denial and stale data removal covered in UI and API fixtures. The signed PostgreSQL fixture excludes denied rows from totals. The full cross-entry-point and export matrix remains pending. | — | Applicable |
| **F10** Browse four read-only Fix categories | `fc0a4f97`, `23fad256` | T-F10 | Four Fix categories and category-specific review or guided handoff. Scoped API and browser fixtures pass. Installed product candidates pending. | — | Applicable |
| **E01** Publish coverage by environment | — | T-E01 | Pending | — | Applicable |
| **E02** Route findings and ticket events | — | T-E02 | Existing ticket resume passed on the installed baseline. New v8 owner routing, inbound closure and reconciliation across the scoped workflow pending. | Pending. Authorized ticket destination and owner route for the M1 live handoff. Retain acknowledgement and replay reconciliation. | Applicable |
| **E03** Export a period evidence pack | — | T-E03 | Pending | — | Applicable |
| **E04** Import independent assessment evidence | `014313c0` | T-E04 | Redaction and scoped attribution fixtures pass. Intake persistence, reporting and export check pending. | No live producer. | Applicable |
| **P01** Capability grants and scoped access | — | T-P01 | Pending | — | Applicable |
| **P02** Retention and deletion | — | T-P02 | Pending | — | Applicable |
| **P03** Measure onboarding and coverage | — | T-P03 | Pending | Pending. Agreed partner repository cohort, signed-in onboarding timestamps and baseline duration measurements. | Applicable |
| **P06** Audit actions and manage rollout | — | T-P06 | Pending | — | Applicable |
| **P07** Evaluate triage quality | — | T-P07 | Pending | Pending. Partner security lead and application-owner rankings for the top ten and omitted groups, with elapsed times. | Applicable |
| **P15** Publish operator and user walkthroughs | `fc0a4f97` | T-P15 | Updated user and administrator walkthroughs and added an installed browser contract. Docs validation passed. Partner usability pending. | — | Applicable |

## M2 · Verified production remediation

| Task | Implementation commit | Named tests | Fixture result | Live result or missing evidence | Applicability |
| --- | --- | --- | --- | --- | --- |
| **R11** Assess the running image | `61a0b2d4`, `5a640bae`, `03afc2a1` | T-R11 | Registry fixtures cover immutable platform selection, mismatched bytes and denial. Kubernetes reader fixtures capture eligible replicas. Native package scanning and combined workload assessment pending. | Pending. Read-only ECR registry access and live EKS workload identity, running platform digest and exact-digest SBOM. | Applicable |
| **G07** Bind component observations to the running digest | `03afc2a1` | T-G07-a, T-G07-b | Signed SBOM binding and unknown coverage for other digests exercised locally. Graph persistence and advisory impact joins pending. | — | Applicable |
| **G08** Query advisory impact and review source links | — | T-G08-a, T-G08-b | Pending | — | Applicable |
| **G09** Verify a service rollout | `5a640bae`, `72d1473e` | T-G09-a, T-G09-b | Race-enabled rollout fixtures pass for mixed and full rollout, draining, zero, absent assessment, and the wrong service or container. Production storage and shared view integration pending. | Pending. Deployment read-back for a real fix, including old digest, mixed rollout, complete replacement with matching SBOM and the verification receipt. | Applicable |
| **G10** Reconcile late evidence and rollback | `5a640bae` | T-G10-a, T-G10-b | Race-enabled late delivery, replay, stale scope and rollback fixtures pass. Durable ordering and production reopen events pending. | Pending. Live rollout rollback and coverage-loss evidence with provider observation timestamps. | Applicable |
| **G11** Pilot agent permission evidence | `5a640bae` | T-G11-a, T-G11-b | Independent permissions domain fixtures distinguish configuration, gateway decision and destination outcomes. Production CRM reader pending. | Pending. Independent CRM reader for the designated application principal and update permission. | Applicable |
| **F11** Submit revision-bound fix attempts | `fc0a4f97` | T-F11 | Retained key and same Cloud approval intent exercised. Revision-bound SCM proposals and atomic preconditions pending. | — | Applicable |
| **F12** Draft a deterministic npm update | `fc0a4f97` | T-F12 | Dependency handoff is available. Deterministic draft, source rescan and qualified writer pending. | Pending. Partner Fix writer, designated GitHub repo, reviewed draft URL, same-revision CI/rescan and replacement digest. | Applicable |
| **F13** Track fix history through production | `5a640bae`, `fc0a4f97` | T-F13 | Rollout and run-history integration foundations pass component fixtures. Finding verification history and durable receipts pending. | Pending. Live receipt for merged draft, mixed and complete rollout, stale evidence and rollback for the same finding. | Applicable |
| **P04** Publish advisory PR checks | — | T-P04 | Pending | Pending. Partner repository with separately authorized PR-read and Checks-write capabilities and the advisory check receipt. | Applicable |
| **P08** Track remediation reliability and service cost | — | T-P08 | Pending | Pending. Partner repository sizes, p95 check latency, assessed application cost and approved budgets. | Applicable |
| **P13** Connect the optional Fix writer | — | T-P13 | Pending | Pending. Designated GitHub Fix installation, repository allowlist and revocation/reconnect evidence. | Applicable |
| **P14** Refresh advisory impact | — | T-P14 | Pending | — | Applicable |

## M3 · Repeatable security and engineering workflow

| Task | Implementation commit | Named tests | Fixture result | Live result or missing evidence | Applicability |
| --- | --- | --- | --- | --- | --- |
| **R12** Add curated native code and IaC checks | — | T-R12 | Pending | — | Applicable |
| **R13** Trial customer-run scanning | — | T-R13 | Pending activation | Pending. Private buyer fixture, enrolled producer and captured outbound data, if triggered. | Conditional. Trigger not established for this release. Buyer restricts source egress and authenticated CI intake is available. |
| **G12** Verify build and SBOM attestations | — | T-G12-a, T-G12-b | Pending | Pending. Trusted partner builder/workflow and attested repository, commit, SBOM and deployed digest. | Applicable |
| **G13** Verify effective permissions | `5a640bae` | T-G13-a, T-G13-b | Effective grant and surviving alternate grant fixtures pass. Existing IAM audit now labels attachment scope and effective permissions unknown. Independent provider enrollment pending. | Pending. Authorized CRM and IAM changes and independent read-back, including preserved lookup and parallel grants. | Applicable |
| **G14** Expose scoped MCP reads | `08351980`, `d1be2545` | T-G14-a, T-G14-b | Product MCP finding read matches the composed API in fixtures and refuses a subsequent denied read. Application lineage, rollout verification reads and full revocation matrix pending. | — | Applicable |
| **F14** Review a selective code patch | `fc0a4f97` | T-F14 | One of two code locations can be selected in the preview fixture. Exact selective file write and provider retry pending. | Pending. Qualified code rule and partner GitHub draft with selected files, later explicit addition and exact diff. | Applicable |
| **F15** Compare base-image changes | `fc0a4f97` | T-F15 | Container review and digest verification instructions implemented. Candidate comparison evidence and qualified Dockerfile write pending. | Pending. Partner base-image candidates, trusted Dockerfile source mapping, selected digest, reviewed draft and workload read-back. | Applicable |
| **F16** Review and verify cloud changes | `fc0a4f97`, `5a640bae` | T-F16 | Supervised provider action keeps independent verification pending. General Cloud plan edits, mapped IaC and provider read-back pending. | Pending. Cloud owner and independent reviewer, a provider read-back after execution, and fresh source mapping for the optional IaC writer. | Applicable |
| **E05** Connect one bidirectional tracker | — | T-E05 | Pending | Pending. Partner-selected Jira or Linear project, permission grant and create/update/reconnect receipts. | Applicable |
| **P05** Require checks on selected branches | — | T-P05 | Pending | Pending. Partner branch and ruleset access, required-check identity and documented blocked merge compared with advisory branch. | Applicable |
| **P09** Validate the AI permission workflow | — | T-P09 | Pending | — | Applicable |
| **P10** Verify IaC drift and cloud impact | — | T-P10 | Pending | — | Applicable |

## M4 · Coverage and enterprise evidence

| Task | Implementation commit | Named tests | Fixture result | Live result or missing evidence | Applicability |
| --- | --- | --- | --- | --- | --- |
| **E06** Deliver a scoped team digest | — | T-E06 | Pending | Pending. Partner-selected authorized Slack or Teams destinations for both teams. | Applicable |
| **E07** Reconcile SLA and control reports | — | T-E07 | Pending | — | Applicable |
| **E08** Deliver SIEM events with receipts | — | T-E08 | Pending | Pending. Buyer-selected SIEM destination and delivery/acknowledgement or recovery receipt. | Applicable |
| **E09** Deliver GRC evidence | — | T-E09 | Pending | Pending. Partner-selected Vanta or Drata tenant, control mapping, scope and external evidence receipt. | Applicable |
| **E10** Export software inventories and dispositions | — | T-E10 | Pending activation | Pending. Buyer consumer/schema choice and exact-digest import reconciliation, if triggered. | Conditional. Trigger not established for this release. Buyer names an SBOM consumer, format and version, and specifies whether it needs VEX. |
| **E11** Export AI or cryptographic inventory | — | T-E11 | Pending activation | Pending. Buyer consumer tool and round-trip evidence for each selected BOM, if triggered. | Conditional. Trigger not established for this release. Buyer specifies an AI BOM or cryptographic inventory need and the intended consumer. |
| **E12** Add passive web/API observations and retests | — | T-E12 | Pending activation | Pending. Approved passive source and matching independent partner retest, if triggered. | Conditional. Trigger not established for this release. Buyer requests passive route observations and supplies authorized test traffic or independent retest receipts. |
| **E13** Qualify an additional asset or provider | — | T-E13 | Pending activation | Pending. Selected adapter and positive/incomplete or stale acceptance on designated inventory, if triggered. | Conditional. Trigger not established for this release. Buyer selects one additional asset class or provider adapter. |
| **E14** Qualify an additional supply-chain or scanner source | — | T-E14 | Pending activation | Pending. Selected scanner or feed and end-to-end partner comparison, if triggered. | Conditional. Trigger not established for this release. Buyer selects a blocking supply-chain or incumbent-scanner workflow. |
| **P11** Qualify private transport modes | — | T-P11 | Pending activation | Pending. Designated private transport or offline consumer and revocation or scope-replay receipt, if triggered. | Conditional. Trigger not established for this release. Buyer requires private Git or registry connectivity or signed offline intake for a disconnected site. |
| **P12** Validate the buyer's replacement and price | — | T-P12 | Pending | Pending. Buyer-selected incumbent workflow, representative services, timing and costs, and the customer’s retirement decision. | Applicable |

## Test entry points

Run changed suites through the product and service entry points in the plan. Baseline commands include `npm test`, `npm run typecheck`, `npm run web:shell:test`, `npm run production:combined-e2e:test`, `npm run db:schema:test`, `npm run db:tenant-rls:test`, `npm run graph:neo4j:test`, `npm run proof:nango:oauth:test`, `npm run proof:nango:proxy:test`, `npm run openapi:check`, `npm run openapi:test`, and `npm run docs:check`. Record the command, mapped IDs, actual result and run link or redacted receipt as evidence becomes available.
