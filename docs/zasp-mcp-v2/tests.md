# Test plan for gateway-free MCP on managed devices

The same release should prove three things on Jamf macOS and Intune Windows. A device enrolls from its MDM assignment, the console shows a real tool invocation, and a policy from that screen changes what the client can send. Run the acceptance script separately on each supported client and OS pair. Keep results attached to the package version, application SHA and policy revision. [Architecture](implementation-plan.md) · [Build tasks](tasks.md)

## Automated checks

| ID | Scenario and fixture | Pass condition |
| --- | --- | --- |
| E1 | Valid certificate, device key and current approved roster. Repeat after lost response and during two concurrent enrollments. | One active generation and one scoped credential. A valid retry recovers it. The device comes online without an employee API key or operator step per device. |
| E2 | Clone the shared package. Use an unassigned device, wrong tenant or CA, stale roster, expired/revoked certificate, wrong key or replayed nonce. | Claim fails, with bounded errors and an auditable rejection. No device or token is created on failure. |
| E3 | Token renewal, profile/key rotation, changed user assignment, removal then retry from old device. | Old generation and credential fail after rebind or retirement. Valid renewal restores policy delivery. Pending old evidence follows the documented drain/drop rules. |
| E4 | Page through Jamf or Intune membership, then simulate throttling, an incomplete snapshot and a complete group removal. | Partial reads preserve the last good roster. Refresh failure shows its age and stops new enrollment and renewal at the freshness limit. A confirmed removal retires the assignment. |
| H1 | Claude Code pre/post pair, client-reported error, missing post, tool denied by client, post arriving before pre, duplicate delivery and concurrent sessions. | Exact per-stage deduplication and correct call counts. Missing or contested outcome never becomes a completed call. A denial creates no server result. |
| H2 | Local stdio and remote Streamable HTTP fixtures with same display name, case variants, dots, long/encoded names, embedded delimiters, source overrides or an unrecognized transport. | Exact raw client selector matches only its declared client and tool. Unavailable source stays unknown. Same-name variants appear in preview and there is no route-specific control on a name-only row. |
| H3 | Machine/employee boundary, wrong UID or SID, existing hook merge, partial install, package repair, malformed hook stdin, too-large payload, client version change. | Unsafe or unsupported input fails closed at the ingestion boundary. Monitor mode continues on evaluator unavailability, preserves other managed behavior and surfaces degraded coverage. Keep exact callback behavior qualified on real clients. |
| H4 | Put synthetic canaries in tool arguments, result content, full URL query, path, credentials and user ID. Inspect the spool, DB, API, telemetry and browser. | No raw canary escapes device-local transient decoding. Only approved identifiers and state appear. |
| I1 | Send duplicate batches with fresh request proof, replay nonce, mutate an existing event, post-first batch, cross-device generation and cross-tenant data. | Idempotent retries, atomic rejection on conflicts, zero cross-tenant disclosure, and one contribution per call. Device credential cannot access browser routes. |
| I2 | Query 1,000 simulated devices with 10,000 calls over a mixed client/cohort window and pagination; race retention with retry. | Exact per-window distinct-device counts, stable ordering, bounded request time against indexed scoping and no duplicate contributions. Seed events at time boundaries and prove report loss/staleness is visible. |
| P1 | Two admins write from the same revision. Device changes membership or key while a job signs. Complete the older job last. | One accepted revision, stale conflict for the other admin, and a clear pending state on incomplete work. A stale signed job cannot replace the current bundle. |
| P2 | Use a valid policy, maximum supported bundle, oversize bundle, wrong signature/audience/binding, old revision, time skew and expiry. | Highest valid revision remains active. Oversize input is rejected before signing. Heartbeat reports the actual applied state. Recheck size limits on an installed DB. |
| P3 | Block in monitor and enforce modes, then remove the block with a new revision. Evaluate an existing command or MCP policy before and after. | Monitor emits would-block and allows the harmless call. Enforce denies it before dispatch. Remove block restores the tool wherever other policies allow. Existing restrictions survive. |
| P4 | Take signer, sync endpoint, or broker offline, fill the endpoint queue, then reconnect and retire a device. | Console shows pending and stale status truthfully. Valid cached policy behaves as documented. Expiry, loss and local unavailability are visible. Retired devices cannot ingest or fetch. No request bypasses size and rate limits. |
| U1 | Open endpoint usage with an admin, viewer and another tenant. Apply a rule from the list, race a browser tab, refresh during pending delivery, then roll back. | Viewer sees only authorized scope, write is gated, second tab gets a conflict, refresh restores exact status, and one user action causes distribution. |
| D1 | Upgrade a populated database from the deployed predecessor, inject a transaction failure, retry, then compare with a fresh install. Run the prior API against the upgraded schema. | Existing rows, policy/receipt semantics and tenant fences hold. Migrate then verify reports sealed, intact and current. No destructive reset or baseline rewrite. |

### Commands for the disposable development environment

Use the repo's normal dependency setup. Add the new test files to the focused commands as their tasks land. Run any DB commands against a dedicated disposable PostgreSQL instance using workspace secrets. A suite that skips because its DSN or platform is absent cannot qualify the lane.

```sh
go test -C services/endpoint-agent -race -count=1 ./...
go test -C services/platform -race -count=1 ./endpointprotocol ./migrations/baseline
go test -C services/platform -race -count=1 ./apiserver -run 'Endpoint|PretoolCohort'
npm test -- app/features/sensors/DeviceFleet.test.tsx app/features/sensors/EndpointPolicyCohort.test.tsx app/features/tools/MCPServersView.test.tsx
npm test -- app/features/tools/EndpointMCPUsage.test.tsx app/features/sensors/ManagedDeployments.test.tsx apps/web/api/endpoint-mcp.test.ts app/components/ZaspProductionApp.test.tsx
npm run typecheck
npm run openapi:check
npm run openapi:test
npm run openapi:lint
npm run ui-api:check
bash scripts/test-feature-v2-upgrade.sh --upgrade-only
```

The Chromium fixture checks the running web app against synthetic API responses for the browser journey in U1. To match CI, run `npm run build`, then start the standalone build with `HOST=127.0.0.1 PORT=4173 node dist/standalone/server.js`. In a separate shell run `npm ci --include=dev --ignore-scripts --prefix scripts/ui-review`, then `ZASP_UI_REVIEW_ORIGIN=http://127.0.0.1:4173 node --test scripts/ui-review/endpoint-mcp.test.mjs`. Set `ZASP_CHROMIUM` to the local Chromium binary when it differs from `/usr/bin/chromium`. The fixture defaults to `http://localhost:3077` for a local development server.

Also run the full upgrade rehearsal and its installed service-role tests. For targeted runs, supply the disposable installed test database via the checkout's `ZASP_BASELINE_RELEASE_TEST_DSN` fixture convention and confirm the tests ran. Regenerate OpenAPI and the sealed artifact through the documented workflows when they change. Native Windows requires the existing signed package, PowerShell, DPAPI, and pipe suites on a Windows runner. Native macOS requires the signing, Keychain and UID suites on macOS.

## Live acceptance in Jamf and Intune

Use at least two distinct managed devices per lane. Keep one in the pilot cohort and one as a comparison device outside the policy target. Sign the package with the approved release identity, deploy through the actual MDM tenant, capture the assignment, and verify both enrolled through the same bootstrap process. Verify scope again before enforcing.

1. Install and enroll using the managed group assignment. The app reports the expected device, client version and receipt heartbeat. Observe an employee login before claiming the hooks are active. Exercise both a local stdio test peer and a remote Streamable HTTP test peer without modifying the employee’s MCP configuration for Zasp. Preconfigure the test peers as ordinary MCP destinations on the managed clients.
2. Use a disposable ticket system or synthetic target that exposes **Read test ticket** and **Update test ticket** plus an independent service log and authoritative record readback. Record the before state. Call both under monitor mode. Observe actual target dispatch and the expected update, with matching completed events in the console.
3. From **Tools & MCP → Endpoint usage**, block the update tool for the pilot cohort and wait for its device’s acknowledgment. Invoke the read and update again with distinct test identifiers. The read succeeds. The update is denied at the client. The independent target log records zero matching update dispatches in a bounded observation window, and a separate read shows the record stayed unchanged. Confirm the comparison device still updates its isolated test record under its own scope.
4. Record the tool selector, client version, package digest, scoped device identifier, policy revision, local signed denial and independent target observations. Keep bounded references and avoid customer payloads or credentials. A console policy row, a hook denial or an HTTP success code alone cannot prove the destination effect.
5. Remove the block in the UI. Wait for acknowledgment of a higher revision. Repeat the update and independently confirm it reaches the target and changes the test record. Exercise upgrade and repair, offline use, certificate and token renewal, retirement and uninstall. Dashboard evidence clearly marks devices that are stale or no longer protected.
6. Check system-managed hook precedence against an employee hook that returns `allow` and an employee `disableAllHooks` setting. Check client behavior when the managed hook command fails to start or reaches the client timeout. Collect independent evidence for these scenarios and for losing the local broker connection.

Verify direct destinations using the recorder and the harness launch configuration. If telemetry traverses Zasp, it carries metadata and policy sync only. Existing hooks and SDK transports outside the qualified client path are listed as coverage gaps.

## Pilot gates

Use these as proposed pilot thresholds, with product and fleet owners recording any changes before the measurement run.

- **Correctness.** Every known intended deny has an independent zero-dispatch and unchanged-state result. Every intended allow in the controlled sample succeeds. Confirm on both transports, each certified OS/client pair, and the comparison device.
- **Latency.** Collect at least 100 pre-hook samples per supported lane with process start, local IPC, decision and response included. Target p95 at or below 75 ms for the complete hook and report added workflow time against an equivalent client baseline. Report cold and warm figures independently.
- **Coverage.** Reconcile the known test matrix against the console. Require all active test devices to show enrolled/eligible or a clear reason, at least 95% pre/post correlation for eligible calls with an emitted completion in the monitor sample, and explicit client/route gaps.
- **Delivery.** Target every reachable pilot device acknowledging the intended version within five minutes for publish and rollback. Unreachable devices are listed separately and stay on their previous confirmed status until a fresh report.
- **Usability.** Review monitor-mode would-block counts with the affected team before expanding. Treat each confirmed false block that interrupts the agreed critical workflow as a stop for that cohort. Remove the rule or roll back by publishing a higher revision, then rerun the controlled proof.

Start with Jamf in monitor mode, enforce one harmless tool on the pilot cohort, then roll out by group. Repeat that sequence for Intune. Declare a lane ready only after its signed managed-device and independent destination evidence is attached to the release.
