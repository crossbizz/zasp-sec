# Prompt to implement Zasp MCP v2

Copy the text below into the AI coding tool with access to the Zasp repository. Attach this directory or make it available in the checkout.

---

Implement the full gateway-free managed MCP workflow for Zasp under the design in `docs/zasp-mcp-v2/implementation-plan.md`. Read `tasks.md` and `tests.md` in that directory. Start from current `origin/main`, follow the repository's instructions, and use an isolated branch or worktree for code changes. Inspect the existing paths rather than assuming the planning commit is current.

**Customer outcome**

IT assigns Zasp to a Jamf or Intune group. Eligible devices enroll automatically. Employees keep their current MCP servers, URLs, credentials and clients. Security opens **Tools & MCP → Endpoint usage**, sees which MCP tools were actually used, and publishes or removes a block from that view. The endpoint checks the rule before a managed client sends the call. The console shows when each device acknowledged the signed revision and whether it later recorded a denial. MCP calls continue directly to the existing server whenever the policy allows them.

**Build in this order**

1. **Jamf and Claude Code first.** Pin specific supported macOS and Claude Code versions. Prove pre and post hook contracts and the managed settings install with the real client. Implement automated certificate-backed device enrollment for an approved group using stable managed identity and proof of possession of the local device signing key.
2. **Usage and UI.** Normalize signed pre/post metadata, correlate by stable call ID, ingest with existing machine proof and tenant fences, and show actual tool usage separately from configuration and attempts. Keep outcomes unknown without usable post evidence. Add the authenticated UI and device drilldown.
3. **Local policy.** Add the browser intent action, durable per-device signing and delivery, monotonic policy acknowledgment and scoped pre-tool decisions. A signed denial occurs before the tool can dispatch. A second browser action removes the exact block with a higher revision. Preserve prior managed controls and their failure semantics. Treat device acknowledgments, local decisions and destination evidence as distinct.
4. **Intune and Claude Code.** Package the signed Windows endpoint, configure DPAPI and the SID-bound broker, and exercise the full acceptance path on an Intune-managed group. Share normalization and policy contracts with macOS. Use the same release gates. Qualify Codex on macOS as a compatibility milestone after the reference Claude workflow works; clearly label any client or path that lacks pilot evidence.
5. **Release evidence and docs.** Ship additive schema and application changes compatible with already enrolled devices, the MDM artifacts, and operational docs. Extend live receipt gates. Validate fresh install, installed upgrade and service-role paths on a disposable database.

Carry forward the constraints in the plan. Reuse the Go endpoint broker, existing signed transport, API authorization, job and audit infrastructure, and React Tools & MCP and Sensors views. Keep the new event and policy audiences versioned and preserve existing endpoint receipt and policy semantics.

Treat a client tool name as an exact scoped selector. A same-name alias can cover multiple origins, so make its scope visible during review. Record client-reported completion separately from external effects. Do not warehouse prompts, tool arguments, results, full URLs, credentials or raw user identifiers. Keep managed bootstrap private keys and tokens out of shared installers and scripts. Issue one scoped device credential and require signed requests. Isolate the policy issuer from the browser and normal API process.

For each task, add the failing test first, implement the smallest complete behavior, run that task's checks and the neighboring regression tests, and record the evidence. Use the repo's release and migration workflow for the PostgreSQL changes. Keep authorization coverage, OpenAPI and UI contract checks current. If the current code contradicts a path or interface in the plan, preserve the documented security and product behavior and update the plan with the corrected mapping.

Complete the simulated and native tests that can run in the workspace. Stage the managed pilot if the authorized signing material and staging MDM tenants are available. Verify allowed, blocked and rolled-back operations with an independent destination recorder through the client's original MCP connection. Report unavailable managed environments or hardware as a specific external blocker and mark their lane pending. Do not reuse production credentials, make destructive database changes, or claim a signed live result from fixtures. Enable enforcement in managed staging only within the assigned test cohort. Production rollout requires separate authorization.

Deliver reviewable code, tests, migration artifacts, managed Mac and Windows deployment assets, rollout and rollback instructions, and a final table of completed versus pending managed lanes with test commands, package versions, evidence references and remaining blockers. End with the exact UI path an IT admin and a security operator will follow.

---
