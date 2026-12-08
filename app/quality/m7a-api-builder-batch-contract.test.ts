import { readFile } from "node:fs/promises";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";

const root = resolve(import.meta.dirname, "../..");
const operations = [
  "listSecurityAgentTemplates", "listSecurityActions", "getSecurityAgentExecutionControls", "setSecurityAgentExecutionControl", "listSecurityAgents", "createSecurityAgent", "getSecurityAgent", "updateSecurityAgent", "deleteSecurityAgent", "getSecurityAgentActivation", "activateSecurityAgent", "simulateSecurityAgent", "runSecurityAgent", "listSecurityAgentRuns", "getSecurityAgentRun", "cancelSecurityAgentRun", "listSecurityAgentApprovals", "getSecurityAgentApproval", "decideSecurityAgentApproval",
] as const;
const mountedOperations = ["listSecurityAgentTemplates", "listSecurityActions", "getSecurityAgentExecutionControls", "setSecurityAgentExecutionControl", "listSecurityAgents", "createSecurityAgent", "getSecurityAgent", "updateSecurityAgent", "deleteSecurityAgent", "getSecurityAgentActivation", "activateSecurityAgent", "simulateSecurityAgent", "runSecurityAgent", "listSecurityAgentRuns", "getSecurityAgentRun", "cancelSecurityAgentRun", "listSecurityAgentApprovals", "getSecurityAgentApproval", "decideSecurityAgentApproval"] as const;
const apiOnlyOperations = [] as const;

describe("M7A audit, API, and builder batch", () => {
  it("publishes the durable definition, activation, simulation, run, cancellation, and approval API", async () => {
    const [openapi, generated] = await Promise.all([
      readFile(resolve(root, "openapi/openapi.yaml"), "utf8"),
      readFile(resolve(root, "apps/web/api/generated.ts"), "utf8"),
    ]);
    expect([...mountedOperations, ...apiOnlyOperations].sort()).toEqual([...operations].sort());
    for (const operation of [...mountedOperations, ...apiOnlyOperations]) {
      expect(openapi).toContain(`operationId: ${operation}`);
      expect(generated).toContain(operation);
    }
  });

  it("ships the generated-client builder, evidence-bound run, and approval surface", async () => {
    const [app, view, routes] = await Promise.all([
      readFile(resolve(root, "app/components/ZaspProductionApp.tsx"), "utf8"),
      readFile(resolve(root, "app/features/securityagents/SecurityAgentsView.tsx"), "utf8"),
      readFile(resolve(root, "app/domain/routes.ts"), "utf8"),
    ]);
    expect(routes).toContain('path: "/protect/security-agents"');
    expect(routes).toContain('path: "/protect/approvals"');
    expect(app).toContain('import { ProductionSecurityAgentsView } from "../features/securityagents/SecurityAgentsView"');
    expect(app).toContain("<ProductionSecurityAgentsView");
    expect(view).toContain("return <SecurityAgentsView");
    expect(view).toContain("<AgentDetail selected={selected} activation={selectedActivation} actions={actions}");
    expect(view).toContain('from "../../../apps/web/api/generated"');
    for (const operation of mountedOperations) expect(view).toContain(operation);
    for (const label of ["Definition template", "Definition name", "Authorized environment", "Step limit", "Runtime seconds", "Temporary-policy seconds", "AI token budget", "Concurrency", "Supported action catalog", "Template controls", "Execution limits", "Definition enabled", "Validate definition", "Enable supervised execution", "Enable autonomous execution", "Simulate and run", "Simulate plan", "Start supervised run", "Start autonomous run", "Security Agent runs", "Pending approvals", "Expected effect", "Cancel run", "Reauthenticate to decide", "Approve", "Reject"]) expect(view).toContain(label);
    expect(view).toContain("Simulation only. This does not execute the proposed steps.");
    expect(view).not.toMatch(/textarea|tool URL|shell command|arbitrary query/i);
  });

  it("completes exactly M7A-60 through M7A-84", async () => {
    const tracker = await readFile(resolve(root, "docs/internal/implementation_status_v1.5.md"), "utf8");
    for (const value of ["| Pending | 0 |", "| In progress | 0 |", "| Complete | 667 |", "| Blocked | 61 |", "`0/0/667/61`", "| M7A | 113 | 0 | 0 | 113 | 0 |"]) expect(tracker).toContain(value);
    const active = tracker.match(/## In progress[\s\S]*?## Complete/)?.[0] ?? "";
    const complete = tracker.match(/## Complete[\s\S]*?## Blocked/)?.[0] ?? "";
    const tasks = Array.from({ length: 25 }, (_, index) => `M7A-${60 + index}`);
    for (const task of tasks) {
      expect(active.match(new RegExp(`^\\| ${task} \\|`, "gm")) ?? []).toHaveLength(0);
      expect(complete.match(new RegExp(`^\\| ${task} \\|`, "gm"))).toHaveLength(1);
    }
  });
});
