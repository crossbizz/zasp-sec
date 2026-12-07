import { fixPath } from "../features/risk/fix-links";
import { applicationInventoryPath, repositoryInventoryPath } from "./activity-links";

export const planPath = "/administration/plan";
export const samplePath = "/sample";

// The sidebar follows the order a security team works in: see what exists,
// see what is wrong with it, test it, protect it, investigate, then the
// plumbing (sources and settings).
export const productionRoutes = [
  { path: "/", label: "Overview", capability: "inventory.read", group: "" },
  { path: applicationInventoryPath, label: "Applications", capability: "inventory.read", group: "Inventory" },
  { path: "/discovery/assets", label: "Agents", capability: "inventory.read", group: "Inventory" },
  { path: repositoryInventoryPath, label: "Repositories", capability: "inventory.read", group: "Inventory" },
  { path: "/inventory/tools", label: "Tools & MCP", capability: "inventory.read", group: "Inventory" },
  { path: "/identities", label: "Identities", capability: "inventory.read", group: "Inventory" },
  { path: "/inventory/runtimes", label: "Runtimes", capability: "inventory.read", group: "Inventory" },
  { path: "/violations", label: "Findings", capability: "findings.read", group: "Risk" },
  { path: fixPath, label: "Fix", capability: "findings.read", group: "Risk" },
  { path: "/exposure/attack-paths", label: "Attack Paths", capability: "attack-paths.read", group: "Risk" },
  { path: "/compliance/evidence", label: "Compliance", capability: "compliance.read", group: "Risk" },
  { path: "/red-team/results", label: "Red Team", capability: "red-team.read", group: "Test" },
  { path: "/test/attack-lab", label: "Attack Lab", capability: "red-team.read", group: "Test" },
  { path: "/policies", label: "Policies", capability: "policies.read", group: "Protect" },
  { path: "/protect/guardrails", label: "Guardrails", capability: "policies.read", group: "Protect" },
  { path: "/protect/security-agents", label: "Security agents", capability: "security-agents.read", group: "Protect" },
  { path: "/protect/approvals", label: "Approvals", capability: "security-agents.read", group: "Protect" },
  { path: "/investigate/sessions", label: "Sessions", capability: "sessions.read", group: "Investigate" },
  { path: "/administration/audit-log", label: "Audit Log", capability: "audit.read", group: "Investigate" },
  { path: "/connectors", label: "Integrations", capability: "integrations.read", group: "Sources" },
  { path: "/integrations/sensors", label: "Sensors", capability: "sensors.read", group: "Sources" },
  { path: planPath, label: "Plan & usage", capability: "organization.plan.read", group: "Settings" },
  { path: samplePath, label: "Sample data", capability: "organization.plan.read", group: "Settings" },
  { path: "/administration/identity-access", label: "Identity & Access", capability: "identity.manage", group: "Settings" },
  { path: "/administration/api-access", label: "API Access", capability: "api-access.manage", group: "Settings" },
  { path: "/administration/data-retention", label: "Data & Retention", capability: "compliance.read", group: "Settings" },
  { path: "/administration/ai-controls", label: "AI & Models", capability: "compliance.read", group: "Settings" },
  { path: "/administration/recovery", label: "Recovery", capability: "recovery.read", group: "Settings" },
  { path: "/administration/external-data-flows", label: "External Data Flows", capability: "system.read", group: "Settings" },
  { path: "/administration/system-health", label: "System Health", capability: "system.read", group: "Settings" },
] as const;

export type ConsoleFeature = (typeof productionRoutes)[number]["path"];

export function isConsoleFeature(value: unknown): value is ConsoleFeature {
  return productionRoutes.some(({ path }) => path === value);
}
