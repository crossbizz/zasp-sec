import {parseRedTeamStatusLink} from "./red-team-status-link";
import { parseRecoveryLink } from "./recovery-links";
import { parseAuditExportLink } from "../features/administration/audit-export-resume";
import { addonReceiptLookupPath, addonRegistryPath, scopedAddonFromSearch } from "./addon-links";

export const calibrationLocation = "/protect/guardrails?tab=calibration";
export const addSourceLocation = "/connectors#add-source";
export const deviceFleetLocation = "/integrations/sensors?tab=devices";
export const enrollSensorLocation = "/integrations/sensors?enroll=1";
export const calibrationExportLocation = `${calibrationLocation}#calibration-exports`;
export const gatewayServersLocation = "/inventory/tools?tab=gateway";
export const repositoryInventoryPath = "/inventory/repositories";
export const applicationInventoryPath = "/inventory/applications";

export type ActivityScope = Readonly<{ organizationID: string; workspaceID: string; environmentID: string }>;
export type ActivityKind = "application" | "finding" | "attack_path" | "session" | "audit" | "run" | "test_run" | "attack_lab_run" | "purpose" | "approval" | "policy_draft";
export type ActivityTarget = Readonly<{ kind: ActivityKind; id: string; occurrenceID?: string }>;
const linkedFindingQueues = ["open", "prioritized", "awaiting_context", "verified"] as const;
export type LinkedFindingQueue = typeof linkedFindingQueues[number];
export type ActivityLinkResult = { state: "none" | "invalid" | "scope_mismatch" } | { state: "selected"; target: ActivityTarget }
  | { state: "finding_queue"; queue: LinkedFindingQueue } | { state: "finding_application"; applicationID: string };

const routes: Record<ActivityKind, string> = {
  purpose: "/policies",
  approval: "/protect/approvals",
  policy_draft: "/policies",
  application: applicationInventoryPath,
  finding: "/violations",
  attack_path: "/exposure/attack-paths",
  session: "/investigate/sessions",
  audit: "/administration/audit-log",
  run: "/protect/security-agents",
  test_run: "/red-team/results",
  attack_lab_run: "/test/attack-lab",
};
const productID = /^pid_[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$(?![\s\S])/;
const draftID = /^policy-(?:mcp|studio)-[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$(?![\s\S])/;
const keys = ["entity_id", "organization_id", "workspace_id", "environment_id"] as const;
const identitySectionLocations = new Set(
  ["members", "roles", "provider", "groups"].map(section => `/administration/identity-access#identity-${section}`),
);
const inventoryRoutes = new Set(["/discovery/assets", "/inventory/tools", repositoryInventoryPath, "/identities", "/inventory/runtimes"]);
function validScope(scope: ActivityScope): boolean {
  return [scope.organizationID, scope.workspaceID, scope.environmentID].every(value => productID.test(value));
}

export function activityLink(target: ActivityTarget, scope: ActivityScope): string {
  const path = routes[target.kind];
  if (typeof path !== "string" || !(target.kind === "policy_draft" ? draftID : productID).test(target.id) || !validScope(scope)) throw new TypeError("Invalid scoped activity target");
  const params = new URLSearchParams({ [target.kind === "policy_draft" ? "draft_id" : "entity_id"]: target.id, organization_id: scope.organizationID, workspace_id: scope.workspaceID, environment_id: scope.environmentID });
  if (target.occurrenceID !== undefined) {
    if (target.kind !== "finding" || !productID.test(target.occurrenceID)) throw new TypeError("Invalid scoped finding occurrence");
    params.set("occurrence_id", target.occurrenceID);
  }
  return `${path}?${params}`;
}

export function findingQueueLink(queue: LinkedFindingQueue, scope: ActivityScope): string {
  if (!linkedFindingQueues.includes(queue) || !validScope(scope)) throw new TypeError("Invalid scoped finding queue");
  return `${routes.finding}?${new URLSearchParams({ queue, organization_id: scope.organizationID, workspace_id: scope.workspaceID, environment_id: scope.environmentID })}`;
}

export function findingApplicationLink(applicationID: string, scope: ActivityScope): string {
  if (!productID.test(applicationID) || !validScope(scope)) throw new TypeError("Invalid scoped application drill-down");
  return `${routes.finding}?${new URLSearchParams({ application_id: applicationID, organization_id: scope.organizationID, workspace_id: scope.workspaceID, environment_id: scope.environmentID })}`;
}

// Parse only canonical relative locations. URL normalization must not turn
// an external, encoded or ambiguous input into a trusted product destination.
// This validates navigation context, not record existence or authorization.
export function parseActivityLink(location: string, scope: ActivityScope & { principalID?: string }): ActivityLinkResult {
  const invalid: ActivityLinkResult = { state: "invalid" };
  if (!validScope(scope)) return invalid;
  const recordStatus=parseRedTeamStatusLink(location,[scope.principalID,scope.organizationID,scope.workspaceID,scope.environmentID].join("/"));
  if(recordStatus.state==="selected")return {state:"none"};
  if(recordStatus.state==="invalid"||recordStatus.state==="scope_mismatch")return {state:recordStatus.state};
  const recovery = parseRecoveryLink(location, scope);
  if (recovery.state === "selected") return {state: "none"};
  if (recovery.state !== "none") return recovery;
  const auditExport = parseAuditExportLink(location, scope.principalID ? { ...scope, principalID: scope.principalID } : null);
  if (auditExport.state === "selected") return { state: "none" };
  if (auditExport.state !== "none") return auditExport;
  if (location === calibrationLocation || location === calibrationExportLocation) return { state: "none" };
  if (location === addSourceLocation || location === enrollSensorLocation || location === deviceFleetLocation || location === "/administration/ai-controls#model-qualifications") return { state: "none" };
  if (location === addonRegistryPath || location === addonReceiptLookupPath || location === gatewayServersLocation) return { state: "none" };
  if (identitySectionLocations.has(location)) return { state: "none" };
  if (!/^\/(?:[a-z0-9/-]*)(?:\?[^?#]*)?$(?![\s\S])/.test(location) || location.startsWith("//") || location.includes("//")) return invalid;
  const separator = location.indexOf("?");
  if (separator < 0) return { state: "none" };
  const path = location.slice(0, separator);
  const query = location.slice(separator + 1);
  // These product surfaces own their existing inventory selector. Delegate only
  // its exact canonical form; mixed or encoded activity keys must still fail.
  if (inventoryRoutes.has(path) && query.startsWith("inventory=") && productID.test(query.slice("inventory=".length))) return { state: "none" };
  if (path === "/integrations/sensors" && query.startsWith("device=") && productID.test(query.slice("device=".length))) return { state: "none" };
  if (path === "/inventory/tools") {
    if (query.startsWith("addon=") && productID.test(query.slice("addon=".length))) return { state: "none" };
    const addon = scopedAddonFromSearch(query, scope.environmentID);
    if (addon?.state === "foreign") return { state: "scope_mismatch" };
    if (addon?.state === "selected" || addon?.state === "version") return { state: "none" };
  }
  const entries = query.split("&").map(part => part.split("="));
  const isDraft = path === "/policies" && entries.some(([key]) => key === "draft_id");
  const isFindingQueue = path === routes.finding && entries.some(([key]) => key === "queue");
  const isFindingApplication = path === routes.finding && entries.some(([key]) => key === "application_id");
  if (isFindingQueue && isFindingApplication) return invalid;
  const hasOccurrence = path === routes.finding && entries.some(([key]) => key === "occurrence_id");
  if (hasOccurrence && (isFindingQueue || isFindingApplication)) return invalid;
  const kind = isDraft ? "policy_draft" : (Object.keys(routes) as ActivityKind[]).find(value => routes[value] === path);
  if (!kind) return invalid;
  const validEntry = ([key, value, extra]: string[]) => {
    if (extra !== undefined || !value) return false;
    if (isDraft && key === "draft_id") return draftID.test(value);
    if (isFindingQueue && key === "queue") return linkedFindingQueues.includes(value as LinkedFindingQueue);
    if (isFindingApplication && key === "application_id") return productID.test(value);
    if ((isDraft || isFindingQueue || isFindingApplication) && key === "entity_id") return false;
    return (keys.some(allowed => key === allowed) || (hasOccurrence && key === "occurrence_id")) && productID.test(value);
  };
  const keyCount = hasOccurrence ? keys.length + 1 : keys.length;
  if (entries.length !== keyCount || !entries.every(validEntry)) return invalid;
  const values = new Map(entries.map(([key, value]) => [key, value]));
  if (values.size !== keyCount) return invalid;
  if (values.get("organization_id") !== scope.organizationID || values.get("workspace_id") !== scope.workspaceID || values.get("environment_id") !== scope.environmentID) return { state: "scope_mismatch" };
  if (isFindingQueue) return { state: "finding_queue", queue: values.get("queue") as LinkedFindingQueue };
  if (isFindingApplication) return { state: "finding_application", applicationID: values.get("application_id")! };
  return { state: "selected", target: { kind, id: values.get(isDraft ? "draft_id" : "entity_id")!,
    ...(hasOccurrence ? { occurrenceID: values.get("occurrence_id")! } : {}) } };
}
