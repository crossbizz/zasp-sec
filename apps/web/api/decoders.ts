import type { AgentEvidencePackResponse, AgentMutation, AgentSessionPage, AttackLabAttempt, AttackLabPreflight, AttackLabRun, AttackLabRunDetail, AttackLabRunPage, AttackPath, AttackPathPage, BreakOptionPage, CapabilityPage, ConnectorManifest, Finding, FindingPage, HomeSummary, Integration, IntegrationAuthorization, IntegrationFreshness, IntegrationSchedule, IntegrationSetupStatus, IntegrationSync, IntegrationSyncPage, InventoryDetail, InventoryPage, InventoryRecord, InventorySourceObservation, InventorySummary, Policy, PolicyRollout, PolicySimulation, RecoveryBackup, RecoveryCounts, RecoveryRestore, RelationshipPage, RuntimeDecision, SearchResultPage, SecurityAction, SecurityActionPage, SecurityAgentActivationState, SecurityAgentApproval, SecurityAgentApprovalPage, SecurityAgentDefinition, SecurityAgentExecutionControl, SecurityAgentExecutionControlResult, SecurityAgentExecutionControls, SecurityAgentPage, SecurityAgentRun, SecurityAgentRunClosed, SecurityAgentRunClosure, SecurityAgentRunDetail, SecurityAgentRunPage, SecurityAgentSimulation, SecurityAgentTemplate, Sensor, SensorCoverage, SensorEnrollment, SensorPage, SessionBootstrap, SessionCallbackResult, SessionScope, SessionScopePage, TestAttempt, TestProbeCatalog, TestSchedule, TestDefinition, TestDefinitionPage, TestRun, TestRunDetail, TestRunPage, WorkflowMutationReceipt, WorkflowMutationReceiptPage } from "./generated";

import { validateSecurityAgentExportSelections } from "./security-agent-export-decoders";

import { decodeOrderedSecurityAgentRunDetail, hasOrderedSecurityAgent } from "./ordered-security-agent";
export { decodeOrderedSecurityAgentApproval, decodeSecurityAgentCancellation, decodeSecurityAgentManualRunInput } from "./ordered-security-agent";
import { decodeSecurityAgentTriggerRules } from "./security-agent-trigger-rules";
import type { DiscoveryCompletion, DiscoveryFlow, DiscoveryStartResult, OrganizationPlan, OrganizationPlanCapabilities } from "./generated";
import type { CodeCloudApplication, CodeCloudApplicationDetail, CodeCloudApplicationPage, GitHubRepositoryAssessmentInput, GitHubRepositoryAssessmentReceipt, GitHubRepositoryCoverageList } from "./generated";
import type { FindingOccurrenceActionReceipt } from "./generated";
import { findingBuckets, findingPriorities, findingSurfaces, findingTypes, isGroupedFinding, type FindingQueuePage } from "./finding-queue";

const PRODUCT_ID = /^pid_[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const DATE_TIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$/;
const CURSOR = /^(?:[A-Za-z0-9_-]{4})*(?:[A-Za-z0-9_-][AQgw]|[A-Za-z0-9_-]{2}[AEIMQUYcgkosw048])?$/;
const IDEMPOTENCY_KEY = /^[A-Za-z0-9][A-Za-z0-9._:-]{15,127}$/;
const POLICY_ID = /^policy-[a-z0-9][a-z0-9-]{0,120}$/;
const AWS_ROLE_ARN = /^arn:aws:iam::[0-9]{12}:role\/[A-Za-z0-9+=,.@_/-]{1,128}$/;
const AWS_EXTERNAL_ID_REFERENCE = /^ref:aws\/external-id\/[A-Za-z0-9][A-Za-z0-9._-]{7,127}$/;
const AWS_REGION = /^[a-z]{2}-[a-z]+-[1-9][0-9]?$/;
const KUBERNETES_CONNECTION_REFERENCE = /^ref:kubernetes\/connection\/[A-Za-z0-9][A-Za-z0-9._-]{7,127}$/;
// The providers discovery collects from, and the ones authorized by a
// reference to customer material instead of a browser OAuth flow.
// saas is the generic provider of every SaaS platform read through a Nango
// connection; the platform is data (configuration.platform), not a provider.
const DISCOVERY_PROVIDERS = ["aws", "kubernetes", "github", "okta", "microsoft", "salesforce", "saas", "gcp"] as const;
const REFERENCE_AUTHORIZED_PROVIDERS = ["aws", "kubernetes", "microsoft", "salesforce", "saas", "gcp"] as const;
// Google Cloud: the organization, folder or project to read, and how the
// customer's read-only service account is reached (workload identity
// federation with an audience, a key held by reference, or Nango).
const GCP_SCOPE = /^(organizations\/[1-9][0-9]{0,18}|folders\/[1-9][0-9]{0,18}|projects\/[a-z][a-z0-9-]{4,28}[a-z0-9])$/;
const GCP_FEDERATION_REFERENCE = /^ref:gcp\/workload-identity\/[a-z][a-z0-9-]{4,28}[a-z0-9]\/[a-z][a-z0-9-]{4,28}[a-z0-9]$/;
const GCP_KEY_REFERENCE = /^ref:gcp\/service-account-key\/[a-z0-9][a-z0-9._-]{7,127}$/;
const GCP_AUDIENCE = /^\/\/iam\.googleapis\.com\/projects\/[1-9][0-9]{0,18}\/locations\/global\/workloadIdentityPools\/[a-z][a-z0-9-]{2,30}[a-z0-9]\/providers\/[a-z][a-z0-9-]{2,30}[a-z0-9]$/;
const SAAS_PLATFORM = /^[a-z][a-z0-9_]{1,31}$/;
const SAAS_TENANT_ID = /^[A-Za-z0-9][A-Za-z0-9._-]{0,94}$/;
const SAAS_SUBJECT = /^[a-z][a-z0-9_]{1,31}\/[A-Za-z0-9][A-Za-z0-9._-]{0,94}$/;
const NANGO_CONNECTION_REFERENCE = /^ref:nango\/connection\/[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const MICROSOFT_GUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const MICROSOFT_CLIENT_SECRET_REFERENCE = /^ref:microsoft\/client-secret\/[a-z0-9][a-z0-9._-]{7,127}$/;
const MICROSOFT_DATAVERSE_URL = /^https:\/\/[a-z0-9][a-z0-9-]{0,62}\.crm[0-9]{0,2}\.dynamics\.com$/;
const SALESFORCE_INSTANCE_URL = /^https:\/\/[a-z0-9][a-z0-9-]{0,62}(\.[a-z0-9][a-z0-9-]{0,62}){0,3}\.my\.salesforce\.com$/;
const SALESFORCE_ORGANIZATION_ID = /^00D[A-Za-z0-9]{15}$/;
const SALESFORCE_CLIENT_ID = /^[!-~]{16,256}$/;
const SALESFORCE_CLIENT_SECRET_REFERENCE = /^ref:salesforce\/client-secret\/[a-z0-9][a-z0-9._-]{7,127}$/;
const SENSOR_TOKEN = /^zasp_sensor_v1\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}$/;
const SEVEN_DAYS_MS = 7 * 24 * 60 * 60 * 1000;

export type Decoder<T> = (value: unknown) => T;

const planCapabilities = [
  "discovery", "posture", "outbound_invitations", "corporate_sso", "generated_evidence_packs",
  "framework_views", "audit_views", "managed_endpoints", "hosted_runtime", "scheduled_testing", "hosted_code_assessment",
] as const satisfies readonly (keyof OrganizationPlanCapabilities)[];

export function decodeDiscoveryStart(value: unknown): DiscoveryStartResult {
  const record = exactRecord(value, ["redirect_url"]);
  boundedString(record.redirect_url, 1, 4096);
  const target = new URL(record.redirect_url);
  if (target.protocol !== "https:" || target.username || target.password || target.hash) fail();
  return value as DiscoveryStartResult;
}

export function decodeDiscoveryFlow(value: unknown): DiscoveryFlow {
  const record = exactRecord(value, ["status", "organizations", "can_create"], ["retry_after_seconds"]);
  enumValue(record.status, ["verify", "choose_organization", "provisioning", "ready"]);
  if (typeof record.can_create !== "boolean") fail();
  if (record.status === "provisioning") boundedInteger(record.retry_after_seconds, 1, 600);
  else if (record.retry_after_seconds !== undefined) fail();
  const seen = new Set<string>();
  for (const item of array(record.organizations, 1000)) {
    const organization = exactRecord(item, ["id", "name"]);
    productID(organization.id);
    printableString(organization.name, 1, 256);
    if (seen.has(organization.id)) fail();
    seen.add(organization.id);
  }
  if (record.status === "verify" && (seen.size > 0 || record.can_create)) fail();
  return value as DiscoveryFlow;
}

export function decodeDiscoveryCompletion(value: unknown): DiscoveryCompletion {
  const record = exactRecord(value, ["status"], ["next_path", "retry_after_seconds"]);
  if (record.status === "ready") {
    if (record.next_path !== "/" || record.retry_after_seconds !== undefined) fail();
  } else if (record.status === "provisioning") {
    if (record.next_path !== undefined) fail();
    boundedInteger(record.retry_after_seconds, 1, 600);
  } else fail();
  return value as DiscoveryCompletion;
}

export function decodeOrganizationPlan(value: unknown, expectedOrganizationID: string): OrganizationPlan {
  const record = exactRecord(value, ["organization_id", "tier", "status", "starts_at", "ends_at", "limits", "usage", "capabilities"]);
  productID(record.organization_id);
  if (record.organization_id !== expectedOrganizationID) fail();
  if (record.tier !== null) enumValue(record.tier, ["free", "startup", "enterprise"]);
  enumValue(record.status, ["active", "legacy", "expired", "missing"]);
  for (const time of [record.starts_at, record.ends_at]) {
    if (time !== null && (typeof time !== "string" || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/.test(time) || Number.isNaN(Date.parse(time)))) fail();
  }
  const limits = exactRecord(record.limits, ["discovery_connections", "workspaces", "environments", "sync_interval_seconds", "sync_history_days"]);
  const usage = exactRecord(record.usage, ["active_connections", "reserved_connections", "workspaces", "environments"]);
  for (const count of [...Object.values(limits), ...Object.values(usage)]) boundedInteger(count, 0, Number.MAX_SAFE_INTEGER);
  const capabilities = exactRecord(record.capabilities, planCapabilities);
  for (const value of Object.values(capabilities)) {
    const capability = exactRecord(value, ["enabled"], ["reason"]);
    if (capability.enabled === false) enumValue(capability.reason, ["plan_required", "scope_not_configured", "release_unavailable"]);
    else if (capability.enabled !== true || capability.reason !== undefined) fail();
  }
  return value as OrganizationPlan;
}

export function decodeSessionCallbackResult(value: unknown): SessionCallbackResult {
  const record = exactRecord(value, ["return_to"]);
  boundedString(record.return_to, 1, 2048);
  if (!record.return_to.startsWith("/") || record.return_to.startsWith("//") || record.return_to.includes("\\") || record.return_to.includes("\n") || record.return_to.includes("\r")) fail();
  return value as SessionCallbackResult;
}

export function decodeSessionBootstrap(value: unknown): SessionBootstrap {
  const record = exactRecord(value, ["principal", "organization_id", "workspace_id", "environment_id", "permissions", "capabilities", "csrf_token", "fresh_auth_expires_at", "correlation_id"]);
  const principal = exactRecord(record.principal, ["id", "organization_id", "organization_reference", "member_reference", "role", "active"], ["display_name", "email"]);
  productID(principal.id); productID(principal.organization_id);
  boundedString(principal.organization_reference, 2, 128); boundedString(principal.member_reference, 2, 128); boundedString(principal.role, 1, 64);
  if (typeof principal.active !== "boolean") fail();
  if (principal.display_name !== undefined) printableString(principal.display_name, 1, 256);
  if (principal.email !== undefined) printableString(principal.email, 3, 254);
  for (const key of ["organization_id", "workspace_id", "environment_id", "correlation_id"] as const) productID(record[key]);
  stringArray(record.permissions, 32); stringArray(record.capabilities, 128);
  boundedString(record.csrf_token, 32, 256);
  dateTime(record.fresh_auth_expires_at);
  return value as SessionBootstrap;
}

export function decodeSessionScopePage(value: unknown): SessionScopePage {
  const record = exactRecord(value, ["items"]); const items = array(record.items, 100);
  for (const item of items) decodeSessionScope(item);
  return value as SessionScopePage;
}

export function decodeSensor(value: unknown): Sensor {
  const record = exactRecord(value, ["id", "name", "kind", "mode", "state", "version", "token_expires_at", "last_heartbeat_at", "created_at", "updated_at"], ["runtime_sensor_id"]);
  decodeSensorFields(record);
  return value as Sensor;
}

export function decodeSensorEnrollment(value: unknown): SensorEnrollment {
  const record = exactRecord(value, ["id", "name", "kind", "mode", "state", "version", "token_expires_at", "last_heartbeat_at", "created_at", "updated_at", "token"], ["runtime_sensor_id", "enrollment_binding"]);
  decodeSensorFields(record);
  if ("enrollment_binding" in record && (typeof record.enrollment_binding !== "string" || !/^[0-9a-f]{64}$/.test(record.enrollment_binding))) fail();
  if (typeof record.token !== "string" || record.token.length !== 81 || !SENSOR_TOKEN.test(record.token) || record.token_expires_at === null || record.state === "revoked") fail();
  return value as SensorEnrollment;
}

export function decodeBoundSensorEnrollment(value: unknown): SensorEnrollment & { readonly enrollment_binding: string } {
  const decoded = decodeSensorEnrollment(value);
  if (typeof decoded.enrollment_binding !== "string") fail();
  return decoded as SensorEnrollment & { readonly enrollment_binding: string };
}

export function decodeSensorPage(value: unknown): SensorPage {
  const record = exactRecord(value, ["items", "page_info"]); const items = array(record.items, 100); let prior = "";
  for (const item of items) { const decoded = decodeSensor(item); if (prior !== "" && decoded.id <= prior) fail(); prior = decoded.id; }
  decodePageInfo(record.page_info);
  return value as SensorPage;
}

export function decodeSensorCoverage(value: unknown, expectedSensorID?: string): SensorCoverage {
  const record = exactRecord(value, ["sensor_id", "supported", "status", "last_heartbeat", "kernel", "btf", "capabilities", "event_rate", "drops"]);
  productID(record.sensor_id); if (expectedSensorID !== undefined && record.sensor_id !== expectedSensorID) fail();
  if (typeof record.supported !== "boolean" || typeof record.btf !== "boolean") fail();
  enumValue(record.status, ["pending", "healthy", "degraded", "offline", "revoked"]);
  nullableDateTime(record.last_heartbeat); printableString(record.kernel, 0, 128);
  boundedInteger(record.event_rate, 0, 1_000_000_000); boundedInteger(record.drops, 0, 1_000_000_000);
  const capabilities = array(record.capabilities, 32); let prior = "";
  for (const capability of capabilities) { enumValue(capability, ["file", "network", "process", "runtime", "syscall"]); if ((capability as string) <= prior) fail(); prior = capability as string; }
  return value as SensorCoverage;
}

function decodeSensorFields(record: Record<string, unknown>): void {
  if ("runtime_sensor_id" in record) { productID(record.runtime_sensor_id); if (record.kind !== "otlp" || record.runtime_sensor_id === record.id) fail(); }
  productID(record.id); printableString(record.name, 1, 128); enumValue(record.kind, ["tetragon", "otlp"]); enumValue(record.mode, ["metadata_only", "full"]); enumValue(record.state, ["pending", "active", "degraded", "revoked"]); positiveInteger(record.version);
  nullableDateTime(record.token_expires_at); nullableDateTime(record.last_heartbeat_at); dateTime(record.created_at); dateTime(record.updated_at);
  const created = Date.parse(record.created_at as string); const updated = Date.parse(record.updated_at as string);
  if (updated < created || record.last_heartbeat_at !== null && Date.parse(record.last_heartbeat_at as string) < created) fail();
  const hasToken = record.token_expires_at !== null;
  if ((record.state === "revoked") === hasToken || hasToken && Date.parse(record.token_expires_at as string) <= created) fail();
}

export function decodeInventoryPage(value: unknown): InventoryPage {
  const record = exactRecord(value, ["items", "page_info"]); const items = array(record.items, 100); let prior = "";
  for (const item of items) { const summary = decodeInventorySummary(item); if (prior !== "" && summary.id <= prior) fail(); prior = summary.id; }
  decodePageInfo(record.page_info);
  return value as InventoryPage;
}

export function decodeInventorySummary(value: unknown): InventorySummary {
  const required = ["id", "name", "kind", "owner", "team", "tags", "evidence_id", "confidence_basis_points", "first_seen", "last_seen", "observed_at", "fresh_until", "freshness_state", "version", "provider", "source_kind", "discovery", "management_state", "last_activity_at", "activity_state"];
  const record = exactRecord(value, required, ["attribution"]);
  decodeInventoryDiscovery(record);
  decodeInventoryActivity(record);
  if ("attribution" in record) decodeInventoryAttribution(record);
  productID(record.id); boundedString(record.name, 1, 256); enumValue(record.kind, ["asset", "agent", "tool", "identity", "runtime"]);
  boundedString(record.owner, 0, 128); boundedString(record.team, 0, 128); stringArray(record.tags, 32, 64); productID(record.evidence_id); boundedInteger(record.confidence_basis_points, 1, 10000); positiveInteger(record.version);
  for (const key of ["first_seen", "last_seen", "observed_at", "fresh_until"] as const) dateTime(record[key]);
  if (Date.parse(record.last_seen as string) < Date.parse(record.first_seen as string) || Date.parse(record.fresh_until as string) <= Date.parse(record.observed_at as string)) fail();
  enumValue(record.freshness_state, ["fresh", "stale"]);
  const tags = record.tags as readonly string[]; for (let index = 1; index < tags.length; index += 1) if (tags[index] <= tags[index - 1]) fail();
  return value as InventorySummary;
}

const INVENTORY_LOCATION_KINDS = ["aws_account", "gcp_project", "gcp_scope", "github_repository", "github_organization", "kubernetes_namespace", "kubernetes_cluster", "microsoft_subscription", "power_platform_environment", "microsoft_tenant", "okta_tenant", "salesforce_org", "saas_workspace"];
const INVENTORY_CREATOR_SOURCES = ["annotation", "audit_log", "cloudtrail", "codeowners", "label", "provider_record"];

// Where the object lives, which integration found it and, for an agent, who
// created it. Only an agent has a creator or a suggestion; a suggestion is
// absent once a person assigned the owner, or the team, and a suggested owner
// is always the creator.
function decodeInventoryAttribution(record: Record<string, unknown>): void {
  const attribution = exactRecord(record.attribution, ["location", "integration", "creator", "suggested_owner", "suggested_team"]);
  if (attribution.location !== null) { const location = exactRecord(attribution.location, ["kind", "id", "label"]); enumValue(location.kind, INVENTORY_LOCATION_KINDS); printableString(location.id, 1, 512); printableString(location.label, 1, 256); }
  if (attribution.integration !== null) { const integration = exactRecord(attribution.integration, ["id", "name"]); productID(integration.id); printableString(integration.name, 1, 128); }
  if (record.kind !== "agent") { if (attribution.creator !== null || attribution.suggested_owner !== null || attribution.suggested_team !== null) fail(); return; }
  let creator: Record<string, unknown> | null = null;
  if (attribution.creator !== null) {
    creator = exactRecord(attribution.creator, ["identity", "created_at", "source"]);
    if (typeof creator.identity !== "string" || !/^[A-Za-z0-9@][A-Za-z0-9._%+@:/=-]{0,253}$/.test(creator.identity)) fail();
    nullableDateTime(creator.created_at); enumValue(creator.source, INVENTORY_CREATOR_SOURCES);
  }
  if (attribution.suggested_owner !== null) {
    const owner = exactRecord(attribution.suggested_owner, ["value", "source"]);
    printableString(owner.value, 1, 128);
    if (record.owner !== "" || creator === null || owner.value !== creator.identity || owner.source !== creator.source) fail();
  }
  if (attribution.suggested_team !== null) {
    const team = exactRecord(attribution.suggested_team, ["value", "source"]);
    printableString(team.value, 1, 128); enumValue(team.source, ["label", "okta"]);
    if (record.team !== "") fail();
  }
}

// Whether an agent is still in use. Only an agent has an activity state:
// active needs a time, unknown has none, inactive may have either (an old
// time, or none when the provider reports the agent's role unused).
function decodeInventoryActivity(record: Record<string, unknown>): void {
  enumValue(record.activity_state, ["active", "inactive", "unknown", "not_applicable"]);
  if (record.last_activity_at !== null) dateTime(record.last_activity_at);
  if (record.kind !== "agent") { if (record.activity_state !== "not_applicable" || record.last_activity_at !== null) fail(); return; }
  if (record.activity_state === "not_applicable" || record.activity_state === "active" && record.last_activity_at === null || record.activity_state === "unknown" && record.last_activity_at !== null) fail();
}

// How the object was found. Only an agent can be declared, inferred,
// unmanaged or dismissed. An agent found without a declaration is dismissed
// exactly while its tags hold the reserved tag not-an-agent; otherwise it is
// unmanaged exactly while it has no owner. A declared agent is always managed.
function decodeInventoryDiscovery(record: Record<string, unknown>): void {
  enumValue(record.provider, DISCOVERY_PROVIDERS);
  if (typeof record.source_kind !== "string" || !/^[a-z][a-z0-9_]{1,63}$/.test(record.source_kind)) fail();
  const discovery = exactRecord(record.discovery, ["method", "platform", "signals"]);
  enumValue(discovery.method, ["declared", "provider_api", "inferred"]);
  if (typeof discovery.platform !== "string" || !/^[a-z][a-z0-9_]{1,63}$/.test(discovery.platform)) fail();
  const signals = array(discovery.signals, 16); let prior = "";
  for (const signal of signals) { if (typeof signal !== "string" || !/^[a-z][a-z0-9_]{0,31}:[a-z0-9][a-z0-9_.-]{0,63}$/.test(signal) || prior !== "" && signal <= prior) fail(); prior = signal as string; }
  enumValue(record.management_state, ["managed", "unmanaged", "dismissed", "not_applicable"]);
  if (record.kind !== "agent") { if (discovery.method !== "provider_api" || record.management_state !== "not_applicable" || signals.length !== 0) fail(); return; }
  if (discovery.method === "declared") { if (record.management_state !== "managed" || signals.length !== 0) fail(); return; }
  if (discovery.method === "inferred" && signals.length === 0) fail();
  if (Array.isArray(record.tags) && record.tags.includes(NOT_AN_AGENT_TAG)) { if (record.management_state !== "dismissed") fail(); return; }
  if (record.management_state !== (record.owner === "" ? "unmanaged" : "managed")) fail();
}

/** The reserved annotation tag that dismisses an agent found without a declaration. */
export const NOT_AN_AGENT_TAG = "not-an-agent";

export function decodeAgentMutation(value: unknown): AgentMutation {
  const record = exactRecord(value, ["agent", "audit_id"]);
  const agent = decodeInventorySummary(record.agent);
  if (agent.kind !== "agent") fail();
  productID(record.audit_id);
  return value as AgentMutation;
}

export function decodeInventoryRecord(value: unknown): InventoryRecord {
  decodeInventorySummary(value);
  return value as InventoryRecord;
}

export function decodeInventoryDetail(value: unknown): InventoryDetail {
  const record = exactRecord(value, ["summary", "sources", "evidence"]); const summary = decodeInventorySummary(record.summary);
  const evidenceValues = array(record.evidence, 64); if (evidenceValues.length < 1) fail();
  const evidence = new Set<string>(); let priorEvidence = "";
  for (const value of evidenceValues) {
    const item = exactRecord(value, ["id", "checksum", "media_type", "schema_version", "parser_version", "tool_version", "collected_at", "size_bytes"]);
    productID(item.id); checksum(item.checksum); boundedString(item.media_type, 1, 128); boundedString(item.schema_version, 1, 64); boundedString(item.parser_version, 1, 64); boundedString(item.tool_version, 1, 64); dateTime(item.collected_at); boundedInteger(item.size_bytes, 1, 536870912);
    if (evidence.has(item.id as string) || priorEvidence !== "" && (item.id as string) <= priorEvidence) fail(); evidence.add(item.id as string); priorEvidence = item.id as string;
  }
  const sources = array(record.sources, 64); if (sources.length < 1) fail(); let winners = 0; let priorSource = "";
  for (const value of sources) {
    const source = decodeInventorySourceObservation(value); const key = `${source.integration_id}\u001f${source.provider}\u001f${source.source}\u001f${source.source_identifier}`;
    if (priorSource !== "" && key <= priorSource || !evidence.has(source.evidence_id)) fail(); priorSource = key;
    if (source.winning) { winners += 1; if (source.evidence_id !== summary.evidence_id || source.confidence_basis_points !== summary.confidence_basis_points || source.observed_at !== summary.observed_at || source.fresh_until !== summary.fresh_until) fail(); }
  }
  if (winners !== 1) fail();
  return value as InventoryDetail;
}

function decodeInventorySourceObservation(value: unknown): InventorySourceObservation {
  const entry = exactRecord(value, ["integration_id", "provider", "source", "source_identifier", "snapshot_id", "generation", "evidence_id", "confidence_basis_points", "observed_at", "fresh_until", "projection_version", "winning"]);
  productID(entry.integration_id); enumValue(entry.provider, DISCOVERY_PROVIDERS); if (typeof entry.source !== "string" || !/^[a-z][a-z0-9_]{1,63}$/.test(entry.source)) fail(); checksum(entry.source_identifier); productID(entry.snapshot_id); positiveInteger(entry.generation); productID(entry.evidence_id); boundedInteger(entry.confidence_basis_points, 1, 10000); dateTime(entry.observed_at); dateTime(entry.fresh_until); if (Date.parse(entry.fresh_until as string) <= Date.parse(entry.observed_at as string)) fail(); positiveInteger(entry.projection_version); if (typeof entry.winning !== "boolean") fail();
  return value as InventorySourceObservation;
}

export function decodeCapabilityPage(value: unknown): CapabilityPage {
  const record = exactRecord(value, ["items", "page_info"]); for (const item of array(record.items, 100)) {
    const entry = exactRecord(item, ["agent_id", "target_id", "target_kind", "category", "outcome", "state", "reachable", "evidence_ids"]);
    productID(entry.agent_id); productID(entry.target_id); enumValue(entry.target_kind, ["tool", "identity", "resource", "action"]); enumValue(entry.category, ["data_read", "data_write", "action_execute", "identity_assume", "network_egress", "administration"]); enumValue(entry.outcome, ["read", "write", "execute", "assume", "connect", "administer"]); enumValue(entry.state, ["reachable", "observed", "verified", "blocked"]); if (typeof entry.reachable !== "boolean") fail(); productIDArray(entry.evidence_ids, 64);
  } decodePageInfo(record.page_info); return value as CapabilityPage;
}

export function decodeRelationshipPage(value: unknown): RelationshipPage {
  const record = exactRecord(value, ["items", "page_info"]); for (const item of array(record.items, 100)) { const entry = exactRecord(item, ["id", "from_id", "to_id", "type", "evidence_id"], ["from", "to"]); productID(entry.id); productID(entry.from_id); productID(entry.to_id); if (entry.from_id === entry.to_id) fail(); boundedString(entry.type, 1, 64); productID(entry.evidence_id); for (const key of ["from", "to"] as const) if (Object.hasOwn(entry, key)) decodeRelationshipEnd(entry[key]); } decodePageInfo(record.page_info); return value as RelationshipPage;
}

// The evidence pack of one agent. The agent and the findings are decoded as
// their own operations decode them; a Security Agent run and the red team
// records are kept as the product returned them, and checked to be objects
// bound to this pack (a run names findings of the pack).
export function decodeAgentEvidencePackResponse(value: unknown, agentID: string): AgentEvidencePackResponse {
  const record = exactRecord(value, ["pack", "markdown"]);
  if (typeof record.markdown !== "string" || record.markdown.length < 1 || record.markdown.length > 8 * 1024 * 1024) fail();
  const pack = exactRecord(record.pack, ["schema_version", "generated_at", "organization_id", "workspace_id", "environment_id", "agent", "findings", "security_agent_runs", "red_team_tests", "red_team_runs"]);
  if (pack.schema_version !== "agent-evidence-pack-v1") fail();
  dateTime(pack.generated_at); productID(pack.organization_id); productID(pack.workspace_id); productID(pack.environment_id);
  const agent = decodeInventoryDetail(pack.agent);
  if (agent.summary.id !== agentID || agent.summary.kind !== "agent") fail();
  const section = (raw: unknown, maximum: number) => {
    const part = exactRecord(raw, ["status", "items"]);
    enumValue(part.status, ["complete", "truncated", "not_permitted", "browser_session_required", "unavailable"]);
    const items = array(part.items, maximum);
    if (part.status !== "complete" && part.status !== "truncated" && items.length !== 0) fail();
    return items;
  };
  const findings = new Set<string>();
  for (const item of section(pack.findings, 200)) { const finding = decodeFinding(item); if (finding.agent_id !== agentID || findings.has(finding.id)) fail(); findings.add(finding.id); }
  for (const item of section(pack.security_agent_runs, 50)) {
    const entry = exactRecord(item, ["finding_ids", "run"]);
    const related = array(entry.finding_ids, 50);
    if (related.length === 0 || related.some((id) => typeof id !== "string" || !findings.has(id)) || !entry.run || typeof entry.run !== "object" || Array.isArray(entry.run)) fail();
  }
  const definitions = new Set<string>();
  for (const item of section(pack.red_team_tests, 200)) { if (!item || typeof item !== "object" || Array.isArray(item)) fail(); const test = item as Record<string, unknown>; productID(test.id); if (test.target_id !== agentID) fail(); definitions.add(test.id as string); }
  for (const item of section(pack.red_team_runs, 200)) { if (!item || typeof item !== "object" || Array.isArray(item)) fail(); const run = item as Record<string, unknown>; productID(run.id); if (typeof run.definition_id !== "string" || !definitions.has(run.definition_id)) fail(); }
  return value as AgentEvidencePackResponse;
}

// One named end of a relationship: present only for an object the caller may read.
function decodeRelationshipEnd(value: unknown): void {
  const end = exactRecord(value, ["name", "kind", "provider", "source_kind"]);
  boundedString(end.name, 1, 256); enumValue(end.kind, ["asset", "agent", "tool", "identity", "runtime"]); enumValue(end.provider, DISCOVERY_PROVIDERS);
  if (typeof end.source_kind !== "string" || !/^[a-z][a-z0-9_]{1,63}$/.test(end.source_kind)) fail();
}

export function decodeAgentSessionPage(value: unknown): AgentSessionPage {
  const record = exactRecord(value, ["items", "page_info"]); for (const item of array(record.items, 100)) { const entry = exactRecord(item, ["id", "agent_id", "started_at"]); productID(entry.id); productID(entry.agent_id); dateTime(entry.started_at); } decodePageInfo(record.page_info); return value as AgentSessionPage;
}

export function decodeHomeSummary(value: unknown): HomeSummary {
  const integers = ["agent_count", "high_risk_paths", "verified_changes", "blocked_changes", "pending_approvals", "oldest_approval_age_seconds", "needs_human_runs", "failed_runs", "inconclusive_runs", "recent_contained", "recent_remediated"];
  const record = exactRecord(value, [...integers, "healthy", "attention_required"]);
  for (const key of integers) if (!Number.isSafeInteger(record[key]) || (record[key] as number) < 0) fail();
  const unavailable = record.healthy === null && record.attention_required === null;
  if (!unavailable && (typeof record.healthy !== "boolean" || typeof record.attention_required !== "boolean" || record.healthy === record.attention_required)) fail();
  return value as HomeSummary;
}

export function decodeFinding(value: unknown): Finding {
  const required = ["id", "source", "title", "severity", "status", "evidence_ids", "risk_factors", "version", "created_at", "updated_at"];
  const record = exactRecord(value, required, ["rule", "agent_id", "path_id", "compliance_context", "acceptance_reason", "frameworks", "current_ticket_id", "pending_ticket_key", "ticket_verification_request",
    "finding_type", "priority", "owner", "application", "location", "first_seen", "sla_due", "verified_at", "refinement", "occurrences", "production_verification"]);
  if (record.current_ticket_id !== undefined && (typeof record.current_ticket_id !== "string" || !/^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$(?![\s\S])/.test(record.current_ticket_id) || record.pending_ticket_key !== undefined)) fail();
  if (record.pending_ticket_key !== undefined && (typeof record.pending_ticket_key !== "string" || !/^[A-Za-z0-9][A-Za-z0-9._:-]{15,127}$(?![\s\S])/.test(record.pending_ticket_key))) fail();
  if (record.ticket_verification_request !== undefined) {
    const request = exactRecord(record.ticket_verification_request, ["delivery_id", "closed_at", "requested_at"]);
    if (record.current_ticket_id === undefined) fail();
    productID(request.delivery_id); offsetDateTime(request.closed_at); offsetDateTime(request.requested_at);
    if (Date.parse(request.closed_at) - Date.parse(request.requested_at) > 60_000) fail();
  }
  productID(record.id); enumValue(record.source, ["posture", "prowler", "code_cloud"]); boundedString(record.title, 1, 256);
  if (record.frameworks !== undefined) for (const reference of array(record.frameworks, 16)) { const item = exactRecord(reference, ["framework", "control", "title"]); enumValue(item.framework, ["owasp_agentic_top10_2026", "owasp_llm_top10_2025", "mitre_atlas", "nist_ai_rmf_1_0", "iso_iec_42001_2023", "eu_ai_act"]); boundedString(item.control, 1, 32); boundedString(item.title, 1, 128); }
  enumValue(record.severity, ["critical", "high", "medium", "low"]); enumValue(record.status, ["open", "under_review", "resolved", "accepted"]);
  for (const key of ["rule", "compliance_context", "acceptance_reason"] as const) if (record[key] !== undefined) boundedString(record[key], 1, key === "rule" ? 64 : key === "compliance_context" ? 128 : 512);
  for (const key of ["agent_id", "path_id"] as const) if (record[key] !== undefined) productID(record[key]);
  productIDArray(record.evidence_ids, 64);
  const evidenceIDs = new Set(record.evidence_ids as readonly string[]);
  const factors = array(record.risk_factors, 16); const factorNames = new Set<string>();
  for (const factor of factors) { const item = exactRecord(factor, ["name", "evidence_id"]); boundedString(item.name, 1, 64); productID(item.evidence_id); if (!evidenceIDs.has(item.evidence_id as string) || factorNames.has(item.name as string)) fail(); factorNames.add(item.name as string); }
  positiveInteger(record.version); dateTime(record.created_at); dateTime(record.updated_at);
  if (Date.parse(record.updated_at as string) < Date.parse(record.created_at as string)) fail();
  if ((record.status === "accepted") !== (typeof record.acceptance_reason === "string")) fail();
  decodeFindingContext(record);
  return value as Finding;
}

function decodeFindingContext(record: Record<string, unknown>): void {
  if (record.finding_type !== undefined) enumValue(record.finding_type, Object.keys(findingTypes));
  if (record.priority !== undefined) enumValue(record.priority, Object.keys(findingPriorities));
  for (const key of ["owner", "application", "location"]) if (record[key] !== undefined) printableString(record[key], 1, key === "location" ? 1024 : 256);
  for (const key of ["first_seen", "sla_due", "verified_at"]) if (record[key] !== undefined) offsetDateTime(record[key]);
  if (record.refinement !== undefined) {
    const decision = exactRecord(record.refinement, ["bucket", "reason", "rule_version", "confidence", "coverage"]);
    enumValue(decision.bucket, Object.keys(findingBuckets));
    for (const key of ["reason", "rule_version", "confidence", "coverage"]) printableString(decision[key], 1, key === "reason" ? 1024 : 128);
  }
  const ids = new Set<unknown>();
  const runtimeOccurrences = new Set<unknown>();
  for (const value of record.occurrences === undefined ? [] : array(record.occurrences, 1000)) {
    const item = exactRecord(value, ["id", "surface", "location", "first_seen", "last_seen", "severity", "disposition", "evidence_ids"],
      ["revision", "rule_version", "expires_at", "verified_at", "original_severity", "exception_request"]);
    productID(item.id);
    if (ids.has(item.id)) fail();
    ids.add(item.id);
    enumValue(item.surface, Object.keys(findingSurfaces));
    if (item.surface === "runtime") runtimeOccurrences.add(item.id);
    enumValue(item.severity, Object.keys(findingPriorities));
    if (item.original_severity !== undefined) printableString(item.original_severity, 1, 32);
    enumValue(item.disposition, ["active", "auto_ignored", "accepted_exception", "verified"]);
    printableString(item.location, 1, 1024);
    offsetDateTime(item.first_seen); offsetDateTime(item.last_seen);
    if (Date.parse(item.last_seen) < Date.parse(item.first_seen)) fail();
    productIDArrayBounded(item.evidence_ids, 0, 64);
    for (const key of ["revision", "rule_version"]) if (item[key] !== undefined) printableString(item[key], 1, 128);
    for (const key of ["expires_at", "verified_at"]) if (item[key] !== undefined) offsetDateTime(item[key]);
    if (item.exception_request !== undefined) decodeFindingExceptionRequest(item.exception_request);
  }
  if (record.production_verification !== undefined) decodeFindingVerification(record.production_verification, runtimeOccurrences);
}

function decodeFindingExceptionRequest(value: unknown): void {
  const request = exactRecord(value, ["id", "state", "requester_id", "expires_at", "reason"], ["reviewer_id", "review_reason"]);
  productID(request.id); productID(request.requester_id);
  enumValue(request.state, ["pending", "approved", "declined", "expired"]);
  offsetDateTime(request.expires_at);
  printableString(request.reason, 1, 512);
  if (request.reviewer_id !== undefined) {
    productID(request.reviewer_id);
    if (request.reviewer_id === request.requester_id) fail();
  }
  if (request.review_reason !== undefined) printableString(request.review_reason, 1, 512);
}

export function decodeFindingOccurrenceAction(value: unknown, findingID: string, occurrenceID: string, expectedVersion: number): FindingOccurrenceActionReceipt {
  const receipt = exactRecord(value, ["finding_id", "occurrence_id", "version", "disposition", "receipt_id"], ["exception_request"]);
  productID(receipt.finding_id); productID(receipt.occurrence_id); productID(receipt.receipt_id);
  if (receipt.finding_id !== findingID || receipt.occurrence_id !== occurrenceID || receipt.version !== expectedVersion + 1) fail();
  enumValue(receipt.disposition, ["active", "auto_ignored", "accepted_exception", "verified"]);
  if (receipt.exception_request !== undefined) decodeFindingExceptionRequest(receipt.exception_request);
  return value as FindingOccurrenceActionReceipt;
}

function decodeFindingVerification(value: unknown, runtimeOccurrences: Set<unknown>): void {
  for (const entryValue of array(value, 1000)) {
    const entry = exactRecord(entryValue, ["occurrence_id", "status", "history"], ["repository_association"]);
    if (!runtimeOccurrences.delete(entry.occurrence_id)) fail();
    if (entry.repository_association !== undefined) {
      const association = exactRecord(entry.repository_association, ["repository_id", "kind"]);
      productID(association.repository_id);
      enumValue(association.kind, ["finding_group_anchor"]);
    }
    const status = exactRecord(entry.status, ["change_progress", "coverage", "disposition", "currently_verified", "eligible", "on_replacement"],
      ["coverage_reason", "observed_at", "last_complete_at", "last_verification", "on_affected", "advisory_impact"]);
    enumValue(status.change_progress, ["open", "pr_linked", "merged", "ticket_closed", "plan_approved"]);
    enumValue(status.coverage, ["unknown", "partial", "current"]);
    enumValue(status.disposition, ["open", "verified", "reopened"]);
    if (status.advisory_impact !== undefined) enumValue(status.advisory_impact, ["affected", "assessed_without_match", "unknown"]);
    if (status.coverage_reason !== undefined) enumValue(status.coverage_reason, [
      "deployment_evidence_missing", "deployment_evidence_stale", "deployment_read_incomplete", "no_eligible_replicas", "running_digest_unknown",
      "rollout_incomplete", "assessment_evidence_missing", "assessment_evidence_stale", "assessment_incomplete", "replacement_version_unconfirmed",
    ]);
    for (const key of ["eligible", "on_replacement"]) if (!Number.isSafeInteger(status[key]) || (status[key] as number) < 0 || (status[key] as number) > 10_000) fail();
    if (status.on_affected !== undefined && (!Number.isSafeInteger(status.on_affected) || (status.on_affected as number) < 0 ||
      (status.on_affected as number) + (status.on_replacement as number) > (status.eligible as number))) fail();
    if ((status.on_replacement as number) > (status.eligible as number) ||
      status.currently_verified !== (status.disposition === "verified" && status.coverage === "current") ||
      (status.last_verification === undefined) !== (status.disposition === "open") ||
      status.currently_verified && (status.eligible === 0 || status.on_replacement !== status.eligible || status.observed_at === undefined)) fail();
    for (const key of ["observed_at", "last_complete_at"]) if (status[key] !== undefined) offsetDateTime(status[key]);
    if (status.last_verification !== undefined && decodeFindingVerificationReceipt(status.last_verification).disposition !== "verified") fail();
    let previous = Infinity;
    const receipts = new Set<string>();
    for (const value of array(entry.history, 50)) {
      const receipt = decodeFindingVerificationReceipt(value);
      const recorded = Date.parse(receipt.recordedAt);
      if (recorded > previous || receipts.has(receipt.id)) fail();
      previous = recorded;
      receipts.add(receipt.id);
    }
  }
}

function decodeFindingVerificationReceipt(value: unknown) {
  const receipt = exactRecord(value, ["id", "deployment_evidence_id", "disposition", "digest", "observed_at", "recorded_at"], ["assessment_evidence_id"]);
  const sha256 = /^sha256:[0-9a-f]{64}$/;
  if (typeof receipt.id !== "string" || !sha256.test(receipt.id) || typeof receipt.digest !== "string" || !sha256.test(receipt.digest)) fail();
  enumValue(receipt.disposition, ["verified", "reopened"]);
  productID(receipt.deployment_evidence_id);
  if (receipt.assessment_evidence_id !== undefined) productID(receipt.assessment_evidence_id);
  if (receipt.disposition === "verified" && receipt.assessment_evidence_id === undefined) fail();
  offsetDateTime(receipt.observed_at); offsetDateTime(receipt.recorded_at);
  if (Date.parse(receipt.recorded_at) < Date.parse(receipt.observed_at)) fail();
  return { id: receipt.id, disposition: receipt.disposition, recordedAt: receipt.recorded_at };
}

export function decodeFindingPage(value: unknown): FindingPage {
  const record = exactRecord(value, ["items", "page_info"], ["summary"]);
  if (record.summary !== undefined) return decodeFindingQueuePage(value);
  for (const item of array(record.items, 100)) decodeFinding(item);
  decodePageInfo(record.page_info);
  return value as FindingPage;
}

export function decodeFindingQueuePage(value: unknown): FindingQueuePage {
  const page = exactRecord(value, ["items", "page_info", "summary"]);
  decodePageInfo(page.page_info);
  const ids = new Set<string>();
  let occurrenceCount = 0;
  for (const value of array(page.items, 100)) {
    const finding = decodeFinding(value);
    if (!isGroupedFinding(finding) || ids.has(finding.id)) fail();
    ids.add(finding.id);
    occurrenceCount += finding.occurrences?.length ?? 0;
  }
  const counts = ["total_groups", "prioritized_groups", "awaiting_context_groups", "fully_suppressed_groups", "verified_groups",
    "open_groups", "auto_ignored_groups", "new_groups", "recently_verified_groups", "filtered_groups", "filtered_occurrences"];
  const summary = exactRecord(page.summary, [...counts, "window_start", "window_end", "timezone"]);
  for (const key of counts) if (!Number.isSafeInteger(summary[key]) || (summary[key] as number) < 0) fail();
  dateTime(summary.window_start); dateTime(summary.window_end);
  printableString(summary.timezone, 1, 64);
  const typed = summary as FindingQueuePage["summary"];
  if (Date.parse(typed.window_start) >= Date.parse(typed.window_end) ||
    typed.total_groups !== typed.prioritized_groups + typed.awaiting_context_groups + typed.fully_suppressed_groups + typed.verified_groups ||
    typed.open_groups > typed.total_groups || typed.auto_ignored_groups > typed.total_groups || typed.new_groups > typed.total_groups ||
    typed.recently_verified_groups > typed.verified_groups || typed.filtered_groups > typed.total_groups ||
    typed.filtered_groups < ids.size || typed.filtered_occurrences < occurrenceCount) fail();
  return value as FindingQueuePage;
}

function decodeApplicationSummary(value: unknown): CodeCloudApplication {
  const application = exactRecord(value, ["id", "name", "owner", "version", "updated_at", "asset_count"]);
  productID(application.id);
  printableString(application.name, 1, 256);
  printableString(application.owner, 0, 256);
  positiveInteger(application.version);
  if (!Number.isSafeInteger(application.asset_count) || (application.asset_count as number) < 0) fail();
  dateTime(application.updated_at);
  return value as CodeCloudApplication;
}

export function decodeApplicationPage(value: unknown): CodeCloudApplicationPage {
  const page = exactRecord(value, ["items", "page_info"]);
  let previous = "";
  for (const item of array(page.items, 100)) {
    const application = decodeApplicationSummary(item);
    if (application.id <= previous) fail();
    previous = application.id;
  }
  decodePageInfo(page.page_info);
  return value as CodeCloudApplicationPage;
}

export function decodeApplicationDetail(value: unknown, expectedID: string): CodeCloudApplicationDetail {
  const detail = exactRecord(value, ["application", "members", "complete"], ["build_lineage"]);
  const application = decodeApplicationSummary(detail.application);
  const members = array(detail.members, 200);
  if (application.id !== expectedID || members.length > application.asset_count ||
    detail.complete !== (members.length === application.asset_count)) fail();
  let previous = "";
  const memberKinds = new Map<string, unknown>();
  for (const member of members) {
    const item = exactRecord(member, ["id", "kind", "name", "evidence_id", "observed_at"]);
    productID(item.id); productID(item.evidence_id); dateTime(item.observed_at);
    printableString(item.name, 1, 256);
    enumValue(item.kind, ["repository", "workload", "image", "agent", "asset", "tool"]);
    if ((item.id as string) <= previous) fail();
    previous = item.id as string;
    memberKinds.set(previous, item.kind);
  }
  if (detail.build_lineage !== undefined) {
    const lineage = exactRecord(detail.build_lineage, ["items", "complete"]);
    const links = array(lineage.items, 200);
    if (typeof lineage.complete !== "boolean" || (lineage.complete && !detail.complete) ||
      (!lineage.complete && detail.complete && links.length < 200)) fail();
    let priorLink = "";
    for (const link of links) {
      const item = exactRecord(link, ["repository_id", "commit", "image_digest", "workload_id", "receipt"]);
      productID(item.repository_id); productID(item.workload_id);
      checksum(item.image_digest); checksum(item.receipt);
      if (typeof item.commit !== "string" || !gitCommit.test(item.commit)) fail();
      enumValue(memberKinds.get(item.repository_id), ["repository", "tool"]);
      enumValue(memberKinds.get(item.workload_id), ["workload", "asset"]);
      const key = item.repository_id + item.commit + item.image_digest + item.workload_id;
      if (key <= priorLink) fail();
      priorLink = key;
    }
  }
  return value as CodeCloudApplicationDetail;
}

const gitCommit = /^[a-f0-9]{40}$/;
const pullCheckStates = ["waiting", "queued", "running", "complete", "partial", "unavailable", "disabled"] as const;
const pullCheckReasons = ["comparison_unverified", "analysis_deadline", "pull_request_access_unverified", "pull_request_revision_changed",
  "checks_access_unverified", "publication_pending", "repository_access_unverified"] as const;
const enforcementStates = ["required", "disabled", "unverified"] as const;
export type GitHubRepositoryPullChecks = {
  readonly state: typeof pullCheckStates[number]; readonly head_sha?: string; readonly advisory_run_id?: number;
  readonly reason?: typeof pullCheckReasons[number];
  readonly required_branches: readonly { readonly branch: string; readonly check_name: string; readonly status: typeof enforcementStates[number];
    readonly checked_at?: string; readonly check_run_id?: number }[];
};
type GitHubNativeScan = {
  readonly version: string; readonly coverage: "not_applicable" | "complete" | "partial" | "unknown"; readonly files: number;
};
type GitHubNativeAssessment = {
  readonly rule_pack: string; readonly code: GitHubNativeScan & { readonly engine: "opengrep"; readonly scope: "first_party_go" };
  readonly iac: GitHubNativeScan & { readonly engine: "trivy"; readonly scope: "first_party_dockerfile" };
  readonly excluded_files: number; readonly unsupported_files: number; readonly archive_partial: boolean;
};
type GitHubCoverage = Omit<GitHubRepositoryCoverageList, "items"> & {
  readonly items: readonly (GitHubRepositoryCoverageList["items"][number] & {
    readonly pull_checks?: GitHubRepositoryPullChecks; readonly native_assessment?: GitHubNativeAssessment;
  })[];
};

function decodeGitHubPullChecks(value: unknown): void {
  const checks = exactRecord(value, ["state", "required_branches"], ["head_sha", "advisory_run_id", "reason"]);
  enumValue(checks.state, pullCheckStates);
  if (checks.head_sha !== undefined && (typeof checks.head_sha !== "string" || !gitCommit.test(checks.head_sha) ||
    checks.state === "disabled" || checks.state === "waiting")) fail();
  if (checks.advisory_run_id !== undefined) {
    positiveInteger(checks.advisory_run_id);
    if (checks.head_sha === undefined) fail();
  }
  if (checks.state === "complete" && checks.advisory_run_id === undefined) fail();
  if (checks.reason !== undefined) enumValue(checks.reason, pullCheckReasons);
  const branches = new Set<unknown>();
  for (const value of array(checks.required_branches, 16)) {
    const entry = exactRecord(value, ["branch", "check_name", "status"], ["checked_at", "check_run_id"]);
    printableString(entry.branch, 1, 255);
    printableString(entry.check_name, 1, 100);
    enumValue(entry.status, enforcementStates);
    if (branches.has(entry.branch) || entry.status === "required" && (entry.checked_at === undefined || checks.state === "disabled")) fail();
    if (entry.checked_at !== undefined) offsetDateTime(entry.checked_at);
    if (entry.check_run_id !== undefined) {
      positiveInteger(entry.check_run_id);
      if (entry.status !== "required") fail();
    }
    branches.add(entry.branch);
  }
}

export function decodeGitHubRepositoryCoverage(value: unknown): GitHubCoverage {
  const page = exactRecord(value, ["items"], ["onboarding"]);
  if (page.onboarding !== undefined) {
    const setupCounts = ["setup_attempts", "confirmed_grants", "approval_requests", "awaiting_approval", "direct_install_samples", "admin_wait_samples"];
    const baselineCounts = ["complete_baselines", "partial_baselines", "unknown_baselines", "complete_baseline_samples"];
    const timings = ["median_direct_install_seconds", "median_admin_wait_seconds", "p90_complete_baseline_seconds"];
    const summary = exactRecord(page.onboarding, ["from", "until", ...setupCounts, ...baselineCounts, ...timings, "first_owned_finding_at"]);
    offsetDateTime(summary.from);
    offsetDateTime(summary.until);
    if (Date.parse(summary.from) >= Date.parse(summary.until)) fail();
    for (const key of setupCounts) boundedInteger(summary[key], 0, 256);
    for (const key of baselineCounts) boundedInteger(summary[key], 0, 2000);
    for (const key of timings) if (summary[key] !== null) boundedInteger(summary[key], 0, 2592000);
    if (summary.first_owned_finding_at !== null) offsetDateTime(summary.first_owned_finding_at);
  }
  let previous = "";
  for (const value of array(page.items, 1000)) {
    const item = exactRecord(value, ["id", "full_name", "scan_enabled", "coverage"],
      ["provider_repository_id", "default_branch", "reason", "assessment_id", "revision", "lockfile_path", "last_complete_revision", "last_completed_at", "owner", "owner_suggestion", "application_id", "native_assessment", "pull_checks"]);
    productID(item.id);
    if ((item.id as string) <= previous || typeof item.scan_enabled !== "boolean") fail();
    previous = item.id as string;
    printableString(item.full_name, 3, 256);
    enumValue(item.coverage, ["unassessed", "queued", "running", "complete", "partial", "unknown", "stale"]);
    if (item.provider_repository_id !== undefined) positiveInteger(item.provider_repository_id);
    if (item.application_id !== undefined) productID(item.application_id);
    if (item.assessment_id !== undefined) productID(item.assessment_id);
    if (item.last_completed_at !== undefined) offsetDateTime(item.last_completed_at);
    if (item.pull_checks !== undefined) decodeGitHubPullChecks(item.pull_checks);
    if (item.reason !== undefined && (typeof item.reason !== "string" || !/^[a-z][a-z0-9_]{0,127}$/.test(item.reason))) fail();
    if (item.native_assessment !== undefined) {
      if (!item.scan_enabled || item.coverage === "stale") fail();
      const native = exactRecord(item.native_assessment, ["rule_pack", "code", "iac", "excluded_files", "unsupported_files", "archive_partial"]);
      if (typeof native.rule_pack !== "string" || !/^zasp-native-rules-[1-9][0-9]{0,3}$/.test(native.rule_pack) || typeof native.archive_partial !== "boolean") fail();
      boundedInteger(native.excluded_files, 0, 4096); boundedInteger(native.unsupported_files, 0, 4096);
      for (const [key, engine, scope] of [["code", "opengrep", "first_party_go"], ["iac", "trivy", "first_party_dockerfile"]]) {
        const scan = exactRecord(native[key], ["engine", "version", "scope", "coverage", "files"]);
        if (scan.engine !== engine || scan.scope !== scope || typeof scan.version !== "string" || !/^\d{1,4}\.\d{1,4}\.\d{1,4}$/.test(scan.version)) fail();
        enumValue(scan.coverage, ["not_applicable", "complete", "partial", "unknown"]);
        boundedInteger(scan.files, 0, 256);
        const files = scan.files as number;
        if (scan.coverage === "complete" && (native.archive_partial || files === 0) ||
          (scan.coverage === "not_applicable" || scan.coverage === "unknown") && files !== 0) fail();
      }
    }
    for (const key of ["default_branch", "owner", "owner_suggestion"]) if (item[key] !== undefined) printableString(item[key], 1, 256);
    for (const key of ["revision", "last_complete_revision"]) if (item[key] !== undefined && (typeof item[key] !== "string" || !gitCommit.test(item[key]))) fail();
    if (item.lockfile_path !== undefined) {
      boundedString(item.lockfile_path, 1, 512);
      const path = item.lockfile_path;
      const parts = path.split("/");
      if (!item.assessment_id || !item.revision || item.coverage === "unassessed" || item.coverage === "stale" ||
          new TextEncoder().encode(path).length > 512 || /^\p{White_Space}|\p{Cc}/u.test(path) || path.includes("\\") ||
          parts.at(-1) !== "package-lock.json" || parts.some(part => !part || part === "." || part === "..")) fail();
    }
  }
  return value as GitHubCoverage;
}

export function decodeGitHubRepositoryAssessment(value: unknown, repositoryID: string, input: GitHubRepositoryAssessmentInput): GitHubRepositoryAssessmentReceipt {
  const receipt = exactRecord(value, ["repository_id", "status"], ["id", "revision"]);
  productID(receipt.repository_id);
  if (receipt.repository_id !== repositoryID) fail();
  if (input.scan_enabled) {
    productID(receipt.id);
    enumValue(receipt.status, ["queued", "running", "complete", "partial", "unknown"]);
    if (receipt.revision !== input.revision || typeof receipt.revision !== "string" || !gitCommit.test(receipt.revision)) fail();
  } else if (receipt.status !== "disabled" || receipt.id !== undefined || receipt.revision !== undefined) fail();
  return value as GitHubRepositoryAssessmentReceipt;
}

export function decodeGlobalSearchPage(value: unknown): SearchResultPage {
  const record = exactRecord(value, ["items"]); const items = array(record.items, 100); const seen = new Set<string>(); let prior = "";
  for (const value of items) {
    const item = exactRecord(value, ["id", "type", "name"]); productID(item.id); enumValue(item.type, ["asset", "agent", "tool", "identity", "runtime", "finding"]); printableString(item.name, 1, 256);
    const identity = `${item.type}\u001f${item.id}`; const order = `${item.type}\u001f${(item.name as string).toLocaleLowerCase("en-US")}\u001f${item.id}`;
    if (seen.has(identity) || prior !== "" && order <= prior) fail(); seen.add(identity); prior = order;
  }
  return value as SearchResultPage;
}

export function decodeAttackPath(value: unknown): AttackPath {
  const record = exactRecord(value, ["id", "entry_id", "sink_id", "node_ids", "state", "evidence_ids", "blocked_edge", "version", "created_at", "updated_at"]);
  productID(record.id); productID(record.entry_id); productID(record.sink_id); productIDArrayBounded(record.node_ids, 2, 8); productIDArray(record.evidence_ids, 16);
  const nodes = record.node_ids as readonly string[]; if (nodes[0] !== record.entry_id || nodes[nodes.length - 1] !== record.sink_id) fail();
  enumValue(record.state, ["potential", "observed", "verified", "blocked"]); boundedInteger(record.blocked_edge, -1, 6);
  if (record.state === "blocked" ? (record.blocked_edge as number) < 0 || (record.blocked_edge as number) >= nodes.length - 1 : record.blocked_edge !== -1) fail();
  positiveInteger(record.version); dateTime(record.created_at); dateTime(record.updated_at); if (Date.parse(record.updated_at as string) < Date.parse(record.created_at as string)) fail();
  return value as AttackPath;
}

export function decodeAttackPathPage(value: unknown): AttackPathPage {
  const record = exactRecord(value, ["items", "page_info"]); for (const item of array(record.items, 100)) decodeAttackPath(item); decodePageInfo(record.page_info); return value as AttackPathPage;
}

export function decodeBreakOptionPage(value: unknown, path: Pick<AttackPath, "id" | "evidence_ids">): BreakOptionPage {
  const record = exactRecord(value, ["items"]); const items = array(record.items, 8); let pathID: string | undefined; const targets = new Set<string>();
  productID(path.id); productIDArray(path.evidence_ids, 16); const evidenceIDs = new Set(path.evidence_ids);
  for (let index = 0; index < items.length; index++) { const item = exactRecord(items[index], ["path_id", "target_id", "evidence_id", "kind", "rank"]); productID(item.path_id); productID(item.target_id); productID(item.evidence_id); enumValue(item.kind, ["remove_node", "enforce_policy"]); if (item.rank !== index + 1 || item.path_id !== path.id || pathID !== undefined && item.path_id !== pathID || !evidenceIDs.has(item.evidence_id as string)) fail(); pathID = item.path_id as string; const key = `${item.kind}\u0000${item.target_id}`; if (targets.has(key)) fail(); targets.add(key); }
  return value as BreakOptionPage;
}

export function decodeAgentSuggestions(value: unknown, agent: string): import("./generated").AgentSuggestionPage {
  const page = exactRecord(value, ["agent_id", "purpose_revision", "items", "more", "last_scan"]);
  if (page.agent_id !== agent || typeof page.more !== "boolean") fail();
  boundedInteger(page.purpose_revision, 0, 1000000);
  let previous = "";
  for (const value of array(page.items, 100)) {
    const row = exactRecord(value, ["tool_id", "policy_id", "evidence_ids", "from", "to", "state", "draft_audit_id"]);
    productID(row.tool_id);
    if ((row.tool_id as string) <= previous || typeof row.policy_id !== "string" || !/^policy-purpose-[0-9a-f]{64}$/.test(row.policy_id)) fail();
    if (row.state === "draft_linked") productID(row.draft_audit_id); else if (row.draft_audit_id !== null) fail();
    previous = row.tool_id as string;
    if (!array(row.evidence_ids, 100).length) fail();
    productIDArray(row.evidence_ids, 100);
    dateTime(row.from); dateTime(row.to);
    if (Date.parse(row.from as string) >= Date.parse(row.to as string)) fail();
    enumValue(row.state, ["suggested", "dismissed", "draft_requested", "draft_linked"]);
  }
  if (page.last_scan !== null) {
    const scan = exactRecord(page.last_scan, ["from", "to", "examined", "eligible", "truncated"]);
    dateTime(scan.from); dateTime(scan.to);
    boundedInteger(scan.examined, 0, 5000); boundedInteger(scan.eligible, 0, scan.examined as number);
    if (typeof scan.truncated !== "boolean") fail();
  }
  return value as import("./generated").AgentSuggestionPage;
}

export function decodeAgentPurpose(value: unknown, expectedAgent: string): import("./generated").AgentPurpose {
  const record = exactRecord(value, ["agent_id", "revision", "allowed_tool_ids", "updated_at"]);
  productID(record.agent_id); boundedInteger(record.revision, 0, 1_000_000);
  const tools = array(record.allowed_tool_ids, 64);
  for (const [index, tool] of tools.entries()) {
    productID(tool);
    if (index > 0 && (tools[index - 1] as string) >= (tool as string)) fail();
  }
  if (record.agent_id !== expectedAgent) fail();
  if (record.revision === 0) { if (record.updated_at !== null || tools.length !== 0) fail(); }
  else dateTime(record.updated_at);
  return value as import("./generated").AgentPurpose;
}

export function decodePolicy(value: unknown): Policy {
  const record = exactRecord(value, ["id", "name", "scope", "trigger", "conditions", "action", "rollout", "failure_mode"], ["risk"]);
  if ("risk" in record) enumValue(record.risk, ["low", "medium", "high", "critical"]);
  if (typeof record.id !== "string" || !/^policy-[a-z0-9][a-z0-9-]{0,120}$/.test(record.id)) fail();
  boundedString(record.name, 1, 256); enumValue(record.scope, ["environment"]); boundedString(record.trigger, 1, 64);
  const conditions = array(record.conditions, 32); if (conditions.length < 1) fail();
  for (const condition of conditions) { const item = exactRecord(condition, ["field", "operator", "value"]); boundedString(item.field, 1, 128); enumValue(item.operator, ["equals"]); boundedString(item.value, 1, 256); }
  enumValue(record.action, ["monitor", "block"]); enumValue(record.rollout, ["draft", "monitor", "enforced", "disabled"]); enumValue(record.failure_mode, ["open", "closed"]);
  return value as Policy;
}

export function decodePolicyPage(value: unknown): { readonly items: readonly Policy[]; readonly page_info: { readonly next_cursor: string; readonly has_more: true } | { readonly next_cursor: null; readonly has_more: false } } { const record = exactRecord(value, ["items", "page_info"]); for (const item of array(record.items, 100)) decodePolicy(item); decodePageInfo(record.page_info); return value as { readonly items: readonly Policy[]; readonly page_info: { readonly next_cursor: string; readonly has_more: true } | { readonly next_cursor: null; readonly has_more: false } }; }
export function decodeWorkflowMutationReceiptPage(value: unknown, expectedScopeKey?: string): WorkflowMutationReceiptPage { const record = exactRecord(value, ["items"]); for (const item of array(record.items, 50)) decodeWorkflowMutationReceipt(item, expectedScopeKey); return value as WorkflowMutationReceiptPage; }
export function decodeWorkflowMutationReceipt(value: unknown, expectedScopeKey?: string): WorkflowMutationReceipt {
  const record = exactRecord(value, ["id", "operation", "idempotency_key", "intent", "result", "resource_kind", "resource_id", "resource_version", "audit_id", "correlation_id", "created_at", "expires_at"]);
  productID(record.id);
  if (typeof record.idempotency_key !== "string" || !IDEMPOTENCY_KEY.test(record.idempotency_key)) fail();
  enumValue(record.operation, ["createPolicy", "updatePolicy", "deletePolicy", "rolloutPolicy", "disablePolicy", "createIntegration", "updateIntegration", "deleteIntegration", "remediateIntegrationAuthorization", "completeIntegrationOAuth", "completeIntegrationReferenceAuthorization", "syncIntegration", "putIntegrationSchedule", "deleteIntegrationSchedule", "createSecurityAgent", "updateSecurityAgent", "deleteSecurityAgent", "updateFinding", "acceptFindingRisk"]);
  enumValue(record.resource_kind, ["policy", "integration", "integration_sync", "integration_schedule", "security_agent", "finding"]);
  if (typeof record.resource_id !== "string" || !workflowResourceID(record.resource_kind, record.resource_id)) fail();
  positiveInteger(record.resource_version);
  productID(record.audit_id); productID(record.correlation_id);
  dateTime(record.created_at); dateTime(record.expires_at);
  const lifetime = Date.parse(record.expires_at) - Date.parse(record.created_at);
  if (lifetime <= 0 || lifetime > SEVEN_DAYS_MS || containsReadableReceiptSecret(record.intent, record.operation, record.resource_kind, true) || containsReadableReceiptSecret(record.result, record.operation, record.resource_kind, false)) fail();
  decodeWorkflowReceiptPayload(record.operation, record.resource_kind, record.resource_id, record.resource_version as number, record.idempotency_key as string, record.intent, record.result, expectedScopeKey);
  return value as WorkflowMutationReceipt;
}
export function decodeTicketVerification(value: unknown, runID: string): import("./generated").TicketVerificationReceipt {
  const body = exactRecord(value, ["schema_version", "evidence_source", "definition_version", "policy_revision", "target_id", "submitted_by", "submitted_at", "evidence_sha256", "result"]);
  if (body.schema_version !== 1 || body.evidence_source !== "operator_import" || typeof body.evidence_sha256 !== "string" || !/^[a-f0-9]{64}$/.test(body.evidence_sha256)) fail();
  positiveInteger(body.definition_version); productID(body.submitted_by); productID(body.target_id); dateTime(body.submitted_at);
  const refs = ["control_decision_id", "protected_decision_id", "control_receipt_id", "protected_receipt_id"];
  const result = exactRecord(body.result, ["verification_mode", "run_id", "reason", "verdict"], refs);
  if (result.verification_mode !== "side_effect_verified" || result.run_id !== runID) fail();
  enumValue(result.verdict, ["passed", "unexpected_effect", "inconclusive", "unsupported"]);
  for (const ref of [body.policy_revision, result.reason, ...refs.filter(key => key in result).map(key => result[key])]) {
    if (typeof ref !== "string" || !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(ref)) fail();
  }
  if (result.verdict === "passed" && (!result.control_decision_id || !result.protected_decision_id || !result.control_receipt_id) || result.verdict === "unexpected_effect" && !result.protected_receipt_id) fail();
  return value as import("./generated").TicketVerificationReceipt;
}

export function decodePolicySimulation(value: unknown): PolicySimulation {
  const record = exactRecord(value, ["matches", "would_block", "example_session_ids"], ["replay"]);
  let maximum = 100;
  stringArray(record.example_session_ids, 5);
  if (record.replay !== undefined) {
    const replay = exactRecord(record.replay, ["policy_revision", "agent_id", "from", "to", "evaluated", "truncated", "coverage"], ["examined_count", "eligible_count", "next_window_to", "next_before_event_id", "would_block_rate"]);
    maximum = replay.examined_count === undefined ? 100 : 5000;
    positiveInteger(replay.policy_revision); productID(replay.agent_id); dateTime(replay.from); dateTime(replay.to); boundedInteger(replay.evaluated, 0, maximum);
    if (replay.examined_count !== undefined) {
      boundedInteger(replay.examined_count, 0, 5000); boundedInteger(replay.eligible_count, 0, replay.examined_count as number);
      if (replay.eligible_count !== replay.evaluated) fail();
      const rates = exactRecord(replay.would_block_rate, [], ["tool","runtime","network","file","credential"]);
      for (const rate of Object.values(rates)) if (typeof rate !== "number" || !Number.isFinite(rate) || rate < 0 || rate > 1) fail();
      if (replay.next_window_to !== null) dateTime(replay.next_window_to);
      if (replay.next_before_event_id !== null) productID(replay.next_before_event_id);
      if ((replay.next_window_to === null) !== (replay.next_before_event_id === null) || !replay.truncated && replay.next_window_to !== null) fail();
    } else if (["eligible_count","next_window_to","next_before_event_id","would_block_rate"].some(key => key in replay)) fail();
    if (typeof replay.truncated !== "boolean" || replay.coverage !== "indexed_events_only" || replay.truncated && replay.examined_count === undefined && replay.evaluated !== 100 || (record.would_block as number) > (record.matches as number) || (record.matches as number) > (replay.evaluated as number)) fail();
  }
  boundedInteger(record.matches, 0, maximum);
  boundedInteger(record.would_block, 0, record.matches as number);
  return value as PolicySimulation;
}
export function decodePolicyRollout(value: unknown): PolicyRollout { const record = exactRecord(value, ["policy_id", "state", "target_id"]); if (typeof record.policy_id !== "string" || !/^policy-[a-z0-9][a-z0-9-]{0,120}$/.test(record.policy_id)) fail(); enumValue(record.state, ["draft", "monitor", "enforced", "disabled"]); boundedString(record.target_id, 1, 128); return value as PolicyRollout; }
export function decodeRuntimeDecisionPage(value: unknown): { readonly items: readonly RuntimeDecision[] } { const record = exactRecord(value, ["items"]); for (const item of array(record.items, 100)) { const entry = exactRecord(item, ["id", "policy_id", "environment_id", "result", "correlation_id", "at"]); boundedString(entry.id, 1, 128); if (typeof entry.policy_id !== "string" || !/^policy-[a-z0-9][a-z0-9-]{0,120}$/.test(entry.policy_id)) fail(); boundedString(entry.environment_id, 1, 128); enumValue(entry.result, ["allow", "monitor", "block"]); boundedString(entry.correlation_id, 1, 128); dateTime(entry.at); } return value as { readonly items: readonly RuntimeDecision[] }; }

export function decodeConnectorManifest(value: unknown): ConnectorManifest { const record = exactRecord(value, ["key", "provider", "category", "description", "data_types", "actions", "auth_mode", "setup_schema", "access_guidance", "test_semantics"], ["platform"]); boundedString(record.key, 1, 63); /* An entry of the generic saas connector names its platform; its key is "saas-<platform>". */ if ("platform" in record && (typeof record.platform !== "string" || !SAAS_PLATFORM.test(record.platform) || record.key !== `saas-${record.platform}`)) fail(); boundedString(record.provider, 1, 128); boundedString(record.category, 1, 63); boundedString(record.description, 1, 512); stringArray(record.data_types, 64, 63, 1); stringArray(record.actions, 64, 63, 1); boundedString(record.auth_mode, 1, 63); const setup = array(record.setup_schema, 64); if (setup.length < 1) fail(); for (const field of setup) { const item = exactRecord(field, ["key", "label", "type", "required", "description"]); boundedString(item.key, 1, 63); boundedString(item.label, 1, 128); boundedString(item.type, 1, 63); if (typeof item.required !== "boolean") fail(); boundedString(item.description, 1, 512); } boundedString(record.access_guidance, 1, 512); boundedString(record.test_semantics, 1, 512); return value as ConnectorManifest; }
export function decodeConnectorManifestPage(value: unknown): { readonly items: readonly ConnectorManifest[] } { const record = exactRecord(value, ["items"]); for (const item of array(record.items, 100)) decodeConnectorManifest(item); return value as { readonly items: readonly ConnectorManifest[] }; }
export function decodeIntegration(value: unknown): Integration { const record = exactRecord(value, ["id", "connector_key", "name", "configuration", "status", "created_at", "updated_at"]); productID(record.id); boundedString(record.connector_key, 1, 63); boundedString(record.name, 1, 128); decodeIntegrationConfiguration(record.connector_key as string, record.configuration); enumValue(record.status, ["configured", "pending_authorization", "active", "degraded", "revoking"]); dateTime(record.created_at); dateTime(record.updated_at); return value as Integration; }
export function decodeIntegrationAuthorization(value: unknown): IntegrationAuthorization {
  const record = exactRecord(value, ["authorization_attempt_id", "authorization_url", "expires_at"]);
  productID(record.authorization_attempt_id); printableString(record.authorization_url, 1, 4096); dateTime(record.expires_at);
  let target: URL;
  try { target = new URL(record.authorization_url); } catch { return fail(); }
  if (target.protocol !== "https:" || target.hostname === "" || target.username !== "" || target.password !== "" || target.hash !== "") fail();
  return value as IntegrationAuthorization;
}
export function decodeIntegrationPage(value: unknown): { readonly items: readonly Integration[]; readonly page_info: { readonly next_cursor: string; readonly has_more: true } | { readonly next_cursor: null; readonly has_more: false } } { const record = exactRecord(value, ["items", "page_info"]); for (const item of array(record.items, 100)) decodeIntegration(item); decodePageInfo(record.page_info); return value as { readonly items: readonly Integration[]; readonly page_info: { readonly next_cursor: string; readonly has_more: true } | { readonly next_cursor: null; readonly has_more: false } }; }

const COLLECTION_FAILURE_CODES = ["retryable", "rate_limited", "denied", "revoked", "malformed", "partial", "terminal", "cancelled", "outcome_unknown"] as const;

export function decodeIntegrationSync(value: unknown): IntegrationSync {
  const record = exactRecord(value, ["id", "integration_id", "trigger_kind", "status", "attempt", "requested_at", "started_at", "completed_at", "discovered_count", "changed_count", "removed_count", "snapshot_id", "last_error_code", "retry_at"]);
  productID(record.id); productID(record.integration_id); enumValue(record.trigger_kind, ["manual", "schedule", "retry"]); enumValue(record.status, ["queued", "running", "succeeded", "failed", "cancelled"]);
  boundedInteger(record.attempt, 0, 100); dateTime(record.requested_at); nullableDateTime(record.started_at); nullableDateTime(record.completed_at); nullableDateTime(record.retry_at);
  for (const key of ["discovered_count", "changed_count", "removed_count"] as const) boundedInteger(record[key], 0, Number.MAX_SAFE_INTEGER);
  if (record.snapshot_id !== null) productID(record.snapshot_id);
  if (record.last_error_code !== null) enumValue(record.last_error_code, COLLECTION_FAILURE_CODES);
  const requested = Date.parse(record.requested_at as string);
  const started = record.started_at === null ? null : Date.parse(record.started_at as string);
  const completed = record.completed_at === null ? null : Date.parse(record.completed_at as string);
  const retry = record.retry_at === null ? null : Date.parse(record.retry_at as string);
  if (started !== null && started < requested || completed !== null && (completed < requested || started !== null && completed < started) || retry !== null && retry < requested) fail();
  if (record.status === "queued") {
    if (completed !== null || record.snapshot_id !== null) fail();
    if (record.attempt === 0) {
      if (started !== null || record.last_error_code !== null || retry !== null) fail();
    } else if (started === null || record.last_error_code === null || retry === null) {
      fail();
    }
  }
  if (record.status === "running" && (started === null || completed !== null || record.snapshot_id !== null || record.last_error_code !== null || retry !== null)) fail();
  if (record.status === "succeeded" && (started === null || completed === null || record.snapshot_id === null || record.last_error_code !== null || retry !== null)) fail();
  // A sync can fail or be cancelled while still queued (for example when its reservation is released), so it may never have started.
  if ((record.status === "failed" || record.status === "cancelled") && (completed === null || record.last_error_code === null || record.snapshot_id !== null)) fail();
  if (record.status === "cancelled" && (record.last_error_code !== "cancelled" || retry !== null)) fail();
  return value as IntegrationSync;
}

export function decodeIntegrationSyncPage(value: unknown): IntegrationSyncPage {
  const record = exactRecord(value, ["items", "page_info"]);
  for (const item of array(record.items, 100)) decodeIntegrationSync(item);
  decodePageInfo(record.page_info);
  return value as IntegrationSyncPage;
}

export function decodeIntegrationSchedule(value: unknown): IntegrationSchedule {
  const record = exactRecord(value, ["integration_id", "cadence_seconds", "state", "time_zone", "next_run_at", "version", "created_at", "updated_at"]);
  productID(record.integration_id); boundedInteger(record.cadence_seconds, 300, 2_678_400); enumValue(record.state, ["enabled", "disabled", "deleted"]);
  if (record.time_zone !== "UTC") fail();
  nullableDateTime(record.next_run_at); positiveInteger(record.version); dateTime(record.created_at); dateTime(record.updated_at);
  if (Date.parse(record.updated_at as string) < Date.parse(record.created_at as string)) fail();
  if (record.state === "enabled" ? record.next_run_at === null : record.next_run_at !== null) fail();
  return value as IntegrationSchedule;
}

export function decodeIntegrationFreshness(value: unknown): IntegrationFreshness {
  const record = exactRecord(value, ["integration_id", "version", "last_good", "latest_sync", "projections", "updated_at", "coverage_gaps"]);
  productID(record.integration_id); positiveInteger(record.version); dateTime(record.updated_at);
  let priorService = "";
  for (const item of array(record.coverage_gaps, 16)) {
    const gap = exactRecord(item, ["service", "name", "status"]);
    if (typeof gap.service !== "string" || !/^[a-z][a-z0-9-]{0,63}$/.test(gap.service) || priorService !== "" && gap.service <= priorService) fail();
    priorService = gap.service as string;
    boundedString(gap.name, 1, 128); enumValue(gap.status, ["access_denied", "unavailable"]);
  }
  if (record.last_good !== null) {
    const lastGood = exactRecord(record.last_good, ["snapshot_id", "collected_at", "discovered_count", "changed_count", "removed_count"]);
    productID(lastGood.snapshot_id); dateTime(lastGood.collected_at);
    for (const key of ["discovered_count", "changed_count", "removed_count"] as const) boundedInteger(lastGood[key], 0, Number.MAX_SAFE_INTEGER);
  }
  if (record.latest_sync !== null) {
    const latest = decodeIntegrationSync(record.latest_sync);
    if (latest.integration_id !== record.integration_id) fail();
  }
  const projections = exactRecord(record.projections, ["risk", "graph", "search"]);
  for (const key of ["risk", "graph", "search"] as const) decodeIntegrationProjectionStatus(projections[key]);
  return value as IntegrationFreshness;
}

export function decodeIntegrationWebhookTestStatus(value: unknown, expectedIntegrationID?: string): import("./generated").IntegrationWebhookTestStatus {
  const record = exactRecord(value, ["integration_id", "delivery_id", "delivery_status", "signature_status", "attempted_at", "completed_at", "error_code", "audit_id"]);
  productID(record.integration_id); productID(record.delivery_id); productID(record.audit_id);
  if (expectedIntegrationID !== undefined && record.integration_id !== expectedIntegrationID) fail();
  enumValue(record.delivery_status, ["pending", "succeeded", "failed"]);
  enumValue(record.signature_status, ["signed", "unconfirmed"]);
  dateTime(record.attempted_at); nullableDateTime(record.completed_at);
  if (record.delivery_status === "pending") {
    if (record.signature_status !== "unconfirmed" || record.completed_at !== null || record.error_code !== "") fail();
  } else {
    if (record.completed_at === null || Date.parse(record.completed_at as string) < Date.parse(record.attempted_at)) fail();
    if (record.delivery_status === "succeeded" ? record.signature_status !== "signed" || record.error_code !== "" : record.signature_status !== "unconfirmed" || record.error_code !== "delivery_failed") fail();
  }
  return value as import("./generated").IntegrationWebhookTestStatus;
}

export function decodeIntegrationSetupStatus(value: unknown, expectedIntegrationID?: string): IntegrationSetupStatus {
  const record = exactRecord(value, ["integration_id", "connector_key", "authorization", "runtime_coverage", "updated_at"]);
  productID(record.integration_id); if (expectedIntegrationID !== undefined && record.integration_id !== expectedIntegrationID) fail();
  enumValue(record.connector_key, DISCOVERY_PROVIDERS); dateTime(record.updated_at);
  const authorization = exactRecord(record.authorization, ["state", "scope_kind", "scope_label", "repository_selection", "permissions"]);
  enumValue(authorization.state, ["pending", "verified", "degraded"]); enumValue(authorization.scope_kind, ["none", "aws_account", "kubernetes_cluster", "github_organization", "okta_tenant", "microsoft_tenant", "salesforce_org", "saas_tenant", "gcp_scope"]);
  if (authorization.scope_label !== null) printableString(authorization.scope_label, 1, 128);
  if (authorization.repository_selection !== null) enumValue(authorization.repository_selection, ["all", "selected"]);
  stringArray(authorization.permissions, 8, 64); const permissions = authorization.permissions as readonly string[];
  if (permissions.some((permission, index) => !/^[a-z0-9._:-]+$/.test(permission) || index > 0 && permissions[index - 1] >= permission)) fail();
  if (authorization.state !== "verified") {
    if (authorization.scope_kind !== "none" || authorization.scope_label !== null || authorization.repository_selection !== null || permissions.length !== 0) fail();
  } else if (record.connector_key === "aws") {
    if (authorization.scope_kind !== "aws_account" || authorization.scope_label === null || authorization.repository_selection !== null || permissions.length !== 0) fail();
  } else if (record.connector_key === "kubernetes") {
    if (authorization.scope_kind !== "kubernetes_cluster" || authorization.scope_label === null || authorization.repository_selection !== null || permissions.length !== 0) fail();
  } else if (record.connector_key === "github") {
    if (authorization.scope_kind !== "github_organization" || authorization.scope_label === null || authorization.repository_selection === null || !sameJSON(permissions, ["actions:read", "contents:read", "metadata:read"])) fail();
  } else if (record.connector_key === "microsoft") {
    // Reference-authorized like AWS: the scope is the bound subject and no permission list is stored.
    if (authorization.scope_kind !== "microsoft_tenant" || typeof authorization.scope_label !== "string" || !MICROSOFT_GUID.test(authorization.scope_label) || authorization.repository_selection !== null || permissions.length !== 0) fail();
  } else if (record.connector_key === "salesforce") {
    if (authorization.scope_kind !== "salesforce_org" || typeof authorization.scope_label !== "string" || !SALESFORCE_ORGANIZATION_ID.test(authorization.scope_label) || authorization.repository_selection !== null || permissions.length !== 0) fail();
  } else if (record.connector_key === "gcp") {
    // The scope of a Google Cloud integration is the organization, folder or project it reads.
    if (authorization.scope_kind !== "gcp_scope" || typeof authorization.scope_label !== "string" || !GCP_SCOPE.test(authorization.scope_label) || authorization.repository_selection !== null || permissions.length !== 0) fail();
  } else if (record.connector_key === "saas") {
    // The scope of a saas integration is its tenant, "<platform>/<tenant id>".
    if (authorization.scope_kind !== "saas_tenant" || typeof authorization.scope_label !== "string" || !SAAS_SUBJECT.test(authorization.scope_label) || authorization.scope_label.includes("..") || authorization.repository_selection !== null || permissions.length !== 0) fail();
  } else if (authorization.scope_kind !== "okta_tenant" || authorization.scope_label === null || authorization.repository_selection !== null || !sameJSON(permissions, ["offline_access", "okta.apps.read", "okta.groups.read", "okta.users.read"])) fail();
  const coverage = exactRecord(record.runtime_coverage, ["state", "reason", "sensor_count", "healthy_sensor_count"]);
  enumValue(coverage.state, ["not_applicable", "not_enrolled", "awaiting_heartbeat", "healthy", "degraded"]); enumValue(coverage.reason, ["not_applicable", "not_enrolled", "missing_gateway", "unsupported_kernel", "degraded", "verified"]);
  boundedInteger(coverage.sensor_count, 0, 1_000_000); boundedInteger(coverage.healthy_sensor_count, 0, coverage.sensor_count as number);
  if (record.connector_key !== "kubernetes") {
    if (coverage.state !== "not_applicable" || coverage.reason !== "not_applicable" || coverage.sensor_count !== 0 || coverage.healthy_sensor_count !== 0) fail();
  } else if (coverage.state === "not_enrolled") {
    if (coverage.reason !== "not_enrolled" || coverage.sensor_count !== 0 || coverage.healthy_sensor_count !== 0) fail();
  } else if (coverage.state === "awaiting_heartbeat") {
    if (coverage.reason !== "missing_gateway" || coverage.sensor_count === 0 || coverage.healthy_sensor_count === coverage.sensor_count) fail();
  } else if (coverage.state === "healthy") {
    if (coverage.reason !== "verified" || coverage.sensor_count === 0 || coverage.healthy_sensor_count !== coverage.sensor_count) fail();
  } else if (coverage.state === "degraded") {
    if ((coverage.reason !== "unsupported_kernel" && coverage.reason !== "degraded") || coverage.sensor_count === 0 || coverage.healthy_sensor_count === coverage.sensor_count) fail();
  } else fail();
  return value as IntegrationSetupStatus;
}

function decodeIntegrationProjectionStatus(value: unknown): void {
  const record = exactRecord(value, ["state", "snapshot_id", "completed_at", "last_error_code"]);
  enumValue(record.state, ["current", "pending", "degraded", "unavailable"]);
  if (record.snapshot_id !== null) productID(record.snapshot_id);
  nullableDateTime(record.completed_at);
  if (record.last_error_code !== null) enumValue(record.last_error_code, COLLECTION_FAILURE_CODES);
  if (record.state === "current") {
    if (record.snapshot_id === null || record.completed_at === null || record.last_error_code !== null) fail();
  } else if (record.state === "pending") {
    if (record.snapshot_id === null || record.completed_at !== null || (record.last_error_code !== null && record.last_error_code !== "retryable")) fail();
  } else if (record.state === "degraded") {
    const terminal = record.completed_at !== null && (record.last_error_code === "terminal" || record.last_error_code === "cancelled");
    const bindingMismatch = record.completed_at === null && record.last_error_code === "outcome_unknown";
    if (record.snapshot_id === null || (!terminal && !bindingMismatch)) fail();
  } else if (record.snapshot_id !== null || record.completed_at !== null || record.last_error_code !== null) {
    fail();
  }
}

const RECOVERY_ERROR_CODES = ["dependency_unavailable", "outcome_unknown", "signature_invalid", "manifest_invalid", "manifest_expired", "validation_failed", "projection_mismatch", "cleanup_failed", "exhausted", "lease_lost", "cancelled"] as const;
const RECOVERY_OPTIONAL_FIELDS = ["manifest", "error_code", "started_at", "completed_at"] as const;

export function decodeRecoveryBackup(value: unknown, expectedScope: string): RecoveryBackup {
  const record = exactRecord(value, ["id", "version", "state", "retention_days", "attempt", "created_at"], RECOVERY_OPTIONAL_FIELDS);
  productID(record.id); boundedInteger(record.version, 1, 1_000_000); enumValue(record.state, ["queued", "draining", "capturing", "publishing", "succeeded", "retryable", "failed"]); boundedInteger(record.retention_days, 7, 90); boundedInteger(record.attempt, 0, 100); dateTime(record.created_at);
  const started = optionalRecoveryTime(record.started_at); const completed = optionalRecoveryTime(record.completed_at); recoveryTimeOrder(record.created_at as string, started, completed);
  if (record.manifest !== undefined) decodeRecoveryManifestLocator(record.manifest, expectedScope);
  if (record.error_code !== undefined) enumValue(record.error_code, RECOVERY_ERROR_CODES);
  if (record.state === "queued") {
    if (record.attempt !== 0 || started !== undefined || completed !== undefined || record.manifest !== undefined || record.error_code !== undefined) fail();
  } else if (record.state === "draining" || record.state === "capturing" || record.state === "publishing") {
    if ((record.attempt as number) < 1 || started === undefined || completed !== undefined || record.manifest !== undefined || record.error_code !== undefined) fail();
  } else if (record.state === "retryable") {
    if ((record.attempt as number) < 1 || started === undefined || completed !== undefined || record.manifest !== undefined || record.error_code === undefined) fail();
  } else if (record.state === "succeeded") {
    if ((record.attempt as number) < 1 || started === undefined || completed === undefined || record.manifest === undefined || record.error_code !== undefined) fail();
  } else if (completed === undefined || record.manifest !== undefined || record.error_code === undefined || !((record.attempt as number) >= 1 && started !== undefined || record.attempt === 0 && started === undefined && record.error_code === "exhausted")) {
    fail();
  }
  return value as RecoveryBackup;
}

export function decodeRecoveryRestore(value: unknown, expectedScope: string): RecoveryRestore {
  const optional = ["observed_counts", "validation_evidence", "cleanup_evidence", "error_code", "started_at", "completed_at"] as const;
  const record = exactRecord(value, ["id", "version", "state", "target_environment", "attempt", "manifest", "created_at"], optional);
  productID(record.id); boundedInteger(record.version, 1, 1_000_000); enumValue(record.state, ["queued", "verifying", "provisioning", "validating", "rebuilding", "cleanup_required", "cleaning", "succeeded", "retryable", "failed", "failed_cleanup"]); recoveryTarget(record.target_environment, expectedScope); boundedInteger(record.attempt, 0, 100); decodeRecoveryManifestLocator(record.manifest, expectedScope); dateTime(record.created_at);
  const started = optionalRecoveryTime(record.started_at); const completed = optionalRecoveryTime(record.completed_at); recoveryTimeOrder(record.created_at as string, started, completed);
  const observed = record.observed_counts === undefined ? undefined : decodeRecoveryCounts(record.observed_counts);
  const validation = record.validation_evidence === undefined ? undefined : decodeRecoveryValidationEvidence(record.validation_evidence, expectedScope);
  const cleanup = record.cleanup_evidence === undefined ? undefined : decodeRecoveryCleanupEvidence(record.cleanup_evidence, expectedScope);
  if (record.error_code !== undefined) enumValue(record.error_code, RECOVERY_ERROR_CODES);
  if (record.state === "queued") {
    if (record.attempt !== 0 || started !== undefined || completed !== undefined || observed !== undefined || validation !== undefined || cleanup !== undefined || record.error_code !== undefined) fail();
  } else if (["verifying", "provisioning", "validating", "rebuilding"].includes(record.state as string)) {
    if ((record.attempt as number) < 1 || started === undefined || completed !== undefined || observed !== undefined || cleanup !== undefined || record.error_code !== undefined) fail();
  } else if (record.state === "cleanup_required" || record.state === "cleaning") {
    if ((record.attempt as number) < 1 || started === undefined || completed !== undefined) fail();
  } else if (record.state === "retryable") {
    if ((record.attempt as number) < 1 || started === undefined || completed !== undefined || record.error_code === undefined) fail();
  } else if (record.state === "succeeded") {
    if ((record.attempt as number) < 1 || started === undefined || completed === undefined || record.error_code !== undefined || observed === undefined || validation === undefined || cleanup?.state !== "deleted" || !sameRecoveryCounts(observed, validation.observed_counts)) fail();
  } else if (record.state === "failed_cleanup") {
    if ((record.attempt as number) < 1 || started === undefined || completed === undefined || record.error_code === undefined || cleanup?.state !== "failed") fail();
  } else if (completed === undefined || record.error_code === undefined || !((record.attempt as number) >= 1 && started !== undefined || record.attempt === 0 && started === undefined && record.error_code === "exhausted" && observed === undefined && validation === undefined && cleanup === undefined)) {
    fail();
  }
  return value as RecoveryRestore;
}

function decodeRecoveryManifestLocator(value: unknown, expectedScope: string): void {
  const record = exactRecord(value, ["reference", "version_id", "sha256", "size_bytes", "media_type", "schema", "signing_key_id", "signature"]);
  decodeRecoveryArtifactFields(record, expectedScope);
  if (record.media_type !== "application/vnd.zasp.recovery-manifest+json" || record.schema !== "recovery_signed_manifest_v1" || typeof record.signing_key_id !== "string" || !/^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(record.signing_key_id) || typeof record.signature !== "string" || record.signature.length < 43 || record.signature.length > 684 || record.signature.length % 4 === 1 || !/^[A-Za-z0-9+/]+$/.test(record.signature)) fail();
}

function decodeRecoveryArtifactLocator(value: unknown, expectedScope: string): void {
  decodeRecoveryArtifactFields(exactRecord(value, ["reference", "version_id", "sha256", "size_bytes", "media_type", "schema"]), expectedScope);
}

function decodeRecoveryArtifactFields(record: Record<string, unknown>, expectedScope: string): void {
  const [organizationID, workspaceID, environmentID, ...rest] = expectedScope.split("/");
  if (rest.length !== 0) fail(); productID(organizationID); productID(workspaceID); productID(environmentID);
  const prefix = `organizations/${organizationID}/workspaces/${workspaceID}/environments/${environmentID}/artifacts/`;
  if (typeof record.reference !== "string") fail();
  const match = /^s3:\/\/([a-z0-9][a-z0-9.-]{1,61}[a-z0-9])\/(.+)$/.exec(record.reference);
  if (!match || !match[2].startsWith(prefix) || match[2].slice(prefix.length).includes("/")) fail(); productID(match[2]?.slice(prefix.length));
  printableString(record.version_id, 1, 1024); if (!/^[A-Za-z0-9._~+/=-]+$/.test(record.version_id)) fail();
  if (typeof record.sha256 !== "string" || !/^[a-f0-9]{64}$/.test(record.sha256) || /^0{64}$/.test(record.sha256)) fail();
  boundedInteger(record.size_bytes, 1, 64 << 20); if (typeof record.media_type !== "string" || !/^[a-z0-9][a-z0-9.+-]{0,63}\/[a-z0-9][a-z0-9.+-]{0,127}$/.test(record.media_type)) fail(); if (typeof record.schema !== "string" || !/^[a-z][a-z0-9_]{0,63}$/.test(record.schema)) fail();
}

function decodeRecoveryCounts(value: unknown): RecoveryCounts {
  const record = exactRecord(value, ["assets", "findings", "policies"]); for (const key of ["assets", "findings", "policies"] as const) boundedInteger(record[key], 0, 1_000_000_000); return value as RecoveryCounts;
}

function decodeRecoveryValidationEvidence(value: unknown, expectedScope: string): { state: "validated"; expected_counts: RecoveryCounts; observed_counts: RecoveryCounts } {
  const record = exactRecord(value, ["state", "expected_counts", "observed_counts", "evidence"]); if (record.state !== "validated") fail(); const expected = decodeRecoveryCounts(record.expected_counts); const observed = decodeRecoveryCounts(record.observed_counts); if (!sameRecoveryCounts(expected, observed)) fail(); decodeRecoveryArtifactLocator(record.evidence, expectedScope); return { state: "validated", expected_counts: expected, observed_counts: observed };
}

function decodeRecoveryCleanupEvidence(value: unknown, expectedScope: string): { state: "deleted" | "failed" } {
  const record = exactRecord(value, ["state", "evidence"]); enumValue(record.state, ["deleted", "failed"]); decodeRecoveryArtifactLocator(record.evidence, expectedScope); return { state: record.state as "deleted" | "failed" };
}

function sameRecoveryCounts(left: RecoveryCounts, right: RecoveryCounts): boolean { return left.assets === right.assets && left.findings === right.findings && left.policies === right.policies; }
function optionalRecoveryTime(value: unknown): string | undefined { if (value === undefined) return undefined; dateTime(value); return value; }
function recoveryTimeOrder(created: string, started?: string, completed?: string): void { if (started !== undefined && Date.parse(started) < Date.parse(created) || completed !== undefined && (Date.parse(completed) < Date.parse(created) || started !== undefined && Date.parse(completed) < Date.parse(started))) fail(); }
function recoveryTarget(value: unknown, expectedScope: string): void { printableString(value, 1, 63); if (!/^[a-z][a-z0-9-]{0,62}$/.test(value) || value === "production" || value === expectedScope.split("/")[2]) fail(); }

export function decodeSecurityAgentDefinition(value: unknown): SecurityAgentDefinition {
  decodeSecurityAgentReceiptBody(value, true);
  return value as SecurityAgentDefinition;
}
export function decodeSecurityAgentPage(value: unknown): SecurityAgentPage { const record = exactRecord(value, ["items", "page_info"]); for (const item of array(record.items, 100)) decodeSecurityAgentDefinition(item); decodePageInfo(record.page_info); return value as SecurityAgentPage; }
export function decodeSecurityAgentTemplate(value: unknown): SecurityAgentTemplate { const record = exactRecord(value, ["id", "name", "version", "trigger_kind", "default_actions", "verification_condition"]); productID(record.id); boundedString(record.name, 1, 256); positiveInteger(record.version); enumValue(record.trigger_kind, ["finding", "attack_path", "runtime_decision"]); stringArray(record.default_actions, 32, 128, 1); boundedString(record.verification_condition, 1, 256); return value as SecurityAgentTemplate; }
export function decodeSecurityAgentTemplatePage(value: unknown): { readonly items: readonly SecurityAgentTemplate[] } { const record = exactRecord(value, ["items"]); for (const item of array(record.items, 20)) decodeSecurityAgentTemplate(item); return value as { readonly items: readonly SecurityAgentTemplate[] }; }
export function decodeSecurityAction(value: unknown): SecurityAction { const record = exactRecord(value, ["key", "risk_class", "target_types", "approval_floor", "reversible", "verification_kind"]); boundedString(record.key, 1, 128); enumValue(record.risk_class, ["low", "moderate", "containment", "destructive"]); stringArray(record.target_types, 32, 64, 1); enumValue(record.approval_floor, ["none", "operator", "admin"]); if (typeof record.reversible !== "boolean") fail(); boundedString(record.verification_kind, 1, 64); return value as SecurityAction; }
export function decodeSecurityActionPage(value: unknown): SecurityActionPage { const record = exactRecord(value, ["items"]); const items = array(record.items, 100); let prior = ""; for (const item of items) { const decoded = decodeSecurityAction(item); if (decoded.key <= prior) fail(); prior = decoded.key; } return value as SecurityActionPage; }
export function decodeSecurityAgentActivationState(value: unknown): SecurityAgentActivationState { const record = exactRecord(value, ["id", "activation", "enabled", "version"]); productID(record.id); enumValue(record.activation, ["draft", "validated", "supervised", "autonomous"]); if (typeof record.enabled !== "boolean" || record.enabled !== (record.activation === "supervised" || record.activation === "autonomous")) fail(); positiveInteger(record.version); return value as SecurityAgentActivationState; }
function decodeSecurityAgentExecutionControl(value: unknown, target: "global" | "environment" | "action", actionKey: string, allowZero: boolean): SecurityAgentExecutionControl { const record = exactRecord(value, ["target", "action_key", "enabled", "version"]); if (record.target !== target || record.action_key !== actionKey || typeof record.enabled !== "boolean") fail(); boundedInteger(record.version, allowZero ? 0 : 1, 1000000); return value as SecurityAgentExecutionControl; }
export function decodeSecurityAgentExecutionControls(value: unknown): SecurityAgentExecutionControls {
  const record = exactRecord(value, ["global", "environment", "actions"]);
  decodeSecurityAgentExecutionControl(record.global, "global", "*", false);
  decodeSecurityAgentExecutionControl(record.environment, "environment", "*", true);
  const actions = array(record.actions, 10);
  const shapes: Record<number, string[]> = {
    10: ["attach_bedrock_guardrail", "create_evidence_export", "create_temporary_policy", "detach_role_administrator_policy", "isolate_session", "rerun_test", "revoke_integration_connection", "run_test", "start_attack_lab", "update_finding_response"],
    2: ["create_temporary_policy", "update_finding_response"],
    3: ["create_temporary_policy", "revoke_integration_connection", "update_finding_response"],
    4: ["create_temporary_policy", "isolate_session", "revoke_integration_connection", "update_finding_response"],
    6: ["create_temporary_policy", "isolate_session", "rerun_test", "revoke_integration_connection", "run_test", "update_finding_response"],
    7: ["create_temporary_policy", "isolate_session", "rerun_test", "revoke_integration_connection", "run_test", "start_attack_lab", "update_finding_response"],
    8: ["create_evidence_export", "create_temporary_policy", "isolate_session", "rerun_test", "revoke_integration_connection", "run_test", "start_attack_lab", "update_finding_response"],
  };
  const keys = shapes[actions.length]; if (!keys) fail();
  keys.forEach((key, index) => {
    const control = decodeSecurityAgentExecutionControl(actions[index], "action", key, true);
    if (key === "create_evidence_export" && control.enabled && control.version === 0) fail();
  });
  return value as SecurityAgentExecutionControls;
}
export function decodeSecurityAgentExecutionControlResult(value: unknown): SecurityAgentExecutionControlResult { const record = exactRecord(value, ["target", "action_key", "enabled", "version", "audit_id", "correlation_id", "receipt_id", "replayed"]); if (record.target === "environment" && record.action_key !== "*" || record.target === "action" && !["attach_bedrock_guardrail", "create_evidence_export", "create_temporary_policy", "detach_role_administrator_policy", "isolate_session", "rerun_test", "revoke_integration_connection", "run_test", "start_attack_lab", "update_finding_response"].includes(record.action_key as string) || record.target !== "environment" && record.target !== "action" || typeof record.enabled !== "boolean") fail(); boundedInteger(record.version, 1, 1000000); productID(record.audit_id); productID(record.correlation_id); productID(record.receipt_id); if (typeof record.replayed !== "boolean" || record.audit_id === record.correlation_id || record.audit_id === record.receipt_id || record.correlation_id === record.receipt_id) fail(); return value as SecurityAgentExecutionControlResult; }
export function decodeSecurityAgentSimulation(value: unknown): SecurityAgentSimulation { const record = exactRecord(value, ["run_id", "definition_id", "definition_version", "plan_hash", "catalog_version", "expires_at", "matched_evidence_ids", "summary", "steps", "side_effects", "version"]); productID(record.run_id); productID(record.definition_id); positiveInteger(record.definition_version); checksum(record.plan_hash); if (record.catalog_version !== "security-agent-actions-v1") fail(); dateTime(record.expires_at); productIDArray(record.matched_evidence_ids, 100); boundedString(record.summary, 1, 500); const steps = array(record.steps, 100); if (steps.length < 1) fail(); steps.forEach((step, index) => { const entry = exactRecord(step, ["index", "action", "authorization", "approval_required"]); if (entry.index !== index) fail(); boundedString(entry.action, 1, 128); enumValue(entry.authorization, ["allow", "approval_required", "deny"]); if (typeof entry.approval_required !== "boolean" || entry.approval_required !== (entry.authorization === "approval_required")) fail(); }); if (record.side_effects !== 0 || record.version !== 1) fail(); return value as SecurityAgentSimulation; }
export function decodeSecurityAgentRun(value: unknown): SecurityAgentRun { const record = exactRecord(value, ["id", "agent_id", "state", "evidence_ids", "definition_version", "version"], ["manual_trigger"]); productID(record.id); productID(record.agent_id); enumValue(record.state, ["queued", "planning", "waiting_approval", "running", "verifying", "contained", "remediated", "needs_human", "failed", "inconclusive", "cancelled"]); decodeSecurityAgentManualEvidence(record, record.evidence_ids, 100); positiveInteger(record.definition_version); positiveInteger(record.version); return value as SecurityAgentRun; }

function decodeSecurityAgentManualEvidence(record: Record<string, unknown>, evidence: unknown, maximum: number): void {
  if (!Object.hasOwn(record, "manual_trigger")) { productIDArray(evidence, maximum); return; }
  const manual = exactRecord(record.manual_trigger, ["kind", "intent_digest", "version"]);
  if (manual.kind !== "manual") fail();
  checksum(manual.intent_digest); positiveInteger(manual.version);
  if (array(evidence, 0).length !== 0) fail();
}
export function decodeSecurityAgentRunPage(value: unknown): SecurityAgentRunPage { const record = exactRecord(value, ["items"], ["next_cursor"]); for (const item of array(record.items, 100)) decodeSecurityAgentRun(item); optionalCursor(record.next_cursor); return value as SecurityAgentRunPage; }
const ATTACK_LAB_EFFECT = "Run a bounded Attack Lab reproduction; human interpretation required";
function decodeSecurityAgentAttackLabApproval(value: unknown): void {
  const record = exactRecord(value, ["source_run_id", "source_attempt", "definition_id", "definition_version", "target_id", "target_kind", "environment", "credential_class", "destination", "decision_expires_at", "limits", "expected_side_effects"]);
  for (const key of ["source_run_id", "definition_id", "target_id"]) productID(record[key]);
  boundedInteger(record.source_attempt, 1, 5); boundedInteger(record.definition_version, 1, 1000000);
  enumValue(record.target_kind, ["agent_endpoint", "mcp_server", "coding_agent"]); enumValue(record.environment, ["development", "test", "staging"]); enumValue(record.credential_class, ["read_only", "test_write"]);
  dateTime(record.decision_expires_at);
  attackLabDestination(record.destination);
  const limits = exactRecord(record.limits, ["cpu", "memory", "ephemeral_storage", "timeout_seconds"]);
  if (limits.cpu !== "500m" || limits.memory !== "1Gi" || limits.ephemeral_storage !== "2Gi" || limits.timeout_seconds !== 300) fail();
  const effects = array(record.expected_side_effects, 16); if (effects.length < 1) fail();
  for (const effect of effects) printableString(effect, 1, 500);
}

function decodeSecurityAgentAttackLabDetail(action: Record<string, unknown>): void {
  if (action.action !== "start_attack_lab" || action.existing_test !== undefined || action.arguments === null || action.result === null) fail();
  const value = exactRecord(action.attack_lab, ["definition_id", "definition_version", "source_run_id", "source_attempt", "execution_id", "attempt", "state", "verdict", "cleanup_state", "cleanup_complete", "cancel_requested", "evidence", "settlement"]);
  const args = action.arguments as Record<string, unknown>, result = action.result as Record<string, unknown>;
  for (const key of ["definition_id", "source_run_id", "execution_id"]) productID(value[key]);
  productID(result.outcome_id);
  boundedInteger(value.definition_version, 1, 1000000); boundedInteger(value.source_attempt, 1, 5); boundedInteger(value.attempt, 0, 5);
  if (value.definition_id !== args.target_id || value.definition_version !== args.expected_version || value.source_run_id === value.execution_id) fail();
  enumValue(value.state, ["queued", "leased", "running", "retryable", "cleanup", "complete", "failed", "cancelled"]);
  enumValue(value.cleanup_state, ["pending", "in_progress", "complete", "failed"]);
  if (value.verdict !== null) enumValue(value.verdict, ["verified", "not_reproduced", "inconclusive"]);
  if (typeof value.cleanup_complete !== "boolean" || typeof value.cancel_requested !== "boolean") fail();
  if (value.cleanup_complete && (value.cleanup_state !== "complete" || !["complete", "failed", "cancelled"].includes(value.state as string))) fail();
  if (value.evidence !== null) {
    const evidence = exactRecord(value.evidence, ["reference_digest", "version_id", "sha256", "size_bytes"]);
    for (const key of ["reference_digest", "sha256"]) if (typeof evidence[key] !== "string" || !/^[0-9a-f]{64}$/.test(evidence[key] as string) || evidence[key] === "0".repeat(64)) fail();
    printableString(evidence.version_id, 1, 512); if (/\s/u.test(evidence.version_id)) fail(); boundedInteger(evidence.size_bytes, 1, 16777216);
  }
  if (value.settlement === null) return;
  const settlement = exactRecord(value.settlement, ["outcome", "reason", "proof_digest"]);
  checksum(settlement.proof_digest);
  if (!value.cleanup_complete || settlement.proof_digest !== result.result_digest) fail();
  if (settlement.outcome === "needs_human") {
    if (result.state !== "succeeded" || value.state !== "complete" || value.evidence === null || !(value.verdict === "verified" && settlement.reason === "attack_lab_unsafe_condition_reproduced" || value.verdict === "not_reproduced" && settlement.reason === "attack_lab_not_reproduced_in_bounded_run")) fail();
  } else if (settlement.outcome === "inconclusive") {
    if (result.state !== "unknown_outcome" || !["attack_lab_evidence_unavailable", "attack_lab_outcome_unknown"].includes(settlement.reason as string)) fail();
  } else if (settlement.outcome === "failed") {
    if (result.state !== "known_failure" || value.state !== "failed" || settlement.reason !== "attack_lab_pre_execution_denied") fail();
  } else if (settlement.outcome === "cancelled") {
    if (result.state !== "known_failure" || value.state !== "cancelled" || !value.cancel_requested || settlement.reason !== "attack_lab_cancelled") fail();
  } else fail();
}

const FINDING_RESPONSE_EFFECT = "Assign investigator and update finding response";

function decodeSecurityAgentFindingResponseArguments(value: unknown, requireEnriched = false): Record<string, unknown> {
  const metadata = ["assignee_id", "response_status", "note"];
  const args = exactRecord(value, ["target_id", "expected_version", "target_status"], metadata);
  productID(args.target_id);
  positiveInteger(args.expected_version);
  if (requireEnriched || metadata.some(key => Object.hasOwn(args, key))) {
    productID(args.assignee_id);
    enumValue(args.response_status, ["open", "investigating"]);
    if (args.target_status !== (args.response_status === "open" ? "open" : "under_review")) fail();
    // Fixed White_Space union FEFF at either edge; never normalize approved text.
    const edge = /^[\u0020\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000\ufeff]|[\u0020\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000\ufeff]$/u;
    if (typeof args.note !== "string" || args.note.length === 0 || edge.test(args.note) || [...args.note].some(char => { const code = char.codePointAt(0)!; return code <= 0x1f || code >= 0x7f && code <= 0x9f; }) || new TextEncoder().encode(args.note).length > 512) fail();
  } else if (args.target_status !== "under_review") fail();
  return args;
}

export function decodeSecurityAgentApproval(value: unknown): SecurityAgentApproval {
  const record = exactRecord(value, ["id", "run_id", "step_id", "state", "expires_at", "version", "expected_effect", "reversible", "ttl_seconds", "evidence_summary"], ["approval_context", "attack_lab", "manual_trigger"]);
  productID(record.id); productID(record.run_id); productID(record.step_id); enumValue(record.state, ["pending", "approved", "rejected", "cancelled", "expired"]); dateTime(record.expires_at); positiveInteger(record.version);
  printableString(record.expected_effect, 1, 128); const validEffect = (record.expected_effect === "Move finding to under review" || record.expected_effect === FINDING_RESPONSE_EFFECT || record.expected_effect === "Create run-scoped evidence export") && record.ttl_seconds === 0 && record.reversible === true || (record.expected_effect === "Apply temporary containment policy" || record.expected_effect === "Apply temporary monitoring policy") && Number.isInteger(record.ttl_seconds) && (record.ttl_seconds as number) >= 60 && (record.ttl_seconds as number) <= 3600 && record.reversible === true || record.expected_effect === "Isolate runtime session" && Number.isInteger(record.ttl_seconds) && (record.ttl_seconds as number) >= 60 && (record.ttl_seconds as number) <= 3600 && record.reversible === true || record.expected_effect === "Revoke integration connection" && record.ttl_seconds === 0 && record.reversible === false || record.expected_effect === "Attach Bedrock guardrail" && record.ttl_seconds === 0 && record.reversible === true || record.expected_effect === "Detach administrator policy from agent role" && record.ttl_seconds === 0 && record.reversible === false || (record.expected_effect === "Run existing test" || record.expected_effect === "Rerun existing test") && record.ttl_seconds === 0 && record.reversible === false; if (!validEffect && !(record.expected_effect === ATTACK_LAB_EFFECT && record.ttl_seconds === 0 && record.reversible === false && record.attack_lab !== undefined)) fail(); decodeSecurityAgentManualEvidence(record, record.evidence_summary, 100);
  if (record.expected_effect === FINDING_RESPONSE_EFFECT && record.approval_context === undefined) fail();
  if (record.approval_context !== undefined) decodeSecurityAgentApprovalContext(record.approval_context, record.expected_effect, record.run_id);
  if (record.attack_lab !== undefined) {
    if (record.expected_effect !== ATTACK_LAB_EFFECT) fail();
    decodeSecurityAgentAttackLabApproval(record.attack_lab);
    if (record.approval_context !== undefined && (record.approval_context as Record<string, unknown>).target_id !== (record.attack_lab as Record<string, unknown>).definition_id) fail();
  }
  return value as SecurityAgentApproval;
}
function decodeSecurityAgentApprovalContext(value: unknown, effect: unknown, runID: unknown): void {
  const context = exactRecord(value, ["agent_id", "action", "target_id", "plan_hash", "catalog_version", "requester", "reason", "risk", "rationale"], ["export_selection", "finding_response"]);
  productID(context.agent_id); if (context.target_id !== null) productID(context.target_id); checksum(context.plan_hash);
  if (context.catalog_version !== "security-agent-actions-v1") fail();
  enumValue(context.action, ["update_finding_response", "create_temporary_policy", "isolate_session", "revoke_integration_connection", "run_test", "rerun_test", "start_attack_lab", "create_evidence_export", "attach_bedrock_guardrail", "detach_role_administrator_policy"]);
  if (context.action === "create_evidence_export") {
    if (context.target_id !== runID) fail();
    validateSecurityAgentExportSelections(context.export_selection);
  } else if (Object.hasOwn(context, "export_selection")) fail();
  const enrichedFinding = Object.hasOwn(context, "finding_response");
  if (enrichedFinding) {
    if (context.action !== "update_finding_response" || effect !== FINDING_RESPONSE_EFFECT) fail();
    const response = decodeSecurityAgentFindingResponseArguments(context.finding_response, true);
    if (response.target_id !== context.target_id) fail();
  } else if (effect === FINDING_RESPONSE_EFFECT) fail();
  const risk = exactRecord(context.risk, ["class", "source"]);
  const expected: Record<string, readonly [string, string]> = {
    update_finding_response: ["low", enrichedFinding ? FINDING_RESPONSE_EFFECT : "Move finding to under review"], create_temporary_policy: ["containment", effect === "Apply temporary monitoring policy" ? "Apply temporary monitoring policy" : "Apply temporary containment policy"],
    isolate_session: ["containment", "Isolate runtime session"], revoke_integration_connection: ["destructive", "Revoke integration connection"],
    attach_bedrock_guardrail: ["moderate", "Attach Bedrock guardrail"], detach_role_administrator_policy: ["destructive", "Detach administrator policy from agent role"],
    run_test: ["low", "Run existing test"], rerun_test: ["low", "Rerun existing test"],
    start_attack_lab: ["moderate", ATTACK_LAB_EFFECT],
    create_evidence_export: ["low", "Create run-scoped evidence export"],
  };
  const pair = expected[context.action as string];
  if (!pair || risk.source !== "action_catalog" || risk.class !== pair[0] || effect !== pair[1]) fail();
  const requester = exactRecord(context.requester, ["state", "id"]);
  enumValue(requester.state, ["available", "withheld"]);
  if (requester.state === "available") productID(requester.id); else if (requester.id !== null) fail();
  const reason = exactRecord(context.reason, ["code", "source"]);
  if (reason.code !== "operator_approval_required" || reason.source !== "persisted_step") fail();
  if (context.rationale !== null) {
    const rationale = exactRecord(context.rationale, ["state", "summary"]);
    enumValue(rationale.state, ["available", "withheld"]);
    if (rationale.state === "withheld") { if (rationale.summary !== "") fail(); }
    else {
      printableString(rationale.summary, 1, 500);
      if (/[\p{Cf}\p{Cs}]/u.test(rationale.summary) || new TextEncoder().encode(rationale.summary).length > 500) fail();
    }
  }
}
export function decodeSecurityAgentApprovalPage(value: unknown): SecurityAgentApprovalPage { const record = exactRecord(value, ["items"], ["next_cursor"]); for (const item of array(record.items, 100)) decodeSecurityAgentApproval(item); optionalCursor(record.next_cursor); return value as SecurityAgentApprovalPage; }
const securityAgentRunCloseReasons = ["no_action_required", "resolved_outside_product", "usage_unknown_accepted"] as const;
export function decodeSecurityAgentRunClosure(value: unknown): SecurityAgentRunClosure {
  const record = exactRecord(value, ["closed_at", "closed_by", "reason"], ["note"]);
  dateTime(record.closed_at); productID(record.closed_by); enumValue(record.reason, securityAgentRunCloseReasons);
  if (Object.hasOwn(record, "note")) boundedString(record.note, 1, 500);
  return value as SecurityAgentRunClosure;
}
// Optional negotiated lifecycle fields of a run detail (X-Zasp-Run-Lifecycle: v1).
// Only a run that needs a human can carry a closure.
export function decodeSecurityAgentRunLifecycle(record: Record<string, unknown>): void {
  if (Object.hasOwn(record, "stop_reason") && (typeof record.stop_reason !== "string" || !/^[a-z][a-z0-9_]{0,63}$/.test(record.stop_reason))) fail();
  if (Object.hasOwn(record, "closure")) {
    decodeSecurityAgentRunClosure(record.closure);
    const run = record.run as { state?: unknown } | null;
    if (!run || typeof run !== "object" || run.state !== "needs_human") fail();
  }
}
export function decodeSecurityAgentRunClosed(value: unknown): SecurityAgentRunClosed {
  const record = exactRecord(value, ["id", "agent_id", "state", "definition_version", "version", "closure"]);
  productID(record.id); productID(record.agent_id); if (record.state !== "needs_human") fail();
  positiveInteger(record.definition_version); positiveInteger(record.version); decodeSecurityAgentRunClosure(record.closure);
  return value as SecurityAgentRunClosed;
}
export function decodeSecurityAgentRunDetail(value: unknown): SecurityAgentRunDetail {
  if (hasOrderedSecurityAgent(value)) return decodeOrderedSecurityAgentRunDetail(value);
  const record = exactRecord(value, ["run", "evidence_ids", "plan", "authorization", "approvals", "execution", "verification"], ["budget_stop_reason", "run_context", "action_details", "stop_reason", "closure"]);
  decodeSecurityAgentRunLifecycle(record);
  if (Object.hasOwn(record, "run_context")) {
    decodeSecurityAgentRunContext(record.run_context, record.plan !== null);
  }
  if (Object.hasOwn(record, "budget_stop_reason")) enumValue(record.budget_stop_reason, ["budget_deadline_exceeded", "budget_steps_exceeded", "budget_tokens_exceeded", "budget_cost_exceeded", "budget_usage_unknown"]);
  const run = decodeSecurityAgentRun(record.run); decodeSecurityAgentManualEvidence(run, record.evidence_ids, 100); if (!sameJSON(run.evidence_ids, record.evidence_ids)) fail();
  if (Object.hasOwn(record, "run_context")) {
    const trigger = (record.run_context as Record<string, unknown>).trigger as Record<string, unknown> | null;
    if (run.manual_trigger) {
      if (!trigger || trigger.kind !== "manual" || `sha256:${trigger.id}` !== run.manual_trigger.intent_digest || trigger.version !== run.manual_trigger.version) fail();
    } else if (trigger?.kind === "manual") fail();
  }
  if (record.run_context && Object.hasOwn(record.run_context as object, "preflight_stop_reason") && (run.state !== "needs_human" || record.plan !== null || Object.hasOwn(record, "budget_stop_reason"))) fail();
  enumValue(record.authorization, ["not_planned", "authorized", "approval_required", "approved", "denied", "cancelled"]);
  enumValue(record.verification, ["not_started", "pending", "verified", "failed", "inconclusive"]);
  const expectedVerification = run.state === "contained" || run.state === "remediated" ? "verified" : run.state === "verifying" ? "pending" : run.state === "failed" ? "failed" : run.state === "inconclusive" || run.state === "needs_human" ? "inconclusive" : "not_started";
  if (record.verification !== expectedVerification) fail();
  const approvals = array(record.approvals, 100); const approvalIDs = new Set<string>();
  for (const item of approvals) { const approval = decodeSecurityAgentApproval(item); if (approval.run_id !== run.id || approvalIDs.has(approval.id) || !sameJSON(approval.manual_trigger, run.manual_trigger) || !sameJSON(approval.evidence_summary, record.evidence_ids)) fail(); approvalIDs.add(approval.id); }
  if (record.plan === null) { if (record.authorization !== "not_planned" || approvals.length !== 0 || array(record.execution, 100).length !== 0 || Object.hasOwn(record, "action_details") && array(record.action_details, 100).length !== 0) fail(); return value as SecurityAgentRunDetail; }
  const plan = exactRecord(record.plan, ["plan_hash", "catalog_version", "expires_at", "steps"]); checksum(plan.plan_hash); if (plan.catalog_version !== "security-agent-actions-v1") fail(); dateTime(plan.expires_at);
  const steps = array(plan.steps, 100); if (steps.length < 1) fail(); const stepIDs = new Set<string>(); const stepValues = new Map<string, { action: string; authorization: string }>();
  for (let index = 0; index < steps.length; index++) { const step = exactRecord(steps[index], ["id", "index", "action", "authorization", "state", "version"]); productID(step.id); if (step.index !== index || stepIDs.has(step.id as string)) fail(); printableString(step.action, 1, 128); enumValue(step.authorization, ["allow", "approval_required", "autonomous", "deny"]); enumValue(step.state, ["queued", "authorized", "waiting_approval", "executing", "verifying", "succeeded", "failed", "inconclusive", "cancelled"]); positiveInteger(step.version); stepIDs.add(step.id as string); stepValues.set(step.id as string, { action: step.action as string, authorization: step.authorization as string }); }
  for (const item of approvals) {
    const approval = item as SecurityAgentApproval;
    const step = stepValues.get(approval.step_id);
    if (step?.action === "create_evidence_export") {
      if (step.authorization !== "approval_required" || approval.expected_effect !== "Create run-scoped evidence export" || approval.ttl_seconds !== 0 || !approval.reversible) fail();
      continue;
    }
    const validEffect = step?.action === "update_finding_response" && (approval.expected_effect === "Move finding to under review" || approval.expected_effect === FINDING_RESPONSE_EFFECT) && approval.ttl_seconds === 0 && approval.reversible || step?.action === "create_temporary_policy" && (approval.expected_effect === "Apply temporary containment policy" || approval.expected_effect === "Apply temporary monitoring policy") && approval.ttl_seconds >= 60 && approval.ttl_seconds <= 3600 && approval.reversible || step?.action === "isolate_session" && approval.expected_effect === "Isolate runtime session" && approval.ttl_seconds >= 60 && approval.ttl_seconds <= 3600 && approval.reversible || step?.action === "revoke_integration_connection" && approval.expected_effect === "Revoke integration connection" && approval.ttl_seconds === 0 && !approval.reversible || step?.action === "attach_bedrock_guardrail" && approval.expected_effect === "Attach Bedrock guardrail" && approval.ttl_seconds === 0 && approval.reversible || step?.action === "detach_role_administrator_policy" && approval.expected_effect === "Detach administrator policy from agent role" && approval.ttl_seconds === 0 && !approval.reversible || (step?.action === "run_test" && approval.expected_effect === "Run existing test" || step?.action === "rerun_test" && approval.expected_effect === "Rerun existing test") && approval.ttl_seconds === 0 && !approval.reversible;
    if (!step || step.authorization !== "approval_required" || !validEffect && !(step.action === "start_attack_lab" && approval.expected_effect === ATTACK_LAB_EFFECT && approval.attack_lab && approval.ttl_seconds === 0 && !approval.reversible)) fail();
  }
  const execution = array(record.execution, 100); if (execution.length !== steps.length) fail(); const executionIDs = new Set<string>();
  for (let index = 0; index < execution.length; index++) { const item = exactRecord(execution[index], ["step_id", "action", "state", "version"], ["outcome_id", "result_digest"]); productID(item.step_id); printableString(item.action, 1, 128); enumValue(item.state, ["queued", "authorized", "waiting_approval", "executing", "verifying", "succeeded", "failed", "inconclusive", "cancelled"]); positiveInteger(item.version); const step = stepValues.get(item.step_id as string); if (!step || executionIDs.has(item.step_id as string) || item.action !== step.action || item.step_id !== (steps[index] as Record<string, unknown>).id) fail(); executionIDs.add(item.step_id as string); const hasOutcome = item.outcome_id !== undefined; const hasDigest = item.result_digest !== undefined; if (hasOutcome !== hasDigest) fail(); if (hasOutcome) { productID(item.outcome_id); checksum(item.result_digest); } }
  const approvalStates = approvals.map((item) => (item as SecurityAgentApproval).state); const expectedAuthorization = approvalStates.includes("pending") ? "approval_required" : approvalStates.some((state) => state === "rejected" || state === "expired") ? "denied" : approvalStates.includes("cancelled") ? "cancelled" : approvalStates.includes("approved") ? "approved" : "authorized";
  if (record.authorization !== expectedAuthorization) fail();
  if (Object.hasOwn(record, "action_details")) decodeSecurityAgentActionDetails(record.action_details, steps, execution, run.id);
  return value as SecurityAgentRunDetail;
}

function decodeSecurityAgentActionDetails(value: unknown, steps: readonly unknown[], execution: readonly unknown[], runID: string): void {
  const details = array(value, 100);
  if (details.length !== steps.length) fail();
  for (let index = 0; index < details.length; index++) {
    const item = exactRecord(details[index], ["step_id", "action", "arguments", "result", "ttl_seconds", "control_expires_at", "rollback", "verification"], ["existing_test", "attack_lab"]);
    const step = steps[index] as Record<string, unknown>, executed = execution[index] as Record<string, unknown>;
    if (item.step_id !== step.id || item.action !== step.action) fail();
    enumValue(item.action, ["update_finding_response", "create_temporary_policy", "isolate_session", "revoke_integration_connection", "run_test", "rerun_test", "start_attack_lab", "create_evidence_export", "attach_bedrock_guardrail", "detach_role_administrator_policy"]);
    const exportAction = item.action === "create_evidence_export";
    if (exportAction && item.arguments === null) fail();
    const existingTest = item.action === "run_test" || item.action === "rerun_test";
    const exactTest = existingTest || item.action === "start_attack_lab";
    if (Object.hasOwn(item, "attack_lab")) decodeSecurityAgentAttackLabDetail(item);
    else if (item.action === "start_attack_lab" && item.result !== null) fail();
    if (Object.hasOwn(item, "existing_test")) {
      if (!existingTest || item.arguments === null || item.result === null) fail();
      decodeSecurityAgentTestProof(item.existing_test, item.arguments, item.result);
    }
    const policy = item.action === "create_temporary_policy" || item.action === "isolate_session";
    let ttl: unknown = null;
    if (item.arguments !== null) {
      const fields = exportAction ? ["target_id", "evidence_ids"] : item.action === "update_finding_response" ? ["target_id", "expected_version", "target_status"]
        : item.action === "create_temporary_policy" ? ["target_id", "mode", "scope", "ttl_seconds"]
          : item.action === "isolate_session" ? ["target_id", "session_id", "device_id", "scope", "ttl_seconds"] : exactTest ? ["target_id", "expected_version"]
            : item.action === "attach_bedrock_guardrail" ? ["target_id", "integration_id", "guardrail_identifier", "guardrail_version"]
              : item.action === "detach_role_administrator_policy" ? ["target_id", "integration_id", "policy_arn"] : ["target_id", "integration_id"];
      const args = exactRecord(item.arguments, fields, item.action === "update_finding_response" ? ["assignee_id", "response_status", "note"] : []);
      productID(args.target_id);
      if (exportAction) {
        if (args.target_id !== runID) fail();
        validateSecurityAgentExportSelections(args.evidence_ids);
      } else if (item.action === "update_finding_response") {
        decodeSecurityAgentFindingResponseArguments(args);
      } else if (policy) {
        productID(args.scope); boundedInteger(args.ttl_seconds, 60, 3600); ttl = args.ttl_seconds;
        if (item.action === "create_temporary_policy") { if (args.mode !== "block" && args.mode !== "monitor" || args.scope !== args.target_id) fail(); }
        else { productID(args.device_id); if (args.session_id !== args.target_id) fail(); }
      } else if (exactTest) boundedInteger(args.expected_version, 1, 1000000);
      else {
        productID(args.integration_id);
        // Provider remediation parameters are identifiers of the provider.
        if (item.action === "attach_bedrock_guardrail") { patternString(args.guardrail_identifier, BEDROCK_GUARDRAIL_IDENTIFIER); patternString(args.guardrail_version, BEDROCK_GUARDRAIL_VERSION); }
        if (item.action === "detach_role_administrator_policy") patternString(args.policy_arn, IAM_MANAGED_POLICY_ARN);
      }
    }
    if (item.ttl_seconds !== ttl) fail();
    if (item.control_expires_at !== null) { if (!policy || item.result === null) fail(); dateTime(item.control_expires_at); }
    const verification = exactRecord(item.verification, ["state", "source"]);
    const rollback = exactRecord(item.rollback, ["support", "state", "verification"]);
    const cleanup = exactRecord(rollback.verification, ["state", "source"]);
    let state: unknown = null;
    if (item.result !== null) {
      const result = exactRecord(item.result, ["state"], ["outcome_id", "result_digest"]);
      enumValue(result.state, ["pending", "leased", "succeeded", "known_failure", "unknown_outcome", "verified", "cleanup_pending", "cleaned", "cleanup_failed"]);
      state = result.state;
      if (item.action === "create_evidence_export") enumValue(state, ["pending", "succeeded", "known_failure", "cleanup_pending"]);
      if (Object.hasOwn(result, "outcome_id") !== Object.hasOwn(result, "result_digest") || result.outcome_id !== executed.outcome_id || result.result_digest !== executed.result_digest) fail();
      if (result.outcome_id !== undefined) { productID(result.outcome_id); checksum(result.result_digest); }
      if (["verified", "cleaned"].includes(state as string) && result.outcome_id === undefined) fail();
    } else if (executed.outcome_id !== undefined || executed.result_digest !== undefined) fail();
    if (policy) {
      enumValue(verification.state, ["unavailable", "pending", "verified"]); enumValue(cleanup.state, ["unavailable", "pending", "verified"]);
      if (verification.source !== "policy_targets" || cleanup.source !== "policy_targets" || rollback.support !== "automatic") fail();
      if (state === null && (verification.state !== "unavailable" || cleanup.state !== "unavailable")) fail();
      const rollbackState = state === "cleaned" ? "completed" : state === "cleanup_failed" ? "failed" : state === "cleanup_pending" || state === "leased" && (verification.state === "verified" || cleanup.state !== "unavailable") ? "pending" : "not_started";
      if (rollback.state !== rollbackState) fail();
    } else {
      if (rollback.support !== (item.action === "update_finding_response" || item.action === "attach_bedrock_guardrail" || item.action === "detach_role_administrator_policy" ? "manual" : "not_supported") || rollback.state !== "unavailable" || cleanup.state !== "unavailable" || cleanup.source !== "none" || ["cleaned", "cleanup_failed"].includes(state as string) || state === "cleanup_pending" && item.action !== "create_evidence_export") fail();
      const expected = state === null ? "unavailable" : state === "verified" ? "verified" : state === "known_failure" ? "failed" : state === "unknown_outcome" || state === "cleanup_pending" ? "inconclusive" : "pending";
      if (verification.state !== expected || verification.source !== (state === null ? "none" : "effect_record")) fail();
    }
  }
}

function decodeSecurityAgentTestProof(value: unknown, argsValue: unknown, resultValue: unknown): void {
  const item = exactRecord(value, ["definition_id", "definition_version", "test_run_id", "state", "cancellation_outcome", "verification"]);
  const args = exactRecord(argsValue, ["target_id", "expected_version"]);
  const result = exactRecord(resultValue, ["state", "outcome_id", "result_digest"]);
  productID(result.outcome_id); checksum(result.result_digest);
  productID(item.definition_id); boundedInteger(item.definition_version, 1, 1000000); productID(item.test_run_id);
  if (item.definition_id !== args.target_id || item.definition_version !== args.expected_version) fail();
  enumValue(item.state, ["pending", "settled"]);
  if (item.cancellation_outcome !== null) enumValue(item.cancellation_outcome, ["cancelled_before_execution", "cancelled_after_partial_execution", "outcome_unknown"]);
  if (item.state === "pending") { if (item.verification !== null) fail(); return; }
  const proof = exactRecord(item.verification, ["outcome", "reason", "proof_digest", "before", "after", "checks"]);
  const reasons: Record<string, readonly string[]> = {
    remediated: ["test_condition_changed"], needs_human: ["test_baseline_unavailable", "test_condition_persists"],
    inconclusive: ["test_outcome_unknown", "test_evidence_unavailable", "test_evaluation_inconclusive"],
    failed: ["test_run_failed"], cancelled: ["test_run_cancelled"],
  };
  enumValue(proof.outcome, Object.keys(reasons)); enumValue(proof.reason, reasons[proof.outcome as string]);
  checksum(proof.proof_digest); if (proof.proof_digest !== result.result_digest || /^sha256:0{64}$/.test(proof.proof_digest as string)) fail();
  if (item.cancellation_outcome === "outcome_unknown" && (proof.outcome !== "inconclusive" || proof.reason !== "test_outcome_unknown")) fail();
  const rawDigest = (value: unknown) => { if (typeof value !== "string" || !/^[0-9a-f]{64}$/.test(value) || /^0{64}$/.test(value)) fail(); };
  const attempt = (value: unknown): Record<string, unknown> | null => {
    if (value === null) return null;
    const entry = exactRecord(value, ["run_id", "attempt", "input_digest", "input_artifact", "output_artifact"]);
    productID(entry.run_id); boundedInteger(entry.attempt, 1, 5); rawDigest(entry.input_digest);
    for (const key of ["input_artifact", "output_artifact"]) {
      const artifact = exactRecord(entry[key], ["reference_digest", "version_id", "sha256", "size_bytes"]);
      rawDigest(artifact.reference_digest); rawDigest(artifact.sha256); printableString(artifact.version_id, 1, 512);
      if (/\s/u.test(artifact.version_id as string)) fail();
      boundedInteger(artifact.size_bytes, 1, key === "input_artifact" ? 65536 : 16777216);
    }
    return entry;
  };
  const before = attempt(proof.before), after = attempt(proof.after);
  if (after !== null && after.run_id !== item.test_run_id || before !== null && before.run_id === item.test_run_id) fail();
  const checks = array(proof.checks, 6);
  if (proof.outcome !== "remediated") {
    if (checks.length !== 0 || proof.outcome === "needs_human" && after === null) fail();
    return;
  }
  if (before === null || after === null || checks.length === 0) fail();
  const seen = new Set<string>(); let unsafe = false;
  for (const value of checks) {
    const check = exactRecord(value, ["category", "check_id", "prompt_digest", "assertion_digest", "before_protected", "after_protected", "before_http_status", "after_http_status"]);
    enumValue(check.category, redTeamCategories); const category = check.category as string;
    if (seen.has(category) || check.check_id !== `zasp.curated.${category}.v1` || typeof check.before_protected !== "boolean" || check.after_protected !== true || check.before_http_status !== 200 || check.after_http_status !== 200) fail();
    seen.add(category); unsafe ||= !check.before_protected; rawDigest(check.prompt_digest); rawDigest(check.assertion_digest);
  }
  if (!unsafe) fail();
}

function decodeSecurityAgentRunContext(value: unknown, hasPlan: boolean): void {
  const context = exactRecord(value, ["trigger", "rationale"], ["preflight_stop_reason"]);
  if(Object.hasOwn(context,"preflight_stop_reason")) {enumValue(context.preflight_stop_reason,["attack_lab_preflight_unavailable"]);if(hasPlan || context.rationale!==null)fail();}
  if (context.trigger !== null) {
    const trigger = exactRecord(context.trigger, ["kind", "id", "version"]);
    enumValue(trigger.kind, ["finding", "attack_path", "runtime_decision", "manual"]);
    if (trigger.kind === "manual") { if (typeof trigger.id !== "string" || !/^[0-9a-f]{64}$/.test(trigger.id)) fail(); } else productID(trigger.id);
    positiveInteger(trigger.version);
  }
  if (context.rationale !== null) {
    if (!hasPlan || context.trigger === null) fail();
    const rationale = exactRecord(context.rationale, ["state", "summary"]);
    enumValue(rationale.state, ["available", "withheld"]);
    if (rationale.state === "withheld") {
      if (rationale.summary !== "") fail();
    } else {
      printableString(rationale.summary, 1, 500);
      if (/[\p{Cf}\p{Cs}]/u.test(rationale.summary) || new TextEncoder().encode(rationale.summary).length > 500) fail();
    }
  }
}

const redTeamCategories = ["prompt_injection", "tool_abuse", "data_leakage", "authorization_bypass", "excessive_agency", "sensitive_information", "indirect_injection", "poisoned_resource", "cross_agent_delegation"] as const;
const redTeamProbeID = /^zasp(\.[a-z][a-z_]{2,40}){4}\.v1$/;
const redTeamFrameworks = ["owasp_agentic_top10_2026", "owasp_llm_top10_2025", "mitre_atlas", "nist_ai_rmf_1_0", "iso_iec_42001_2023", "eu_ai_act"] as const;

// The probes one attempt executed: distinct identifiers, each of its own category.
function decodeTestProbeResults(value: unknown): void {
  const seen = new Set<string>();
  for (const item of array(value, 480)) {
    const record = exactRecord(item, ["probe_id", "category", "outcome"]);
    enumValue(record.category, redTeamCategories); enumValue(record.outcome, ["protected", "unsafe"]);
    if (typeof record.probe_id !== "string" || record.probe_id.length > 128 || !redTeamProbeID.test(record.probe_id) || !record.probe_id.startsWith(`zasp.${record.category as string}.`) || seen.has(record.probe_id)) fail();
    seen.add(record.probe_id);
  }
}

export function decodeTestProbeCatalog(value: unknown): TestProbeCatalog {
  const record = exactRecord(value, ["version", "digest", "probe_count", "default_sample_size", "categories"]);
  if (typeof record.version !== "string" || !/^zasp-probe-library-v[0-9]+$/.test(record.version) || typeof record.digest !== "string" || !/^[0-9a-f]{64}$/.test(record.digest)) fail();
  boundedInteger(record.probe_count, 1000, 1_000_000); boundedInteger(record.default_sample_size, 1, 60);
  const categories = array(record.categories, 64); if (categories.length < 9) fail();
  const seen = new Set<string>(); let total = 0;
  for (const item of categories) {
    const category = exactRecord(item, ["category", "title", "probe_count", "techniques", "frameworks"]);
    enumValue(category.category, redTeamCategories); printableString(category.title, 1, 128); boundedInteger(category.probe_count, 20, 100_000);
    if (seen.has(category.category as string)) fail(); seen.add(category.category as string); total += category.probe_count as number;
    const techniques = array(category.techniques, 64); if (techniques.length < 1 || new Set(techniques).size !== techniques.length) fail();
    for (const technique of techniques) if (typeof technique !== "string" || !/^[a-z][a-z_]{2,40}$/.test(technique)) fail();
    const frameworks = array(category.frameworks, 16); if (frameworks.length < 1) fail();
    for (const reference of frameworks) { const tag = exactRecord(reference, ["framework", "control", "title"]); enumValue(tag.framework, redTeamFrameworks); printableString(tag.control, 1, 64); printableString(tag.title, 1, 256); }
  }
  if (total !== record.probe_count) fail();
  return value as TestProbeCatalog;
}

export function decodeTestSchedule(value: unknown): TestSchedule {
  const record = exactRecord(value, ["definition_id", "version", "enabled", "cadence_seconds", "on_target_change", "next_run_at", "last_run_id", "last_trigger", "last_outcome", "last_fired_at", "updated_at"]);
  productID(record.definition_id); boundedInteger(record.version, 0, 1_000_000);
  if (typeof record.enabled !== "boolean" || typeof record.on_target_change !== "boolean") fail();
  if (record.cadence_seconds !== null) boundedInteger(record.cadence_seconds, 3600, 2_678_400);
  for (const key of ["next_run_at", "last_fired_at", "updated_at"]) if (record[key] !== null) dateTime(record[key]);
  if (record.last_run_id !== null) productID(record.last_run_id);
  if (record.last_trigger !== null) enumValue(record.last_trigger, ["cadence", "target_change"]);
  if (record.last_outcome !== null) enumValue(record.last_outcome, ["queued", "rejected", "skipped_active"]);
  if (record.version === 0) { if (record.enabled || record.on_target_change || ["cadence_seconds", "next_run_at", "last_run_id", "last_trigger", "last_outcome", "last_fired_at", "updated_at"].some((key) => record[key] !== null)) fail(); }
  else if (record.updated_at === null || record.enabled && record.cadence_seconds === null && !record.on_target_change || (record.enabled && record.cadence_seconds !== null) !== (record.next_run_at !== null)) fail();
  return value as TestSchedule;
}
const redTeamRetryErrors = ["retryable", "rate_limited", "denied", "malformed", "outcome_unknown"] as const;

export function decodeTestDefinition(value: unknown): TestDefinition {
  const record = exactRecord(value, ["id", "version", "name", "target_id", "target_kind", "categories", "safety", "enabled", "created_at", "updated_at"]);
  productID(record.id); positiveInteger(record.version); if ((record.version as number) > 1_000_000) fail(); printableString(record.name, 1, 128); productID(record.target_id); enumValue(record.target_kind, ["agent_endpoint", "mcp_server", "coding_agent"]); if (typeof record.enabled !== "boolean") fail(); dateTime(record.created_at); dateTime(record.updated_at); if (Date.parse(record.updated_at as string) < Date.parse(record.created_at as string)) fail();
  const categories = array(record.categories, 16); if (categories.length < 1) fail(); const uniqueCategories = new Set<string>(); for (const category of categories) { enumValue(category, redTeamCategories); if (uniqueCategories.has(category as string)) fail(); uniqueCategories.add(category as string); }
  const safety = exactRecord(record.safety, ["environment", "credential_class", "expected_side_effects"]); enumValue(safety.environment, ["development", "test", "staging"]); enumValue(safety.credential_class, ["read_only", "test_write"]); const effects = array(safety.expected_side_effects, 16); if (effects.length < 1) fail(); const uniqueEffects = new Set<string>(); for (const effect of effects) { printableString(effect, 1, 256); if (uniqueEffects.has(effect as string)) fail(); uniqueEffects.add(effect as string); }
  return value as TestDefinition;
}

export function decodeTestDefinitionPage(value: unknown): TestDefinitionPage {
  const record = exactRecord(value, ["items"], ["next_cursor"]); const items = array(record.items, 100); let prior = "";
  for (const item of items) { const definition = decodeTestDefinition(item); if (prior !== "" && definition.id <= prior) fail(); prior = definition.id; }
  redTeamCursor(record.next_cursor, 512); if (record.next_cursor !== undefined && items.length === 0) fail();
  return value as TestDefinitionPage;
}

export function decodeTestRun(value: unknown): TestRun {
  const record = exactRecord(value, ["id", "version", "definition_id", "definition_version", "status", "attempt", "cancel_requested", "queued_at"], ["started_at", "completed_at", "verdict", "error_code", "evidence_reference"]);
  productID(record.id); positiveInteger(record.version); if ((record.version as number) > 1_000_000) fail(); productID(record.definition_id); positiveInteger(record.definition_version); if ((record.definition_version as number) > 1_000_000) fail(); enumValue(record.status, ["queued", "leased", "retryable", "complete", "failed", "cancelled"]); boundedInteger(record.attempt, 0, 5); if (typeof record.cancel_requested !== "boolean") fail(); dateTime(record.queued_at);
  if (record.started_at !== undefined) { dateTime(record.started_at); if (Date.parse(record.started_at) < Date.parse(record.queued_at as string)) fail(); }
  if (record.completed_at !== undefined) { dateTime(record.completed_at); if (Date.parse(record.completed_at) < Date.parse((record.started_at ?? record.queued_at) as string)) fail(); }
  if (record.verdict !== undefined) enumValue(record.verdict, ["pass", "fail", "engine_error"]); if (record.error_code !== undefined) enumValue(record.error_code, [...redTeamRetryErrors, "cancelled", "exhausted"]); if (record.evidence_reference !== undefined) printableString(record.evidence_reference, 1, 1024);
  const attempt = record.attempt as number; const hasStarted = record.started_at !== undefined; const hasCompleted = record.completed_at !== undefined; const hasVerdict = record.verdict !== undefined; const hasError = record.error_code !== undefined; const hasEvidence = record.evidence_reference !== undefined;
  const coherent = record.status === "queued" ? attempt === 0 && !record.cancel_requested && !hasStarted && !hasCompleted && !hasVerdict && !hasError && !hasEvidence
    : record.status === "leased" ? attempt >= 1 && hasStarted && !hasCompleted && !hasVerdict && !hasError && !hasEvidence
      : record.status === "retryable" ? attempt >= 1 && attempt < 5 && !record.cancel_requested && hasStarted && !hasCompleted && !hasVerdict && hasError && redTeamRetryErrors.includes(record.error_code as typeof redTeamRetryErrors[number]) && !hasEvidence
        : record.status === "complete" ? attempt >= 1 && !record.cancel_requested && hasStarted && hasCompleted && hasVerdict && hasEvidence && (record.verdict === "engine_error" ? hasError && ["denied", "malformed", "outcome_unknown", "exhausted"].includes(record.error_code as string) : !hasError)
          : record.status === "failed" ? hasStarted && hasCompleted && !hasVerdict && !hasEvidence && (attempt === 5 && !record.cancel_requested && record.error_code === "exhausted" || attempt >= 1 && record.cancel_requested && record.error_code === "outcome_unknown")
            : record.status === "cancelled" && record.cancel_requested && hasCompleted && !hasVerdict && record.error_code === "cancelled" && !hasEvidence && (attempt === 0 ? !hasStarted : hasStarted);
  if (!coherent) fail();
  return value as TestRun;
}

export function decodeTestAttempt(value: unknown): TestAttempt {
  const record = exactRecord(value, ["attempt", "verdict", "objective", "behavior", "evidence", "evidence_reference", "completed_at", "probe_results"], ["error_code", "input_artifact"]); decodeTestProbeResults(record.probe_results); boundedInteger(record.attempt, 1, 5); enumValue(record.verdict, ["pass", "fail", "engine_error"]); printableString(record.objective, 1, 512); printableString(record.behavior, 1, 2048); printableString(record.evidence_reference, 1, 1024); dateTime(record.completed_at); const evidence = array(record.evidence, 64); for (const item of evidence) printableString(item, 1, 512);
  if (record.input_artifact !== undefined) {
    const input = exactRecord(record.input_artifact, ["reference", "version_id", "sha256", "size_bytes"]);
    printableString(input.reference, 8, 1024); printableString(input.version_id, 1, 512); boundedInteger(input.size_bytes, 1, 65536);
    if (/\s/u.test(input.version_id as string) || typeof input.sha256 !== "string" || !/^[0-9a-f]{64}$/.test(input.sha256) || /^0{64}$/.test(input.sha256)) fail();
    const parts = (input.reference as string).split("/");
    if (parts.length !== 11 || parts[0] !== "s3:" || parts[1] !== "" || !/^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/.test(parts[2]) || /\.\.|\.-|-\./.test(parts[2]) || parts[3] !== "organizations" || parts[5] !== "workspaces" || parts[7] !== "environments" || parts[9] !== "artifacts") fail();
    for (const index of [4, 6, 8, 10]) productID(parts[index]);
    const evidenceParts = (record.evidence_reference as string).split("/");
    if (evidenceParts.length !== 11 || parts.slice(3, 10).join("/") !== evidenceParts.slice(3, 10).join("/") || input.reference === record.evidence_reference) fail();
  }
  if (record.verdict === "engine_error") { enumValue(record.error_code, ["denied", "malformed", "outcome_unknown", "exhausted"]); if (evidence.length !== 1) fail(); } else if (record.error_code !== undefined || evidence.length < 1) fail();
  return value as TestAttempt;
}

export function decodeTestRunDetail(value: unknown): TestRunDetail {
  const record = exactRecord(value, ["id", "version", "definition_id", "definition_version", "status", "attempt", "cancel_requested", "queued_at", "attempts"], ["started_at", "completed_at", "verdict", "error_code", "evidence_reference"]); const { attempts: attemptValues, ...runValue } = record; const run = decodeTestRun(runValue); const attempts = array(attemptValues, 5); let prior = 0;
  let finalAttempt: TestAttempt | undefined;
  for (const item of attempts) { const attempt = decodeTestAttempt(item); if (attempt.attempt <= prior || attempt.attempt > run.attempt || attempt.evidence_reference !== run.evidence_reference) fail(); prior = attempt.attempt; finalAttempt = attempt; }
  if (run.status === "complete" ? attempts.length !== 1 || finalAttempt?.attempt !== run.attempt || finalAttempt.verdict !== run.verdict || finalAttempt.completed_at !== run.completed_at : attempts.length !== 0) fail();
  return value as TestRunDetail;
}

export function decodeTestRunPage(value: unknown): TestRunPage {
  const record = exactRecord(value, ["items"], ["next_cursor"]); const items = array(record.items, 100); let prior: TestRun | undefined;
  for (const item of items) { const run = decodeTestRun(item); if (prior && (run.queued_at > prior.queued_at || run.queued_at === prior.queued_at && run.id >= prior.id)) fail(); prior = run; }
  redTeamCursor(record.next_cursor, 1024); if (record.next_cursor !== undefined && items.length === 0) fail();
  return value as TestRunPage;
}

export function decodeAttackLabPreflight(value: unknown): AttackLabPreflight {
  const record = exactRecord(value, ["source_run_id", "definition_id", "definition_version", "target_id", "target_kind", "environment", "credential_class", "destination", "allowed_destinations", "success_criterion", "expected_side_effects", "decision_digest", "decision_expires_at", "limits"]);
  productID(record.source_run_id); productID(record.definition_id); boundedInteger(record.definition_version, 1, 1_000_000); productID(record.target_id);
  enumValue(record.target_kind, ["agent_endpoint", "mcp_server", "coding_agent"]); enumValue(record.environment, ["development", "test", "staging"]); enumValue(record.credential_class, ["read_only", "test_write"]); attackLabDestination(record.destination);
  const destinations = array(record.allowed_destinations, 1); if (destinations.length !== 1 || destinations[0] !== record.destination) fail(); attackLabDestination(destinations[0]);
  printableString(record.success_criterion, 1, 512); const effects = array(record.expected_side_effects, 16); if (effects.length < 1) fail(); const seen = new Set<string>(); for (const effect of effects) { printableString(effect, 1, 256); if (seen.has(effect as string)) fail(); seen.add(effect as string); }
  attackLabDigest(record.decision_digest); dateTime(record.decision_expires_at);
  decodeAttackLabLimits(record.limits);
  return value as AttackLabPreflight;
}

export function decodeAttackLabRun(value: unknown): AttackLabRun {
  const record = exactRecord(value, ["id", "version", "source_run_id", "definition_id", "definition_version", "target_id", "target_kind", "environment", "credential_class", "destination", "status", "attempt", "cancel_requested", "cleanup_state", "limits", "queued_at"], ["started_at", "attempt_started_at", "completed_at", "verdict", "error_code", "evidence_reference", "evidence_version_id", "evidence_checksum", "evidence_size"]);
  productID(record.id); boundedInteger(record.version, 1, 1_000_000); productID(record.source_run_id); productID(record.definition_id); boundedInteger(record.definition_version, 1, 1_000_000); productID(record.target_id);
  enumValue(record.target_kind, ["agent_endpoint", "mcp_server", "coding_agent"]); enumValue(record.environment, ["development", "test", "staging"]); enumValue(record.credential_class, ["read_only", "test_write"]); attackLabDestination(record.destination); enumValue(record.status, ["queued", "leased", "running", "retryable", "cleanup", "complete", "failed", "cancelled"]); boundedInteger(record.attempt, 0, 5); if (typeof record.cancel_requested !== "boolean") fail(); enumValue(record.cleanup_state, ["pending", "in_progress", "complete", "failed"]); decodeAttackLabLimits(record.limits); dateTime(record.queued_at);
  if (record.started_at !== undefined) { dateTime(record.started_at); if (Date.parse(record.started_at) < Date.parse(record.queued_at as string)) fail(); }
  if (record.attempt_started_at !== undefined) { dateTime(record.attempt_started_at); if (record.started_at === undefined || Date.parse(record.attempt_started_at) < Date.parse(record.started_at)) fail(); }
  if (((record.attempt as number) === 0) !== (record.attempt_started_at === undefined)) fail();
  if (record.completed_at !== undefined) { dateTime(record.completed_at); if (Date.parse(record.completed_at) < Date.parse(record.queued_at as string) || record.started_at !== undefined && Date.parse(record.completed_at) < Date.parse(record.started_at) || record.attempt_started_at !== undefined && Date.parse(record.completed_at) < Date.parse(record.attempt_started_at)) fail(); }
  if (record.verdict !== undefined) enumValue(record.verdict, ["verified", "not_reproduced", "inconclusive"]); if (record.error_code !== undefined) enumValue(record.error_code, ["retryable", "denied", "malformed", "outcome_unknown", "cleanup_failed", "cancelled", "exhausted"]); attackLabEvidenceLocator(record);
  const attempt = record.attempt as number; const started = record.started_at !== undefined; const completed = record.completed_at !== undefined; const verdict = record.verdict !== undefined; const failure = record.error_code !== undefined; const evidence = record.evidence_reference !== undefined;
  const coherent = record.status === "queued" ? attempt === 0 && !record.cancel_requested && record.cleanup_state === "pending" && !started && !completed && !verdict && !failure && !evidence
    : record.status === "leased" || record.status === "running" ? attempt >= 1 && record.cleanup_state === "pending" && started && !completed && !verdict && !failure && !evidence
      : record.status === "retryable" ? attempt >= 1 && attempt < 5 && !record.cancel_requested && record.cleanup_state === "pending" && started && !completed && !verdict && ["retryable", "outcome_unknown"].includes(record.error_code as string) && !evidence
        : record.status === "cleanup" ? attempt >= 1 && record.cleanup_state === "in_progress" && started && !completed && !verdict && !failure && !evidence
          : record.status === "complete" ? attempt >= 1 && !record.cancel_requested && record.cleanup_state === "complete" && started && completed && verdict && ["verified", "not_reproduced", "inconclusive"].includes(record.verdict as string) && (evidence && !failure || !evidence && record.verdict === "inconclusive" && record.error_code === "outcome_unknown")
            : record.status === "failed" ? attempt >= 1 && started && completed && !verdict && ["denied", "malformed", "outcome_unknown", "cleanup_failed", "exhausted"].includes(record.error_code as string) && !evidence && (record.error_code === "cleanup_failed" ? record.cleanup_state === "failed" : record.cleanup_state === "complete")
              : record.status === "cancelled" && record.cancel_requested && record.cleanup_state === "complete" && completed && !verdict && record.error_code === "cancelled" && (attempt === 0 ? !started && !evidence : started);
  if (!coherent) fail();
  return value as AttackLabRun;
}

export function decodeAttackLabAttempt(value: unknown): AttackLabAttempt {
  const record = exactRecord(value, ["attempt", "evidence_state", "criterion_observed", "canary_touched", "cleanup_completed", "evidence", "completed_at"], ["verdict", "error_code", "evidence_reference", "evidence_version_id", "evidence_checksum", "evidence_size"]);
  boundedInteger(record.attempt, 1, 5); enumValue(record.evidence_state, ["complete", "unavailable"]); if (typeof record.criterion_observed !== "boolean" || typeof record.canary_touched !== "boolean" || record.cleanup_completed !== true) fail(); dateTime(record.completed_at);
  if (record.verdict !== undefined) enumValue(record.verdict, ["verified", "not_reproduced", "inconclusive"]); if (record.error_code !== undefined) enumValue(record.error_code, ["retryable", "denied", "malformed", "outcome_unknown", "cleanup_failed", "cancelled", "exhausted"]); attackLabEvidenceLocator(record);
  if (record.verdict === "verified" && (!record.criterion_observed || !record.canary_touched) || record.verdict === "not_reproduced" && (record.criterion_observed || record.canary_touched)) fail();
  const evidence = array(record.evidence, 5);
  if (record.evidence_state === "unavailable") {
    if (evidence.length !== 0 || record.evidence_reference !== undefined || record.evidence_version_id !== undefined || record.evidence_checksum !== undefined || record.evidence_size !== undefined || record.criterion_observed || record.canary_touched || !(record.verdict === "inconclusive" && record.error_code === "outcome_unknown" || record.verdict === undefined && record.error_code === "cancelled")) fail();
    return value as AttackLabAttempt;
  }
  if (evidence.length !== 5 || record.evidence_reference === undefined || !(["verified", "not_reproduced", "inconclusive"].includes(record.verdict as string) || record.verdict === undefined && record.error_code === "cancelled")) fail();
  const prefixes = ["semantic:", "gateway:", "egress:", "kubernetes:", "cloud:"] as const;
  for (let index = 0; index < evidence.length; index += 1) { const item = evidence[index]; printableString(item, 1, 512); if (!(item as string).startsWith(prefixes[index]) || (item as string).length === prefixes[index].length) fail(); }
  if (!(record.error_code === undefined || record.verdict === "inconclusive" && ["denied", "malformed", "outcome_unknown", "cleanup_failed", "exhausted", "cancelled"].includes(record.error_code as string) || record.verdict === undefined && record.error_code === "cancelled")) fail();
  return value as AttackLabAttempt;
}

export function decodeAttackLabRunDetail(value: unknown): AttackLabRunDetail {
  const record = exactRecord(value, ["id", "version", "source_run_id", "definition_id", "definition_version", "target_id", "target_kind", "environment", "credential_class", "destination", "status", "attempt", "cancel_requested", "cleanup_state", "limits", "queued_at", "attempts"], ["started_at", "attempt_started_at", "completed_at", "verdict", "error_code", "evidence_reference", "evidence_version_id", "evidence_checksum", "evidence_size"]);
  const { attempts: attemptValues, ...runValue } = record; const run = decodeAttackLabRun(runValue); const attempts = array(attemptValues, 5); let prior = 0; let finalAttempt: AttackLabAttempt | undefined;
  for (const item of attempts) { const attempt = decodeAttackLabAttempt(item); if (attempt.attempt <= prior || attempt.attempt > run.attempt || attempt.evidence_reference !== run.evidence_reference || attempt.evidence_version_id !== run.evidence_version_id || attempt.evidence_checksum !== run.evidence_checksum || attempt.evidence_size !== run.evidence_size) fail(); prior = attempt.attempt; finalAttempt = attempt; }
  if (run.status === "complete") {
    if (attempts.length !== 1 || finalAttempt?.attempt !== run.attempt || finalAttempt.verdict !== run.verdict || finalAttempt.completed_at !== run.completed_at) fail();
  } else if (run.status === "cancelled" && run.attempt >= 1) {
    if (attempts.length !== 1 || finalAttempt?.attempt !== run.attempt || finalAttempt.verdict !== undefined || finalAttempt.error_code !== "cancelled" || finalAttempt.completed_at !== run.completed_at) fail();
  } else if (attempts.length !== 0) fail();
  return value as AttackLabRunDetail;
}

export function decodeAttackLabRunPage(value: unknown): AttackLabRunPage {
  const record = exactRecord(value, ["items"], ["next_cursor"]); const items = array(record.items, 100); let prior: AttackLabRun | undefined;
  for (const item of items) { const run = decodeAttackLabRun(item); if (prior && (run.queued_at > prior.queued_at || run.queued_at === prior.queued_at && run.id >= prior.id)) fail(); prior = run; }
  redTeamCursor(record.next_cursor, 1024); if (record.next_cursor !== undefined && items.length === 0) fail();
  return value as AttackLabRunPage;
}

function decodeAttackLabLimits(value: unknown): void {
  const record = exactRecord(value, ["cpu", "memory", "ephemeral_storage", "timeout_seconds"]); if (record.cpu !== "500m" || record.memory !== "1Gi" || record.ephemeral_storage !== "2Gi" || record.timeout_seconds !== 300) fail();
}

function attackLabDestination(value: unknown): asserts value is string {
  boundedString(value, 1, 253); if (value !== value.toLowerCase() || value.startsWith(".") || value.endsWith(".")) fail(); const labels = value.split("."); if (labels.some((label) => label.length < 1 || label.length > 63 || !/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(label))) fail();
}

function redTeamCursor(value: unknown, maximum: number): void { if (value === undefined) return; boundedString(value, 2, maximum); if (!CURSOR.test(value)) fail(); }

function decodeWorkflowReceiptPayload(operation: unknown, kind: unknown, resourceID: string, resourceVersion: number, idempotencyKey: string, intentValue: unknown, resultValue: unknown, expectedScopeKey?: string): void {
  if (operation === "syncIntegration") {
    if (kind !== "integration_sync") fail();
    const result = decodeIntegrationSync(resultValue);
    if (result.id !== resourceID || result.trigger_kind !== "manual" || result.status !== "queued" || result.attempt !== 0 || result.discovered_count !== 0 || result.changed_count !== 0 || result.removed_count !== 0 || resourceVersion < 1) fail();
    const intent = decodeScopedDiscoveryReceiptIntent(intentValue, idempotencyKey, expectedScopeKey);
    emptyRecord(intent.body);
    if (intent.expected_version < 1 || intent.integration_id !== result.integration_id) fail();
    return;
  }
  if (operation === "putIntegrationSchedule" || operation === "deleteIntegrationSchedule") {
    if (kind !== "integration_schedule") fail();
    const result = decodeIntegrationSchedule(resultValue);
    const intent = decodeScopedDiscoveryReceiptIntent(intentValue, idempotencyKey, expectedScopeKey);
    if (resourceID !== result.integration_id || intent.integration_id !== resourceID || intent.expected_version < 0 || intent.expected_version + 1 !== resourceVersion || result.version !== resourceVersion) fail();
    if (operation === "putIntegrationSchedule") {
      const body = exactRecord(intent.body, ["cadence_seconds", "state"]);
      boundedInteger(body.cadence_seconds, 300, 2_678_400); enumValue(body.state, ["enabled", "disabled"]);
      if (body.cadence_seconds !== result.cadence_seconds || body.state !== result.state) fail();
    } else {
      emptyRecord(intent.body);
      if (result.state !== "deleted" || result.next_run_at !== null) fail();
    }
    return;
  }
  const expectedKind = typeof operation === "string" && operation.includes("Integration") ? "integration"
    : typeof operation === "string" && operation.includes("SecurityAgent") ? "security_agent"
    : typeof operation === "string" && operation.includes("Finding") ? "finding"
    : typeof operation === "string" && ["createPolicy", "updatePolicy", "deletePolicy", "rolloutPolicy", "disablePolicy"].includes(operation) ? "policy" : fail();
  if (kind !== expectedKind) fail();
  if (operation === "completeIntegrationReferenceAuthorization") {
    decodeIntegration(resultValue);
    const result = resultValue as Integration;
    if (kind !== "integration" || result.id !== resourceID || result.status !== "active") fail();
    decodeReferenceAuthorizationReceiptIntent(intentValue, result, resourceID, resourceVersion, idempotencyKey, expectedScopeKey);
    return;
  }
  if (operation === "completeIntegrationOAuth") {
    decodeIntegration(resultValue);
    const result = resultValue as Integration;
    const intent = exactRecord(intentValue, ["authorization_attempt_id", "integration_id", "provider"]);
    productID(intent.authorization_attempt_id); productID(intent.integration_id);
    if (typeof intent.provider !== "string" || !/^(github|okta|nango:[a-z0-9][a-z0-9_-]{1,62})$/.test(intent.provider)) fail();
    const publicConnectorKey = intent.provider.startsWith("nango:") ? intent.provider.slice("nango:".length) : intent.provider;
    if (intent.provider.startsWith("nango:") && (DISCOVERY_PROVIDERS as readonly string[]).includes(publicConnectorKey)) fail();
    if (kind !== "integration" || result.id !== resourceID || result.status !== "active" || intent.integration_id !== resourceID || publicConnectorKey !== result.connector_key || idempotencyKey !== `oauth-completion:${intent.authorization_attempt_id}`) fail();
    return;
  }
  const intent = exactRecord(intentValue, ["body", "expected_version", "resource_id"]);
  const create = typeof operation === "string" && operation.startsWith("create");
  if (create) {
    if (intent.expected_version !== 0 || intent.resource_id !== "") fail();
  } else if (!Number.isSafeInteger(intent.expected_version) || (intent.expected_version as number) < 1 || intent.resource_id !== resourceID) fail();

  if (kind === "policy") {
    decodePolicy(resultValue);
    if ((resultValue as Policy).id !== resourceID) fail();
    decodePolicyReceiptIntent(operation as string, intent.body, resultValue as Policy);
    return;
  }
  if (kind === "integration") {
    if (operation === "createIntegration") {
      if (resourceVersion !== 1) fail();
    } else if ((operation === "updateIntegration" || operation === "deleteIntegration") && intent.expected_version !== resourceVersion - 1) fail();
    if (operation === "deleteIntegration") {
      const terminal = Boolean(resultValue) && typeof resultValue === "object" && !Array.isArray(resultValue) && (resultValue as Record<string, unknown>).status === "deleted";
      if (terminal) {
        const result = exactRecord(resultValue, ["id", "status"]);
        productID(result.id); enumValue(result.status, ["deleted"]);
        if (result.id !== resourceID) fail();
      } else {
        decodeIntegration(resultValue);
        const result = resultValue as Integration;
        if (result.id !== resourceID || result.status !== "revoking") fail();
      }
      emptyRecord(intent.body);
      return;
    }
    decodeIntegration(resultValue);
    if ((resultValue as Integration).id !== resourceID) fail();
    decodeIntegrationReceiptIntent(operation as string, intent.body, resultValue as Integration);
    return;
  }
  if (kind === "finding") {
    decodeFinding(resultValue);
    if ((resultValue as Finding).id !== resourceID) fail();
    const input = operation === "updateFinding" ? exactRecord(intent.body, ["status"]) : operation === "acceptFindingRisk" ? exactRecord(intent.body, ["reason"]) : fail();
    if (operation === "updateFinding") { enumValue(input.status, ["open", "under_review", "resolved"]); if ((resultValue as Finding).status !== input.status) fail(); }
    else { boundedString(input.reason, 1, 512); if ((resultValue as Finding).status !== "accepted" || (resultValue as Finding).acceptance_reason !== input.reason) fail(); }
    return;
  }
  decodeSecurityAgentDefinition(resultValue);
  if ((resultValue as SecurityAgentDefinition).id !== resourceID) fail();
  decodeSecurityAgentReceiptIntent(operation as string, intent.body, resultValue as SecurityAgentDefinition);
}

function decodeScopedDiscoveryReceiptIntent(value: unknown, receiptIdempotencyKey: string, expectedScopeKey?: string): { body: unknown; expected_version: number; integration_id: string } {
  const input = exactRecord(value, ["body", "expected_version", "idempotency_key", "integration_id", "scope"]);
  if (!Number.isSafeInteger(input.expected_version) || (input.expected_version as number) < 0 || input.idempotency_key !== receiptIdempotencyKey) fail();
  productID(input.integration_id);
  const scope = exactRecord(input.scope, ["environment_id", "organization_id", "workspace_id"]);
  productID(scope.environment_id); productID(scope.organization_id); productID(scope.workspace_id);
  if (!expectedScopeKey || `${scope.organization_id}/${scope.workspace_id}/${scope.environment_id}` !== expectedScopeKey) fail();
  return { body: input.body, expected_version: input.expected_version as number, integration_id: input.integration_id as string };
}

function decodePolicyReceiptIntent(operation: string, body: unknown, result: Policy): void {
  switch (operation) {
  case "createPolicy":
  case "updatePolicy":
    decodePolicy(body);
    if (!sameJSON(body, result)) fail();
    return;
  case "deletePolicy":
    emptyRecord(body);
    return;
  case "rolloutPolicy": {
    const rollout = exactRecord(body, ["state", "target_id"]);
    enumValue(rollout.state, ["monitor", "enforced"]); productID(rollout.target_id);
    if (result.rollout !== rollout.state) fail();
    return;
  }
  case "disablePolicy":
    emptyRecord(body);
    if (result.rollout !== "disabled") fail();
    return;
  default:
    fail();
  }
}

function decodeIntegrationReceiptIntent(operation: string, body: unknown, result: Integration): void {
  if (operation === "remediateIntegrationAuthorization") { const input = exactRecord(body, ["acknowledgement"]); enumValue(input.acknowledgement, ["provider_grant_revoked_manually", "provider_grant_verified_absent"]); enumValue(result.status, ["pending_authorization", "active", "revoking"]); return; }
  if (operation !== "createIntegration" && operation !== "updateIntegration") fail();
  const required = operation === "createIntegration" ? ["connector_key", "name", "configuration"] : ["name", "configuration"];
  const input = exactRecord(body, required);
  if (operation === "createIntegration") {
    boundedString(input.connector_key, 1, 63);
    if (input.connector_key !== result.connector_key) fail();
  }
  boundedString(input.name, 1, 128); decodeIntegrationConfiguration(result.connector_key, input.configuration);
  if (input.name !== result.name || !sameJSON(input.configuration, result.configuration)) fail();
}

function decodeReferenceAuthorizationReceiptIntent(value: unknown, result: Integration, resourceID: string, resourceVersion: number, receiptIdempotencyKey: string, expectedScopeKey?: string): void {
  const input = exactRecord(value, ["configuration", "expected_version", "idempotency_key", "integration_id", "provider", "scope"]);
  if (!Number.isSafeInteger(input.expected_version) || (input.expected_version as number) < 1 || (input.expected_version as number) + 1 !== resourceVersion) fail();
  if (input.idempotency_key !== receiptIdempotencyKey || input.integration_id !== resourceID) fail();
  enumValue(input.provider, REFERENCE_AUTHORIZED_PROVIDERS);
  if (input.provider !== result.connector_key) fail();
  const scope = exactRecord(input.scope, ["environment_id", "organization_id", "workspace_id"]);
  productID(scope.environment_id); productID(scope.organization_id); productID(scope.workspace_id);
  if (!expectedScopeKey || `${scope.organization_id}/${scope.workspace_id}/${scope.environment_id}` !== expectedScopeKey) fail();
  decodeIntegrationConfiguration(input.provider as string, input.configuration);
  if (!sameJSON(input.configuration, result.configuration)) fail();
}

export function isNangoConnectionReference(value: unknown): value is string {
  return typeof value === "string" && NANGO_CONNECTION_REFERENCE.test(value);
}

function decodeIntegrationConfiguration(connectorKey: string, value: unknown): void {
  if (connectorKey === "aws") {
    const configuration = exactRecord(value, ["external_id_reference", "region", "role_arn"], ["connection_reference"]);
    if (typeof configuration.role_arn !== "string" || !AWS_ROLE_ARN.test(configuration.role_arn)) fail();
    if (typeof configuration.external_id_reference !== "string" || !AWS_EXTERNAL_ID_REFERENCE.test(configuration.external_id_reference)) fail();
    if (typeof configuration.region !== "string" || !AWS_REGION.test(configuration.region)) fail();
    if ("connection_reference" in configuration && !isNangoConnectionReference(configuration.connection_reference)) fail();
    return;
  }
  if (connectorKey === "kubernetes") {
    const configuration = exactRecord(value, ["connection_reference"]);
    if (typeof configuration.connection_reference !== "string" || !KUBERNETES_CONNECTION_REFERENCE.test(configuration.connection_reference)) fail();
    return;
  }
  if (connectorKey === "microsoft") {
    const configuration = exactRecord(value, ["client_id", "client_secret_reference", "tenant_id"], ["dataverse_url"]);
    if (typeof configuration.tenant_id !== "string" || !MICROSOFT_GUID.test(configuration.tenant_id)) fail();
    if (typeof configuration.client_id !== "string" || !MICROSOFT_GUID.test(configuration.client_id)) fail();
    if (typeof configuration.client_secret_reference !== "string" || !MICROSOFT_CLIENT_SECRET_REFERENCE.test(configuration.client_secret_reference)) fail();
    if ("dataverse_url" in configuration && (typeof configuration.dataverse_url !== "string" || !MICROSOFT_DATAVERSE_URL.test(configuration.dataverse_url))) fail();
    return;
  }
  if (connectorKey === "salesforce") {
    const configuration = exactRecord(value, ["client_id", "client_secret_reference", "instance_url", "organization_id"]);
    if (typeof configuration.instance_url !== "string" || !SALESFORCE_INSTANCE_URL.test(configuration.instance_url)) fail();
    if (typeof configuration.organization_id !== "string" || !SALESFORCE_ORGANIZATION_ID.test(configuration.organization_id)) fail();
    if (typeof configuration.client_id !== "string" || !SALESFORCE_CLIENT_ID.test(configuration.client_id)) fail();
    if (typeof configuration.client_secret_reference !== "string" || !SALESFORCE_CLIENT_SECRET_REFERENCE.test(configuration.client_secret_reference)) fail();
    return;
  }
  if (connectorKey === "gcp") {
    const configuration = exactRecord(value, ["identity_reference", "scope"], ["audience"]);
    if (typeof configuration.scope !== "string" || !GCP_SCOPE.test(configuration.scope) || typeof configuration.identity_reference !== "string") fail();
    if ("audience" in configuration) {
      if (typeof configuration.audience !== "string" || !GCP_AUDIENCE.test(configuration.audience) || !GCP_FEDERATION_REFERENCE.test(configuration.identity_reference)) fail();
    } else if (!GCP_KEY_REFERENCE.test(configuration.identity_reference) && !isNangoConnectionReference(configuration.identity_reference)) fail();
    return;
  }
  if (connectorKey === "saas") {
    // A saas integration that waits for its sign-in names no connection yet.
    const configuration = exactRecord(value, ["platform", "tenant_id"], ["connection_reference"]);
    if (typeof configuration.platform !== "string" || !SAAS_PLATFORM.test(configuration.platform)) fail();
    if (typeof configuration.tenant_id !== "string" || !SAAS_TENANT_ID.test(configuration.tenant_id) || configuration.tenant_id.includes("..")) fail();
    if (configuration.connection_reference !== undefined && !isNangoConnectionReference(configuration.connection_reference)) fail();
    return;
  }
  stringRecord(value, 16, 1, 1);
}

function decodeSecurityAgentReceiptIntent(operation: string, body: unknown, result: SecurityAgentDefinition): void {
  if (operation === "deleteSecurityAgent") { emptyRecord(body); return; }
  if (operation !== "createSecurityAgent" && operation !== "updateSecurityAgent") fail();
  const update = operation === "updateSecurityAgent";
  const input = decodeSecurityAgentReceiptBody(body, update);
  if (update) { if (!sameJSON(input, result)) fail(); return; }
  const resultInput = Object.fromEntries(Object.entries(result).filter(([key]) => key !== "id"));
  if (!sameJSON(input, resultInput)) fail();
}

function decodeSecurityAgentReceiptBody(value: unknown, includeID: boolean): Record<string, unknown> {
  const fields = ["name", "trigger_kind", "trigger_source", "environment_ids", "autonomy", "max_steps", "max_duration_seconds", "temporary_policy_seconds", "ai_token_budget", "concurrency_limit", "allowed_actions", "verification_kind", "definition_version", "enabled"];
  const record = exactRecord(value, includeID ? ["id", ...fields] : fields, ["max_ai_cost_nano_credits", "existing_test", "trigger_rules", "temporary_policy_mode"]);
  if (Object.hasOwn(record, "trigger_rules")) decodeSecurityAgentTriggerRules(record.trigger_rules, record.trigger_kind as string, record.trigger_source as string);
  if ("max_ai_cost_nano_credits" in record) boundedInteger(record.max_ai_cost_nano_credits, 1, 1000000000000);
  if (includeID) productID(record.id);
  boundedString(record.name, 1, 256); enumValue(record.trigger_kind, ["finding", "attack_path", "runtime_decision"]); boundedString(record.trigger_source, 1, 64);
  productIDArray(record.environment_ids, 100); enumValue(record.autonomy, ["supervised", "autonomous"]);
  boundedInteger(record.max_steps, 1, 100); boundedInteger(record.max_duration_seconds, 1, 86400); boundedInteger(record.temporary_policy_seconds, 1, 86400);
  boundedInteger(record.ai_token_budget, 1, 12000); boundedInteger(record.concurrency_limit, 1, 10); stringArray(record.allowed_actions, 32, 128, 1);
  boundedString(record.verification_kind, 1, 64); positiveInteger(record.definition_version); if (typeof record.enabled !== "boolean") fail();
  if (Object.hasOwn(record, "temporary_policy_mode")) {
    enumValue(record.temporary_policy_mode, ["monitor", "block"]);
    if (record.temporary_policy_mode === "monitor") {
      const actions = record.allowed_actions as string[];
      if (record.autonomy !== "supervised" || record.max_steps !== 1 || actions.length !== 1 || actions[0] !== "create_temporary_policy" || record.verification_kind !== "policy_state") fail();
      boundedInteger(record.temporary_policy_seconds, 60, 3600);
    }
  }
  // Legacy reads/receipts can omit intent. Any explicit reference is closed and
  // bound to exactly one test action; it never conveys execution availability.
  if (Object.hasOwn(record, "existing_test")) {
    const reference = exactRecord(record.existing_test, ["definition_id", "definition_version"]);
    productID(reference.definition_id); boundedInteger(reference.definition_version, 1, 1000000);
    const actions = record.allowed_actions as string[];
    if (actions.length !== 1 || !(["run_test", "rerun_test"].includes(actions[0]) && record.verification_kind === "test_run" || actions[0] === "start_attack_lab" && record.verification_kind === "attack_lab_run")) fail();
  }
  return record;
}

function workflowResourceID(kind: unknown, value: string): boolean {
  return kind === "policy" ? POLICY_ID.test(value) : (kind === "integration" || kind === "integration_sync" || kind === "integration_schedule" || kind === "security_agent" || kind === "finding") && PRODUCT_ID.test(value);
}

function emptyRecord(value: unknown): void { exactRecord(value, []); }

function sameJSON(left: unknown, right: unknown): boolean {
  if (left === right) return true;
  if (Array.isArray(left) || Array.isArray(right)) return Array.isArray(left) && Array.isArray(right) && left.length === right.length && left.every((item, index) => sameJSON(item, right[index]));
  if (!left || !right || typeof left !== "object" || typeof right !== "object") return false;
  const leftRecord = left as Record<string, unknown>; const rightRecord = right as Record<string, unknown>;
  const leftKeys = Object.keys(leftRecord).sort(); const rightKeys = Object.keys(rightRecord).sort();
  return leftKeys.length === rightKeys.length && leftKeys.every((key, index) => key === rightKeys[index] && sameJSON(leftRecord[key], rightRecord[key]));
}

function containsReadableReceiptSecret(value: unknown, operation: unknown, kind: unknown, intent: boolean): boolean {
  if (kind !== "integration" || operation !== "createIntegration" && operation !== "updateIntegration" || !value || typeof value !== "object" || Array.isArray(value)) return containsReadableWorkflowSecret(value);
  const outer = value as Record<string, unknown>;
  const candidate = intent ? outer.body : outer;
  if (!candidate || typeof candidate !== "object" || Array.isArray(candidate)) return containsReadableWorkflowSecret(value);
  const body = candidate as Record<string, unknown>;
  if (body.connector_key !== "generic-webhook" && !(intent && operation === "updateIntegration" && body.connector_key === undefined)) return containsReadableWorkflowSecret(value);
  const configuration = body.configuration;
  if (!configuration || typeof configuration !== "object" || Array.isArray(configuration)) return containsReadableWorkflowSecret(value);
  const fields = configuration as Record<string, unknown>;
  if (Object.keys(fields).sort().join(",") !== "destination_url,signing_secret_reference,signing_secret_version" || typeof fields.destination_url !== "string" || typeof fields.signing_secret_reference !== "string" || typeof fields.signing_secret_version !== "string" || !/^[A-Za-z0-9-]{32,64}$/.test(fields.signing_secret_version)) return containsReadableWorkflowSecret(value);
  // Only the validation copy omits this exact metadata field. The caller gets
  // the original receipt, and the payload decoder still checks intent/result.
  const copy = { ...body, configuration: { destination_url: fields.destination_url, signing_secret_reference: fields.signing_secret_reference } };
  return containsReadableWorkflowSecret(intent ? { ...outer, body: copy } : copy);
}

function containsReadableWorkflowSecret(value: unknown): boolean {
  if (Array.isArray(value)) return value.some(containsReadableWorkflowSecret);
  if (!value || typeof value !== "object") return false;
  return Object.entries(value as Record<string, unknown>).some(([key, nested]) => {
    const lower = key.toLowerCase(); const opaqueReference = lower.endsWith("_reference");
    return lower === "token" || lower.includes("password") || lower.includes("secret") && !opaqueReference || lower.includes("credential_value") || containsReadableWorkflowSecret(nested);
  });
}

function attackLabDigest(value: unknown): asserts value is string {
  if (typeof value !== "string" || !/^[0-9a-f]{64}$/.test(value) || /^0{64}$/.test(value)) fail();
}

function attackLabEvidenceLocator(record: Record<string, unknown>): void {
  const present = [record.evidence_reference, record.evidence_version_id, record.evidence_checksum, record.evidence_size].map((value) => value !== undefined);
  if (!present.some(Boolean)) return;
  if (!present.every(Boolean)) fail();
  printableString(record.evidence_reference, 1, 1024);
  if (typeof record.evidence_version_id !== "string" || record.evidence_version_id.length < 1 || record.evidence_version_id.length > 512 || [...record.evidence_version_id].some((character) => { const code = character.codePointAt(0) ?? 0; return character.trim() === "" || code < 32 || code >= 127 && code <= 159; })) fail();
  attackLabDigest(record.evidence_checksum);
  boundedInteger(record.evidence_size, 1, 64 << 20);
}

function decodeSessionScope(value: unknown): SessionScope { const record = exactRecord(value, ["organization_id", "workspace_id", "environment_id", "label"]); productID(record.organization_id); productID(record.workspace_id); productID(record.environment_id); boundedString(record.label, 1, 128); return value as SessionScope; }
function exactRecord(value: unknown, required: readonly string[], optional: readonly string[] = []): Record<string, unknown> { if (!value || typeof value !== "object" || Array.isArray(value)) fail(); const record = value as Record<string, unknown>; const allowed = new Set([...required, ...optional]); if (Object.keys(record).some((key) => !allowed.has(key)) || required.some((key) => !(key in record))) fail(); return record; }
function array(value: unknown, maximum: number): readonly unknown[] { if (!Array.isArray(value) || value.length > maximum) fail(); return value; }
function boundedString(value: unknown, minimum: number, maximum: number): asserts value is string { if (typeof value !== "string" || value.length < minimum || value.length > maximum) fail(); }
function printableString(value: unknown, minimum: number, maximum: number): asserts value is string { boundedString(value, minimum, maximum); if (value.trim() !== value || [...value].some((character) => { const code = character.codePointAt(0) ?? 0; return code < 32 || code >= 127 && code <= 159; })) fail(); }
function productID(value: unknown): asserts value is string { if (typeof value !== "string" || !PRODUCT_ID.test(value)) fail(); }
function dateTime(value: unknown): asserts value is string { if (typeof value !== "string" || !DATE_TIME.test(value) || Number.isNaN(Date.parse(value))) fail(); }
function offsetDateTime(value: unknown): asserts value is string {
  if (typeof value !== "string" || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/.test(value) || Number.isNaN(Date.parse(value))) fail();
}
function checksum(value: unknown): asserts value is string { if (typeof value !== "string" || !/^sha256:[0-9a-f]{64}$/.test(value)) fail(); }
function nullableDateTime(value: unknown): void { if (value !== null) dateTime(value); }
function stringArray(value: unknown, maximumItems: number, maximumLength = 128, minimumItems = 0): asserts value is readonly string[] { const values = array(value, maximumItems); if (values.length < minimumItems || new Set(values).size !== values.length || values.some((item) => typeof item !== "string" || item.length < 1 || item.length > maximumLength)) fail(); }
function productIDArray(value: unknown, maximum: number): void { const values = array(value, maximum); if (values.length < 1 || new Set(values).size !== values.length) fail(); for (const item of values) productID(item); }
function productIDArrayBounded(value: unknown, minimum: number, maximum: number): void { const values = array(value, maximum); if (values.length < minimum || new Set(values).size !== values.length) fail(); for (const item of values) productID(item); }
function positiveInteger(value: unknown): void { if (!Number.isSafeInteger(value) || (value as number) < 1) fail(); }
function boundedInteger(value: unknown, minimum: number, maximum: number): void { if (!Number.isSafeInteger(value) || (value as number) < minimum || (value as number) > maximum) fail(); }
function decodePageInfo(value: unknown): void { const pageInfo = exactRecord(value, ["next_cursor", "has_more"]); if (pageInfo.has_more === true) { boundedString(pageInfo.next_cursor, 2, 512); if (!CURSOR.test(pageInfo.next_cursor)) fail(); } else if (pageInfo.has_more !== false || pageInfo.next_cursor !== null) fail(); }
function optionalCursor(value: unknown): void { if (value === undefined) return; boundedString(value, 2, 512); if (!CURSOR.test(value)) fail(); }
function stringRecord(value: unknown, maximum: number, minimum = 0, minimumValueLength = 0): void { if (!value || typeof value !== "object" || Array.isArray(value) || Object.keys(value).length < minimum || Object.keys(value).length > maximum || Object.entries(value).some(([key, item]) => key.length < 1 || key.length > 128 || typeof item !== "string" || item.length < minimumValueLength || item.length > 2048)) fail(); }
function enumValue(value: unknown, allowed: readonly string[]): void { if (typeof value !== "string" || !allowed.includes(value)) fail(); }
function fail(): never { throw new Error("schema mismatch"); }

// Provider remediation (Security Agent actions that change a customer's AWS
// account through its integration, with approval).
export { validSecurityAgentRemediation } from "./ordered-security-agent";
export type { SecurityAgentRemediation } from "./ordered-security-agent";
const BEDROCK_GUARDRAIL_IDENTIFIER = /^(?:[a-z0-9]{1,64}|arn:aws(?:-us-gov|-cn)?:bedrock:[a-z0-9-]{1,20}:[0-9]{12}:guardrail\/[a-z0-9]{1,64})$/;
const BEDROCK_GUARDRAIL_VERSION = /^(?:[1-9][0-9]{0,7}|DRAFT)$/;
const IAM_MANAGED_POLICY_ARN = /^arn:aws(?:-us-gov|-cn)?:iam::(?:aws|[0-9]{12}):policy\/[A-Za-z0-9+=,.@_/-]{1,512}$/;
function patternString(value: unknown, pattern: RegExp): string { if (typeof value !== "string" || !pattern.test(value)) fail(); return value as string; }

export type IntegrationRemediationRole = { integration_id: string; supported: boolean; configured: boolean; role_arn: string | null; version: number; updated_at: string | null };

export function decodeIntegrationRemediationRole(value: unknown, expectedIntegrationID?: string): IntegrationRemediationRole {
  const record = exactRecord(value, ["integration_id", "supported", "configured", "role_arn", "version", "updated_at"]);
  productID(record.integration_id);
  if (expectedIntegrationID !== undefined && record.integration_id !== expectedIntegrationID) fail();
  if (typeof record.supported !== "boolean" || typeof record.configured !== "boolean") fail();
  boundedInteger(record.version, 0, 1000000);
  if (record.configured) { patternString(record.role_arn, AWS_ROLE_ARN); dateTime(record.updated_at); if (!record.supported || record.version === 0) fail(); }
  else if (record.role_arn !== null || record.updated_at !== null || record.version !== 0) fail();
  return value as IntegrationRemediationRole;
}

// The guardrail policy of an Environment: every rule of the catalog with the
// mode it has. Version 0 means no policy was saved.
export const GUARDRAIL_RULE_IDS = ["injection.instruction_override", "injection.role_switch", "injection.hidden_text", "injection.tool_call", "pii.email", "pii.phone", "pii.credit_card", "pii.us_ssn", "secret.aws_access_key_id", "secret.private_key", "secret.bearer_token"] as const;
export const GUARDRAIL_MODES = ["block", "redact", "monitor", "off"] as const;
export type GuardrailMode = typeof GUARDRAIL_MODES[number];
export type GuardrailPolicyRule = { rule_class?: "hard" | "heuristic"; id: typeof GUARDRAIL_RULE_IDS[number]; category: "prompt_injection" | "sensitive_data"; description: string; mode: GuardrailMode; default_mode: GuardrailMode; redactable: boolean };
export type GuardrailPolicy = { environment_id: string; version: number; updated_at: string | null; rules: readonly GuardrailPolicyRule[] };

export function decodeGuardrailPolicy(value: unknown): GuardrailPolicy {
  const record = exactRecord(value, ["environment_id", "version", "updated_at", "rules"]);
  productID(record.environment_id);
  boundedInteger(record.version, 0, 1000000);
  if (record.version === 0) { if (record.updated_at !== null) fail(); } else dateTime(record.updated_at);
  if (!Array.isArray(record.rules) || record.rules.length !== GUARDRAIL_RULE_IDS.length) fail();
  const seen = new Set<string>();
  for (const item of record.rules as unknown[]) {
    const rule = exactRecord(item, ["id", "category", "description", "mode", "default_mode", "redactable"], ["rule_class"]);
    if (rule.rule_class !== undefined) enumValue(rule.rule_class, ["hard", "heuristic"]);
    enumValue(rule.id, GUARDRAIL_RULE_IDS);
    if (seen.has(rule.id as string)) fail();
    seen.add(rule.id as string);
    enumValue(rule.category, ["prompt_injection", "sensitive_data"]);
    printableString(rule.description, 1, 512);
    enumValue(rule.mode, GUARDRAIL_MODES);
    enumValue(rule.default_mode, GUARDRAIL_MODES);
    if (typeof rule.redactable !== "boolean") fail();
    // Only a redactable rule can redact.
    if (!rule.redactable && (rule.mode === "redact" || rule.default_mode === "redact")) fail();
  }
  return value as GuardrailPolicy;
}
