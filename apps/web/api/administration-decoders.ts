import type { ApiToken, ApiTokenPage, ApiTokenPolicy, ApiTokenRevealedCredential, ApiTokenRevealGrant, ApiTokenRevealGrantPage, AuditEventPage, BuiltInRolePage, ComplianceControlPage, ComplianceEvidencePage, ConnectionDeletion, ConnectionTest, DataControls, EnvironmentMutation, EnvironmentPage, ExternalFlowPage, GroupMapping, GroupMappingPage, Organization, Principal, PrincipalPage, ScimConnection, ScimConnectionCredential, ScimConnectionPage, Session, ConsoleSessionEventPage as SessionEventPage, ConsoleSessionPage as SessionPage, SsoConnection, SsoConnectionMutation, SsoConnectionPage, SystemComponentPage, SystemStatus, SystemVersion, WorkspaceMutation, WorkspacePage } from "./generated";

import { decodeComplianceRecord } from "./compliance-decoders";
import type { AssessmentProducerGrantReceipt, BuiltInRoleName, MemberAccess, MemberInvitation, MemberInvitationPage } from "./generated";

// Public role names are input metadata, never current permission authority.
export const BUILT_IN_ROLE_NAMES: BuiltInRoleName[] = ["organization_admin", "security_admin", "security_engineer", "developer_owner", "compliance_viewer", "read_only_viewer"];
const PRODUCT_ID = /^pid_[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const SESSION_ID = /^session-[a-z0-9][a-z0-9-]*$/;
const DATE_TIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/;
const SSO_CONNECTION_ID = /^(?:saml|oidc|external)-connection-[A-Za-z0-9_-]+$/;
const SCIM_CONNECTION_ID = /^scim-connection-[A-Za-z0-9_-]+$/;

export const decodeOrganization = (value: unknown) => decoded<Organization>(value, ["id", "name", "domain", "version"], (record) => { id(record.id); text(record.name, 128); text(record.domain, 253); version(record.version); });
export const decodeWorkspace = (value: unknown) => decoded<WorkspaceMutation>(value, ["id", "organization_id", "name", "version"], (record) => { id(record.id); id(record.organization_id); text(record.name, 128); version(record.version); if (record.initial_environment_id !== undefined) id(record.initial_environment_id); }, ["initial_environment_id", "audit_correlation_id"]);
export const decodeWorkspacePage = (value: unknown) => page<WorkspacePage>(value, decodeWorkspace);
export const decodeEnvironment = (value: unknown) => decoded<EnvironmentMutation>(value, ["id", "organization_id", "workspace_id", "name", "environment_class", "version"], (record) => { id(record.id); id(record.organization_id); id(record.workspace_id); text(record.name, 128); one(record.environment_class, ["development", "test", "staging", "production"]); version(record.version); }, ["audit_correlation_id"]);
export const decodeEnvironmentPage = (value: unknown) => page<EnvironmentPage>(value, decodeEnvironment);
function emailAddress(value: unknown) {
  text(value, 254);
  if (typeof value !== "string" || !/^[^\s@]+@[^\s@]+$/u.test(value)) bad();
}
function displayName(value: unknown) {
  if (typeof value !== "string" || !value.length || [...value].length > 128 || value.trim() !== value || /\p{Cc}/u.test(value)) bad();
}
export const decodePrincipal = (value: unknown) => decoded<Principal>(value, ["id", "organization_id", "organization_reference", "member_reference", "role", "active"], record => {
  id(record.id); id(record.organization_id); text(record.organization_reference, 128); text(record.member_reference, 128);
  role(record.role);
  if (typeof record.active !== "boolean") bad();
  if (record.version !== undefined) version(record.version);
  if (record.email !== undefined) emailAddress(record.email);
  if (record.display_name !== undefined) displayName(record.display_name);
}, ["email", "display_name", "version", "audit_correlation_id"]);
export const decodeMemberInvitation = (value: unknown) => decoded<MemberInvitation>(value, ["id", "workspace_id", "environment_id", "display_name", "email", "role", "status"], record => {
  id(record.id); id(record.workspace_id); id(record.environment_id);
  emailAddress(record.email); displayName(record.display_name); role(record.role);
  one(record.status, ["pending", "accepted"]);
});
export const decodeMemberInvitationPage = (value: unknown) => page<MemberInvitationPage>(value, decodeMemberInvitation);
export const decodeMemberAccess = (value: unknown) => decoded<MemberAccess>(value, ["member_id", "items"], record => {
  id(record.member_id);
  if (!Array.isArray(record.items)) bad();
  for (const item of record.items) {
    const scope = exact(item, ["workspace_id", "environment_id", "workspace_name", "environment_name", "role", "permissions"]);
    id(scope.workspace_id); id(scope.environment_id); text(scope.workspace_name, 128); text(scope.environment_name, 128);
    role(scope.role); strings(scope.permissions, 32);
  }
});
export const decodePrincipalPage = (value: unknown) => page<PrincipalPage>(value, decodePrincipal);
export const decodeBuiltInRolePage = (value: unknown) => page<BuiltInRolePage>(value, (entry) => decoded(entry, ["role", "permissions"], (record) => { role(record.role); strings(record.permissions, 32); }));
export const decodeGroupMapping = (value: unknown) => decoded<GroupMapping>(value, ["group_reference", "role", "workspace_id", "environment_id", "version"], (record) => { if (typeof record.group_reference !== "string" || !/^scim-group-(?:test|live)-[A-Za-z0-9_-]+$/.test(record.group_reference)) bad(); role(record.role); id(record.workspace_id); id(record.environment_id); version(record.version); }, ["audit_correlation_id"]);
export const decodeGroupMappingPage = (value: unknown) => page<GroupMappingPage>(value, decodeGroupMapping);
export const decodeSSOConnection = (value: unknown) => decoded<SsoConnection>(value, ["id", "status", "display_name", "protocol", "identity_provider"], (record) => { connectionID(record.id, SSO_CONNECTION_ID); connectionStatus(record.status); text(record.display_name, 128); one(record.protocol, ["saml", "oidc"]); one(record.identity_provider, ["classlink", "cyberark", "duo", "generic", "google-workspace", "jumpcloud", "keycloak", "miniorange", "microsoft-entra", "okta", "onelogin", "pingfederate", "rippling", "salesforce", "shibboleth"]); });
export const decodeSSOConnectionMutation = (value: unknown) => decoded<SsoConnectionMutation>(value, ["id", "status", "display_name", "protocol", "identity_provider", "audit_correlation_id"], (record) => { decodeSSOConnection({ id: record.id, status: record.status, display_name: record.display_name, protocol: record.protocol, identity_provider: record.identity_provider }); id(record.audit_correlation_id); });
export const decodeSSOConnectionPage = (value: unknown) => page<SsoConnectionPage>(value, decodeSSOConnection);
export const decodeSCIMConnection = (value: unknown) => decoded<ScimConnection>(value, ["id", "status", "display_name", "identity_provider", "base_url"], (record) => { connectionID(record.id, SCIM_CONNECTION_ID); connectionStatus(record.status); text(record.display_name, 128); one(record.identity_provider, ["generic", "okta", "microsoft-entra", "cyberark", "jumpcloud", "onelogin", "pingfederate", "rippling"]); httpsURL(record.base_url); });
export const decodeSCIMConnectionCredential = (value: unknown) => decoded<ScimConnectionCredential>(value, ["id", "status", "display_name", "identity_provider", "base_url", "bearer_token", "audit_correlation_id"], (record) => { decodeSCIMConnection({ id: record.id, status: record.status, display_name: record.display_name, identity_provider: record.identity_provider, base_url: record.base_url }); if (typeof record.bearer_token !== "string" || !/^scim_bearer_token_[A-Za-z0-9_-]+$/.test(record.bearer_token) || record.bearer_token.length > 4096) bad(); id(record.audit_correlation_id); });
export const decodeSCIMConnectionPage = (value: unknown) => page<ScimConnectionPage>(value, decodeSCIMConnection);
export const decodeConnectionDeletion = (value: unknown) => decoded<ConnectionDeletion>(value, ["id", "audit_correlation_id"], (record) => { if (typeof record.id !== "string" || !SSO_CONNECTION_ID.test(record.id) && !SCIM_CONNECTION_ID.test(record.id)) bad(); id(record.audit_correlation_id); });
export const decodeConnectionTest = (value: unknown) => decoded<ConnectionTest>(value, ["healthy", "audit_correlation_id"], (record) => { if (record.healthy !== true) bad(); id(record.audit_correlation_id); });

export function decodeAPIToken(value: unknown): ApiToken {
  return decoded<ApiToken>(value, ["id", "name", "principal_id", "workspace_id", "environment_id", "permissions", "created_at", "expires_at", "last_used_at", "revoked_at", "version"], (record) => {
    id(record.id); text(record.name, 128); id(record.principal_id); id(record.workspace_id); id(record.environment_id); strings(record.permissions, 32); date(record.created_at); date(record.expires_at); nullableDate(record.last_used_at); nullableDate(record.revoked_at); version(record.version);
  }, ["audit_correlation_id"]);
}
export const decodeAPITokenRevealGrant = (value: unknown) => decoded<ApiTokenRevealGrant>(value, ["grant_id", "expires_at", "token"], (record) => { id(record.grant_id); date(record.expires_at); decodeAPIToken(record.token); });
export const decodeAPITokenRevealGrantPage = (value: unknown) => page<ApiTokenRevealGrantPage>(value, (entry) => decoded(entry, ["grant_id", "token_id", "operation", "expires_at"], (record) => { id(record.grant_id); id(record.token_id); one(record.operation, ["createAPIToken", "rotateAPIToken"]); date(record.expires_at); }));
export const decodeAPITokenRevealedCredential = (value: unknown) => decoded<ApiTokenRevealedCredential>(value, ["grant_id", "token_id", "raw_token", "expires_at"], (record) => { id(record.grant_id); id(record.token_id); if (typeof record.raw_token !== "string" || !/^zasp_pat_[A-Za-z0-9_-]{43}$/.test(record.raw_token)) bad(); date(record.expires_at); });
export const decodeAPITokenPage = (value: unknown) => page<ApiTokenPage>(value, decodeAPIToken);
export const decodeAssessmentProducerGrant = (value: unknown) => decoded<AssessmentProducerGrantReceipt>(value, ["producer_id", "status", "version"], (record) => { id(record.producer_id); integer(record.version, 1, 2_147_483_647); one(record.status, ["active", "revoked"]); });
// The lifetime setting of an Environment. Version 0 is the unsaved default,
// which has no timestamp; the two effective limits never exceed the setting.
export const decodeAPITokenPolicy = (value: unknown) => decoded<ApiTokenPolicy>(value, ["environment_id", "max_lifetime_days", "version", "updated_at", "default_lifetime_days", "decision_token_max_lifetime_days", "token_max_lifetime_days"], (record) => {
  id(record.environment_id); integer(record.max_lifetime_days, 1, 365); integer(record.version, 0, 1_000_000); nullableDate(record.updated_at);
  if ((record.version === 0) !== (record.updated_at === null) || record.default_lifetime_days !== 1) bad();
  integer(record.decision_token_max_lifetime_days, 1, 365); integer(record.token_max_lifetime_days, 1, 90);
  if (record.decision_token_max_lifetime_days !== Math.min(365, record.max_lifetime_days as number) || record.token_max_lifetime_days !== Math.min(90, record.max_lifetime_days as number)) bad();
});

export const decodeSession = (value: unknown) => decoded<Session>(value, ["id", "agent_id", "principal_id", "workspace_id", "environment_id", "state", "authenticated_at", "expires_at", "version", "events"], (record) => { if (typeof record.id !== "string" || !SESSION_ID.test(record.id)) bad(); text(record.agent_id, 128); id(record.principal_id); id(record.workspace_id); id(record.environment_id); one(record.state, ["active", "revoked", "expired"]); date(record.authenticated_at); date(record.expires_at); version(record.version); for (const event of list(record.events, 1000)) sessionEvent(event); });
export const decodeSessionPage = (value: unknown) => page<SessionPage>(value, decodeSession);
export const decodeSessionEventPage = (value: unknown) => page<SessionEventPage>(value, (event) => { sessionEvent(event); });

export const decodeComplianceControlPage = (value: unknown) => page<ComplianceControlPage>(value, (item) => { control(item); }, 5462);
export const decodeComplianceEvidencePage = (value: unknown) => page<ComplianceEvidencePage>(value, (item) => { const entry = exact(item, ["control", "freshness", "evidence"]); control(entry.control); one(entry.freshness, ["fresh", "stale", "missing"]); const evidence = list(entry.evidence, 1); if (evidence.length !== 1) bad(); decodeComplianceRecord(evidence[0]); }, 5462);
export const decodeDataControls = (value: unknown) => decoded<DataControls>(value, ["environment_id", "environment_class", "collection_mode", "retention_days", "deletion_enabled", "version"], (record) => { id(record.environment_id); one(record.environment_class, ["development", "test", "staging", "production"]); one(record.collection_mode, ["metadata_only", "extended"]); integer(record.retention_days, 1, 3650); if (typeof record.deletion_enabled !== "boolean") bad(); version(record.version); }, ["audit_correlation_id"]);
export const decodeExternalFlowPage = (value: unknown) => decoded<ExternalFlowPage>(value, ["items"], (record) => { for (const item of list(record.items, 32)) { const entry = exact(item, ["id", "required", "categories", "enabled", "health"]); text(entry.id, 64); if (typeof entry.required !== "boolean" || typeof entry.enabled !== "boolean") bad(); strings(entry.categories, 16); one(entry.health, entry.required ? ["healthy", "degraded", "disabled"] : ["healthy", "degraded", "disabled", "unknown"]); } });
export const decodeAuditEventPage = (value: unknown) => page<AuditEventPage>(value, (item) => decoded(item, ["id", "workspace_id", "environment_id", "actor_id", "action", "target_id", "outcome", "metadata", "occurred_at"], (record) => { id(record.id); id(record.workspace_id); id(record.environment_id); id(record.actor_id); text(record.action, 127); text(record.target_id, 128); one(record.outcome, ["succeeded", "failed", "denied"]); stringRecord(record.metadata, 32); date(record.occurred_at); }));
export const decodeSystemStatus = (value: unknown) => decoded<SystemStatus>(value, ["security_plane_healthy", "optional_degraded", "fresh_at"], (record) => { if (typeof record.security_plane_healthy !== "boolean" || typeof record.optional_degraded !== "boolean") bad(); date(record.fresh_at); });
export const decodeSystemComponentPage = (value: unknown) => decoded<SystemComponentPage>(value, ["items"], (record) => { for (const item of list(record.items, 64)) { const entry = exact(item, ["id", "required", "state", "fresh_at"]); text(entry.id, 64); if (typeof entry.required !== "boolean") bad(); one(entry.state, entry.required ? ["healthy", "degraded", "unavailable"] : ["healthy", "degraded", "unavailable", "unknown"]); date(entry.fresh_at); } });
export const decodeSystemVersion = (value: unknown) => decoded<SystemVersion>(value, ["version"], (record) => text(record.version, 64));

// Compliance's eight-field, scope/filter/source-bound JSON is limited to 4096
// decoded bytes: ceil(4096 * 4 / 3) = 5462 unpadded base64url characters.
function page<T>(value: unknown, decodeItem: (item: unknown) => unknown, cursorMaximum = 512): T { return decoded<T>(value, ["items", "page_info"], (record) => { for (const item of list(record.items, 100)) decodeItem(item); const info = exact(record.page_info, ["next_cursor", "has_more"]); if (info.has_more === true) text(info.next_cursor, cursorMaximum); else if (info.has_more !== false || info.next_cursor !== null) bad(); }); }
function sessionEvent(value: unknown) { const record = exact(value, ["id", "session_id", "class", "label", "evidence_id", "source", "confidence", "at"]); text(record.id, 128); if (typeof record.session_id !== "string" || !SESSION_ID.test(record.session_id)) bad(); one(record.class, ["tool", "runtime", "network", "file", "credential", "policy"]); text(record.label, 256); text(record.evidence_id, 128); text(record.source, 64); one(record.confidence, ["exact", "strong", "probable", "unattributed"]); date(record.at); }
function control(value: unknown) { const record = exact(value, ["id", "framework", "name", "evidence_ids", "fresh_until"], ["freshness", "finding_count"]); text(record.id, 128); text(record.framework, 64); text(record.name, 256); strings(record.evidence_ids, 100); date(record.fresh_until); if (Object.hasOwn(record, "freshness")) one(record.freshness, ["fresh", "stale", "missing"]); if (Object.hasOwn(record, "finding_count") && (!Number.isSafeInteger(record.finding_count) || (record.finding_count as number) < (record.evidence_ids as unknown[]).length)) bad(); }
function decoded<T>(value: unknown, required: string[], validate: (record: Record<string, unknown>) => void, optional: string[] = []): T { const record = exact(value, required, optional); validate(record); for (const key of optional) if (record[key] !== undefined && key.includes("correlation")) id(record[key]); return value as T; }
function exact(value: unknown, required: string[], optional: string[] = []) { if (!value || typeof value !== "object" || Array.isArray(value)) bad(); const record = value as Record<string, unknown>; const allowed = new Set([...required, ...optional]); if (Object.keys(record).some((key) => !allowed.has(key)) || required.some((key) => !(key in record))) bad(); return record; }
function id(value: unknown) { if (typeof value !== "string" || !PRODUCT_ID.test(value)) bad(); }
function text(value: unknown, maximum: number) { if (typeof value !== "string" || value.length < 1 || value.length > maximum) bad(); }
function role(value: unknown) { one(value, BUILT_IN_ROLE_NAMES); }
function one(value: unknown, values: string[]) { if (typeof value !== "string" || !values.includes(value)) bad(); }
function date(value: unknown) { if (typeof value !== "string" || !DATE_TIME.test(value) || Number.isNaN(Date.parse(value))) bad(); }
function nullableDate(value: unknown) { if (value !== null) date(value); }
function version(value: unknown) { integer(value, 1, Number.MAX_SAFE_INTEGER); }
function connectionID(value: unknown, pattern: RegExp) { if (typeof value !== "string" || value.length > 128 || !pattern.test(value)) bad(); }
function connectionStatus(value: unknown) { one(value, ["active", "pending", "disabled"]); }
function httpsURL(value: unknown) { if (typeof value !== "string" || value.length > 2048 || !/^https:\/\/[^?#]+(?:\?aadOptscim062020)?$/.test(value)) bad(); }
function integer(value: unknown, minimum: number, maximum: number) { if (!Number.isSafeInteger(value) || (value as number) < minimum || (value as number) > maximum) bad(); }
function list(value: unknown, maximum: number): unknown[] { if (!Array.isArray(value) || value.length > maximum) bad(); return value; }
function strings(value: unknown, maximum: number) { const items = list(value, maximum); if (new Set(items).size !== items.length || items.some((item) => typeof item !== "string" || item.length < 1 || item.length > 128)) bad(); }
function stringRecord(value: unknown, maximum: number) { if (!value || typeof value !== "object" || Array.isArray(value) || Object.keys(value).length > maximum || Object.values(value).some((entry) => typeof entry !== "string" || entry.length > 512)) bad(); }
function bad(): never { throw new Error("schema mismatch"); }
