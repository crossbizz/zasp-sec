"use client";

import { signUpPath } from "../auth/browser-flow";
import { DeploymentSignInLink } from "./DeploymentSignInLink";
import { isSaaSCallback } from "../features/workflows/saasSignIn";
import { AuthPage } from "./AuthPage";
import { useEffect, useMemo, useRef, useState } from "react";
import { Menu, X } from "lucide-react";
import { NavigationIcon } from "./NavigationIcon";
import { ThemeControl } from "./ThemeControl";
import { BrandLogo } from "./BrandLogo";

import type { APIClient } from "../../apps/web/api/client";
import { APIProvider, useAPI } from "../api/APIProvider";
import { SessionProvider, useSession, type SessionContextValue } from "../auth/SessionProvider";
import { AIControlsView } from "../features/administration/AIControlsView";
import { AdminOperationsView } from "../features/administration/AdminOperationsView";
import { AuditExportSaveNotice } from "../features/administration/AuditExportPanel";
import { parseAuditExportLink, type AuditExportIdentity } from "../features/administration/audit-export-resume";
import { ProductionAgentSecurityView } from "../features/agents/ProductionAgentSecurityView";
import { ProductionApplicationsView } from "../features/agents/ProductionApplicationsView";
import { ProductionGuardrailsView } from "../features/guardrails/ProductionGuardrailsView";
import { APIAccessView } from "../features/identity/APIAccessView";
import { IdentityAPIProvider } from "../features/identity/IdentityAPIProvider";
import { IdentityAccessView } from "../features/identity/IdentityAccessView";
import { ScopeOnboardingView } from "../features/identity/ScopeOnboardingView";
import { FreeOrganizationHome, OrganizationPlanView, OrganizationSampleView, planPath, samplePath, useOrganizationPlan } from "../features/identity/OrganizationPlanView";
import { discoveryMessage } from "../auth/DiscoveryFlow";
import { ProductionRiskView } from "../features/risk/ProductionRiskView";
import { ProductionFixView } from "../features/risk/ProductionFixView";
import { fixPath, parseFixLocation } from "../features/risk/fix-links";
import { ProductionAttackLabView } from "../features/redteam/ProductionAttackLabView";
import { ProductionRedTeamView } from "../features/redteam/ProductionRedTeamView";
import { RecoveryOperationsView } from "../features/recovery/RecoveryOperationsView";
import { ProductionApprovalsView } from "../features/risk/RiskExceptionApprovals";
import { ProductionSecurityAgentsView } from "../features/securityagents/SecurityAgentsView";
import { SecurityAgentAuditView } from "../features/securityagents/SecurityAgentAuditView";
import { SessionsComplianceView } from "../features/sessions/SessionsComplianceView";
import { ProductionSessionsView } from "../features/sessions/RuntimeSessionsView";
import { ProductionSensorSurface } from "../features/sensors/ProductionSensorView";
import { ProductionIntegrationsView, ProductionPoliciesView } from "../features/workflows/ProductionWorkflowViews";
import { ProductionWorkflowMutationProvider, useWorkflowMutationScopeLock } from "../features/workflows/useRetainedWorkflowMutation";
import { Button, LoadingState } from "./ui";
import { ProductionGlobalSearch } from "./ProductionGlobalSearch";
import { applicationInventoryPath, deviceFleetLocation, enrollSensorLocation, parseActivityLink, repositoryInventoryPath } from "../domain/activity-links";
import { parseCatalogLink } from "../domain/coverage-links";
import { parseComplianceLink } from "../domain/compliance-links";

const authorizationPendingRetryDelaysMs = [200, 500, 1_000, 2_000, 4_000, 8_000, 16_000, 32_000];

// The sidebar follows the order a security team works in: see what exists,
// see what is wrong with it, test it, protect it, investigate, then the
// plumbing (sources and settings).
const productionRoutes = [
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

function ProductionComplianceSurface({ session, location, navigate }: {
  session: Extract<SessionContextValue, { status: "authenticated" }>;
  location: string;
  navigate(path: string): void;
}) {
  const { client, queryScopeKey, queryGeneration, getSessionInvalidationGeneration, getScopeStaleGeneration } = useAPI();
  const { organizationID, workspaceID, environmentID, isFreshAuthenticated, reauthenticate } = session;
  const principalID = session.principal.id;
  const permitted = queryScopeKey === `${organizationID}/${workspaceID}/${environmentID}` && session.hasCapability("compliance.read") &&
    ["view", "view_audit", "view_compliance"].every(permission => session.permissions.includes(permission));
  const organizationReference = session.principal.organization_reference;
  const canExport = session.hasCapability("compliance.exports");
  const canExportPeriod = session.hasCapability("compliance.code-cloud-period");
  const canImportFramework = permitted && session.principal.active && session.principal.organization_id === organizationID
    && session.principal.role === "organization_admin" && session.permissions.includes("manage_identity");
  const expiry = getSessionInvalidationGeneration(), stale = getScopeStaleGeneration();
  // Evidence requests restart when their authority changes. Keep an unrelated
  // shell render from cancelling a read that still belongs to this scope.
  const boundary = useMemo(() => ({
    principalID, organizationID, workspaceID, environmentID, generation: queryGeneration, permitted, organizationReference, canImportFramework, canExport, canExportPeriod,
    fresh: isFreshAuthenticated, reauthenticate,
    isCurrent: () => expiry === getSessionInvalidationGeneration() && stale === getScopeStaleGeneration(),
  }), [principalID, organizationID, workspaceID, environmentID, queryGeneration, permitted, organizationReference, canImportFramework, canExport, canExportPeriod, isFreshAuthenticated,
    reauthenticate, expiry, stale, getSessionInvalidationGeneration, getScopeStaleGeneration]);
  const catalog = useMemo(() => parseCatalogLink(location, boundary), [location, boundary]);
  const compliance = useMemo(() => catalog.state === "selected" ? { state: "none" as const } : parseComplianceLink(location, boundary), [catalog, location, boundary]);
  if (catalog.state === "scope_mismatch") return <div className="page" role="alert">This catalog link belongs to a different organization, workspace or environment. Select its authorized scope explicitly.</div>;
  if (catalog.state === "invalid") return <div className="page" role="alert">This catalog link is invalid. Open the framework in Compliance.</div>;
  if (compliance.state === "scope_mismatch") return <div className="page" role="alert">This compliance link belongs to a different organization, workspace or environment. Select its authorized scope explicitly.</div>;
  if (compliance.state === "invalid") return <div className="page" role="alert">This compliance link is invalid. Open evidence from the authorized list.</div>;
  return <SessionsComplianceView surface="compliance" client={client} complianceBoundary={boundary} onNavigate={navigate}
    selectedExport={compliance.state === "export" ? compliance.id : undefined} selectedCatalog={catalog.state === "selected" ? catalog.target : undefined}
    selectedSource={compliance.state === "selected" ? compliance.target : undefined} />;
}

function ProductionRouteSurface({ path, location, navigate, plan, salesURL }: {
  path: string; location: string; navigate(path: string): void; plan: ReturnType<typeof useOrganizationPlan>; salesURL?: string;
}) {
  const session = useSession();
  const { client, auditExports, queryScopeKey, queryGeneration, getSessionInvalidationGeneration, getScopeStaleGeneration } = useAPI();
  if (session.status !== "authenticated") return null;
  if (path === planPath) return <OrganizationPlanView plan={plan} canReadConnections={session.hasCapability("integrations.read")} salesURL={salesURL} navigate={navigate} />;
  if (path === samplePath) return <OrganizationSampleView navigate={navigate} />;
  if (path === "/") {
    if (session.hasCapability("organization.plan.read") && (plan.status === "idle" || plan.status === "loading")) return <LoadingState label="Loading organization plan…" />;
    if (showFreeHome(plan.data)) return <FreeOrganizationHome navigate={navigate} />;
  }
  if (path === "/compliance/evidence") return <ProductionComplianceSurface session={session} location={location} navigate={navigate} />;
  if (path === "/connectors" && isSaaSCallback(location)) return <ProductionIntegrationsView canWrite={false} location={location} />;
  if (path === fixPath) {
    const link = parseFixLocation(location, session);
    if (link.state === "scope_mismatch") return <div className="page" role="alert">This Fix link belongs to a different organization, workspace or environment.</div>;
    if (link.state === "invalid") return <div className="page" role="alert">This Fix link is invalid. Open the finding from the authorized list.</div>;
    if (queryScopeKey === null) return <LoadingState label="Revalidating Fix access…" />;
    const selectedID = link.state === "selected" ? link.target.id : undefined;
    return <ProductionFixView key={`${session.principal.id}/${queryScopeKey}/${queryGeneration}`} selectedID={selectedID} scope={session} canWrite={session.hasCapability("findings.write")} canRemediate={session.hasCapability("findings.write") && session.hasCapability("security-agents.write")} canReadRuns={session.hasCapability("security-agents.read")} onNavigate={navigate} />;
  }
  const activity = parseActivityLink(location, { ...session, principalID: session.principal.id });
  if (activity.state === "scope_mismatch") return <div className="page" role="alert">This activity link belongs to a different organization, workspace or environment. Select the authorized scope explicitly before opening it.</div>;
  if (activity.state === "invalid") return <div className="page" role="alert">This activity link is invalid. Open the record from an authorized product page.</div>;
  const selected = activity.state === "selected" ? activity.target : undefined;
  if (selected && queryScopeKey === null) return <LoadingState label="Revalidating activity access…" />;
  if (path === applicationInventoryPath) return <ProductionApplicationsView scope={session} selectedID={selected?.kind === "application" ? selected.id : undefined} canReadFindings={session.hasCapability("findings.read")} onNavigate={navigate} />;
  if (selected?.kind === "audit") return <SecurityAgentAuditView key={`${session.principal.id}/${queryGeneration}/${selected.id}`} auditID={selected.id} scope={session} permitted={session.hasCapability("audit.read")} canReadRuns={session.hasCapability("security-agents.read")} onNavigate={navigate} />;
  if (path === "/violations" || path === "/exposure/attack-paths") return <ProductionRiskView path={path} canWrite={session.hasCapability("findings.write")} canRemediate={session.hasCapability("security-agents.write")} canReadRuns={session.hasCapability("security-agents.read")} onNavigate={navigate} selectedID={selected?.id} selectedOccurrenceID={selected?.occurrenceID} activityScope={session} initialFilters={
    activity.state === "finding_queue" ? { view: activity.queue === "prioritized" ? "refined" : "all", queue: activity.queue }
      : activity.state === "finding_application" ? { view: "all", application: activity.applicationID } : undefined
  } />;
  if (path === "/red-team/results") return <ProductionRedTeamView selectedID={selected?.kind === "test_run" ? selected.id : undefined} scopeKey={`${session.principal.id}/${session.organizationID}/${session.workspaceID}/${session.environmentID}`} canWrite={session.hasCapability("red-team.write")} onNavigate={navigate} />;
  if (path === "/test/attack-lab") return <ProductionAttackLabView onNavigate={navigate} key={`${session.principal.id}/${queryGeneration}`} canWrite={session.hasCapability("red-team.write")} selectedID={selected?.kind === "attack_lab_run" ? selected.id : undefined} />;
  if (path === "/policies") return <ProductionPoliciesView key={`${queryScopeKey}/${queryGeneration}/${selected?.id ?? "all"}`} initialPolicy={selected?.kind === "policy_draft" ? selected.id : undefined} initialAgent={selected?.kind === "purpose" ? selected.id : undefined} canWrite={session.hasCapability("policies.write")} />;
  if (path === "/protect/guardrails") {
    const initialSection = new URL(location, "https://zasp.invalid").searchParams.get("tab") === "calibration" ? "calibration" : "rules";
    return <ProductionGuardrailsView key={`${session.principal.id}/${session.organizationID}/${session.workspaceID}/${session.environmentID}/${queryGeneration}/${initialSection}`} initialSection={initialSection} canWrite={session.hasCapability("policies.write")} onNavigate={navigate} />;
  }
  if (path === "/connectors") return <ProductionIntegrationsView location={location} canWrite={session.hasCapability("integrations.write")} navigate={navigate} plan={plan.data} />;
  if (path === "/integrations/sensors") return <ProductionSensorSurface startDeviceFleet={location === deviceFleetLocation} startEnrollment={location === enrollSensorLocation} canManagePolicy={session.permissions.includes("manage_workflows")} canWrite={session.hasCapability("sensors.write")} fresh={session.isFreshAuthenticated} onReauthenticate={session.reauthenticate} />;
  if (path === "/protect/security-agents") return <ProductionSecurityAgentsView environmentID={session.environmentID} selectedID={selected?.id} onNavigate={navigate} />;
  if (path === "/protect/approvals") {
    if (queryScopeKey === null) return <LoadingState label="Revalidating approval access…" />;
    return <ProductionApprovalsView key={`${session.principal.id}/${queryScopeKey}/${queryGeneration}`} scope={session}
      selectedID={selected?.kind === "approval" ? selected.id : undefined}
      canReadAgentApprovals={session.hasCapability("security-agents.read")} canReadExceptions={session.hasCapability("findings.read")}
      reviewerID={session.permissions.includes("manage_workflows") ? session.principal.id : undefined} onNavigate={navigate} />;
  }
  if (path === "/administration/identity-access") {
    if (queryScopeKey === null) return <LoadingState label="Checking identity access…" />;
    return <IdentityAdministration key={`${session.principal.id}/${queryScopeKey}/${queryGeneration}`} client={client} session={session} plan={plan.data} />;
  }
  if (path === "/administration/api-access") return <APIAccessView client={client} />;
  if (path === "/investigate/sessions") return <ProductionSessionsView enableInvestigation={session.hasCapability("sessions.read")} key={`${session.principal.id}/${session.organizationID}/${session.workspaceID}/${session.environmentID}/${queryGeneration}`} client={client} canRevokeConsole={session.hasCapability("sessions.revoke")} selectedID={selected?.id} onNavigate={navigate} activityScope={session} canReadRuns={session.hasCapability("security-agents.read")} />;
  if (path === "/administration/ai-controls") return <AIControlsView expectedScope={`${session.organizationID}/${session.workspaceID}/${session.environmentID}`} key={`${session.principal.id}/${queryGeneration}`} client={client} canEditOrganization={session.hasCapability("identity.manage")} canEditEnvironment={session.hasCapability("data-controls.manage")} fresh={session.isFreshAuthenticated} reauthenticate={session.reauthenticate} />;
  if (path === "/administration/data-retention") return <SessionsComplianceView surface="data-controls" client={client} onNavigate={navigate} canMutate={session.hasCapability("data-controls.manage")} />;
  if (path === "/administration/recovery") return <RecoveryOperationsView key={`${session.principal.id}/${location}`} client={client} expectedScope={`${session.organizationID}/${session.workspaceID}/${session.environmentID}`} canWrite={session.hasCapability("recovery.write")} fresh={session.isFreshAuthenticated} onReauthenticate={session.reauthenticate} />;
  if (path === "/administration/system-health") return <AdminOperationsView surface="health" client={client} />;
  if (path === "/administration/external-data-flows") return <AdminOperationsView surface="external" client={client} />;
  if (path === "/administration/audit-log") {
    const expiry = getSessionInvalidationGeneration(), stale = getScopeStaleGeneration();
    return <AdminOperationsView surface="audit" client={client} auditExport={session.hasCapability("audit.exports") ? {
      api: auditExports, authority: { principalID: session.principal.id, organizationID: session.organizationID, workspaceID: session.workspaceID, environmentID: session.environmentID, generation: queryGeneration, permitted: queryScopeKey !== null && session.hasCapability("audit.read"), fresh: session.isFreshAuthenticated,
        isCurrent: () => expiry === getSessionInvalidationGeneration() && stale === getScopeStaleGeneration() },
      retrySession: session.retry, reauthenticate: session.reauthenticate,
    } : undefined} auditBoundary={{
    identityKey: queryScopeKey === null ? null : `${session.principal.id}/${session.organizationID}/${session.workspaceID}/${session.environmentID}/${queryGeneration}`,
    getSessionInvalidationGeneration,
    getScopeStaleGeneration,
  }} />;
  }
  return <ProductionAgentSecurityView path={path} onNavigate={navigate} canWrite={session.hasCapability("inventory.write")} plan={plan.data} />;
}

function IdentityAdministration({ client, session, plan }: { client: APIClient; session: SessionContextValue; plan: ReturnType<typeof useOrganizationPlan>["data"] }) {
  const [organizationName, setOrganizationName] = useState<string>();
  const manageOrganization = session.hasCapability("identity.manage");
  const readOrganization = manageOrganization || session.hasCapability("identity.scopes.manage");
  return <IdentityAPIProvider client={client}>
    {(manageOrganization || session.hasCapability("identity.groups.manage")) &&
      <IdentityAccessView organizationName={readOrganization ? organizationName : undefined} plan={plan} />}
    {readOrganization && <ScopeOnboardingView client={client} onOrganizationNameChange={setOrganizationName} />}
  </IdentityAPIProvider>;
}

function ProductionScopeSelector() {
  const session = useSession();
  const mutationLocked = useWorkflowMutationScopeLock();
  if (session.status !== "authenticated" || !session.hasCapability("scope.switch") || session.scopes.length < 2) return null;
  const selectedScope = `${session.workspaceID}/${session.environmentID}`;
  return <><select aria-label="Authorized scope" value={selectedScope} disabled={mutationLocked || session.scopeSwitch.status === "pending"} onChange={(event) => { const scope = session.scopes.find((item) => `${item.workspace_id}/${item.environment_id}` === event.target.value); if (scope) void session.switchScope(scope.workspace_id, scope.environment_id); }}>{session.scopes.map((scope) => <option key={`${scope.workspace_id}/${scope.environment_id}`} value={`${scope.workspace_id}/${scope.environment_id}`}>{scope.label}</option>)}</select>{session.scopeSwitch.status === "pending" && <span role="status">Switching scope…</span>}{session.scopeSwitch.status === "error" && <span role="alert">Scope switch failed <Button onClick={() => void session.scopeSwitch.retry()}>Retry</Button></span>}</>;
}

function OrganizationSwitchControl() {
  const session = useSession();
  const mutationLocked = useWorkflowMutationScopeLock();
  const [pending, setPending] = useState(false);
  const [problem, setProblem] = useState<string>();
  const inFlight = useRef(false);
  const start = async () => {
    if (inFlight.current) return;
    inFlight.current = true;
    setPending(true);
    setProblem(undefined);
    try {
      await session.startOrganizationSwitch();
    } catch (error) {
      setPending(false);
      setProblem(discoveryMessage(error));
      inFlight.current = false;
    }
  };
  return <>
    <Button className="organization-switch" type="button" disabled={mutationLocked || pending || session.scopeSwitch.status === "pending"} onClick={() => void start()}>Switch organization</Button>
    {pending && <p role="status">Opening Google…</p>}
    {problem && <p role="alert">{problem}</p>}
  </>;
}

function ProductionSignOutControl() {
  const session = useSession();
  const [state, setState] = useState<"idle" | "pending" | "error">("idle");
  const inFlight = useRef(false);
  const mounted = useRef(true);
  useEffect(() => {
    mounted.current = true;
    return () => { mounted.current = false; };
  }, []);
  const signOut = async () => {
    if (inFlight.current) return;
    inFlight.current = true;
    setState("pending");
    try {
      await session.signOut();
      if (mounted.current) setState("idle");
    } catch {
      if (mounted.current) setState("error");
    } finally {
      inFlight.current = false;
    }
  };
  return <><Button disabled={state === "pending"} onClick={() => void signOut()}>{state === "pending" ? "Signing out…" : "Sign out"}</Button>{state === "error" && <p role="alert">Sign out failed. Please try again.</p>}</>;
}

type DiscoveryFlags = { signIn: boolean; signup: boolean };

function showFreeHome(plan: ReturnType<typeof useOrganizationPlan>["data"]) {
  return plan?.status === "active" && plan.tier === "free" && !plan.capabilities.posture.enabled;
}

function ProductionAppContent({ discovery, salesURL }: { discovery?: DiscoveryFlags; salesURL?: string }) {
  const [mobileOpen, setMobileOpen] = useState(false);
  const [searchHost, setSearchHost] = useState<HTMLDivElement | null>(null);
  const menuButton = useRef<HTMLButtonElement>(null);
  useEffect(() => {
    if (!mobileOpen) return;
    const closeOnEscape = (event: KeyboardEvent) => {
      if (event.key === "Escape") { setMobileOpen(false); menuButton.current?.focus(); }
    };
    document.addEventListener("keydown", closeOnEscape);
    return () => document.removeEventListener("keydown", closeOnEscape);
  }, [mobileOpen]);
  const mainContent = useRef<HTMLElement>(null);
  useEffect(() => {
    if (!window.matchMedia) return;
    const desktop = window.matchMedia("(min-width: 761px)");
    const closeOnDesktop = () => { if (desktop.matches) setMobileOpen(false); };
    desktop.addEventListener("change", closeOnDesktop);
    return () => desktop.removeEventListener("change", closeOnDesktop);
  }, []);
  const session = useSession();
  const { client } = useAPI();
  const plan = useOrganizationPlan(session.status === "authenticated" ? session.organizationID : undefined, session.hasCapability("organization.plan.read"));
  const isFreeHome = showFreeHome(plan.data);
  const planPending = plan.status === "idle" || plan.status === "loading";
  const [location, setLocation] = useState(() => { const candidate = typeof window === "undefined" ? "/" : window.location.pathname; return productionRoutes.some((route) => route.path === candidate) ? `${candidate}${typeof window === "undefined" ? "" : window.location.search + window.location.hash}` : "/"; });
  const path = location.split(/[?#]/, 1)[0];
  const lastAuthenticatedIdentity = useRef<AuditExportIdentity | null>(null);
  const routes = useMemo(() => session.status === "authenticated"
    ? productionRoutes.filter(route => hasProductionCapability(session, route.capability) ||
      route.path === "/protect/approvals" && session.hasCapability("findings.read") || route.path === "/" && (isFreeHome || planPending && session.hasCapability("organization.plan.read"))) : [], [session, isFreeHome, planPending]);
  useEffect(() => {
    const syncLocation = () => {
      const { pathname, search, hash } = window.location;
      // Preserve a recognized sign-in return URL until the session tells us which routes are available.
      const allowed = (session.status === "authenticated" ? routes : productionRoutes).some(route => route.path === pathname);
      const current = pathname + search + hash;
      let canonical = allowed ? current : (routes[0]?.path ?? "/");
      if (session.status === "authenticated") {
        const previous = lastAuthenticatedIdentity.current;
        const identity = { principalID: session.principal.id, organizationID: session.organizationID, workspaceID: session.workspaceID, environmentID: session.environmentID };
        // A retained export from this tab must not follow its former owner into a new session.
        if (allowed && previous && parseAuditExportLink(current, previous).state === "selected" &&
            parseAuditExportLink(current, identity).state === "scope_mismatch") canonical = pathname;
        lastAuthenticatedIdentity.current = identity;
      }
      if (canonical !== current) window.history.replaceState({}, "", canonical);
      setLocation(canonical);
    };
    let mounted = true;
    queueMicrotask(() => { if (mounted) syncLocation(); });
    const onPopState = () => { setMobileOpen(false); syncLocation(); };
    window.addEventListener("popstate", onPopState);
    return () => { mounted = false; window.removeEventListener("popstate", onPopState); };
  }, [routes, session]);
  // Automatic recovery always rereads the session, including after a scope switch.
  const reconcileScope = session.scopeSwitch.status === "error" && session.scopeSwitch.error?.code === "scope_reconciliation_failed";
  const retryReason = session.status === "error" ? session.retryReason : undefined;
  const retryEligible = retryReason !== undefined &&
    (session.scopeSwitch.status === "idle" || reconcileScope);
  const retrySession = session.retry;
  const [sessionRetryAttempts, setSessionRetryAttempts] = useState(0);
  const retryAutomatically = retryEligible && sessionRetryAttempts < authorizationPendingRetryDelaysMs.length;
  const retryDelayMs = retryReason === "pending" ? authorizationPendingRetryDelaysMs[sessionRetryAttempts] : 2_000;
  useEffect(() => {
    if (session.status !== "authenticated" && session.status !== "unauthenticated") return;
    let active = true;
    queueMicrotask(() => { if (active) setSessionRetryAttempts(0); });
    return () => { active = false; };
  }, [session.status]);
  useEffect(() => {
    if (!retryAutomatically) return;
    const timer = window.setTimeout(() => {
      setSessionRetryAttempts((attempts) => attempts + 1);
      void retrySession();
    }, retryDelayMs);
    return () => window.clearTimeout(timer);
  }, [retryAutomatically, retryDelayMs, retrySession, sessionRetryAttempts]);
  if (session.status === "loading") return <AuthPage><h1>Loading Zasp</h1><p role="status">{sessionRetryAttempts ? "Retrying the authenticated session…" : "Loading authenticated session…"}</p></AuthPage>;
  if (session.status === "unauthenticated") return <AuthPage><h1>Sign in to Zasp</h1><Button onClick={() => session.signIn(location)}>Sign in</Button>{discovery?.signup && <a href={signUpPath}>Create free account</a>}<p><DeploymentSignInLink /></p></AuthPage>;
  if (session.status === "forbidden") return <AuthPage><h1>Scope unavailable</h1><p role="alert">Authorization rejected</p></AuthPage>;
  if (session.status === "error") {
    const pending = retryReason === "pending";
    return <AuthPage>
      <h1>{pending ? "Authorization pending" : "Session unavailable"}</h1>
      {retryEligible && <p role="status">
        {retryAutomatically
          ? pending ? "Zasp is applying your access. It will retry automatically." : "Your session is taking longer to load. Zasp will retry automatically."
          : "Automatic retries have stopped. You can try again."}
      </p>}
      {session.scopeSwitch.status === "error"
        ? <><p role="alert">{session.scopeSwitch.error?.message ?? "Scope reconciliation failed"}</p><Button onClick={() => void session.scopeSwitch.retry()}>Retry scope reconciliation</Button></>
        : <Button onClick={() => void retrySession()}>Retry</Button>}
    </AuthPage>;
  }
  if (session.status !== "authenticated") return null;
  if (routes.length === 0) return <AuthPage><h1>No product capabilities</h1><p>Your account has no enabled product routes in this scope.</p><ProductionScopeSelector /><ProductionSignOutControl /></AuthPage>;
  const routeGroups = routes.reduce<{ label: string; routes: (typeof routes)[number][] }[]>((groups, route) => { const last = groups[groups.length - 1]; if (last && last.label === route.group) last.routes.push(route); else groups.push({ label: route.group, routes: [route] }); return groups; }, []);
  const visiblePath = routes.some((route) => route.path === path) ? path : routes[0].path;
  const navigate = (nextLocation: string) => {
    const nextPath = nextLocation.split(/[?#]/, 1)[0];
    if (!routes.some(route => route.path === nextPath)) return;
    window.history.pushState({}, "", nextLocation);
    setLocation(nextLocation);
    setMobileOpen(false);
    if (nextPath !== visiblePath && mainContent.current) mainContent.current.scrollTop = 0;
  };
  const workflowScopeKey = `${session.principal.id}/${session.organizationID}/${session.workspaceID}/${session.environmentID}`;
  const expectedScope = `${session.organizationID}/${session.workspaceID}/${session.environmentID}`;
  const navigation = <nav aria-label="Main navigation">{routeGroups.map((group) => <div key={group.label || "home"} className="nav-section" role="group" aria-label={group.label || "Home"}>
    {group.label && <div className="nav-group-label" aria-hidden="true">{group.label}</div>}
    {group.routes.map((route) => <a key={route.path} href={route.path} aria-label={route.label} aria-current={visiblePath === route.path ? "page" : undefined} onClick={(event) => {
      if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey || event.button !== 0) return;
      event.preventDefault();
      navigate(route.path);
    }}><NavigationIcon path={route.path} /><span>{route.label}</span></a>)}
  </div>)}</nav>;
  return <ProductionWorkflowMutationProvider scopeKey={workflowScopeKey} expectedScope={expectedScope}>
    <div className="app-shell production-app">
      <a className="skip-link" href="#main-content" onClick={event => {
        event.preventDefault();
        if (mainContent.current) {
          mainContent.current.focus({ preventScroll: true });
          mainContent.current.scrollTop = 0;
        }
      }}>Skip to content</a>
      <header className="topbar">
        <button ref={menuButton} className="mobile-menu icon-button" aria-label={mobileOpen ? "Close navigation" : "Open navigation"} aria-controls="product-navigation" aria-expanded={mobileOpen} onClick={() => setMobileOpen(!mobileOpen)}>{mobileOpen ? <X aria-hidden="true" /> : <Menu aria-hidden="true" />}</button>
        <button className="brand" onClick={() => navigate(routes[0].path)} aria-label={routes[0].path === "/" ? "Zasp overview" : `Zasp · ${routes[0].label}`}><BrandLogo /></button>
        <span className="shell-context">Agent Security</span>
        <ProductionGlobalSearch key={expectedScope + location} client={client} onNavigate={navigate} resultsHost={searchHost} scope={session} routes={routes} />
        <ProductionSignOutControl /><ThemeControl />
      </header>
      <aside id="product-navigation" className={`sidebar${mobileOpen ? " sidebar--expanded" : ""}`}><div className="scope-control">{discovery?.signIn && <OrganizationSwitchControl />}<ProductionScopeSelector /></div>{navigation}</aside>
      <main ref={mainContent} className="main-content" id="main-content" tabIndex={-1}><div ref={setSearchHost} id="product-search-results" />{session.scopeSwitch.status === "pending" ? <LoadingState label="Switching authorized scope…" /> : <ProductionRouteSurface key={`${session.organizationID}/${session.workspaceID}/${session.environmentID}`} path={visiblePath} location={visiblePath === path ? location : visiblePath} navigate={navigate} plan={plan} salesURL={salesURL} />}</main>
    </div>
  </ProductionWorkflowMutationProvider>;
}

function hasProductionCapability(session: SessionContextValue, capability: string): boolean {
  return session.hasCapability(capability) || capability === "identity.manage" && (session.hasCapability("identity.groups.manage") || session.hasCapability("identity.scopes.manage"));
}

export function ZaspProductionApp({ client, discovery, salesURL }: { client?: APIClient; discovery?: DiscoveryFlags; salesURL?: string } = {}) {
  return <APIProvider client={client}><SessionProvider><AuditExportSaveNotice /><ProductionAppContent discovery={discovery} salesURL={salesURL} /></SessionProvider></APIProvider>;
}
