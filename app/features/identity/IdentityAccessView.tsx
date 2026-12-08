"use client";

import { useCallback, useEffect, useRef, useState } from "react";

import { Badge, Button, Card, EmptyState, Field, LoadingState, PageHeader, Select } from "../../components/ui";
import "../admin-surface-layout.css";
import { useOptionalSession } from "../../auth/SessionProvider";
import { BUILT_IN_ROLE_NAMES } from "../../../apps/web/api/administration-decoders";
import { MemberDirectory } from "./MemberDirectory";
import type { MemberAccessScope, MemberInvitation, MemberInvitationInput, OrganizationPlan } from "../../../apps/web/api/generated";
import { useOptionalIdentityAdminAPI } from "./IdentityAPIProvider";

export interface IdentityMember {
  id: string;
  memberReference: string;
  displayName?: string;
  email?: string;
  role: string;
  active: boolean;
  version: number;
}

export interface IdentityRole {
  role: string;
  permissions: string[];
}

export interface IdentitySSOConnection {
  id: string;
  status: "active" | "pending" | "disabled";
  displayName: string;
  protocol: "saml" | "oidc";
  identityProvider: string;
}

export interface IdentitySCIMConnection {
  id: string;
  status: "active" | "pending" | "disabled";
  displayName: string;
  identityProvider: string;
  baseURL: string;
}

export interface IdentitySCIMCredential extends IdentitySCIMConnection {
  bearerToken: string;
}

export interface IdentityGroupMapping {
  groupReference: string;
  role: string;
  workspaceID: string;
  environmentID: string;
  version: number;
}

export interface IdentityGroupMappingInput {
  groupReference: string;
  role: string;
  workspaceID: string;
  environmentID: string;
  expectedVersion: number;
}

export interface IdentityAdminAPI {
  listMembers(): Promise<IdentityMember[]>;
  listInvitations(): Promise<readonly MemberInvitation[]>;
  inviteMember(input: MemberInvitationInput): Promise<MemberInvitation>;
  updateMemberProfile(id: string, displayName: string, version: number): Promise<IdentityMember>;
  removeMember(id: string, version: number): Promise<IdentityMember>;
  memberAccess(id: string): Promise<readonly MemberAccessScope[]>;
  updateMemberRole(id: string, role: string, version: number): Promise<IdentityMember>;
  listRoles(): Promise<IdentityRole[]>;
  listSSOConnections(): Promise<IdentitySSOConnection[]>;
  createSSOConnection(input: { displayName: string; protocol: "saml" | "oidc"; identityProvider: string }): Promise<IdentitySSOConnection>;
  deleteSSOConnection(id: string): Promise<void>;
  testSSOConnection(id: string): Promise<void>;
  listSCIMConnections(): Promise<IdentitySCIMConnection[]>;
  createSCIMConnection(input: { displayName: string; identityProvider: string }): Promise<IdentitySCIMCredential>;
  deleteSCIMConnection(id: string): Promise<void>;
  listGroupMappings(): Promise<IdentityGroupMapping[]>;
  updateGroupMapping(input: IdentityGroupMappingInput): Promise<IdentityGroupMapping>;
}

interface LoadedState {
  ssoConnections: IdentitySSOConnection[];
  scimConnections: IdentitySCIMConnection[];
  groupMappings: IdentityGroupMapping[];
}

const emptyState: LoadedState = { ssoConnections: [], scimConnections: [], groupMappings: [] };

export function IdentityAccessView({ api: suppliedAPI, organizationName, plan }: { api?: IdentityAdminAPI; organizationName?: string; plan?: OrganizationPlan }) {
  const contextAPI = useOptionalIdentityAdminAPI();
  const api = suppliedAPI ?? contextAPI;
	const session = useOptionalSession();
	const organizationAllowed = session === null || session.status === "authenticated" && session.hasCapability("identity.manage");
	const groupsAllowed = session === null || session.status === "authenticated" && session.hasCapability("identity.groups.manage");
	const fresh = session?.status === "authenticated" ? session.isFreshAuthenticated : true;
  const planRequired = session?.hasCapability("organization.plan.read") === true;
  const enterpriseIdentityEnabled = plan?.capabilities.corporate_sso.enabled ?? !planRequired;
  const invitationsEnabled = plan?.capabilities.outbound_invitations.enabled ?? !planRequired;
  const identityRoot = useRef<HTMLDivElement>(null);
  const [state, setState] = useState<LoadedState>(emptyState);
  const [loading, setLoading] = useState(true);
  const [roles, setRoles] = useState<IdentityRole[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [ssoDisplayName, setSSODisplayName] = useState("");
  const [ssoProtocol, setSSOProtocol] = useState<"saml" | "oidc">("saml");
  const [ssoProvider, setSSOProvider] = useState("generic");
  const [scimDisplayName, setSCIMDisplayName] = useState("");
  const [scimProvider, setSCIMProvider] = useState("generic");
  const [revealedCredential, setRevealedCredential] = useState<IdentitySCIMCredential | null>(null);
  const [groupReference, setGroupReference] = useState("");
  const [groupRole, setGroupRole] = useState("organization_admin");
  const [groupWorkspaceID, setGroupWorkspaceID] = useState("");
  const [groupEnvironmentID, setGroupEnvironmentID] = useState("");

  useEffect(() => {
    if (!organizationAllowed || !api) return;
    let current = true;
    void api.listRoles().then(value => { if (current) setRoles(value); })
      .catch(() => { if (current) setError("Built-in roles could not be loaded"); });
    return () => { current = false; };
  }, [api, organizationAllowed]);

  const load = useCallback(async () => {
    try {
      if (!api) throw new Error("identity API unavailable");
      const [ssoConnections, scimConnections, groupMappings] = await Promise.all([
        organizationAllowed ? api.listSSOConnections() : [], organizationAllowed ? api.listSCIMConnections() : [], groupsAllowed ? api.listGroupMappings() : [],
      ]);
      setState({ ssoConnections, scimConnections, groupMappings });
    } catch {
      setError("Identity data could not be loaded");
    } finally {
      setLoading(false);
    }
  }, [api, organizationAllowed, groupsAllowed]);

  useEffect(() => {
    let active = true;
    queueMicrotask(() => { if (active) void load(); });
    return () => { active = false; };
  }, [load]);

  useEffect(() => {
    if (loading || !window.location.hash) return;
    // On a bookmarked link the heading is rendered after the identity reads.
    const target = document.getElementById(window.location.hash.slice(1));
    if (target instanceof HTMLHeadingElement && identityRoot.current?.contains(target)) {
      target.focus({ preventScroll: true });
      target.scrollIntoView?.({ block: "start" });
    }
  }, [loading]);

  const action = async (operation: () => Promise<void>, success: string) => {
    setError(null);
    setNotice(null);
    try {
      await operation();
      setNotice(success);
    } catch {
      setError("Identity action could not be completed");
    }
  };

  if (loading) return <div className="page"><LoadingState label="Loading identity and access…" /></div>;

  return <div className="page identity-access" ref={identityRoot}>
    <PageHeader title="Identity & Access" eyebrow={organizationName || "Administration"} description="Manage organization members, roles, and sign-in settings." />
    <nav className="identity-section-nav" aria-label="Identity sections">
      {organizationAllowed && <><a href="#identity-members">Members</a>
      {session?.status === "authenticated" && <a href="#scope-onboarding">Organization</a>}
      <a href="#identity-roles">Built-in roles</a>
      <a href="#identity-provider">Enterprise identity</a></>}
      {groupsAllowed && <a href="#identity-groups">Group mappings</a>}
    </nav>
    {error && <div className="error-banner" role="alert">{error}</div>}
    {notice && <div className="success-banner" role="status">{notice}</div>}
	{!fresh && <div className="error-banner" role="alert">Fresh authentication expired. <Button onClick={() => session?.reauthenticate()}>Reauthenticate</Button></div>}
    <div className="identity-grid">
      {organizationAllowed && <>{api && <MemberDirectory
        heading={<h2 id="identity-members" tabIndex={-1}>Members</h2>}
        api={api} roles={roles} fresh={fresh} organizationName={organizationName} invitationsEnabled={invitationsEnabled}
        selfID={session?.status === "authenticated" ? session.principal.id : undefined}
        scopeLabel={session?.status === "authenticated" ? session.scopes.find(scope => scope.workspace_id === session.workspaceID && scope.environment_id === session.environmentID)?.label : undefined}
      />}
      <Card title={<h2 id="identity-roles" tabIndex={-1}>Built-in roles</h2>}>
        {roles.length === 0 ? <EmptyState title="No roles" description="Built-in roles appear here when they are available for this organization." /> :
          <ul className="identity-list">{roles.map((role) => <li key={role.role}><span><strong>{role.role.replaceAll("_", " ")}</strong><small>{role.permissions.join(" · ")}</small></span></li>)}</ul>}
      </Card>
      <Card title={<h2 id="identity-provider" tabIndex={-1}>Enterprise identity</h2>}>
        {(state.ssoConnections.length > 0 || state.scimConnections.length > 0) && <Badge tone="success">Configured</Badge>}
        <p>Connections are isolated to this organization and reconciled against the configured identity provider.</p>
        <h3>Single sign-on</h3>
        {enterpriseIdentityEnabled ? <div className="form-grid">
          <Field label="SSO display name" value={ssoDisplayName} maxLength={128} disabled={!fresh} onChange={(event) => setSSODisplayName(event.target.value)} />
          <Select label="SSO protocol" value={ssoProtocol} disabled={!fresh} onChange={(event) => setSSOProtocol(event.target.value as "saml" | "oidc")}><option value="saml">SAML</option><option value="oidc">OIDC</option></Select>
          <Select label="SSO identity provider" value={ssoProvider} disabled={!fresh} onChange={(event) => setSSOProvider(event.target.value)}><option value="generic">Generic</option><option value="okta">Okta</option><option value="microsoft-entra">Microsoft Entra</option><option value="google-workspace">Google Workspace</option></Select>
          <Button variant="primary" disabled={!fresh || ssoDisplayName.trim().length === 0} onClick={() => void action(async () => { if (!api) throw new Error(); const created = await api.createSSOConnection({ displayName: ssoDisplayName.trim(), protocol: ssoProtocol, identityProvider: ssoProvider }); setState((current) => ({ ...current, ssoConnections: [...current.ssoConnections, created] })); setSSODisplayName(""); }, "SSO connection created")}>Add SSO connection</Button>
        </div> : <p>New SSO connections are unavailable for this organization.</p>}
        {state.ssoConnections.length === 0 ? <EmptyState title="No SSO connections" /> : <ul className="identity-list">{state.ssoConnections.map((connection) => <li key={connection.id}><span><strong>{connection.displayName}</strong><small>{connection.protocol.toUpperCase()} · {connection.identityProvider}</small></span><div className="row-actions"><Badge tone={connection.status === "active" ? "success" : "warning"}>{connection.status}</Badge><Button aria-label={`Test ${connection.displayName}`} disabled={!enterpriseIdentityEnabled || !fresh || connection.status !== "active"} onClick={() => void action(async () => { if (!api) throw new Error(); await api.testSSOConnection(connection.id); }, `${connection.displayName} connection is healthy`)}>Test</Button><Button aria-label={`Delete ${connection.displayName}`} variant="danger" disabled={!fresh} onClick={() => void action(async () => { if (!api) throw new Error(); await api.deleteSSOConnection(connection.id); setState((current) => ({ ...current, ssoConnections: current.ssoConnections.filter((item) => item.id !== connection.id) })); }, "SSO connection deleted")}>Delete</Button></div></li>)}</ul>}
        <h3>SCIM provisioning</h3>
        {enterpriseIdentityEnabled ? <div className="form-grid">
          <Field label="SCIM display name" value={scimDisplayName} maxLength={128} disabled={!fresh} onChange={(event) => setSCIMDisplayName(event.target.value)} />
          <Select label="SCIM identity provider" value={scimProvider} disabled={!fresh} onChange={(event) => setSCIMProvider(event.target.value)}><option value="generic">Generic</option><option value="okta">Okta</option><option value="microsoft-entra">Microsoft Entra</option></Select>
          <Button variant="primary" disabled={!fresh || scimDisplayName.trim().length === 0} onClick={() => void action(async () => {
            if (!api) throw new Error();
            const { bearerToken, ...connection } = await api.createSCIMConnection({ displayName: scimDisplayName.trim(), identityProvider: scimProvider });
            setState((current) => ({ ...current, scimConnections: [...current.scimConnections, connection] }));
            setRevealedCredential({ ...connection, bearerToken });
            setSCIMDisplayName("");
          }, "SCIM connection created")}>Add SCIM connection</Button>
        </div> : <p>New SCIM connections are unavailable for this organization.</p>}
        {fresh && revealedCredential && <SCIMCredential key={revealedCredential.id} token={revealedCredential.bearerToken} onHide={() => setRevealedCredential(null)} />}
        {state.scimConnections.length === 0 ? <EmptyState title="No SCIM connections" /> : <ul className="identity-list">{state.scimConnections.map((connection) => <li key={connection.id}><span><strong>{connection.displayName}</strong><small>{connection.identityProvider} · {connection.baseURL}</small></span><div className="row-actions"><Badge tone={connection.status === "active" ? "success" : "warning"}>{connection.status}</Badge><Button aria-label={`Delete ${connection.displayName}`} variant="danger" disabled={!fresh} onClick={() => void action(async () => { if (!api) throw new Error(); await api.deleteSCIMConnection(connection.id); setState((current) => ({ ...current, scimConnections: current.scimConnections.filter((item) => item.id !== connection.id) })); }, "SCIM connection deleted")}>Delete</Button></div></li>)}</ul>}
      </Card>
      </>}
      {groupsAllowed && <Card title={<h2 id="identity-groups" tabIndex={-1}>Group mappings</h2>}>
        <p>Map a verified SCIM group to one tenant workspace, environment, and built-in role.</p>
        <div className="form-grid">
          <Field id="identity-group-reference" label="Stytch SCIM group ID" value={groupReference} maxLength={128} disabled={!fresh} onChange={(event) => setGroupReference(event.target.value)} />
          <Select label="Mapped role" value={groupRole} disabled={!fresh} onChange={(event) => setGroupRole(event.target.value)}>{BUILT_IN_ROLE_NAMES.map((role) => <option key={role} value={role}>{role.replaceAll("_", " ")}</option>)}</Select>
          <Field label="Workspace ID" value={groupWorkspaceID} maxLength={128} disabled={!fresh} onChange={(event) => setGroupWorkspaceID(event.target.value)} />
          <Field label="Environment ID" value={groupEnvironmentID} maxLength={128} disabled={!fresh} onChange={(event) => setGroupEnvironmentID(event.target.value)} />
          <Button variant="primary" disabled={!fresh || groupReference.trim().length === 0 || groupWorkspaceID.trim().length === 0 || groupEnvironmentID.trim().length === 0} onClick={() => void action(async () => {
            if (!api) throw new Error();
            const existing = state.groupMappings.find((mapping) => mapping.groupReference === groupReference.trim());
            const updated = await api.updateGroupMapping({ groupReference: groupReference.trim(), role: groupRole, workspaceID: groupWorkspaceID.trim(), environmentID: groupEnvironmentID.trim(), expectedVersion: existing?.version ?? 0 });
            setState((current) => ({ ...current, groupMappings: [...current.groupMappings.filter((mapping) => mapping.groupReference !== updated.groupReference), updated].sort((left, right) => left.groupReference.localeCompare(right.groupReference)) }));
          }, "Group mapping saved; affected sessions revoked")}>Save group mapping</Button>
        </div>
        {state.groupMappings.length === 0 ? <EmptyState title="No group mappings" description="Add a verified provider group mapping for this organization." /> : <ul className="identity-list">{state.groupMappings.map((mapping) => <li key={mapping.groupReference}><span><strong>{mapping.groupReference}</strong><small>{mapping.role.replaceAll("_", " ")} · {mapping.workspaceID} · {mapping.environmentID} · version {mapping.version}</small></span><Button disabled={!fresh} aria-label={`Edit ${mapping.groupReference}`} onClick={() => { setGroupReference(mapping.groupReference); setGroupRole(mapping.role); setGroupWorkspaceID(mapping.workspaceID); setGroupEnvironmentID(mapping.environmentID); document.getElementById("identity-group-reference")?.focus(); }}>Edit</Button></li>)}</ul>}
      </Card>}
    </div>
  </div>;
}

function SCIMCredential({ token, onHide }: { token: string; onHide(): void }) {
  const [feedback, setFeedback] = useState("");
  async function copyToken() {
    try {
      await navigator.clipboard.writeText(token);
      setFeedback("Token copied to clipboard.");
    } catch { setFeedback("Copy failed. Select and copy the token manually."); }
  }
  return <section className="success-banner identity-scim-credential" aria-label="New SCIM credential">
    <strong>Copy this SCIM bearer token before hiding it.</strong>
    <code>{token}</code>
    <div className="row-actions"><Button variant="primary" onClick={() => void copyToken()}>Copy token</Button><Button onClick={onHide}>Hide token</Button></div>
    <p role="status" aria-live="polite">{feedback}</p>
  </section>;
}
