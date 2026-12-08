"use client";

import { BrowserProfiles } from "./BrowserProfiles";
import { AssessmentProducerGrant } from "./AssessmentProducerGrant";
import { WorkloadControls } from "./WorkloadControls";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";

import { requireAPIData, type APIClient } from "../../../apps/web/api/client";
import { loadAllCursorPages } from "../../../apps/web/api/pagination";
import type { ApiToken, ApiTokenPage, ApiTokenPolicy, ApiTokenRevealedCredential, ApiTokenRevealGrant, ApiTokenRevealGrantPage } from "../../../apps/web/api/generated";
import { decodeAPIToken, decodeAPITokenPage, decodeAPITokenPolicy, decodeAPITokenRevealedCredential, decodeAPITokenRevealGrant, decodeAPITokenRevealGrantPage } from "../../../apps/web/api/administration-decoders";
import { useOptionalSession } from "../../auth/SessionProvider";
import { Badge, Button, Card, EmptyState, Field, LoadingState, Modal, PageHeader, Select } from "../../components/ui";
import { Time } from "../../components/time";
import "./api-access.css";

const MAXIMUM_LIST_ITEMS = 2_000;
const MAXIMUM_LIST_PAGES = 20;
const DAY_MILLISECONDS = 24 * 60 * 60 * 1000;
// A token that expires within this many days is called out on the page.
const EXPIRY_WARNING_DAYS = 7;
// The lifetimes a person can choose for a new token, and the limits an
// administrator can set for the Environment.
const LIFETIME_CHOICES: readonly { days: number; label: string }[] = [{ days: 1, label: "1 day" }, { days: 30, label: "30 days" }, { days: 90, label: "90 days" }, { days: 365, label: "1 year" }];
const LIMIT_CHOICES: readonly { days: number; label: string }[] = [{ days: 1, label: "1 day" }, { days: 7, label: "7 days" }, { days: 30, label: "30 days" }, { days: 90, label: "90 days" }, { days: 365, label: "1 year (no lower limit)" }];

export interface APIAccessToken {
  id: string; name: string; workspaceId: string; environmentId: string; permissions: string[];
  expiresAt: string; lastUsedAt: string | null; revokedAt: string | null; version: number;
}
// How long a new token of the Environment may live: the administrators'
// limit, and what it leaves a decisions-only token and any other token.
export interface APIAccessPolicy { maxLifetimeDays: number; decisionTokenMaxLifetimeDays: number; tokenMaxLifetimeDays: number; version: number; }
export interface APIAccessGrant { grantId: string; tokenId: string; operation: "createAPIToken" | "rotateAPIToken"; expiresAt: string; }
export interface APIAccessGrantResult { grant: APIAccessGrant; token: APIAccessToken; }
export interface APIAccessRevealedCredential { grantId: string; tokenId: string; rawToken: string; expiresAt: string; }

export interface APIAccessAPI {
  listTokens(signal?: AbortSignal): Promise<APIAccessToken[]>;
  listPendingGrants(signal?: AbortSignal): Promise<APIAccessGrant[]>;
  getPolicy(signal?: AbortSignal): Promise<APIAccessPolicy>;
  setPolicy(maxLifetimeDays: number, version: number, idempotencyKey: string): Promise<APIAccessPolicy>;
  createToken(input: Omit<APIAccessToken, "id" | "lastUsedAt" | "revokedAt" | "version">, idempotencyKey: string): Promise<APIAccessGrantResult>;
  rotateToken(id: string, version: number, idempotencyKey: string): Promise<APIAccessGrantResult>;
  revealGrant(id: string): Promise<APIAccessRevealedCredential>;
  acknowledgeGrant(id: string): Promise<void>;
  revokeToken(id: string, version: number): Promise<APIAccessToken>;
}

function tokenView(token: ApiToken): APIAccessToken {
  return { id: token.id, name: token.name, workspaceId: token.workspace_id, environmentId: token.environment_id, permissions: [...token.permissions], expiresAt: token.expires_at, lastUsedAt: token.last_used_at, revokedAt: token.revoked_at, version: token.version };
}
function policyView(policy: ApiTokenPolicy): APIAccessPolicy {
  return { maxLifetimeDays: policy.max_lifetime_days, decisionTokenMaxLifetimeDays: policy.decision_token_max_lifetime_days, tokenMaxLifetimeDays: policy.token_max_lifetime_days, version: policy.version };
}
function grantView(grant: { readonly grant_id: string; readonly token_id: string; readonly operation: "createAPIToken" | "rotateAPIToken"; readonly expires_at: string }): APIAccessGrant {
  return { grantId: grant.grant_id, tokenId: grant.token_id, operation: grant.operation, expiresAt: grant.expires_at };
}

export function createAPIAccessAPI(client: APIClient): APIAccessAPI {
  return {
    async listTokens(signal) {
      const loaded = await loadAllCursorPages(async (cursor) => requireAPIData<ApiTokenPage>(await client.GET("/api/v1/admin/api-tokens", { params: { query: { limit: 100, ...(cursor ? { cursor } : {}) } }, signal }), decodeAPITokenPage), { maximumItems: MAXIMUM_LIST_ITEMS, maximumPages: MAXIMUM_LIST_PAGES });
      return loaded.items.map(tokenView);
    },
    async listPendingGrants(signal) {
      const loaded = await loadAllCursorPages(async (cursor) => requireAPIData<ApiTokenRevealGrantPage>(await client.GET("/api/v1/admin/api-token-reveal-grants", { params: { query: { limit: 100, ...(cursor ? { cursor } : {}) } }, signal }), decodeAPITokenRevealGrantPage), { maximumItems: MAXIMUM_LIST_ITEMS, maximumPages: MAXIMUM_LIST_PAGES });
      return loaded.items.map(grantView);
    },
    async getPolicy(signal) {
      return policyView(requireAPIData<ApiTokenPolicy>(await client.GET("/api/v1/admin/api-token-policy", { signal }), decodeAPITokenPolicy));
    },
    async setPolicy(maxLifetimeDays, version, idempotencyKey) {
      return policyView(requireAPIData<ApiTokenPolicy>(await client.PUT("/api/v1/admin/api-token-policy", { params: { header: { "X-CSRF-Token": "", "Idempotency-Key": idempotencyKey, "If-Match": `"${version}"` } }, body: { max_lifetime_days: maxLifetimeDays } }), decodeAPITokenPolicy));
    },
    async createToken(input, idempotencyKey) {
      const result = requireAPIData<ApiTokenRevealGrant>(await client.POST("/api/v1/admin/api-tokens", { params: { header: { "X-CSRF-Token": "", "Idempotency-Key": idempotencyKey } }, body: { name: input.name, workspace_id: input.workspaceId, environment_id: input.environmentId, permissions: input.permissions as ApiToken["permissions"], expires_at: input.expiresAt } }), decodeAPITokenRevealGrant);
      return { grant: { grantId: result.grant_id, tokenId: result.token.id, operation: "createAPIToken", expiresAt: result.expires_at }, token: tokenView(result.token) };
    },
    async rotateToken(id, version, idempotencyKey) {
      const result = requireAPIData<ApiTokenRevealGrant>(await client.POST("/api/v1/admin/api-tokens/{id}/rotate", { params: { path: { id }, header: { "X-CSRF-Token": "", "Idempotency-Key": idempotencyKey, "If-Match": `"${version}"` } }, body: {} }), decodeAPITokenRevealGrant);
      return { grant: { grantId: result.grant_id, tokenId: result.token.id, operation: "rotateAPIToken", expiresAt: result.expires_at }, token: tokenView(result.token) };
    },
    async revealGrant(id) {
      const value = requireAPIData<ApiTokenRevealedCredential>(await client.POST("/api/v1/admin/api-token-reveal-grants/{id}/reveal", { params: { path: { id }, header: { "X-CSRF-Token": "" } }, body: {} }), decodeAPITokenRevealedCredential);
      return { grantId: value.grant_id, tokenId: value.token_id, rawToken: value.raw_token, expiresAt: value.expires_at };
    },
    async acknowledgeGrant(id) {
      const result = await client.DELETE("/api/v1/admin/api-token-reveal-grants/{id}", { params: { path: { id }, header: { "X-CSRF-Token": "" } }, body: {} });
      if (result.error || result.response.status !== 204) requireAPIData<never>(result);
    },
    async revokeToken(id, version) {
      return tokenView(requireAPIData<ApiToken>(await client.DELETE("/api/v1/admin/api-tokens/{id}", { params: { path: { id }, header: { "X-CSRF-Token": "", "If-Match": `"${version}"` } } }), decodeAPIToken));
    },
  };
}

type CreateTokenInput = Parameters<APIAccessAPI["createToken"]>[0];
const tokenUses = {
  view: "Read the Environment (view)",
  decide_guardrails: "Guardrail decisions only (decide_guardrails)",
  use_gateway: "Hosted gateway only (use_gateway)",
  decide_actions: "Workload action decisions and outcomes (decide_actions)",
  submit_addon_scans: "Submit add-on findings only (submit_addon_scans)",
  submit_assessment_reports: "Submit signed CI assessments (submit_assessment_reports)",
  report_browser_usage: "Report one managed browser profile (report_browser_usage)",
  sync_endpoint: "Sync one managed endpoint (sync_endpoint)",
} as const;
type TokenUse = keyof typeof tokenUses;

type PendingMutation = { kind: "create"; key: string; input: CreateTokenInput } | { kind: "rotate"; key: string; tokenID: string };

export function APIAccessView({ api: suppliedAPI, client }: { api?: APIAccessAPI; client?: APIClient }) {
  const liveAPI = useMemo(() => client ? createAPIAccessAPI(client) : null, [client]);
  const api = suppliedAPI ?? liveAPI;
  const session = useOptionalSession();
  const activeScope = session?.status === "authenticated" ? { workspaceId: session.workspaceID, environmentId: session.environmentID } : null;
  const fresh = session === null ? true : session.status === "authenticated" && session.isFreshAuthenticated;
  const [tokens, setTokens] = useState<APIAccessToken[]>([]);
  const [grants, setGrants] = useState<APIAccessGrant[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [revealed, setRevealed] = useState<APIAccessRevealedCredential | null>(null);
  const [secretStatus, setSecretStatus] = useState("");
  const [acknowledgementFailed, setAcknowledgementFailed] = useState(false);
  const [acknowledging, setAcknowledging] = useState(false);
  const [name, setName] = useState("");
  // What the new token may do. A gateway that only asks for guardrail
  // decisions gets a token that can read nothing.
  const [tokenUse, setTokenUse] = useState<TokenUse>("view");
  // How long the new token lives. One day unless the person chooses more.
  const [lifetimeDays, setLifetimeDays] = useState(1);
  const [policy, setPolicy] = useState<APIAccessPolicy | null>(null);
  const [limitDays, setLimitDays] = useState<number | null>(null);
  const [savingLimit, setSavingLimit] = useState(false);
  // The moment the list was loaded: what "expires soon" is measured from.
  const [loadedAt, setLoadedAt] = useState(0);
  const pendingMutation = useRef<PendingMutation | null>(null);
  const createTokenButton = useRef<HTMLButtonElement>(null);
  const revealButtons = useRef(new Map<string, HTMLButtonElement>());
  const [unresolvedMutation, setUnresolvedMutation] = useState<PendingMutation | null>(null);

  const load = useCallback(async (signal?: AbortSignal) => {
    try {
      if (!api) throw new Error();
      // Without the lifetime setting the page still works: it then offers
      // the one-day lifetime only, which every Environment allows.
      const [nextTokens, nextGrants, nextPolicy] = await Promise.all([api.listTokens(signal), api.listPendingGrants(signal), api.getPolicy(signal).catch(() => null)]);
      setTokens(nextTokens); setGrants(nextGrants); setPolicy(nextPolicy); setLoadedAt(Date.now()); setError(null);
    } catch (cause) { if ((cause as { name?: string }).name !== "AbortError") setError("API access could not be loaded"); }
    finally { if (!signal?.aborted) setLoading(false); }
  }, [api]);

  useEffect(() => { const controller = new AbortController(); queueMicrotask(() => void load(controller.signal)); return () => controller.abort(); }, [load]);
  useEffect(() => {
    const warn = (event: BeforeUnloadEvent) => { if (revealed || pendingMutation.current) event.preventDefault(); };
    window.addEventListener("beforeunload", warn); return () => window.removeEventListener("beforeunload", warn);
  }, [revealed]);
  useEffect(() => {
    if (fresh || revealed === null) return;
    let active = true;
    queueMicrotask(() => {
      if (!active) return;
      setRevealed(null);
      setSecretStatus("");
      setAcknowledgementFailed(false);
      setAcknowledging(false);
      setError("Fresh authentication or session validity expired; the revealed token was cleared. Reauthenticate to recover the pending grant.");
    });
    return () => { active = false; };
  }, [fresh, revealed]);
  if (loading) return <div className="page"><LoadingState label="Loading API access…" /></div>;

  const reveal = async (grant: APIAccessGrant) => {
    if (!api || !fresh) return;
    setError(null); setSecretStatus(""); setAcknowledgementFailed(false);
    try { setRevealed(await api.revealGrant(grant.grantId)); }
    catch { await load(); setError("The API token reveal grant is unavailable or expired"); }
  };
  const hideSecret = () => {
    setRevealed(null);
    setSecretStatus("");
    setAcknowledgementFailed(false);
  };
  const dismissSecret = () => {
    const grantId = revealed?.grantId;
    hideSecret();
    if (grantId) window.requestAnimationFrame(() => revealButtons.current.get(grantId)?.focus());
  };
  const copySecret = async () => {
    if (!fresh || !revealed) return;
    try {
      await navigator.clipboard.writeText(revealed.rawToken);
      setSecretStatus("Token copied to clipboard");
    } catch { setSecretStatus("Copy failed. Select and copy the token manually."); }
  };
  const closeSecret = async () => {
    if (!api || !revealed || acknowledging || !fresh) return;
    setAcknowledging(true); setAcknowledgementFailed(false); setSecretStatus("Destroying the encrypted recovery copy…");
    try { await api.acknowledgeGrant(revealed.grantId); setGrants((current) => current.filter((grant) => grant.grantId !== revealed.grantId)); pendingMutation.current = null; setUnresolvedMutation(null); hideSecret(); setNotice("API token saved and reveal grant acknowledged"); window.requestAnimationFrame(() => createTokenButton.current?.focus()); }
    catch { setAcknowledgementFailed(true); setSecretStatus("Acknowledgement failed. Keep this dialog open and retry."); }
    finally { setAcknowledging(false); }
  };
  const retainMutation = (value: PendingMutation | null) => { pendingMutation.current = value; setUnresolvedMutation(value); };
  const reconcileMutation = async () => { await load(); };
  // The longest lifetime of the token being created: a decisions-only token
  // may live longer than one that reads the Environment.
  const longestLifetimeDays = policy === null ? 1 : (tokenUse === "decide_guardrails" || tokenUse === "use_gateway") ? policy.decisionTokenMaxLifetimeDays : policy.tokenMaxLifetimeDays;
  const lifetimeChoices = LIFETIME_CHOICES.filter((choice) => choice.days <= longestLifetimeDays);
  const chosenLifetimeDays = lifetimeChoices.some((choice) => choice.days === lifetimeDays) ? lifetimeDays : 1;
  const expiresAt = () => new Date(Date.now() + chosenLifetimeDays * DAY_MILLISECONDS).toISOString();
  const now = loadedAt;
  const daysLeft = (token: APIAccessToken) => Math.ceil((Date.parse(token.expiresAt) - now) / DAY_MILLISECONDS);
  const expiringSoon = tokens.filter((token) => !token.revokedAt && Date.parse(token.expiresAt) > now && daysLeft(token) <= EXPIRY_WARNING_DAYS);
  const selectedLimitDays = limitDays ?? policy?.maxLifetimeDays ?? 365;
  const limitChoices = policy !== null && !LIMIT_CHOICES.some((choice) => choice.days === policy.maxLifetimeDays) ? [...LIMIT_CHOICES, { days: policy.maxLifetimeDays, label: `${policy.maxLifetimeDays} days` }].sort((left, right) => left.days - right.days) : LIMIT_CHOICES;
  const saveLimit = async () => {
    if (!api || !policy || !fresh || savingLimit || selectedLimitDays === policy.maxLifetimeDays) return;
    setSavingLimit(true); setError(null); setNotice(null);
    try { const saved = await api.setPolicy(selectedLimitDays, policy.version, `admin_${crypto.randomUUID()}`); setPolicy(saved); setLimitDays(null); setNotice(saved.maxLifetimeDays >= 365 ? "API token lifetime limit removed" : `New API tokens of this Environment now live at most ${saved.maxLifetimeDays} ${saved.maxLifetimeDays === 1 ? "day" : "days"}`); }
    catch { await load(); setLimitDays(null); setError("The token lifetime limit could not be saved. It may have been changed by someone else; review the current limit and try again."); }
    finally { setSavingLimit(false); }
  };
  const recoveryLocked = grants.length > 0 || unresolvedMutation !== null;
  return <div className="page api-access">
    <PageHeader title="API Access" eyebrow="Administration" description="Create scoped automation credentials with encrypted, restart-safe one-time reveal recovery." />
    {error && <div className="error-banner" role="alert">{error}</div>}{notice && <div className="success-banner" role="status">{notice}</div>}
    {unresolvedMutation && <div className="error-banner" role="status">A token mutation has an ambiguous response. Other token controls stay locked until its durable reveal grant is recovered or the exact retained operation is retried.</div>}
    {expiringSoon.length > 0 && <div className="error-banner" role="status" aria-label="API tokens that expire soon">{expiringSoon.length === 1 ? "1 API token expires" : `${expiringSoon.length} API tokens expire`} within {EXPIRY_WARNING_DAYS} days: {expiringSoon.map((token) => token.name).join(", ")}. Create a replacement before then and update whatever uses the token. Rotating a token keeps its expiry.</div>}
    {!fresh && <div className="error-banner" role="alert">Fresh authentication expired. <Button onClick={() => session?.reauthenticate()}>Reauthenticate</Button></div>}
    <Modal open={fresh && revealed !== null} title="Save API token" closeDisabled={acknowledging || acknowledgementFailed || !fresh} onClose={dismissSecret} footer={<Button disabled={acknowledging || !fresh} onClick={() => void closeSecret()}>I saved it — destroy recovery copy</Button>}>
      <div className="api-token-reveal">
        <p>Save the token before destroying its recovery copy. You can reopen this dialog from Pending reveal grants until {revealed && <Time value={revealed.expiresAt} />}.</p>
        <pre aria-label="API token credential">{fresh ? revealed?.rawToken : ""}</pre>
        <Button variant="primary" disabled={!fresh || !revealed || acknowledging} onClick={() => void copySecret()}>Copy token</Button>
        <p role="status" aria-live="polite">{secretStatus}</p>
      </div>
    </Modal>
    <Card
      title={<h2>Pending reveal grants</h2>}
      action={grants.length === 0 && <span className="api-grants-empty">No pending credentials</span>}
    >
      {grants.length > 0 && <ul className="identity-list">{grants.map((grant) => <li key={grant.grantId}>
        <span><strong>{tokens.find((token) => token.id === grant.tokenId)?.name ?? (grant.operation === "createAPIToken" ? "Created token" : "Rotated token")}</strong><small>{grant.operation === "createAPIToken" ? "Created" : "Rotated"} · expires <Time value={grant.expiresAt} /></small></span>
        <Button ref={button => { if (button) revealButtons.current.set(grant.grantId, button); else revealButtons.current.delete(grant.grantId); }} variant="primary" disabled={!fresh || revealed !== null} onClick={() => void reveal(grant)}>Reveal token</Button>
      </li>)}</ul>}
    </Card>
    <Card title={<h2>Create API token</h2>}><div className="identity-form-grid"><Field disabled={!fresh || recoveryLocked || activeScope === null} label="Token name" value={name} onChange={(event) => setName(event.target.value)} />
      <Select disabled={!fresh || recoveryLocked || activeScope === null} label="Token use" value={tokenUse} onChange={(event) => {
        const use = event.target.value;
        if (Object.hasOwn(tokenUses, use)) setTokenUse(use as TokenUse);
      }}>{Object.entries(tokenUses).map(([value, label]) => <option value={value} key={value}>{label}</option>)}</Select>
      <Select disabled={!fresh || recoveryLocked || activeScope === null} label="Expires after" value={String(chosenLifetimeDays)} onChange={(event) => setLifetimeDays(Number(event.target.value))}>{lifetimeChoices.map((choice) => <option key={choice.days} value={choice.days}>{choice.label}</option>)}</Select></div>
      <p>{tokenUse === "decide_guardrails" ? "A token for guardrail decisions only can read nothing, so it may live up to a year." : tokenUse === "use_gateway" ? "A token for the hosted gateway only can read nothing, so it may live up to a year." : tokenUse === "decide_actions" ? "This token admits tool actions and reports their outcomes for one workload." : tokenUse === "submit_addon_scans" ? "This token submits findings to this Environment. AppSec reviews them through a separate browser session." : tokenUse === "submit_assessment_reports" ? "Bind this token to a producer signing key after creating it." : tokenUse === "report_browser_usage" ? "One managed browser profile must also prove possession of its registered signing key." : tokenUse === "sync_endpoint" ? "A registered endpoint also proves possession of its device key on every sync." : "A token that reads the Environment may live up to 90 days."}{policy !== null && policy.maxLifetimeDays < 365 && ` This Environment limits new tokens to ${policy.maxLifetimeDays} ${policy.maxLifetimeDays === 1 ? "day" : "days"}.`}{policy === null && " The lifetime setting could not be loaded; only the one-day lifetime is offered."}</p>
      {tokenUse === "decide_guardrails" && <p>This token can call the guardrail decision API and nothing else: it cannot read inventory, findings or settings.</p>}
      {tokenUse === "use_gateway" && <p>This token can send an agent&apos;s MCP and model traffic through the hosted gateway and nothing else: it cannot read inventory, findings, settings or the gateway&apos;s activity.</p>}
      {activeScope && <p>New credentials use the authenticated active scope <code>{activeScope.workspaceId}/{activeScope.environmentId}</code>.</p>}
      <Button ref={createTokenButton} variant="primary" disabled={!fresh || activeScope === null || revealed !== null || grants.length > 0 || unresolvedMutation?.kind === "rotate"} onClick={() => void (async () => {
        setError(null); setNotice(null); if (!name.trim()) { setError("Enter a token name"); return; } if (!api || !activeScope) { setError("An authenticated active scope is required"); return; }
        const retained = pendingMutation.current; const input: CreateTokenInput = retained?.kind === "create" ? retained.input : { name: name.trim(), workspaceId: activeScope.workspaceId, environmentId: activeScope.environmentId, permissions: [tokenUse], expiresAt: expiresAt() }; const key = retained?.kind === "create" ? retained.key : `admin_${crypto.randomUUID()}`; retainMutation({ kind: "create", key, input });
        try { const created = await api.createToken(input, key); setTokens((current) => [...current.filter((item) => item.id !== created.token.id), created.token]); setGrants((current) => [...current.filter((item) => item.grantId !== created.grant.grantId), created.grant]); retainMutation(null); setName(""); setNotice("API token created; reveal it before the grant expires"); await reveal(created.grant); }
        catch { await reconcileMutation(); setError("Create response was interrupted. Recover a pending grant or retry the exact retained operation."); }
      })()}>{unresolvedMutation?.kind === "create" ? "Retry retained API token create" : "Create API token"}</Button>
    </Card>
    {client && activeScope && <AssessmentProducerGrant key={`${activeScope.workspaceId}/${activeScope.environmentId}`} client={client} fresh={fresh && !recoveryLocked} tokens={tokens.filter(token => token.workspaceId === activeScope.workspaceId && token.environmentId === activeScope.environmentId && token.permissions.length === 1 && token.permissions[0] === "submit_assessment_reports" && !token.revokedAt && Date.parse(token.expiresAt) > now)} />}
    <Card title={<h2>Token lifetime limit</h2>}>
      {policy === null ? <p role="status">The lifetime setting of this Environment could not be loaded.</p> : <>
        <p>The longest lifetime of a new token in this Environment. Without a limit, a token for guardrail decisions only may live a year and any other token 90 days. A lower limit applies to tokens created from now on; existing tokens keep their expiry and can be revoked.</p>
        <div className="identity-form-grid"><Select disabled={!fresh || savingLimit} label="Longest token lifetime" value={String(selectedLimitDays)} onChange={(event) => setLimitDays(Number(event.target.value))}>{limitChoices.map((choice) => <option key={choice.days} value={choice.days}>{choice.label}</option>)}</Select></div>
        <Button variant="primary" disabled={!fresh || savingLimit || selectedLimitDays === policy.maxLifetimeDays} onClick={() => void saveLimit()}>Save limit</Button>
      </>}
    </Card>
    {client && activeScope && <WorkloadControls key={`workloads/${activeScope.environmentId}`} client={client} fresh={fresh} canContain={session?.status === "authenticated" && session.permissions.includes("revoke_sessions")} tokens={tokens.filter(token => token.environmentId === activeScope.environmentId && token.workspaceId === activeScope.workspaceId)} />}
    {client && activeScope && <BrowserProfiles key={`browser-profiles/${activeScope.environmentId}`} client={client} tokens={tokens} fresh={fresh} environment={activeScope.environmentId} />}
    <Card title={<h2>API tokens</h2>}>{tokens.length === 0 ? <EmptyState title="No API tokens" description="Create a scoped credential for automation." /> : <ul className="identity-list">{tokens.map((token) => <li key={token.id}><span><strong>{token.name}</strong><small>{token.permissions.join(" · ")} · expires {token.expiresAt} · {token.lastUsedAt ? `last used ${token.lastUsedAt}` : "never used"}</small></span><div className="row-actions">{token.revokedAt ? <Badge tone="neutral">Revoked</Badge> : Date.parse(token.expiresAt) <= now ? <Badge tone="neutral">Expired</Badge> : daysLeft(token) <= EXPIRY_WARNING_DAYS ? <Badge tone="warning">{daysLeft(token) <= 1 ? "Expires within a day" : `Expires in ${daysLeft(token)} days`}</Badge> : <Badge tone="success">Active</Badge>}{!token.revokedAt && <><Button disabled={!fresh || revealed !== null || grants.length > 0 || unresolvedMutation !== null && (unresolvedMutation.kind !== "rotate" || unresolvedMutation.tokenID !== token.id)} aria-label={`Rotate ${token.name}`} onClick={() => void (async () => { if (!api) return; const retained = pendingMutation.current; const key = retained?.kind === "rotate" && retained.tokenID === token.id ? retained.key : `admin_${crypto.randomUUID()}`; retainMutation({ kind: "rotate", key, tokenID: token.id }); try { const rotated = await api.rotateToken(token.id, token.version, key); setTokens((current) => [...current.filter((item) => item.id !== token.id && item.id !== rotated.token.id), rotated.token]); setGrants((current) => [...current.filter((item) => item.grantId !== rotated.grant.grantId), rotated.grant]); retainMutation(null); setNotice("API token rotated; the old token is revoked"); await reveal(rotated.grant); } catch { await reconcileMutation(); setError("Rotate response was interrupted. Recover a pending grant or retry the exact retained operation."); } })()}>{unresolvedMutation?.kind === "rotate" && unresolvedMutation.tokenID === token.id ? "Retry rotate" : "Rotate"}</Button><Button disabled={!fresh || revealed !== null || recoveryLocked} variant="danger" aria-label={`Revoke ${token.name}`} onClick={() => { if (window.confirm(`Revoke ${token.name}?`)) void (async () => { try { if (!api) throw new Error(); const revoked = await api.revokeToken(token.id, token.version); setTokens((current) => current.map((item) => item.id === token.id ? revoked : item)); setGrants((current) => current.filter((grant) => grant.tokenId !== token.id)); setNotice("API token revoked"); } catch { setError("API token could not be revoked"); } })(); }}>Revoke</Button></>}</div></li>)}</ul>}</Card>
  </div>;
}
