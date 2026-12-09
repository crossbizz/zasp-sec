"use client";

import { useCallback, useEffect, useMemo, useRef, useState } from "react";

import { APIProductError } from "../../../apps/web/api/client";
import type { GuardrailMode, GuardrailPolicy } from "../../../apps/web/api/decoders";
import { captureConsoleInteraction } from "../../analytics/browser";
import { useAPI } from "../../api/APIProvider";
import { useOptionalSession } from "../../auth/SessionProvider";
import { SectionTabs } from "../../components/section-tabs";
import { PageHeader } from "../../components/ui";
import { gatewayServersLocation } from "../../domain/activity-links";
import { createGatewayAPI, type GatewayAPI } from "../gateway/gateway-api";
import { GatewayActivityCard, GatewayPolicyCard } from "../gateway/GatewayViews";
import { organizationPlanMessage } from "../identity/organization-plan-errors";
import { createGuardrailPolicyAPI, GuardrailPolicyConflict, type GuardrailPolicyAPI } from "./guardrail-policy-api";
import { CalibrationPanel } from "./CalibrationPanel";
import { GuardrailRulesPanel, type GuardrailPolicyLoad } from "./GuardrailRulesPanel";
import { GuardrailSuggestionsPanel } from "./GuardrailSuggestionsPanel";
import { GuardrailsSetup, type SetupMethod } from "./GuardrailsSetup";

// The Guardrails page of the product: the Environment's guardrail policy
// (which rule blocks, redacts, only reports or is off), the policy and the
// activity of the gateway the platform hosts, and how a gateway the customer
// already runs asks for a decision. The decision API and the hosted
// gateway's traffic are called with an API token, never by this page.

function modesOf(policy: GuardrailPolicy): Record<string, GuardrailMode> {
  return Object.fromEntries(policy.rules.map((rule) => [rule.id, rule.mode]));
}

export function ProductionGuardrailsView({ canWrite, canReadGateway = true, api: providedAPI, gatewayAPI: providedGatewayAPI, origin, onNavigate, initialSection = "rules" }: { canWrite: boolean; canReadGateway?: boolean; api?: GuardrailPolicyAPI; gatewayAPI?: GatewayAPI; origin?: string; initialSection?: "rules" | "calibration"; onNavigate?(path: string): void }) {
  const { client } = useAPI();
  const session = useOptionalSession();
  const environmentID = session?.status === "authenticated" ? session.environmentID : undefined;
  const api = useMemo(() => providedAPI ?? createGuardrailPolicyAPI(client, environmentID), [providedAPI, client, environmentID]);
  // The hosted gateway's cards are shown with the product's own client, or
  // with the API a caller supplies.
  const gatewayAPI = useMemo(() => canReadGateway ? providedGatewayAPI ?? (providedAPI ? null : createGatewayAPI(client, environmentID)) : null,
    [canReadGateway, providedGatewayAPI, providedAPI, client, environmentID]);
  const [load, setLoad] = useState<GuardrailPolicyLoad>({ status: "loading" });
  const [section, setSection] = useState<string>(initialSection);
  const [visited, setVisited] = useState<ReadonlySet<string>>(() => new Set([initialSection]));
  const [setupMethod, setSetupMethod] = useState<SetupMethod | null>(null);
  const setupHeading = useRef<HTMLHeadingElement>(null);
  const activityPanel = useRef<HTMLDivElement>(null);
  const [draft, setDraft] = useState<Record<string, GuardrailMode>>({});
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState("");
  const [error, setError] = useState("");

  const reload = useCallback(async (signal?: AbortSignal) => {
    try {
      const policy = await api.getPolicy(signal);
      if (signal?.aborted) return false;
      setLoad({ status: "ready", policy });
      setDraft(modesOf(policy));
      return true;
    } catch (issue) {
      if (!signal?.aborted) setLoad({ status: "error", issue });
      return false;
    }
  }, [api]);
  useEffect(() => {
    const controller = new AbortController();
    queueMicrotask(() => void reload(controller.signal));
    return () => controller.abort();
  }, [reload]);

  const policy = load.status === "ready" ? load.policy : null;
  const dirty = policy !== null && policy.rules.some((rule) => draft[rule.id] !== rule.mode);
  const save = async () => {
    if (!policy || !dirty || busy || !canWrite) return;
    setBusy(true); setError(""); setNotice("");
    try {
      const saved = await api.savePolicy(draft, policy.version);
      setLoad({ status: "ready", policy: saved });
      setDraft(modesOf(saved));
      setNotice(`Guardrail policy saved as version ${saved.version}.`);
    } catch (failure) {
      if (failure instanceof GuardrailPolicyConflict) {
        // Someone else saved first. Show their policy; nothing of this draft was applied.
        if (await reload()) setError("The policy was changed by someone else. Review the latest settings before making your changes again.");
      } else if (failure instanceof APIProductError && ["scope_stale", "authorization_changed"].includes(failure.product.code)) {
        setLoad({ status: "error", issue: failure });
        setDraft({});
      } else {
        setError(organizationPlanMessage(failure) ?? guardrailSaveFailure(failure));
      }
    } finally {
      setBusy(false);
    }
  };
  const openAPIAccess = onNavigate && (!session || session.hasCapability("api-access.manage")) ? () => onNavigate("/administration/api-access") : undefined;
  const openTools = onNavigate && (!session || session.hasCapability("inventory.read")) ? () => onNavigate(gatewayServersLocation) : undefined;
  const openPolicies = onNavigate && (!session || session.hasCapability("policies.read")) ? () => onNavigate("/policies") : undefined;
  const feedback = error ? <div className="error-banner" role="alert">{error}</div>
    : notice ? <div className="success-banner" role="status">{notice}</div> : null;

  function changeSection(id: string) {
    if (id !== section) captureConsoleInteraction("guardrails_section_viewed", id);
    setSection(id);
    setVisited(previous => previous.has(id) ? previous : new Set([...previous, id]));
  }

  function openGatewaySetup() {
    setSetupMethod("hosted");
    changeSection("setup");
    requestAnimationFrame(() => setupHeading.current?.focus());
  }

  function openActivity() {
    changeSection("activity");
    requestAnimationFrame(() => activityPanel.current?.focus());
  }

  return <div className="page guardrails">
    <PageHeader title="Guardrails" description="Decide how Zasp handles sensitive data and prompt injection in agent traffic." />
    <SectionTabs active={section} onChange={changeSection} sections={[
      { id: "rules", label: "Rules", content: <GuardrailRulesPanel load={load} draft={draft} canWrite={canWrite} busy={busy} feedback={feedback}
        onChange={(id, mode) => setDraft(current => ({ ...current, [id]: mode }))}
        onDiscard={() => { if (policy) setDraft(modesOf(policy)); setError(""); setNotice(""); }}
        onSave={() => void save()} onRetry={() => { setError(""); setNotice(""); setLoad({ status: "loading" }); void reload(); }} /> },
      gatewayAPI && { id: "gateway", label: "Hosted gateway", content: visited.has("gateway") && <GatewayPolicyCard api={gatewayAPI} canWrite={canWrite} onOpenSetup={openGatewaySetup} /> },
      gatewayAPI && { id: "activity", label: "Activity", content: visited.has("activity") && <div tabIndex={-1} ref={activityPanel}><GatewayActivityCard api={gatewayAPI} onOpenSetup={openGatewaySetup} /></div> },
      { id: "calibration", label: "Calibration", content: visited.has("calibration") && <CalibrationPanel canWrite={canWrite} ruleIDs={policy?.rules.map(rule => rule.id) ?? []} /> },
      openPolicies && { id: "suggestions", label: "Suggestions", content: <GuardrailSuggestionsPanel onOpenPolicies={openPolicies} /> },
      canReadGateway && { id: "setup", label: "Set up", content: visited.has("setup") && <GuardrailsSetup active={setupMethod} onChange={setSetupMethod} headingRef={setupHeading} origin={origin}
        hostedGateway={gatewayAPI !== null} openAPIAccess={openAPIAccess} openTools={openTools} openPolicies={openPolicies} onOpenActivity={gatewayAPI ? openActivity : undefined} /> },
    ]} />
  </div>;
}

function guardrailSaveFailure(issue: unknown): string {
  if (issue instanceof APIProductError) {
    if (issue.status === 401) return "Sign in again to save this policy.";
    if (issue.status === 403) return "Managing workflows is required to save this policy.";
  }
  return "The save couldn’t be confirmed. Your draft is still here.";
}
