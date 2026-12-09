"use client";

import { useCallback, useEffect, useMemo, useRef, useState } from "react";

import type { GuardrailMode, GuardrailPolicy } from "../../../apps/web/api/decoders";
import { captureConsoleInteraction } from "../../analytics/browser";
import { useAPI } from "../../api/APIProvider";
import { useOptionalSession } from "../../auth/SessionProvider";
import { SectionTabs } from "../../components/section-tabs";
import { PageHeader } from "../../components/ui";
import { gatewayServersLocation } from "../../domain/activity-links";
import { createGatewayAPI, type GatewayAPI } from "../gateway/gateway-api";
import { GatewayActivityCard, GatewayPolicyCard } from "../gateway/GatewayViews";
import { createGuardrailPolicyAPI, GuardrailPolicyConflict, type GuardrailPolicyAPI } from "./guardrail-policy-api";
import { CalibrationPanel } from "./CalibrationPanel";
import { GuardrailRulesPanel } from "./GuardrailRulesPanel";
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

type Load = { status: "loading" } | { status: "error" } | { status: "ready"; policy: GuardrailPolicy };

export function ProductionGuardrailsView({ canWrite, api: providedAPI, gatewayAPI: providedGatewayAPI, origin, onNavigate, initialSection = "rules" }: { canWrite: boolean; api?: GuardrailPolicyAPI; gatewayAPI?: GatewayAPI; origin?: string; initialSection?: "rules" | "calibration"; onNavigate?(path: string): void }) {
  const { client } = useAPI();
  const session = useOptionalSession();
  const api = useMemo(() => providedAPI ?? createGuardrailPolicyAPI(client), [providedAPI, client]);
  // The hosted gateway's cards are shown with the product's own client, or
  // with the API a caller supplies.
  const gatewayAPI = useMemo(() => providedGatewayAPI ?? (providedAPI ? null : createGatewayAPI(client)), [providedGatewayAPI, providedAPI, client]);
  const [load, setLoad] = useState<Load>({ status: "loading" });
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
      if (signal?.aborted) return;
      setLoad({ status: "ready", policy });
      setDraft(modesOf(policy));
    } catch {
      if (!signal?.aborted) setLoad({ status: "error" });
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
        await reload();
        setError("The policy was changed by someone else since this page loaded it. The current policy is shown; make your changes again and save.");
      } else {
        setError("The policy was not saved. Check your permission to manage workflows and try again.");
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
        onSave={() => void save()} onRetry={() => { setLoad({ status: "loading" }); void reload(); }} /> },
      gatewayAPI && { id: "gateway", label: "Hosted gateway", content: visited.has("gateway") && <GatewayPolicyCard api={gatewayAPI} canWrite={canWrite} onOpenSetup={openGatewaySetup} /> },
      gatewayAPI && { id: "activity", label: "Activity", content: visited.has("activity") && <div tabIndex={-1} ref={activityPanel}><GatewayActivityCard api={gatewayAPI} onOpenSetup={openGatewaySetup} /></div> },
      { id: "calibration", label: "Calibration", content: visited.has("calibration") && <CalibrationPanel canWrite={canWrite} ruleIDs={policy?.rules.map(rule => rule.id) ?? []} /> },
      openPolicies && { id: "suggestions", label: "Suggestions", content: <GuardrailSuggestionsPanel onOpenPolicies={openPolicies} /> },
      { id: "setup", label: "Set up", content: visited.has("setup") && <GuardrailsSetup active={setupMethod} onChange={setSetupMethod} headingRef={setupHeading} origin={origin}
        hostedGateway={gatewayAPI !== null} openAPIAccess={openAPIAccess} openTools={openTools} openPolicies={openPolicies} onOpenActivity={gatewayAPI ? openActivity : undefined} /> },
    ]} />
  </div>;
}
