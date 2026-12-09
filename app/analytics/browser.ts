"use client";

import type { PostHog, PostHogConfig } from "posthog-js/dist/module.no-external";
import type { ConsoleFeature } from "../domain/production-routes";
import {
  filterCapture, maskReplayRequest, OVERVIEW_SETUP_GUIDE, parseAnalyticsConfig, safeException,
  type AnalyticsConfig, type ConsoleFeatureFlag, type ConsoleInteraction, type ExceptionSource,
} from "./privacy";

export type { ConsoleInteraction } from "./privacy";

type ConsentChoice = "accepted" | "declined";
const consentCookie = "zasp_analytics_consent";
const consentMaxAge = 60 * 60 * 24 * 180;

let config: AnalyticsConfig | null = null;
let sdk: PostHog | undefined;
let initializedProject: Pick<AnalyticsConfig, "token" | "host"> | undefined;
let active: AnalyticsConfig | undefined;
let pending: object | undefined;
let feature: ConsoleFeature | null = null;
let lastFeature: ConsoleFeature | null = null;
let unsubscribeFlags: (() => void) | undefined;
let flagValue: boolean | undefined;
let declinedInMemory = false;
const flagListeners = new Set<() => void>();
const consentListeners = new Set<() => void>();

// Only the static header and navigation can enter a replay. Portals, search,
// scope selectors, account controls, and all product content are blocked.
const replayBlockSelector = [
  "body > :not(.production-app)",
  ".production-app > :not(.topbar, .sidebar)",
  ".topbar > :not(.brand, .shell-context, .mobile-menu)",
  ".sidebar > :not(nav)",
  "iframe, canvas, img, video, audio, input, textarea, select, [contenteditable], [data-dialog-layer], a[download]",
].join(", ");

function onAuthenticationPage() {
  if (typeof window === "undefined") return false;
  const pathname = window.location.pathname.replace(/\/$/, "");
  return pathname === "/sign-in" || pathname === "/sign-up" || pathname === "/auth" || pathname.startsWith("/auth/");
}

function savedConsent() {
  if (typeof document === "undefined") return;
  try {
    const cookies = document.cookie.split(";").map(cookie => cookie.trim())
      .filter(cookie => cookie.startsWith(consentCookie + "="));
    if (cookies.length !== 1) return;
    const choice = cookies[0].slice(consentCookie.length + 1);
    if (choice === "accepted" || choice === "declined") return choice;
  } catch {
    return;
  }
}

function hasAnalyticsConsent() {
  return !declinedInMemory && savedConsent() === "accepted";
}

export function getConsoleAnalyticsConsent() {
  if (!config) return "unavailable";
  return declinedInMemory ? "declined" : savedConsent() ?? "undecided";
}

function notifyConsentListeners() {
  for (const listener of consentListeners) listener();
}

function refreshConsent() {
  if (hasAnalyticsConsent()) {
    startIfReady();
  } else if (active || pending) {
    const wasActive = active !== undefined;
    deactivate();
    if (wasActive) sdk?.reset({ resetDeviceID: true });
  }
  notifyConsentListeners();
}

export function subscribeToConsoleAnalyticsConsent(listener: () => void) {
  if (consentListeners.size === 0) {
    window.addEventListener("focus", refreshConsent);
    document.addEventListener("visibilitychange", refreshConsent);
  }
  consentListeners.add(listener);
  return () => {
    consentListeners.delete(listener);
    if (consentListeners.size === 0) {
      window.removeEventListener("focus", refreshConsent);
      document.removeEventListener("visibilitychange", refreshConsent);
    }
  };
}

export function setConsoleAnalyticsConsent(choice: ConsentChoice) {
  if (!config || onAuthenticationPage()) return false;
  const secure = window.location.protocol === "https:" ? "; Secure" : "";
  try {
    document.cookie = consentCookie + "=" + choice + "; Path=/; SameSite=Lax; Max-Age=" + consentMaxAge + secure;
  } catch {
    // The browser can deny cookie writes. A refusal still applies in this tab.
  }
  const saved = savedConsent() === choice;
  declinedInMemory = !saved && (choice === "declined" || declinedInMemory);
  refreshConsent();
  return saved;
}

function setFlagValue(value: boolean | undefined) {
  if (flagValue === value) return;
  flagValue = value;
  for (const listener of flagListeners) listener();
}

export function subscribeToConsoleFlags(listener: () => void) {
  flagListeners.add(listener);
  return () => { flagListeners.delete(listener); };
}

export function getConsoleFlag(key: ConsoleFeatureFlag): boolean | undefined {
  return key === OVERVIEW_SETUP_GUIDE ? flagValue : undefined;
}

export function recordConsoleFlagExposure(key: ConsoleFeatureFlag) {
  if (active?.featureFlags && hasAnalyticsConsent() && !onAuthenticationPage() && getConsoleFlag(key) !== undefined) sdk?.getFeatureFlag(key);
}

function sdkConfig(settings: AnalyticsConfig): Partial<PostHogConfig> {
  return {
    api_host: settings.host,
    persistence: "memory",
    person_profiles: "identified_only",
    bootstrap: { distinctID: settings.distinctId, isIdentifiedID: true },
    autocapture: false,
    rageclick: false,
    capture_pageview: false,
    capture_pageleave: false,
    capture_performance: false,
    capture_exceptions: false,
    disable_external_dependency_loading: true,
    disable_surveys: true,
    disable_conversations: true,
    disable_product_tours: true,
    disable_web_experiments: true,
    opt_in_site_apps: false,
    enable_heatmaps: false,
    enable_recording_console_log: false,
    disable_capture_url_hashes: true,
    disable_scroll_properties: true,
    save_campaign_params: false,
    save_referrer: false,
    advanced_disable_flags: !settings.featureFlags && settings.replaySampleRate === 0,
    advanced_disable_feature_flags: !settings.featureFlags,
    flag_keys: [OVERVIEW_SETUP_GUIDE],
    disable_session_recording: settings.replaySampleRate === 0,
    request_batching: false,
    get_current_url: () => feature ? "https://zasp.invalid" + feature : "https://zasp.invalid",
    before_send: (event) => active && feature && hasAnalyticsConsent() && !onAuthenticationPage()
      ? filterCapture(event, active, window.location.origin)
      : null,
    session_recording: {
      sampleRate: settings.replaySampleRate,
      blockSelector: replayBlockSelector,
      maskTextSelector: "*",
      maskTextFn: () => "[redacted]",
      maskAllInputs: true,
      maskInputFn: () => "[redacted]",
      maskAllElementAttributes: true,
      slimDOMOptions: "all",
      captureJsonLd: false,
      collectFonts: false,
      inlineStylesheet: false,
      recordCrossOriginIframes: false,
      captureCanvas: { recordCanvas: false },
      recordHeaders: false,
      recordBody: false,
      compress_events: false,
      maskCapturedNetworkRequestFn: (request) => {
        if (!hasAnalyticsConsent() || onAuthenticationPage()) return null;
        const result = maskReplayRequest(request, window.location.origin);
        return result ? { duration: 0, entryType: "", startTime: 0, ...result } : null;
      },
    },
  };
}

function recordException(source: ExceptionSource, reason: unknown) {
  if (!active?.errorTracking || !feature || !sdk || !hasAnalyticsConsent() || onAuthenticationPage()) return;
  const error = safeException(source, reason, window.location.origin);
  const sanitized = new Error("Console error");
  sanitized.name = error.type;
  sanitized.stack = "";
  sdk.captureException(sanitized, { feature, error_source: error.source, error_type: error.type, frames: error.frames });
}

function onError(event: ErrorEvent) {
  recordException("window_error", event.error);
}

function onUnhandledRejection(event: PromiseRejectionEvent) {
  recordException("unhandled_rejection", event.reason);
}

function captureFeature() {
  if (!active || !sdk || !feature || lastFeature === feature || !hasAnalyticsConsent()) return;
  lastFeature = feature;
  sdk.capture("feature_viewed", { feature });
}

function deactivate() {
  active = undefined;
  pending = undefined;
  lastFeature = null;
  unsubscribeFlags?.();
  unsubscribeFlags = undefined;
  setFlagValue(undefined);
  if (!sdk) return;
  window.removeEventListener("error", onError);
  window.removeEventListener("unhandledrejection", onUnhandledRejection);
  sdk.set_config({ advanced_disable_flags: true, advanced_disable_feature_flags: true, disable_session_recording: true });
}

async function activate(settings: AnalyticsConfig) {
  const attempt = {};
  pending = attempt;
  try {
    if (settings.replaySampleRate > 0) await import("posthog-js/dist/posthog-recorder");
    const { default: posthog } = await import("posthog-js/dist/module.no-external");
    if (pending !== attempt || config !== settings || !feature || !hasAnalyticsConsent() || onAuthenticationPage()) return;
    // The server cannot retarget the existing SDK instance to another project
    // while this document is open. A new document starts with fresh settings.
    if (initializedProject && (initializedProject.host !== settings.host || initializedProject.token !== settings.token)) return;
    const options = sdkConfig(settings);
    if (!sdk) {
      sdk = posthog.init(settings.token, options);
      initializedProject = settings;
    } else {
      sdk.reset({ resetDeviceID: true, bootstrap: options.bootstrap });
      sdk.set_config(options);
      if (!options.advanced_disable_flags) sdk.reloadFeatureFlags();
    }
    if (!sdk) return;
    active = settings;
    if (settings.featureFlags) {
      unsubscribeFlags = sdk.onFeatureFlags((_flags, _variants, context) => {
        if (active !== settings || !hasAnalyticsConsent() || context?.errorsLoading) return;
        const value = sdk?.getFeatureFlag(OVERVIEW_SETUP_GUIDE, { send_event: false });
        setFlagValue(typeof value === "boolean" ? value : undefined);
      });
    }
    if (settings.errorTracking) {
      window.addEventListener("error", onError);
      window.addEventListener("unhandledrejection", onUnhandledRejection);
    }
    captureFeature();
  } catch {
    if (pending === attempt) deactivate();
  } finally {
    if (pending === attempt) pending = undefined;
  }
}

function startIfReady() {
  if (config && feature && !active && !pending && hasAnalyticsConsent() && !onAuthenticationPage()) void activate(config);
}

export function setConsoleAnalyticsSession(header: string | null) {
  const next = parseAnalyticsConfig(header);
  if (config && next && config.token === next.token && config.host === next.host &&
      config.distinctId === next.distinctId && config.replaySampleRate === next.replaySampleRate &&
      config.errorTracking === next.errorTracking && config.featureFlags === next.featureFlags) return;
  deactivate();
  if (!next || (config && config.distinctId !== next.distinctId)) feature = null;
  config = next;
  startIfReady();
  notifyConsentListeners();
}

export function setConsoleFeature(next: ConsoleFeature | null) {
  if (onAuthenticationPage()) {
    feature = null;
    if (active || pending) deactivate();
    return;
  }
  feature = next;
  if (!next) return;
  startIfReady();
  captureFeature();
}

export function captureConsoleInteraction(interaction: ConsoleInteraction, detail: string) {
  if (active && feature && hasAnalyticsConsent() && !onAuthenticationPage()) {
    sdk?.capture("console_interaction", { feature, interaction, detail });
  }
}
