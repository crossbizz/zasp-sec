"use client";

import type { PostHog, PostHogConfig } from "posthog-js/dist/module.no-external";
import type { ConsoleFeature } from "../domain/production-routes";
import {
  filterCapture, maskReplayRequest, OVERVIEW_SETUP_GUIDE, parseAnalyticsConfig, safeException,
  type AnalyticsConfig, type ConsoleFeatureFlag, type ConsoleInteraction, type ExceptionSource,
} from "./privacy";

export type { ConsoleInteraction } from "./privacy";

let config: AnalyticsConfig | null = null;
let sdk: PostHog | undefined;
let initializedProject: Pick<AnalyticsConfig, "token" | "host"> | undefined;
let active: AnalyticsConfig | undefined;
let pending: AnalyticsConfig | undefined;
let feature: ConsoleFeature | null = null;
let lastFeature: ConsoleFeature | null = null;
let unsubscribeFlags: (() => void) | undefined;
let flagValue: boolean | undefined;
const flagListeners = new Set<() => void>();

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
  if (active?.featureFlags && !onAuthenticationPage() && getConsoleFlag(key) !== undefined) sdk?.getFeatureFlag(key);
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
    before_send: (event) => active && feature && !onAuthenticationPage() ? filterCapture(event, active) : null,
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
        if (onAuthenticationPage()) return null;
        const result = maskReplayRequest(request, window.location.origin);
        return result ? { duration: 0, entryType: "", startTime: 0, ...result } : null;
      },
    },
  };
}

function recordException(source: ExceptionSource, reason: unknown) {
  if (!active?.errorTracking || !feature || !sdk || onAuthenticationPage()) return;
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
  if (!active || !sdk || !feature || lastFeature === feature) return;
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
  pending = settings;
  try {
    if (settings.replaySampleRate > 0) await import("posthog-js/dist/posthog-recorder");
    const { default: posthog } = await import("posthog-js/dist/module.no-external");
    if (pending !== settings || config !== settings || !feature || onAuthenticationPage()) return;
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
        if (active !== settings || context?.errorsLoading) return;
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
    if (pending === settings) deactivate();
  } finally {
    if (pending === settings) pending = undefined;
  }
}

function startIfReady() {
  if (config && feature && !active && !pending && !onAuthenticationPage()) void activate(config);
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
  if (active && feature && !onAuthenticationPage()) sdk?.capture("console_interaction", { feature, interaction, detail });
}
