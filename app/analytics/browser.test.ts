import { afterEach, beforeEach, expect, it, vi } from "vitest";
import type { PostHogConfig } from "posthog-js/dist/module.no-external";
import {
  captureConsoleInteraction, getConsoleAnalyticsConsent, getConsoleFlag, recordConsoleFlagExposure,
  setConsoleAnalyticsConsent, setConsoleAnalyticsSession, setConsoleFeature,
} from "./browser";
import { OVERVIEW_SETUP_GUIDE } from "./privacy";

const mock = vi.hoisted(() => {
  const sdk = {
    capture: vi.fn(),
    captureException: vi.fn(),
    getFeatureFlag: vi.fn(),
    onFeatureFlags: vi.fn(),
    reloadFeatureFlags: vi.fn(),
    reset: vi.fn(),
    set_config: vi.fn(),
  };
  return { sdk, init: vi.fn((_token: string, _options: Partial<PostHogConfig>) => sdk) };
});

vi.mock("posthog-js/dist/module.no-external", () => ({ default: { init: mock.init } }));

const header = (distinctId = "c".repeat(64)) => JSON.stringify({
  token: "phc_test",
  host: "https://posthog.test",
  distinctId,
  replaySampleRate: 0,
  errorTracking: true,
  featureFlags: true,
});

const consentCookie = "zasp_analytics_consent";

beforeEach(() => {
  document.cookie = consentCookie + "=accepted; Path=/";
});

afterEach(() => {
  setConsoleAnalyticsSession(null);
  window.history.replaceState(null, "", "/");
});

it("loads only with a verified session and emits a flag exposure for explicit false", async () => {
  mock.sdk.onFeatureFlags.mockImplementation(callback => {
    // PostHog's callback omits false variants, but its lookup retains them.
    callback([], {}, { errorsLoading: false });
    return vi.fn();
  });
  mock.sdk.getFeatureFlag.mockReturnValue(false);
  setConsoleFeature("/");
  captureConsoleInteraction("search_completed", "empty");
  expect(mock.init).not.toHaveBeenCalled();

  setConsoleAnalyticsSession(header());
  await vi.waitFor(() => expect(mock.sdk.capture).toHaveBeenCalledWith("feature_viewed", { feature: "/" }));
  expect(getConsoleFlag(OVERVIEW_SETUP_GUIDE)).toBe(false);
  expect(mock.sdk.getFeatureFlag).toHaveBeenCalledWith(OVERVIEW_SETUP_GUIDE, { send_event: false });
  recordConsoleFlagExposure(OVERVIEW_SETUP_GUIDE);
  expect(mock.sdk.getFeatureFlag).toHaveBeenCalledWith(OVERVIEW_SETUP_GUIDE);
});

it("waits for the new authorized route when switching analytics identities", async () => {
  setConsoleAnalyticsSession(header());
  setConsoleFeature("/inventory/tools");
  await vi.waitFor(() => expect(mock.sdk.capture).toHaveBeenCalledWith("feature_viewed", { feature: "/inventory/tools" }));
  mock.sdk.capture.mockClear();

  const newIdentity = "d".repeat(64);
  setConsoleAnalyticsSession(header(newIdentity));
  await vi.dynamicImportSettled();
  expect(mock.sdk.capture).not.toHaveBeenCalled();

  setConsoleFeature("/");
  await vi.waitFor(() => expect(mock.sdk.capture).toHaveBeenCalledExactlyOnceWith("feature_viewed", { feature: "/" }));
  expect(mock.sdk.reset).toHaveBeenLastCalledWith({ resetDeviceID: true, bootstrap: { distinctID: newIdentity, isIdentifiedID: true } });
});

it("drops analytics on the Discovery callback even with an active session and stale console feature", async () => {
  mock.sdk.onFeatureFlags.mockImplementation(callback => {
    callback([], {}, { errorsLoading: false });
    return vi.fn();
  });
  mock.sdk.getFeatureFlag.mockReturnValue(false);
  setConsoleFeature("/");
  setConsoleAnalyticsSession(header());
  await vi.waitFor(() => expect(getConsoleFlag(OVERVIEW_SETUP_GUIDE)).toBe(false));
  const beforeSend = mock.init.mock.calls[0]?.[1].before_send;
  if (typeof beforeSend !== "function") throw new Error("Missing analytics privacy filter");
  const consoleEvent = {
    uuid: "019b2230-2222-7111-8111-111111111111",
    event: "feature_viewed",
    properties: { feature: "/" },
  };
  expect(beforeSend(consoleEvent)).not.toBeNull();

  window.history.replaceState(null, "", "/auth/discovery/callback?token=fixture&state=fixture");
  mock.sdk.capture.mockClear();
  mock.sdk.captureException.mockClear();
  mock.sdk.getFeatureFlag.mockClear();
  captureConsoleInteraction("search_completed", "empty");
  recordConsoleFlagExposure(OVERVIEW_SETUP_GUIDE);
  window.dispatchEvent(new ErrorEvent("error", { error: new Error("fixture@example.test") }));
  expect(beforeSend(consoleEvent)).toBeNull();
  expect(beforeSend({ ...consoleEvent, event: "$snapshot", properties: { $snapshot_data: ["fixture"] } })).toBeNull();
  expect(mock.sdk.capture).not.toHaveBeenCalled();
  expect(mock.sdk.captureException).not.toHaveBeenCalled();
  expect(mock.sdk.getFeatureFlag).not.toHaveBeenCalled();
});

it("does not activate analytics after navigating to a sign-up page during SDK loading", async () => {
  mock.init.mockClear();
  mock.sdk.reset.mockClear();
  setConsoleFeature("/");
  setConsoleAnalyticsSession(header());
  window.history.replaceState(null, "", "/sign-up");
  await vi.dynamicImportSettled();
  expect(mock.init).not.toHaveBeenCalled();
  expect(mock.sdk.reset).not.toHaveBeenCalled();
});

it("starts analytics after acceptance and closes capture when consent is withdrawn", async () => {
  document.cookie = consentCookie + "=; Path=/; Max-Age=0";
  mock.sdk.capture.mockClear();
  mock.sdk.reset.mockClear();
  setConsoleAnalyticsSession(header());
  setConsoleFeature("/");
  await vi.dynamicImportSettled();

  expect(getConsoleAnalyticsConsent()).toBe("undecided");
  expect(mock.sdk.capture).not.toHaveBeenCalled();

  setConsoleAnalyticsConsent("accepted");
  await vi.waitFor(() => expect(mock.sdk.capture).toHaveBeenCalledExactlyOnceWith("feature_viewed", { feature: "/" }));
  expect(document.cookie).toContain(consentCookie + "=accepted");

  setConsoleAnalyticsConsent("declined");
  expect(document.cookie).toContain(consentCookie + "=declined");
  expect(mock.sdk.set_config).toHaveBeenLastCalledWith({
    advanced_disable_flags: true, advanced_disable_feature_flags: true, disable_session_recording: true,
  });
  expect(mock.sdk.reset).toHaveBeenLastCalledWith({ resetDeviceID: true });
  setConsoleFeature("/inventory/tools");
  captureConsoleInteraction("search_completed", "empty");
  expect(mock.sdk.capture).toHaveBeenCalledTimes(1);
});

it("cancels a pending SDK activation when consent changes during loading", async () => {
  document.cookie = consentCookie + "=declined; Path=/";
  mock.sdk.capture.mockClear();
  setConsoleAnalyticsSession(header());
  setConsoleFeature("/");

  setConsoleAnalyticsConsent("accepted");
  setConsoleAnalyticsConsent("declined");
  await vi.dynamicImportSettled();

  expect(mock.sdk.capture).not.toHaveBeenCalled();
});

it("drops interactions as soon as consent is withdrawn in another tab", async () => {
  mock.sdk.capture.mockClear();
  setConsoleAnalyticsSession(header());
  setConsoleFeature("/");
  await vi.waitFor(() => expect(mock.sdk.capture).toHaveBeenCalledTimes(1));

  document.cookie = consentCookie + "=declined; Path=/";
  captureConsoleInteraction("search_completed", "empty");
  expect(mock.sdk.capture).toHaveBeenCalledTimes(1);
});
