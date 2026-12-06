import { afterEach, expect, it, vi } from "vitest";
import {
  captureConsoleInteraction, getConsoleFlag, recordConsoleFlagExposure, setConsoleAnalyticsSession, setConsoleFeature,
} from "./browser";
import { OVERVIEW_SETUP_GUIDE } from "./privacy";

const mock = vi.hoisted(() => {
  const sdk = {
    capture: vi.fn(),
    getFeatureFlag: vi.fn(),
    onFeatureFlags: vi.fn(),
    reloadFeatureFlags: vi.fn(),
    reset: vi.fn(),
    set_config: vi.fn(),
  };
  return { sdk, init: vi.fn(() => sdk) };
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

afterEach(() => setConsoleAnalyticsSession(null));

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
