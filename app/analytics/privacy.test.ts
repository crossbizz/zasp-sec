import { describe, expect, it } from "vitest";
import { parseAnalyticsConfig, filterCapture, maskReplayRequest, safeException } from "./privacy";

const distinctId = "a".repeat(64);
const uuid = "019b2230-2222-7111-8111-111111111111";
const config = { token: "phc_test", host: "https://us.i.posthog.com", distinctId, replaySampleRate: 0.1, errorTracking: true, featureFlags: true };

describe("PostHog data boundary", () => {
  it("accepts authenticated project config and rejects personal keys or unsafe origins", () => {
    expect(parseAnalyticsConfig(JSON.stringify(config))).toEqual(config);
    expect(parseAnalyticsConfig(JSON.stringify({ ...config, host: "https://us.i.posthog.com:443/" }))).toEqual(config);
    for (const change of [{ token: "phx_secret" }, { host: "http://bad.example" }, { host: "https://user@bad.example" }, { host: "https://bad.example/path" }, { replaySampleRate: 1.1 }, { distinctId: "raw-user-id" }]) {
      expect(parseAnalyticsConfig(JSON.stringify({ ...config, ...change }))).toBeNull();
    }
    expect(parseAnalyticsConfig(null)).toBeNull();
  });

  it("keeps only the pseudonym, session ID, and bounded feature metadata", () => {
    const event = filterCapture({
      uuid,
      event: "feature_viewed",
      properties: { feature: "/inventory/tools", distinct_id: distinctId, "$session_id": "019b2230-1111-7111-8111-111111111111", "$current_url": "https://internal.example?secret=abc", "$set": { email: "customer@example.org" }, credential: "raw" },
    }, config);
    expect(event?.properties).toEqual({
      token: "phc_test", feature: "/inventory/tools", distinct_id: distinctId, "$session_id": "019b2230-1111-7111-8111-111111111111", "$geoip_disable": true, "$process_person_profile": true,
    });
    expect(filterCapture({ uuid, event: "console_interaction", properties: { feature: "/inventory/tools", interaction: "tools_section_viewed", detail: "endpoint-mcp" } }, config)?.properties.detail).toBe("endpoint-mcp");
    expect(filterCapture({ uuid, event: "$autocapture", properties: {} }, config)).toBeNull();
    expect(filterCapture({ uuid, event: "feature_viewed", properties: { feature: "/unregistered?secret=abc" } }, config)).toBeNull();
    expect(filterCapture({ uuid, event: "console_interaction", properties: { feature: "/", interaction: "search_completed", detail: "customer@example.org" } }, config)).toBeNull();
    expect(filterCapture({ uuid, event: "$feature_flag_called", properties: { "$feature_flag": "arbitrary_remote_key", "$feature_flag_response": true } }, config)).toBeNull();
  });

  it("reports only canonical plan and sample route names and excludes Discovery authentication", () => {
    const origin = "https://app.example.test";
    for (const feature of ["/administration/plan", "/sample"]) {
      const event = filterCapture({ uuid, event: "feature_viewed", properties: {
        feature, tier: "enterprise", organization_id: "fixture-org", "$current_url": `${origin}${feature}?scope=fixture`,
      } }, config);
      expect(event?.properties).toEqual({ token: config.token, distinct_id: distinctId, "$geoip_disable": true, "$process_person_profile": true, feature });
      expect(maskReplayRequest({ name: `${origin}${feature}?scope=fixture` }, origin)).toEqual({ name: feature });
    }
    for (const feature of ["/sign-up", "/auth/discovery/callback", "/auth/discovery/callback?state=fixture&token=fixture"]) {
      expect(filterCapture({ uuid, event: "feature_viewed", properties: { feature } }, config)).toBeNull();
      expect(maskReplayRequest({ name: origin + feature }, origin)).toBeNull();
    }
  });

  it("allows country lookup only for Zasp Cloud feature views and preserves the event allowlist", () => {
    const event = {
      uuid,
      event: "feature_viewed",
      properties: { feature: "/inventory/tools", $ip: "192.0.2.1", $host: "customer.example", $geoip_country_code: "ZZ" },
    };
    expect(filterCapture(event, config, "https://app.zasp.dev")?.properties).toEqual({
      token: config.token, distinct_id: distinctId, feature: "/inventory/tools", $host: "app.zasp.dev",
      $geoip_disable: false, $process_person_profile: true,
    });
    const privateView = filterCapture(event, config, "https://self-hosted.example");
    expect(privateView?.properties.$geoip_disable).toBe(true);
    expect(privateView?.properties).not.toHaveProperty("$host");

    const interaction = filterCapture({
      ...event, event: "console_interaction",
      properties: { feature: "/inventory/tools", interaction: "tools_section_viewed", detail: "addons" },
    }, config, "https://app.zasp.dev");
    expect(interaction?.properties).toMatchObject({ $host: "app.zasp.dev", $geoip_disable: true });
  });

  it("removes error messages and redacts replay URLs while discarding captured requests", () => {
    const error = new TypeError("customer API key secret");
    error.stack = "TypeError: secret\n at app (https://app.zasp.test/assets/index-DeAdBeEf.js:205:5)\n at user (https://app.zasp.test/api/v1/resource?key=secret:9:5)";
    const data = safeException("window_error", error, "https://app.zasp.test");
    expect(data).toEqual({
      source: "window_error", type: "TypeError",
      frames: [{ filename: "/assets/index-DeAdBeEf.js", lineno: 205, colno: 5, in_app: true }],
    });
    expect(maskReplayRequest({ name: "https://app.zasp.test/inventory/tools?token=private#record" }, "https://app.zasp.test")).toEqual({ name: "/inventory/tools" });
    expect(maskReplayRequest({ name: "https://app.zasp.test/api/v1/private", method: "POST" }, "https://app.zasp.test")).toBeNull();
    expect(maskReplayRequest({ name: "https://customer.example/?token=private" }, "https://app.zasp.test")).toBeNull();
  });
});
