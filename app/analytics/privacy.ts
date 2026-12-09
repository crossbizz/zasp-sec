import type { CaptureResult, CapturedNetworkRequest } from "posthog-js";
import { isConsoleFeature } from "../domain/production-routes";

export const ANALYTICS_SESSION_HEADER = "X-Zasp-Analytics";
export const OVERVIEW_SETUP_GUIDE = "console-overview-setup-guide";

export type AnalyticsConfig = {
  token: string;
  host: string;
  distinctId: string;
  replaySampleRate: number;
  errorTracking: boolean;
  featureFlags: boolean;
};

const interactionDetails = {
  onboarding_action: ["integration_connect", "integrations_open", "sensor_enroll", "sensors_open", "agent_open", "tool_open", "identity_open", "runtime_open", "findings_open"],
  search_completed: ["results", "empty", "error", "invalid"],
  search_result_opened: ["asset", "agent", "tool", "identity", "runtime", "finding"],
  tools_section_viewed: ["mcp", "gateway", "tools", "addons", "scanner", "endpoint-mcp"],
  guardrails_section_viewed: ["rules", "gateway", "activity", "suggestions", "setup", "calibration"],
  scope_switch_completed: ["success", "error"],
  inventory_detail_opened: ["agent", "tool", "identity", "runtime"],
} satisfies Record<string, readonly string[]>;

export type ConsoleInteraction = keyof typeof interactionDetails;
export type ConsoleFeatureFlag = typeof OVERVIEW_SETUP_GUIDE;
export type ExceptionSource = "window_error" | "unhandled_rejection";

const projectToken = /^phc_[A-Za-z0-9_-]{1,192}$/;
const httpsOrigin = /^https:\/\/[^/?#@\\\s]+\/?$/;
const pseudonym = /^[a-f0-9]{64}$/;
const uuid = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i;
const safeErrorTypes = ["Error", "TypeError", "RangeError", "ReferenceError", "SyntaxError", "URIError", "AggregateError", "EvalError"];
const assetPath = /^\/(?:assets\/|_next\/static\/(?:chunks\/)?|_vinext\/)(?:[\w-]{1,64}\/){0,3}[\w.-]{1,120}\.m?js$/;
const stackLocation = /(https:\/\/[^\s)]+):(\d{1,7}):(\d{1,6})\)?$/;

export function parseAnalyticsConfig(header: string | null): AnalyticsConfig | null {
  if (!header || header.length > 1024) return null;
  try {
    const data = JSON.parse(header) as Partial<AnalyticsConfig>;
    const { token, host, distinctId, replaySampleRate, errorTracking, featureFlags } = data;
    if (typeof token !== "string" || !projectToken.test(token) || typeof host !== "string" || !httpsOrigin.test(host) ||
        typeof distinctId !== "string" || !pseudonym.test(distinctId) ||
        typeof replaySampleRate !== "number" || !Number.isFinite(replaySampleRate) || replaySampleRate < 0 || replaySampleRate > 1 ||
        typeof errorTracking !== "boolean" || typeof featureFlags !== "boolean") return null;
    const endpoint = new URL(host);
    return { token, host: endpoint.origin, distinctId, replaySampleRate, errorTracking, featureFlags };
  } catch {
    return null;
  }
}

function validInteraction(name: unknown, detail: unknown): boolean {
  if (typeof name !== "string" || typeof detail !== "string" || !Object.hasOwn(interactionDetails, name)) return false;
  return interactionDetails[name as ConsoleInteraction].includes(detail);
}

type Frame = { filename: string; lineno: number; colno: number; in_app: true };

export function safeException(source: ExceptionSource, reason: unknown, origin: string) {
  const frames: Frame[] = [];
  try {
    const error = reason instanceof Error ? reason : undefined;
    const type = error && safeErrorTypes.includes(error.name) ? error.name : "Error";
    const stack = typeof error?.stack === "string" ? error.stack.slice(0, 8_192) : "";
    for (const line of stack.split("\n").slice(1, 20)) {
      const location = stackLocation.exec(line);
      if (!location) continue;
      const [, url, lineNumber, columnNumber] = location;
      const asset = new URL(url);
      if (asset.origin !== origin || asset.search || asset.hash || !assetPath.test(asset.pathname)) continue;
      frames.push({ filename: asset.pathname, lineno: Number(lineNumber), colno: Number(columnNumber), in_app: true });
      if (frames.length === 8) break;
    }
    return { source, type, frames: frames.reverse() };
  } catch {
    return { source, type: "Error", frames: [] };
  }
}

export function filterCapture(event: CaptureResult | null, config: AnalyticsConfig, origin?: string): CaptureResult | null {
  if (!event) return null;
  const input = event.properties;
  const properties: CaptureResult["properties"] = {
    token: config.token,
    distinct_id: config.distinctId,
    $geoip_disable: true,
    $process_person_profile: true,
  };
  if (typeof input.$session_id === "string" && uuid.test(input.$session_id)) properties.$session_id = input.$session_id;
  switch (event.event) {
    case "feature_viewed":
    case "console_interaction":
      if (!isConsoleFeature(input.feature)) return null;
      properties.feature = input.feature;
      if (origin === "https://app.zasp.dev") {
        properties.$host = "app.zasp.dev";
        properties.$geoip_disable = event.event !== "feature_viewed";
      }
      if (event.event === "console_interaction") {
        if (!validInteraction(input.interaction, input.detail)) return null;
        properties.interaction = input.interaction;
        properties.detail = input.detail;
      }
      break;
    case "$feature_flag_called":
      if (!config.featureFlags || input.$feature_flag !== OVERVIEW_SETUP_GUIDE || typeof input.$feature_flag_response !== "boolean") return null;
      properties.$feature_flag = OVERVIEW_SETUP_GUIDE;
      properties.$feature_flag_response = input.$feature_flag_response;
      break;
    case "$exception": {
      const source = input.error_source;
      const type = typeof input.error_type === "string" && safeErrorTypes.includes(input.error_type) ? input.error_type : "Error";
      if (!config.errorTracking || (source !== "window_error" && source !== "unhandled_rejection")) return null;
      if (isConsoleFeature(input.feature)) properties.feature = input.feature;
      properties.error_source = source;
      const frames: Frame[] = [];
      if (Array.isArray(input.frames)) {
        for (const frame of input.frames.slice(0, 8)) {
          if (!frame || typeof frame.filename !== "string" || !assetPath.test(frame.filename) ||
              !Number.isSafeInteger(frame.lineno) || !Number.isSafeInteger(frame.colno)) continue;
          frames.push({ filename: frame.filename, lineno: frame.lineno, colno: frame.colno, in_app: true });
        }
      }
      const message = source === "window_error" ? "Console JavaScript error" : "Console unhandled promise rejection";
      properties.$exception_list = [{ type, value: message, mechanism: { type: source, handled: false, synthetic: true }, stacktrace: { type: "raw", frames } }];
      properties.$exception_type = type;
      properties.$exception_message = message;
      break;
    }
    case "$snapshot":
      if (config.replaySampleRate === 0 || !properties.$session_id || !Array.isArray(input.$snapshot_data) ||
          typeof input.$window_id !== "string" || !uuid.test(input.$window_id)) return null;
      // These frames are privacy-filtered by the bundled recorder before this callback.
      properties.$snapshot_data = input.$snapshot_data;
      properties.$window_id = input.$window_id;
      if (typeof input.$snapshot_bytes === "number") properties.$snapshot_bytes = input.$snapshot_bytes;
      if (typeof input.$lib_version === "string" && /^\d+\.\d+\.\d+$/.test(input.$lib_version)) properties.$lib_version = input.$lib_version;
      properties.$lib = "web";
      break;
    default:
      return null;
  }
  return { event: event.event, uuid: event.uuid, timestamp: event.timestamp, properties };
}

export function maskReplayRequest(data: Pick<CapturedNetworkRequest, "name" | "method">, origin: string): { name: string } | null {
  if (data.method || !data.name) return null;
  try {
    const url = new URL(data.name, origin);
    return url.origin === origin && isConsoleFeature(url.pathname) ? { name: url.pathname } : null;
  } catch {
    return null;
  }
}
