import type { DiscoveryCompleteInput, DiscoveryVerifyInput } from "../../apps/web/api/generated";

export const discoveryCallbackPath = "/auth/discovery/callback";
export const discoveryReturnPath = "/";

declare global {
  interface Window {
    zaspTakeDiscoveryQuery?: () => string;
  }
}

// Runs in the callback document before the application hydrates. The closure is
// single-use and does not persist the provider query in browser storage.
const scrubDiscoveryLocation = `if (location.search || location.hash) history.replaceState(history.state, "", "${discoveryCallbackPath}");`;
export const disabledDiscoveryCallbackBootstrap = scrubDiscoveryLocation;
export const discoveryCallbackBootstrap = `(() => {
  let query = location.search;
  ${scrubDiscoveryLocation}
  window.zaspTakeDiscoveryQuery = () => {
    const result = query;
    query = "";
    delete window.zaspTakeDiscoveryQuery;
    return result;
  };
})();`;

export class InvalidDiscoveryProof extends Error {}

export function takeDiscoveryProof(): DiscoveryVerifyInput | null {
  const query = window.zaspTakeDiscoveryQuery?.() ?? window.location.search;
  if (window.location.search || window.location.hash) {
    window.history.replaceState(window.history.state, "", discoveryCallbackPath);
  }
  if (!query) return null;
  const params = new URLSearchParams(query);
  const [token] = params.getAll("token");
  const [state] = params.getAll("state");
  const types = params.getAll("stytch_token_type");
  if (params.has("error") || params.getAll("token").length !== 1 || params.getAll("state").length !== 1 ||
    !token || token.length > 4096 || !state || state.length < 32 || state.length > 512 ||
    types.length !== 1 || types[0] !== "discovery_oauth") {
    throw new InvalidDiscoveryProof("Invalid Discovery proof");
  }
  return { token, state };
}

type CompletionAttempt = { key: string; body: DiscoveryCompleteInput; expires: number };
const discoveryCompletionState = "zaspDiscoveryCompletion";
const flowLifetimeMs = 10 * 60 * 1000;
const organizationId = /^pid_[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;

export function retainedDiscoveryCompletion(): CompletionAttempt | null {
  if (window.location.pathname !== discoveryCallbackPath) return null;
  const value = window.history.state?.[discoveryCompletionState];
  if (value === undefined) return null;
  if (Number.isSafeInteger(value?.expires) && value.expires > Date.now() && value.expires <= Date.now() + flowLifetimeMs &&
    typeof value.key === "string" && /^[a-f0-9-]{36}$/.test(value.key) && completionBody(value.body)) return value;
  clearDiscoveryCompletion();
  return null;
}

function completionBody(value: unknown): value is DiscoveryCompleteInput {
  if (!value || typeof value !== "object" || Object.keys(value).length !== 1) return false;
  if ("organization_id" in value) return typeof value.organization_id === "string" && organizationId.test(value.organization_id);
  if (!("create" in value) || !value.create || typeof value.create !== "object" || !("kind" in value.create)) return false;
  const name = "name" in value.create ? value.create.name : undefined;
  return value.create.kind === "personal" && name === undefined ||
    value.create.kind === "team" && typeof name === "string" && name.trim().length > 0 && name.length <= 128;
}

export function retainDiscoveryCompletion(body: DiscoveryCompleteInput): CompletionAttempt {
  const prior = retainedDiscoveryCompletion();
  if (prior && JSON.stringify(prior.body) === JSON.stringify(body)) return prior;
  const attempt = { key: crypto.randomUUID(), body, expires: Date.now() + flowLifetimeMs };
  // Keep the selection and request key on this callback's history entry so a
  // reload can repeat it. Provider proof has already been consumed.
  const state = { ...window.history.state, [discoveryCompletionState]: attempt };
  window.history.replaceState(state, "", discoveryCallbackPath);
  return attempt;
}

export function clearDiscoveryCompletion(): void {
  if (window.location.pathname !== discoveryCallbackPath || window.history.state?.[discoveryCompletionState] === undefined) return;
  const { [discoveryCompletionState]: _attempt, ...state } = window.history.state;
  window.history.replaceState(state, "", discoveryCallbackPath);
}

export const discoverySessionChannel = "zasp.browser-session";

export function notifyDiscoverySessionRotation() {
  if (typeof BroadcastChannel === "undefined") return;
  try {
    const channel = new BroadcastChannel(discoverySessionChannel);
    channel.postMessage("rotated");
    channel.close();
  } catch {
    // The new browser cookie still applies to the current document.
  }
}
