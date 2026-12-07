import { analystStreamURL, boundedUIMessageStream } from "./authorized-stream";
import createClient from "openapi-fetch";
import type { ClientOptions } from "openapi-fetch";

import type { paths, ProductError, ProductId } from "./generated";
import type { Decoder } from "./decoders";
import { hasOrderedSecurityAgent, validateOrderedSecurityAgentJSON } from "./ordered-security-agent";

const DEFAULT_TIMEOUT_MS = 10_000;
const DEFAULT_MAXIMUM_RESPONSE_BYTES = 1024 * 1024;
const MAXIMUM_COMPLIANCE_ATTACHMENT_BYTES = 4 * 1024 * 1024;
const PRODUCT_ID = /^pid_[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const API_TIMESTAMP = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/;
const EXPECTED_SCOPE_HEADER = "X-Zasp-Expected-Scope";
const SCOPE_STALE_MESSAGE = "Session scope changed; rebootstrap required";
const FRESH_AUTH_MESSAGE = "Fresh authentication required";

export type APITransportErrorKind =
  | "invalid_configuration"
  | "invalid_error"
  | "invalid_response"
  | "response_too_large"
  | "timeout";

export class APITransportError extends Error {
  readonly kind: APITransportErrorKind;

  constructor(kind: APITransportErrorKind, message: string) {
    super(message);
    this.name = "APITransportError";
    this.kind = kind;
  }
}

export class APIProductError extends Error {
  readonly status: number;
  readonly product: ProductError;
  readonly correlationID: string;

  constructor(status: number, product: ProductError) {
    super(product.message);
    this.name = "APIProductError";
    this.status = status;
    this.product = product;
    this.correlationID = product.correlation_id;
  }
}

export function requireAPIData<T>(result: { data?: unknown; error?: unknown; response: Response }, decode?: Decoder<T>): T {
  if (result.data !== undefined) {
    if (!decode) return result.data as T;
    try { return decode(result.data); } catch { throw new APITransportError("invalid_response", "API success response failed its operation schema"); }
  }
  if (isProductError(result.error)) throw new APIProductError(result.response.status, result.error as ProductError);
  throw new APITransportError("invalid_error", "API request failed without a valid product error");
}

export type APIClientOptions = Omit<ClientOptions, "baseUrl" | "credentials" | "fetch" | "redirect"> & {
  baseUrl?: string;
  fetch?: (request: Request) => Promise<Response>;
  timeoutMs?: number;
  maximumResponseBytes?: number;
  getCSRFToken?: () => string | undefined;
	getExpectedScope?: () => string | undefined;
  generateCorrelationID?: () => string;
  onSessionExpired?: () => void;
	onScopeStale?: () => void;
	onFreshAuthRequired?: () => void;
  // After a change the authorization projection needs a few seconds. While it
  // catches up the API answers 503 authorization_unavailable or 409
  // authorization_changed / authorization_pending. With delays configured the
  // client repeats such a request (reads always, changes only when they carry
  // an Idempotency-Key) and reports the waiting state. A read answered with
  // 409 operation_conflict is repeated the same way. Empty disables it.
  authorizationRetryDelaysMs?: readonly number[];
  onAuthorizationSettling?: (settling: boolean) => void;
};

// The private worker is a separate TLS audience. Its short-lived grant is the
// only credential sent to it. Product cookies and CSRF headers stay with Zasp.
export async function uploadPrivateAddonArchive(grant: {id: string; upload_url: string; upload_grant: string}, file: File, signal: AbortSignal): Promise<unknown> {
  const url = new URL(grant.upload_url);
  if (!PRODUCT_ID.test(grant.id) || url.protocol !== "https:" || url.username || url.password || url.pathname !== "/v1/uploads/" + grant.id || url.search || url.hash || !/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]{86}$/.test(grant.upload_grant) || grant.upload_grant.length > 3072 || file.size <= 0 || file.size > 8*1024*1024) {
    throw new APITransportError("invalid_configuration", "Invalid private add-on upload");
  }
  const response = await globalThis.fetch(url.href, {
    method: "PUT", body: file, credentials: "omit", redirect: "error", referrerPolicy: "no-referrer", cache: "no-store",
    signal: AbortSignal.any([signal, AbortSignal.timeout(45_000)]), headers: { Authorization: "Bearer " + grant.upload_grant, "Content-Type": "application/zip" },
  });
  if (!response.ok || !response.headers.get("Content-Type")?.includes("application/json")) throw new APITransportError("invalid_response", "Private worker unavailable");
  return JSON.parse(new TextDecoder().decode(await readBounded(response,8192))) as unknown;
}

export function createAPIClient(options: APIClientOptions = {}) {
  const {
    baseUrl = "",
    fetch: configuredFetch = globalThis.fetch,
    timeoutMs = DEFAULT_TIMEOUT_MS,
    maximumResponseBytes = DEFAULT_MAXIMUM_RESPONSE_BYTES,
    getCSRFToken = () => undefined,
	getExpectedScope = () => undefined,
    generateCorrelationID = defaultCorrelationID,
    onSessionExpired = () => undefined,
	onScopeStale = () => undefined,
	onFreshAuthRequired = () => undefined,
    authorizationRetryDelaysMs = [],
    onAuthorizationSettling = () => undefined,
    ...clientOptions
  } = options;
  const attachmentMaximumBytes = Math.min(options.maximumResponseBytes ?? MAXIMUM_COMPLIANCE_ATTACHMENT_BYTES, MAXIMUM_COMPLIANCE_ATTACHMENT_BYTES);
  if (!validRelativeBaseURL(baseUrl) || typeof configuredFetch !== "function" || !validBound(timeoutMs) || !validBound(maximumResponseBytes)
    || !Array.isArray(authorizationRetryDelaysMs) || authorizationRetryDelaysMs.length > 10 || authorizationRetryDelaysMs.some((delay) => !Number.isSafeInteger(delay) || delay < 0 || delay > 30_000)) {
    throw new APITransportError("invalid_configuration", "Invalid API client configuration");
  }
  // Client Components also render on the server. This non-routable placeholder
  // prevents server rendering from performing I/O while browser instances bind
  // to the actual same-origin location below.
  const origin = globalThis.location?.origin && globalThis.location.origin !== "null" ? globalThis.location.origin : "http://same-origin.invalid";
  const send = async (request: Request, callerSignal = request.signal): Promise<Response> => {
    const correlationID = generateCorrelationID();
    if (!PRODUCT_ID.test(correlationID)) {
      throw new APITransportError("invalid_configuration", "Invalid correlation ID");
    }
    const headers = new Headers(request.headers);
    headers.set("X-Correlation-ID", correlationID);
	const expectedScope = headers.get(EXPECTED_SCOPE_HEADER) ?? getExpectedScope();
	if (expectedScope !== undefined) {
		if (!validExpectedScope(expectedScope)) throw new APITransportError("invalid_configuration", "Invalid expected API scope");
		headers.set(EXPECTED_SCOPE_HEADER, expectedScope);
	}
    if (isMutation(request.method)) {
      const csrfToken = getCSRFToken();
      if (csrfToken) headers.set("X-CSRF-Token", csrfToken);
    }
    const timeout = new AbortController();
    const privateEvidenceReview = request.method === "POST" && /\/api\/v1\/(?:agents\/[^/]+\/(?:purpose\/draft|discovery\/verify)|addon-versions\/[^/]+\/deep-scan)$/.test(new URL(request.url).pathname);
    const timeoutBudget = options.timeoutMs ?? (privateEvidenceReview ? 35_000 : timeoutMs);
    const timer = globalThis.setTimeout(() => timeout.abort(), timeoutBudget);
    const signal = AbortSignal.any([callerSignal, timeout.signal]);
    const securedRequest = new Request(request, {
      credentials: "same-origin",
      redirect: "error",
      headers,
      signal,
    });
    try {
      // Ordinary requests retain immediate dispatch; only downloads read a body first.
      const pendingDownload = complianceDownloadExpectation(securedRequest);
      const download = pendingDownload ? await pendingDownload : undefined;
      throwIfRequestStopped(callerSignal, timeout.signal);
      const response = await configuredFetch(securedRequest);
	  throwIfRequestStopped(callerSignal, timeout.signal);
	  const orderedRunResponse = /\/api\/v1\/security-agent-runs\/[^/]+(?:\/cancel)?$/.test(new URL(request.url).pathname);
	  await validateResponse(response, maximumResponseBytes, onSessionExpired, onScopeStale, onFreshAuthRequired, signal, download, attachmentMaximumBytes, orderedRunResponse);
	  throwIfRequestStopped(callerSignal, timeout.signal);
      return response;
    } catch (error) {
      if (callerSignal.aborted) throw callerSignal.reason;
      if (timeout.signal.aborted) throw new APITransportError("timeout", "API request timed out");
      throw error;
    } finally {
      globalThis.clearTimeout(timer);
    }
  };
  const transport = async (request: Request): Promise<Response> => {
    if (authorizationRetryDelaysMs.length === 0 || !authorizationRetryAllowed(request)) return send(request);
    let settling = false;
    try {
      for (let attempt = 0; ; attempt++) {
        const delay = authorizationRetryDelaysMs[attempt];
        // The last attempt consumes the request itself; earlier ones a copy.
        // A clone replays the body. Keep the original signal authoritative for
        // cancellation even if the native clone's dependent signal is collected.
        const response = await send(delay === undefined ? request : request.clone() as Request, request.signal);
        if (delay === undefined || !(await authorizationSettlingResponse(response)) && !(await readConflictResponse(request, response))) return response;
        if (!settling) { settling = true; onAuthorizationSettling(true); }
        await abortableDelay(delay, request.signal);
      }
    } finally {
      if (settling) onAuthorizationSettling(false);
    }
  };
  const openAuthorizedEventStream = async (threadID: string, sessionID: string, message: string, requestID: string, callerSignal?: AbortSignal, approvedReads: readonly ("inspect_session" | "external_inventory_status")[] = []): Promise<Response> => {
    const expected = getExpectedScope();
    const csrf = getCSRFToken();
    const correlation = generateCorrelationID();
    if (![threadID, sessionID, requestID, correlation].every(id => PRODUCT_ID.test(id)) || !expected || !validExpectedScope(expected)
      || !csrf || approvedReads.length > 2 || new Set(approvedReads).size !== approvedReads.length || approvedReads.some(tool => tool !== "inspect_session" && tool !== "external_inventory_status") || !message.trim() || new TextEncoder().encode(message).byteLength > 2048) {
      throw new APITransportError("invalid_configuration", "Invalid scoped investigation request");
    }
    const signal = AbortSignal.any([AbortSignal.timeout(60_000), ...(callerSignal ? [callerSignal] : [])]);
    const endpoint = analystStreamURL(origin + baseUrl, threadID, sessionID);
    const response = await configuredFetch(new Request(endpoint, {
      method: "POST", credentials: "same-origin", redirect: "error", cache: "no-store", signal,
      headers: { Accept: "text/event-stream", "Content-Type": "application/json", "Cache-Control": "no-store",
        [EXPECTED_SCOPE_HEADER]: expected, "X-CSRF-Token": csrf, "X-Correlation-ID": correlation },
      body: JSON.stringify({ message, request_id: requestID, ...(approvedReads.length ? {approved_read_tools:approvedReads} : {}) }),
    }));
    if (!response.ok) {
      await validateResponse(response, maximumResponseBytes, onSessionExpired, onScopeStale, onFreshAuthRequired, signal);
      throw new APIProductError(response.status, await response.json() as ProductError);
    }
    return boundedUIMessageStream(response, Math.min(maximumResponseBytes, 256 * 1024), signal, () => expected === getExpectedScope());
  };
  const client = createClient<paths>({
    ...clientOptions,
    baseUrl: `${origin}${baseUrl}`,
    credentials: "same-origin",
    redirect: "error",
    fetch: transport,
  });
  return Object.assign(client, { openAuthorizedEventStream });
}

export type APIClient = ReturnType<typeof createAPIClient>;
export type ProductID = ProductId;
export type { Cursor, PageInfo, ProductError } from "./generated";

function validRelativeBaseURL(value: string): boolean {
  if (value === "") return true;
  if (!value.startsWith("/") || value.startsWith("//") || value.includes("\\") || value.includes("?") || value.includes("#")) return false;
  const lower = value.toLowerCase();
  if (lower.includes("%2f") || lower.includes("%5c") || value.includes("//")) return false;
  return value.split("/").every((segment) => segment !== "." && segment !== "..");
}

function validBound(value: number): boolean {
  return Number.isSafeInteger(value) && value > 0 && value <= 60 * 1024 * 1024;
}

function defaultCorrelationID(): string {
  return `pid_${globalThis.crypto.randomUUID()}`;
}

// Session routes report these states to the session provider, which has its
// own waiting screen; they are never repeated here.
function authorizationRetryAllowed(request: Request): boolean {
  if (/^\/api\/v1\/session(?:\/|$)/.test(new URL(request.url).pathname)) return false;
  return !isMutation(request.method) || request.headers.has("Idempotency-Key");
}

async function authorizationSettlingResponse(response: Response): Promise<boolean> {
  if (response.status !== 503 && response.status !== 409) return false;
  try {
    const value: unknown = await response.clone().json();
    if (!isProductError(value) || !value.retryable) return false;
    return response.status === 503 ? value.code === "authorization_unavailable" : value.code === "authorization_changed" || value.code === "authorization_pending";
  } catch { return false; }
}

// A read that collided with a concurrent change answers 409 operation_conflict
// (marked not retryable because the same answer is final for a change). A read
// has no effect, so it is repeated like the authorization lag above.
async function readConflictResponse(request: Request, response: Response): Promise<boolean> {
  if (isMutation(request.method) || response.status !== 409) return false;
  try {
    const value: unknown = await response.clone().json();
    return isProductError(value) && value.code === "operation_conflict";
  } catch { return false; }
}

function abortableDelay(milliseconds: number, signal: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    if (signal.aborted) { reject(signal.reason); return; }
    const stop = () => { globalThis.clearTimeout(timer); reject(signal.reason); };
    const timer = globalThis.setTimeout(() => { signal.removeEventListener("abort", stop); resolve(); }, milliseconds);
    signal.addEventListener("abort", stop, { once: true });
  });
}

function isMutation(method: string): boolean {
  return method === "POST" || method === "PUT" || method === "PATCH" || method === "DELETE";
}

type ComplianceDownloadExpectation = Readonly<{ id: string; media: string; extension: string; agent?: boolean }>;
function complianceDownloadExpectation(request: Request): Promise<ComplianceDownloadExpectation> | undefined {
  const url = new URL(request.url);
  const match = /^\/api\/v1\/compliance\/exports\/(pid_[0-9a-f-]+)\/download$/.exec(url.pathname);
  const agent = /^\/api\/v1\/security-agent-runs\/(pid_[0-9a-f-]+)\/steps\/(pid_[0-9a-f-]+)\/export\/download$/.exec(url.pathname);
  if (agent) {
    if (request.method !== "POST" || url.search || !PRODUCT_ID.test(agent[1]) || !PRODUCT_ID.test(agent[2])) throw new APITransportError("invalid_configuration", "Invalid agent export download request");
    return validateComplianceDownloadBody(request, agent[1]).then(value => ({ ...value, agent: true }));
  }
  if (!match) return;
  if (request.method !== "POST" || url.search || !PRODUCT_ID.test(match[1])) throw new APITransportError("invalid_configuration", "Invalid compliance download request");
  return validateComplianceDownloadBody(request, match[1]);
}
async function validateComplianceDownloadBody(request: Request, id: string): Promise<ComplianceDownloadExpectation> {
  const body: unknown = await request.clone().json();
  if (!body || typeof body !== "object" || Array.isArray(body)) throw new APITransportError("invalid_configuration", "Invalid compliance download request");
  const v = body as Record<string, unknown>;
  if (Object.keys(v).length !== 2 || typeof v.token !== "string" || !/^[a-f0-9]{64}$/.test(v.token) || !["json", "csv", "human"].includes(v.format as string)) throw new APITransportError("invalid_configuration", "Invalid compliance download request");
  return { id, media: v.format === "human" ? "text/plain" : v.format === "csv" ? "text/csv" : "application/json", extension: v.format === "human" ? "txt" : v.format as string };
}
async function validateResponse(response: Response, maximumBytes: number, onSessionExpired: () => void, onScopeStale: () => void, onFreshAuthRequired: () => void, signal: AbortSignal, download?: ComplianceDownloadExpectation, attachmentMaximumBytes = MAXIMUM_COMPLIANCE_ATTACHMENT_BYTES, orderedRunResponse = false): Promise<void> {
  if (signal.aborted) throw signal.reason;
  if (!(response instanceof Response) || response.redirected) {
    throw new APITransportError("invalid_response", "API returned an invalid response");
  }
  if (!download && (response.status === 204 || response.status === 205)) return;
  const contentType = response.headers.get("Content-Type")?.split(";", 1)[0].trim().toLowerCase();
  if (download && response.ok) {
    const disposition = response.headers.get("Content-Disposition");
    const agentFilename = /^attachment; filename="agent-export-(pid_[0-9a-f-]+)\.(json|csv|txt)"$/.exec(disposition ?? "");
    const validDisposition = download.agent ? agentFilename !== null && PRODUCT_ID.test(agentFilename[1]) && agentFilename[2] === download.extension : disposition === `attachment; filename="compliance-${download.id}.${download.extension}"`;
    if (response.status !== 200 || contentType !== download.media || response.headers.get("Cache-Control") !== "no-store" || response.headers.get("X-Content-Type-Options") !== "nosniff" || !validDisposition) throw new APITransportError("invalid_response", "API returned an invalid export attachment");
    const payload = await readBounded(response.clone(), attachmentMaximumBytes);
    if (!payload.length) throw new APITransportError("invalid_response", "API returned an empty compliance attachment");
    if (signal.aborted) throw signal.reason;
    return;
  }
  if (contentType !== "application/json") {
    throw new APITransportError(response.ok ? "invalid_response" : "invalid_error", "API returned an invalid content type");
  }
  const payload = await readBounded(response.clone(), maximumBytes);
	if (signal.aborted) throw signal.reason;
  let decoded: unknown;
  try {
    decoded = JSON.parse(new TextDecoder().decode(payload));
    if (response.ok && orderedRunResponse && hasOrderedSecurityAgent(decoded)) validateOrderedSecurityAgentJSON(new TextDecoder("utf-8", { fatal: true }).decode(payload));
  } catch {
    throw new APITransportError(response.ok ? "invalid_response" : "invalid_error", "API returned malformed JSON");
  }
  if (!response.ok) {
    if (!isProductError(decoded)) {
      throw new APITransportError("invalid_error", "API returned an invalid product error");
    }
    if (response.status === 401 && decoded.code === "authentication_required") onSessionExpired();
	if (response.status === 409 && decoded.code === "scope_stale" && decoded.message === SCOPE_STALE_MESSAGE && decoded.retryable) onScopeStale();
	if (response.status === 403 && decoded.code === "fresh_auth_required" && decoded.message === FRESH_AUTH_MESSAGE && !decoded.retryable) onFreshAuthRequired();
  }
}

function throwIfRequestStopped(requestSignal: AbortSignal, timeoutSignal: AbortSignal): void {
	if (requestSignal.aborted) throw requestSignal.reason;
	if (timeoutSignal.aborted) throw new APITransportError("timeout", "API request timed out");
}

function validExpectedScope(value: string): boolean {
	const parts = value.split("/");
	return parts.length === 3 && parts.every((part) => PRODUCT_ID.test(part));
}

async function readBounded(response: Response, maximumBytes: number): Promise<Uint8Array> {
  const declared = response.headers.get("Content-Length");
  if (declared !== null && Number(declared) > maximumBytes) {
    throw new APITransportError("response_too_large", "API response exceeded the configured limit");
  }
  if (!response.body) return new Uint8Array();
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let length = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    length += value.byteLength;
    if (length > maximumBytes) {
      void reader.cancel();
      throw new APITransportError("response_too_large", "API response exceeded the configured limit");
    }
    chunks.push(value);
  }
  const result = new Uint8Array(length);
  let offset = 0;
  for (const chunk of chunks) {
    result.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return result;
}

function isProductError(value: unknown): value is ProductError {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const record = value as Record<string, unknown>;
  if (typeof record.code !== "string" || !/^[a-z][a-z0-9]*(?:_[a-z0-9]+)*$/.test(record.code) ||
    typeof record.message !== "string" || !record.message ||
    typeof record.correlation_id !== "string" || !PRODUCT_ID.test(record.correlation_id) ||
    typeof record.retryable !== "boolean") return false;

  const fieldCount = Object.keys(record).length;
  switch (record.code) {
    case "plan_limit_reached":
      return fieldCount === 7 &&
        (record.resource === "discovery_connections" || record.resource === "workspaces" || record.resource === "environments") &&
        typeof record.limit === "number" && Number.isSafeInteger(record.limit) && record.limit >= 0 &&
        typeof record.use === "number" && Number.isSafeInteger(record.use) && record.use >= 0;
    case "plan_sync_cooldown":
      return fieldCount === 5 && typeof record.next_eligible_at === "string" &&
        API_TIMESTAMP.test(record.next_eligible_at) && Number.isFinite(Date.parse(record.next_eligible_at));
    default:
      return fieldCount === 4;
  }
}
