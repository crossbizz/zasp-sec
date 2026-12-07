"use client";

import { createContext, type ReactNode, useCallback, useContext, useEffect, useMemo, useRef, useState } from "react";

import type { Principal, SessionBootstrap, SessionScope } from "../../apps/web/api/generated";
import { APIProductError, APITransportError, requireAPIData } from "../../apps/web/api/client";
import { decodeDiscoveryStart, decodeSessionBootstrap, decodeSessionScopePage } from "../../apps/web/api/decoders";
import { discoveryReturnPath, discoverySessionChannel } from "./discovery-flow";
import { safeReturnPath, signInPath } from "./browser-flow";
import { useAPI } from "../api/APIProvider";
import { captureConsoleInteraction, setConsoleAnalyticsSession } from "../analytics/browser";
import { ANALYTICS_SESSION_HEADER } from "../analytics/privacy";

type AuthenticatedSession = {
  status: "authenticated";
  principal: Principal;
  organizationID: string;
  workspaceID: string;
  environmentID: string;
  permissions: readonly string[];
  capabilities: readonly string[];
	 scopes: readonly SessionScope[];
	 freshAuthExpiresAt: string;
};

type SessionState = AuthenticatedSession | {
  status: "loading" | "unauthenticated" | "forbidden" | "error";
  error?: unknown;
  retryReason?: "pending" | "temporary";
};

type ActiveScope = {
  organizationID: string;
  workspaceID: string;
  environmentID: string;
};

export type ScopeSwitchFailure = {
  code: "scope_reconciliation_failed" | "scope_not_applied";
  message: string;
  target: ActiveScope;
  active?: ActiveScope;
  cause?: unknown;
};

type ScopeSwitchState = {
  status: "idle" | "pending" | "error";
  error?: ScopeSwitchFailure;
};

type ScopeAttempt = {
  target: ActiveScope;
  next: "reconcile" | "mutate";
	generation: number;
	reconcileCause?: unknown;
};

type SessionLoadOutcome =
	| { status: "authenticated"; activeScope: ActiveScope }
	| { status: "failed" }
	| { status: "superseded" };

export type SessionContextValue = SessionState & {
  hasCapability(capability: string): boolean;
	isFreshAuthenticated: boolean;
	reauthenticate(): void;
  signIn(returnTo?: string): void;
  signOut(): Promise<void>;
  retry(): Promise<void>;
  startOrganizationSwitch(): Promise<void>;
	 switchScope(workspaceID: string, environmentID: string): Promise<void>;
	 scopeSwitch: {
		 status: "idle" | "pending" | "error";
		 error?: ScopeSwitchFailure;
		 retry(): Promise<void>;
	 };
};

const SessionContext = createContext<SessionContextValue | null>(null);

export function SessionProvider({ children }: { children: ReactNode }) {
	  const { client, setCSRFToken, setRequestScope, setQueryScope, suspendQueryCache, sessionExpiry, getSessionInvalidationGeneration, scopeStale, getScopeStaleGeneration, freshAuthRequired, markFreshAuthenticated } = useAPI();
  const [state, setState] = useState<SessionState>({ status: "loading" });
  const [stateSessionExpiry, setStateSessionExpiry] = useState(sessionExpiry);
	const [stateScopeStale, setStateScopeStale] = useState(scopeStale);
  const [scopeSwitch, setScopeSwitch] = useState<ScopeSwitchState>({ status: "idle" });
	const [freshClock, setFreshClock] = useState(() => Date.now());
	const scopeAttempt = useRef<ScopeAttempt | null>(null);
	const sessionCSRF = useRef<string | null>(null);
	const latestLoadGeneration = useRef(0);
	const activeLoad = useRef<AbortController | null>(null);
	const settleScopeAttempt = useCallback((outcome: { status: "authenticated"; activeScope: ActiveScope } | { status: "failed" }, failureCause?: unknown) => {
		const attempt = scopeAttempt.current;
		if (!attempt) return;
		attempt.generation += 1;
		if (outcome.status === "failed") {
			captureConsoleInteraction("scope_switch_completed", "error");
			attempt.next = "reconcile";
			setScopeSwitch({
				status: "error",
				error: {
					code: "scope_reconciliation_failed",
					message: "The active scope could not be confirmed. Retry reconciliation before resending the switch.",
					target: attempt.target,
					cause: failureCause ?? attempt.reconcileCause,
				},
			});
			return;
		}
		if (sameScope(outcome.activeScope, attempt.target)) {
			captureConsoleInteraction("scope_switch_completed", "success");
			scopeAttempt.current = null;
			setScopeSwitch({ status: "idle" });
			return;
		}
		attempt.next = "mutate";
		captureConsoleInteraction("scope_switch_completed", "error");
		setScopeSwitch({
			status: "error",
			error: {
				code: "scope_not_applied",
				message: "The server confirmed a different active scope. Retry to submit a new switch from that authoritative scope.",
				target: attempt.target,
				active: outcome.activeScope,
				cause: attempt.reconcileCause,
			},
		});
	}, []);
  const loadSession = useCallback(async (expiryVersion: number, scopeStaleVersion: number, publishLoading = false): Promise<SessionLoadOutcome> => {
		if (getSessionInvalidationGeneration() !== expiryVersion || getScopeStaleGeneration() !== scopeStaleVersion) return { status: "superseded" };
		const generation = latestLoadGeneration.current + 1;
		latestLoadGeneration.current = generation;
		activeLoad.current?.abort(new DOMException("A newer session recovery started", "AbortError"));
		const controller = new AbortController();
		activeLoad.current = controller;
		const ownsState = () => latestLoadGeneration.current === generation
				&& !controller.signal.aborted
				&& getSessionInvalidationGeneration() === expiryVersion
				&& getScopeStaleGeneration() === scopeStaleVersion;
		if (publishLoading && ownsState()) setState({ status: "loading" });
    try {
		const result = await client.GET("/api/v1/session/bootstrap", { signal: controller.signal });
		if (!ownsState()) return { status: "superseded" };
      if (!result.data) {
        sessionCSRF.current = null;
        setCSRFToken(null);
		setRequestScope(null);
        suspendQueryCache();
	        setStateSessionExpiry(expiryVersion);
			setStateScopeStale(scopeStaleVersion);
	        setState({ status: result.response.status === 401 ? "unauthenticated" : result.response.status === 403 ? "forbidden" : "error", error: result.error, retryReason: sessionRetryReason(result.error, result.response.status) });
			settleScopeAttempt({ status: "failed" }, result.error);
			setConsoleAnalyticsSession(null);
			  return { status: "failed" };
      }
      const bootstrapValue = requireAPIData(result, decodeSessionBootstrap);
	  const activeScope = scopeFromBootstrap(bootstrapValue);
	  const activeScopeKey = scopeCacheKey(activeScope);
      let scopes: readonly SessionScope[] = [];
      if (bootstrapValue.capabilities.includes("scope.switch")) {
		const scopeResult = await client.GET("/api/v1/session/scopes", {
			headers: { "X-Zasp-Expected-Scope": activeScopeKey },
			signal: controller.signal,
		});
		if (!ownsState()) return { status: "superseded" };
        scopes = requireAPIData(scopeResult, decodeSessionScopePage).items;
        if (!scopes.some((scope) => scope.organization_id === bootstrapValue.organization_id && scope.workspace_id === bootstrapValue.workspace_id && scope.environment_id === bootstrapValue.environment_id)) throw new Error("Active scope is not authorized");
      }
		if (!ownsState()) return { status: "superseded" };
      sessionCSRF.current = bootstrapValue.csrf_token;
      setCSRFToken(bootstrapValue.csrf_token);
	  setRequestScope(activeScopeKey);
      setStateSessionExpiry(expiryVersion);
	  setStateScopeStale(scopeStaleVersion);
		  setQueryScope(activeScopeKey);
	      setConsoleAnalyticsSession(result.response.headers.get(ANALYTICS_SESSION_HEADER));
	      setState(authenticatedState(bootstrapValue, scopes));
		  if (Date.parse(bootstrapValue.fresh_auth_expires_at) > Date.now()) markFreshAuthenticated();
		  settleScopeAttempt({ status: "authenticated", activeScope });
		  return { status: "authenticated", activeScope };
    } catch (error) {
		if (!ownsState()) return { status: "superseded" };
      sessionCSRF.current = null;
      setCSRFToken(null);
	  setRequestScope(null);
      suspendQueryCache();
		  setStateSessionExpiry(expiryVersion);
		  setStateScopeStale(scopeStaleVersion);
	      setState({ status: "error", error, retryReason: sessionRetryReason(error) });
		  settleScopeAttempt({ status: "failed" }, error);
		  setConsoleAnalyticsSession(null);
		  return { status: "failed" };
	} finally {
		if (latestLoadGeneration.current === generation) activeLoad.current = null;
    }
	  }, [client, getScopeStaleGeneration, getSessionInvalidationGeneration, markFreshAuthenticated, setCSRFToken, setRequestScope, setQueryScope, settleScopeAttempt, suspendQueryCache]);
  const retry = useCallback(async () => {
	await loadSession(getSessionInvalidationGeneration(), getScopeStaleGeneration(), true);
	  }, [getScopeStaleGeneration, getSessionInvalidationGeneration, loadSession]);
	useEffect(() => () => {
			latestLoadGeneration.current += 1;
			activeLoad.current?.abort(new DOMException("Session provider unmounted", "AbortError"));
			setConsoleAnalyticsSession(null);
			activeLoad.current = null;
			scopeAttempt.current = null;
			sessionCSRF.current = null;
			setCSRFToken(null);
			setRequestScope(null);
			suspendQueryCache();
		}, [setCSRFToken, setRequestScope, suspendQueryCache]);
	  useEffect(() => {
	    let active = true;
	    queueMicrotask(() => { if (active) void loadSession(getSessionInvalidationGeneration(), getScopeStaleGeneration()); });
	    return () => { active = false; };
	  }, [getScopeStaleGeneration, getSessionInvalidationGeneration, loadSession]);
	useEffect(() => {
		if (sessionExpiry === 0) return;
		setConsoleAnalyticsSession(null);
		latestLoadGeneration.current += 1;
		activeLoad.current?.abort(new DOMException("Session invalidated", "AbortError"));
		activeLoad.current = null;
		scopeAttempt.current = null;
		sessionCSRF.current = null;
		let active = true;
		queueMicrotask(() => { if (active) setScopeSwitch({ status: "idle" }); });
		return () => { active = false; };
	}, [sessionExpiry]);
		useEffect(() => {
			if (scopeStale === 0 || sessionExpiry !== stateSessionExpiry) return;
			let active = true;
			queueMicrotask(() => { if (active) void loadSession(getSessionInvalidationGeneration(), scopeStale); });
			return () => { active = false; };
		}, [getSessionInvalidationGeneration, loadSession, scopeStale, sessionExpiry, stateSessionExpiry]);
  const signOut = useCallback(async () => {
    if (!sessionCSRF.current) throw new Error("Session CSRF token is unavailable");
    const result = await client.POST("/api/v1/session/sign-out", { params: { header: { "X-CSRF-Token": sessionCSRF.current } } });
    if (result.error) throw result.error;
    if (result.response.status !== 204) throw new APITransportError("invalid_response", "API did not acknowledge session revocation");
    latestLoadGeneration.current += 1;
    activeLoad.current?.abort(new DOMException("Session signed out", "AbortError"));
    setConsoleAnalyticsSession(null);
    activeLoad.current = null;
    scopeAttempt.current = null;
    setScopeSwitch({ status: "idle" });
    sessionCSRF.current = null;
    setCSRFToken(null);
	setRequestScope(null);
    suspendQueryCache();
    setStateSessionExpiry(getSessionInvalidationGeneration());
    setStateScopeStale(getScopeStaleGeneration());
    setState({ status: "unauthenticated" });
  }, [client, getSessionInvalidationGeneration, getScopeStaleGeneration, setCSRFToken, setRequestScope, suspendQueryCache]);
  const signIn = useCallback((returnTo?: string) => {
    window.location.assign(buildSignInURL(returnTo ?? `${window.location.pathname}${window.location.search}${window.location.hash}`));
  }, []);
	const reauthenticate = useCallback(() => signIn(), [signIn]);
	useEffect(() => {
		if (state.status !== "authenticated") return;
		const expires = Date.parse(state.freshAuthExpiresAt);
		const delay = Math.max(0, expires - Date.now());
		let active = true;
		queueMicrotask(() => { if (active) setFreshClock(Date.now()); });
		const timer = delay === 0 ? undefined : window.setTimeout(() => setFreshClock(Date.now()), delay + 5);
		return () => { active = false; if (timer !== undefined) window.clearTimeout(timer); };
	}, [state]);
  const reconcileScope = useCallback(async (attempt: ScopeAttempt, cause?: unknown) => {
	if (scopeAttempt.current !== attempt) return;
    attempt.next = "reconcile";
	attempt.reconcileCause = cause;
	await loadSession(getSessionInvalidationGeneration(), getScopeStaleGeneration());
	  }, [getScopeStaleGeneration, getSessionInvalidationGeneration, loadSession]);
  const submitScopeSwitch = useCallback(async (attempt: ScopeAttempt) => {
    if (!sessionCSRF.current) throw new Error("Session CSRF token is unavailable");
	const attemptGeneration = attempt.generation;
    setScopeSwitch({ status: "pending" });
    let mutationError: unknown;
    try {
      const result = await client.PUT("/api/v1/session/scope", {
        params: { header: { "X-CSRF-Token": sessionCSRF.current } },
        body: { workspace_id: attempt.target.workspaceID, environment_id: attempt.target.environmentID },
      });
      if (result.error || result.response.status !== 204) requireAPIData<never>(result);
    } catch (error) {
      mutationError = error;
    }
	if (scopeAttempt.current !== attempt || attempt.generation !== attemptGeneration) return;
    attempt.next = "reconcile";
	attempt.reconcileCause = mutationError;
    sessionCSRF.current = null;
    setCSRFToken(null);
	setRequestScope(null);
    suspendQueryCache();
    await reconcileScope(attempt, mutationError);
  }, [client, reconcileScope, setCSRFToken, setRequestScope, suspendQueryCache]);
  const switchScope = useCallback(async (workspaceID: string, environmentID: string) => {
    if (state.status !== "authenticated") throw new Error("An authenticated session is required");
    const attempt: ScopeAttempt = {
      target: {
		organizationID: state.organizationID,
		workspaceID,
		environmentID,
	      },
	      next: "mutate",
		  generation: 0,
	    };
    scopeAttempt.current = attempt;
    await submitScopeSwitch(attempt);
  }, [state, submitScopeSwitch]);
  const startOrganizationSwitch = useCallback(async () => {
    const csrf = sessionCSRF.current;
    if (state.status !== "authenticated" || !csrf || scopeAttempt.current) throw new Error("An authenticated session is required");
    const result = await client.POST("/api/v1/session/organization-switch/start", {
      params: { header: { "X-CSRF-Token": csrf } },
      headers: { "X-Zasp-Expected-Scope": scopeCacheKey(state) },
      body: { return_to: discoveryReturnPath },
      cache: "no-store",
    });
    const target = requireAPIData(result, decodeDiscoveryStart);
    if (csrf !== sessionCSRF.current || scopeAttempt.current) throw new Error("The active scope changed");
    suspendQueryCache();
    window.location.assign(target.redirect_url);
  }, [client, state, suspendQueryCache]);
  useEffect(() => {
    const refresh = () => {
      scopeAttempt.current = null;
      setScopeSwitch({ status: "idle" });
      sessionCSRF.current = null;
      setCSRFToken(null);
      setRequestScope(null);
      suspendQueryCache();
      void loadSession(getSessionInvalidationGeneration(), getScopeStaleGeneration(), true);
    };
    const pageshow = (event: PageTransitionEvent) => { if (event.persisted) refresh(); };
    window.addEventListener("pageshow", pageshow);
    const channel = typeof BroadcastChannel === "undefined" ? undefined : new BroadcastChannel(discoverySessionChannel);
    channel?.addEventListener("message", (event) => { if (event.data === "rotated") refresh(); });
    return () => { window.removeEventListener("pageshow", pageshow); channel?.close(); };
  }, [getSessionInvalidationGeneration, getScopeStaleGeneration, loadSession, setCSRFToken, setRequestScope, suspendQueryCache]);

  const retryScopeSwitch = useCallback(async () => {
    const attempt = scopeAttempt.current;
    if (!attempt) throw new Error("Scope retry is unavailable");
    setScopeSwitch({ status: "pending" });
    if (attempt.next === "reconcile") {
      await reconcileScope(attempt);
      return;
    }
    await submitScopeSwitch(attempt);
  }, [reconcileScope, submitScopeSwitch]);
	const value = useMemo<SessionContextValue>(() => {
		const visibleState: SessionState = sessionExpiry !== stateSessionExpiry ? { status: "unauthenticated" } : scopeStale !== stateScopeStale ? { status: "loading" } : state;
		const capabilities = visibleState.status === "authenticated" ? new Set(visibleState.capabilities) : new Set<string>();
		const isFreshAuthenticated = visibleState.status === "authenticated" && freshAuthRequired === 0 && freshClock < Date.parse(visibleState.freshAuthExpiresAt);
		return {
			...visibleState,
			hasCapability: (capability: string) => capabilities.has(capability),
			isFreshAuthenticated,
			reauthenticate,
			signIn,
			signOut,
      startOrganizationSwitch,
			switchScope,
			scopeSwitch: { ...scopeSwitch, retry: retryScopeSwitch },
			retry,
		};
	}, [sessionExpiry, stateSessionExpiry, scopeStale, stateScopeStale, state, freshAuthRequired, freshClock, reauthenticate, signIn, signOut, startOrganizationSwitch, switchScope, scopeSwitch, retryScopeSwitch, retry]);
  return <SessionContext.Provider value={value}>{children}</SessionContext.Provider>;
}

export function useSession(): SessionContextValue {
  const value = useContext(SessionContext);
  if (!value) throw new Error("useSession must be used inside SessionProvider");
  return value;
}

export function useOptionalSession(): SessionContextValue | null {
	return useContext(SessionContext);
}

export function buildSignInURL(returnTo: string): string {
  return `${signInPath}?return_to=${encodeURIComponent(safeReturnPath(returnTo))}`;
}

function authenticatedState(value: SessionBootstrap, scopes: readonly SessionScope[]): AuthenticatedSession {
  return {
    status: "authenticated",
    principal: value.principal,
    organizationID: value.organization_id,
    workspaceID: value.workspace_id,
    environmentID: value.environment_id,
    permissions: value.permissions,
    capabilities: value.capabilities,
	 scopes,
	 freshAuthExpiresAt: value.fresh_auth_expires_at,
  };
}

function sessionRetryReason(error: unknown, responseStatus?: number): "pending" | "temporary" | undefined {
  if (error instanceof APITransportError && error.kind === "timeout") return "temporary";
  const status = error instanceof APIProductError ? error.status : responseStatus;
  const value = error instanceof APIProductError ? error.product : error;
  if (typeof value !== "object" || value === null || !("code" in value) || !("retryable" in value) || value.retryable !== true) return undefined;
  if (status === 409) {
    if (value.code === "authorization_pending") return "pending";
    if (value.code === "authorization_changed") return "temporary";
  }
  if (status === 503 && (value.code === "authorization_unavailable" || value.code === "provider_unavailable")) return "temporary";
  return undefined;
}

function scopeFromBootstrap(value: SessionBootstrap): ActiveScope {
  return {
    organizationID: value.organization_id,
    workspaceID: value.workspace_id,
    environmentID: value.environment_id,
  };
}

function scopeCacheKey(scope: ActiveScope): string {
  return `${scope.organizationID}/${scope.workspaceID}/${scope.environmentID}`;
}

function sameScope(left: ActiveScope, right: ActiveScope): boolean {
  return left.organizationID === right.organizationID
    && left.workspaceID === right.workspaceID
    && left.environmentID === right.environmentID;
}
