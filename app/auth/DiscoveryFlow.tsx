"use client";

import { signInPath, signUpPath } from "./browser-flow";
import { useCallback, useEffect, useRef, useState } from "react";
import { AuthPage } from "../components/AuthPage";
import { Button } from "../components/ui";
import { APIProductError, createAPIClient, requireAPIData, type APIClient } from "../../apps/web/api/client";
import { decodeDiscoveryCompletion, decodeDiscoveryFlow, decodeDiscoveryStart } from "../../apps/web/api/decoders";
import type { DiscoveryCompleteInput, DiscoveryFlow, DiscoveryMode } from "../../apps/web/api/generated";
import { clearDiscoveryCompletion, discoveryReturnPath, InvalidDiscoveryProof, notifyDiscoverySessionRotation, retainDiscoveryCompletion, retainedDiscoveryCompletion, takeDiscoveryProof } from "./discovery-flow";

const replaceLocation = (path: string) => window.location.replace(path);
const assignLocation = (path: string) => window.location.assign(path);

export function DiscoveryStart({ mode, client: suppliedClient, navigate = assignLocation }: {
  mode: DiscoveryMode;
  client?: APIClient;
  navigate?: (path: string) => void;
}) {
  const [client] = useState(() => suppliedClient ?? createAPIClient());
  const [pending, setPending] = useState(false);
  const [problem, setProblem] = useState<string>();
  const inFlight = useRef(false);
  const start = async () => {
    if (inFlight.current) return;
    inFlight.current = true;
    setPending(true);
    setProblem(undefined);
    try {
      const result = await client.POST("/api/v1/session/discovery/start", { body: { mode, return_to: discoveryReturnPath }, cache: "no-store" });
      navigate(requireAPIData(result, decodeDiscoveryStart).redirect_url);
    } catch (error) {
      setProblem(discoveryMessage(error));
      inFlight.current = false;
      setPending(false);
    }
  };
  return <>
    <Button variant="primary" type="button" disabled={pending} onClick={() => void start()}>Continue with Google</Button>
    {pending && <p role="status">Opening Google…</p>}
    {problem && <FocusedProblem>{problem}</FocusedProblem>}
  </>;
}

type Attempt = ReturnType<typeof retainDiscoveryCompletion>;

export function DiscoveryCallback({ client: suppliedClient, navigate = replaceLocation, signupEnabled }: {
  client?: APIClient;
  navigate?: (path: string) => void;
  signupEnabled: boolean;
}) {
  const [client] = useState(() => suppliedClient ?? createAPIClient());
  const [flow, setFlow] = useState<DiscoveryFlow>();
  const [problem, setProblem] = useState<{ text: string; retry: "read" | "complete" | "restart" }>();
  const [pending, setPending] = useState(false);
  const [attempt, setAttempt] = useState<Attempt | null>(null);
  const [kind, setKind] = useState<"personal" | "team">("personal");
  const [teamName, setTeamName] = useState("");
  const heading = useRef<HTMLHeadingElement>(null);
  const teamField = useRef<HTMLInputElement>(null);
  const mounted = useRef(false);
  const inFlight = useRef(false);
  const bootstrap = useRef<Promise<DiscoveryFlow> | null>(null);
  const read = useCallback(async (signal?: AbortSignal) => requireAPIData(await client.GET("/api/v1/session/discovery", { cache: "no-store", referrerPolicy: "no-referrer", signal }), decodeDiscoveryFlow), [client]);

  useEffect(() => {
    let active = true;
    mounted.current = true;
    queueMicrotask(() => {
      if (!active) return;
      bootstrap.current ??= (async () => {
        const proof = takeDiscoveryProof();
        if (!proof) {
          setAttempt(retainedDiscoveryCompletion());
          return read();
        }
        clearDiscoveryCompletion();
        return requireAPIData(await client.POST("/api/v1/session/discovery/verify", { body: proof, cache: "no-store", referrerPolicy: "no-referrer" }), decodeDiscoveryFlow);
      })();
      void bootstrap.current.then((value) => {
        if (active) setFlow(value);
      }, (error) => {
        if (active) {
          if (mustRestart(error)) clearDiscoveryCompletion();
          setProblem({ text: discoveryMessage(error), retry: mustRestart(error) ? "restart" : "read" });
        }
      });
    });
    return () => { active = false; mounted.current = false; };
  }, [client, read]);

  useEffect(() => {
    if (flow?.status === "choose_organization" || flow?.status === "ready") heading.current?.focus();
  }, [flow?.status]);

  useEffect(() => {
    if (kind === "team") teamField.current?.focus();
  }, [kind]);

  const refresh = useCallback(async (signal?: AbortSignal) => {
    try {
      const value = await read(signal);
      if (!mounted.current || signal?.aborted) return;
      setProblem(undefined);
      setFlow(value);
    } catch (error) {
      if (!mounted.current || signal?.aborted) return;
      if (mustRestart(error)) clearDiscoveryCompletion();
      setProblem({ text: discoveryMessage(error), retry: mustRestart(error) ? "restart" : "read" });
    }
  }, [read]);
  useEffect(() => {
    if (flow?.status !== "provisioning" || problem || pending) return;
    const controller = new AbortController();
    const timer = window.setTimeout(() => { void refresh(controller.signal); }, (flow.retry_after_seconds ?? 2) * 1000);
    return () => { window.clearTimeout(timer); controller.abort(); };
  }, [flow, problem, pending, refresh]);

  const complete = async (body?: DiscoveryCompleteInput) => {
    if (inFlight.current) return;
    const current = body ? retainDiscoveryCompletion(body) : attempt;
    if (!current) {
      clearDiscoveryCompletion();
      setProblem({ text: "This sign-in has expired. Start again to continue.", retry: "restart" });
      return;
    }
    inFlight.current = true;
    setAttempt(current);
    setPending(true);
    setProblem(undefined);
    try {
      const result = await client.POST("/api/v1/session/discovery/complete", {
        body: current.body,
        params: { header: { "Idempotency-Key": current.key } },
        cache: "no-store",
        referrerPolicy: "no-referrer",
      });
      const value = requireAPIData(result, decodeDiscoveryCompletion);
      if (!mounted.current) return;
      if (value.status === "ready" && result.response.status === 200) {
        clearDiscoveryCompletion();
        notifyDiscoverySessionRotation();
        navigate(value.next_path);
        return;
      }
      if (value.status !== "provisioning" || result.response.status !== 202) throw new Error("Invalid completion response");
      setFlow({ status: "provisioning", organizations: [], can_create: false, retry_after_seconds: value.retry_after_seconds });
    } catch (error) {
      if (!mounted.current) return;
      if (mustRestart(error)) clearDiscoveryCompletion();
      setProblem({ text: discoveryMessage(error), retry: mustRestart(error) ? "restart" : "complete" });
    } finally {
      inFlight.current = false;
      if (mounted.current) setPending(false);
    }
  };

  const restart = <p><a href={signInPath} onClick={clearDiscoveryCompletion}>Start again</a> · <a href={discoveryReturnPath}>Return to Zasp</a></p>;
  if (problem) return <AuthPage>
    <h1>Sign-in needs attention</h1>
    <FocusedProblem>{problem.text}</FocusedProblem>
    {problem.retry === "read" && <Button onClick={() => void refresh()}>Check sign-in again</Button>}
    {problem.retry === "complete" && <Button onClick={() => void complete()}>Retry completion</Button>}
    {restart}
  </AuthPage>;

  if (!flow) return <AuthPage><h1>Completing sign-in</h1><p role="status">Checking your Google sign-in…</p></AuthPage>;
  if (flow.status === "verify") return <AuthPage><h1>Finish verifying your identity</h1><p>Continue with Google to verify your identity.</p>{restart}</AuthPage>;
  if (flow.status === "provisioning") return <AuthPage>
    <h1>Preparing access</h1>
    <p role="status">Setting up your organization. This may take a few seconds.</p>
    {attempt && <Button disabled={pending} onClick={() => void complete()}>Check setup now</Button>}
    {restart}
  </AuthPage>;
  if (flow.status === "ready") return <AuthPage>
    <h1 tabIndex={-1} ref={heading}>Your organization is ready</h1>
    {attempt ? <Button type="button" variant="primary" disabled={pending} onClick={() => void complete()}>Continue</Button> : <p>Sign in again to open your organization.</p>}
    {restart}
  </AuthPage>;

  const canCreate = signupEnabled && flow.can_create;
  const chooseHeading = flow.organizations.length ? "Choose an organization" : canCreate ? "Create your organization" : "No organizations available";
  return <AuthPage>
    <h1 tabIndex={-1} ref={heading}>{chooseHeading}</h1>
    {flow.organizations.length > 0 && <ul className="discovery-organizations" aria-label="Organizations">
      {flow.organizations.map((organization) => <li key={organization.id}>
        <Button variant="secondary" type="button" disabled={pending} onClick={() => void complete({ organization_id: organization.id })}>{organization.name}</Button>
      </li>)}
    </ul>}
    {canCreate && <form className="discovery-create" onSubmit={(event) => {
      event.preventDefault();
      const name = teamName.trim();
      if (kind === "team" && !name) return;
      void complete({ create: kind === "team" ? { kind, name } : { kind } });
    }}>
      <fieldset disabled={pending}>
        <legend>Create a Free organization</legend>
        <label><input type="radio" name="organization-kind" checked={kind === "personal"} onChange={() => setKind("personal")} /> Personal</label>
        <label><input type="radio" name="organization-kind" checked={kind === "team"} onChange={() => setKind("team")} /> Team</label>
      </fieldset>
      {kind === "personal" ? <p>Your organization will be named Personal.</p> : <label className="field"><span>Organization name</span><input ref={teamField} disabled={pending} value={teamName} onChange={(event) => setTeamName(event.target.value)} required maxLength={128} /></label>}
      <Button type="submit" variant="primary" disabled={pending || (kind === "team" && !teamName.trim())}>Create organization</Button>
    </form>}
    {flow.organizations.length === 0 && !canCreate && <>
      <p>To join an existing organization, open its invitation email.</p>
      {signupEnabled && <a className="button button--primary" href={signUpPath} onClick={clearDiscoveryCompletion}>Create free account</a>}
    </>}
    {pending && <p role="status">Opening your organization…</p>}
    {restart}
  </AuthPage>;
}

function mustRestart(error: unknown) {
  if (error instanceof InvalidDiscoveryProof) return true;
  return error instanceof APIProductError && ([400, 401, 403, 404, 410, 429].includes(error.status) || error.product.code === "idempotency_conflict");
}

export function discoveryMessage(error: unknown) {
  if (error instanceof InvalidDiscoveryProof) return "This sign-in link is invalid. Start again to continue.";
  if (!(error instanceof APIProductError)) return "Sign-in could not be confirmed. Try again.";
  switch (error.product.code) {
    case "discovery_expired": return "This sign-in has expired. Start again to continue.";
    case "discovery_invalid": return "This sign-in link is invalid. Start again to continue.";
    case "discovery_rate_limited": return "Too many sign-in attempts. Wait a few minutes and then start again.";
    case "discovery_authentication_required": return "Zasp could not verify access with this Google account. Use your organization’s approved sign-in or sign in separately with the correct account.";
    default: return "Sign-in could not be confirmed. Try again.";
  }
}

function FocusedProblem({ children }: { children: string }) {
  const problem = useRef<HTMLParagraphElement>(null);
  useEffect(() => { problem.current?.focus(); }, [children]);
  return <p ref={problem} role="alert" tabIndex={-1}>{children}</p>;
}
