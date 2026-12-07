import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { APIClient } from "../../apps/web/api/client";
import { DiscoveryCallback, DiscoveryStart } from "./DiscoveryFlow";
import { readDiscoveryWebFlags } from "./discovery-config";

const first = "pid_71000000-0000-4000-8000-000000000001";
const second = "pid_71000000-0000-4000-8000-000000000002";
const state = "a".repeat(40);
const callback = "/auth/discovery/callback";
const savedLocation = window.location.pathname;
const flow = (organizations: { id: string; name: string }[], can_create: boolean) => ({ status: "choose_organization", organizations, can_create });
const response = (data: unknown, status = 200, headers?: HeadersInit) => ({ data, response: new Response(null, { status, headers }) });
const errorResponse = (code: string, status: number) => ({ error: { code, message: "private details", correlation_id: first, retryable: false }, response: new Response(null, { status }) });
const deferred = <T,>() => {
  let resolve!: (value: T) => void;
  const promise = new Promise<T>((fulfill) => { resolve = fulfill; });
  return { promise, resolve };
};

afterEach(() => {
  window.history.replaceState({}, "", savedLocation);
  vi.unstubAllEnvs();
});

describe("Google Discovery", () => {
  it("keeps signup off for the rollback and single-tenant profiles", () => {
    vi.stubEnv("ZASP_DEPLOYMENT_MODE", "saas");
    vi.stubEnv("ZASP_DISCOVERY_SIGNIN_ENABLED", "true");
    vi.stubEnv("ZASP_PUBLIC_SIGNUP_ENABLED", "false");
    expect(readDiscoveryWebFlags()).toEqual({ signIn: true, signup: false });
    vi.stubEnv("ZASP_PUBLIC_SIGNUP_ENABLED", "true");
    expect(readDiscoveryWebFlags()).toEqual({ signIn: true, signup: true });
    vi.stubEnv("ZASP_DEPLOYMENT_MODE", "single_tenant");
    expect(readDiscoveryWebFlags()).toEqual({ signIn: false, signup: false });
  });

  it("starts with Google, prevents repeat clicks, and keeps provider redirects out of the DOM", async () => {
    const pending = deferred<ReturnType<typeof response>>();
    const redirect = vi.fn();
    const POST = vi.fn((_path: string, _options: unknown) => pending.promise);
    render(<DiscoveryStart mode="signup" client={{ POST } as unknown as APIClient} navigate={redirect} />);
    const button = screen.getByRole("button", { name: "Continue with Google" });
    fireEvent.click(button);
    fireEvent.click(button);
    expect(button).toBeDisabled();
    expect(POST).toHaveBeenCalledTimes(1);
    expect(POST.mock.calls[0]).toEqual(["/api/v1/session/discovery/start", expect.objectContaining({ body: { mode: "signup", return_to: "/" } })]);
    await act(() => pending.resolve(response({ redirect_url: "https://test.stytch.com/discovery" })));
    expect(redirect).toHaveBeenCalledWith("https://test.stytch.com/discovery");
    expect(screen.queryByText("https://test.stytch.com/discovery")).not.toBeInTheDocument();
  });

  it("scrubs the callback before verification, focuses the chooser, and uses one idempotency key", async () => {
    window.history.replaceState({}, "", callback + "?token=test-token&state=" + state + "&stytch_token_type=discovery_oauth");
    const pending = deferred<ReturnType<typeof response>>();
    const POST = vi.fn(async (path: string, _options: unknown) => {
      expect(window.location.search).toBe("");
      if (path.endsWith("/verify")) return response(flow([{ id: first, name: "Alex Personal" }, { id: second, name: "Northstar" }], false));
      return pending.promise;
    });
    const navigate = vi.fn();
    render(<DiscoveryCallback client={{ POST } as unknown as APIClient} navigate={navigate} signupEnabled />);
    const heading = await screen.findByRole("heading", { name: "Choose an organization" });
    await waitFor(() => expect(heading).toHaveFocus());
    const northstar = screen.getByRole("button", { name: "Northstar" });
    fireEvent.click(northstar);
    fireEvent.click(northstar);
    expect(northstar).toBeDisabled();
    expect(POST).toHaveBeenCalledTimes(2);
    expect(POST.mock.calls[0]).toEqual(["/api/v1/session/discovery/verify", expect.objectContaining({ body: { token: "test-token", state } })]);
    expect(POST.mock.calls[1]).toEqual(["/api/v1/session/discovery/complete", expect.objectContaining({ body: { organization_id: second }, params: { header: { "Idempotency-Key": expect.any(String) } } })]);
    await act(() => pending.resolve(response({ status: "ready", next_path: "/" })));
    expect(navigate).toHaveBeenCalledWith("/");
  });

  it("restores the chooser on reload and requires a Team name", async () => {
    window.history.replaceState({}, "", callback);
    const GET = vi.fn(async () => response(flow([], true)));
    const POST = vi.fn(async (_path: string, _options: unknown) => response({ status: "provisioning", retry_after_seconds: 10 }, 202));
    render(<DiscoveryCallback client={{ GET, POST } as unknown as APIClient} signupEnabled />);
    expect(await screen.findByRole("radio", { name: "Personal" })).toBeChecked();
    fireEvent.click(screen.getByRole("radio", { name: "Team" }));
    const name = screen.getByRole("textbox", { name: "Organization name" });
    expect(name).toBeRequired();
    await waitFor(() => expect(name).toHaveFocus());
    const create = screen.getByRole("button", { name: "Create organization" });
    expect(create).toBeDisabled();
    fireEvent.change(name, { target: { value: "Northstar" } });
    fireEvent.click(create);
    await waitFor(() => expect(screen.getByRole("status")).toHaveTextContent("Setting up your organization"));
    expect(POST).toHaveBeenCalledWith("/api/v1/session/discovery/complete", expect.objectContaining({ body: { create: { kind: "team", name: "Northstar" } } }));
  });

  it("resumes provisioning on reload with the original idempotency key", async () => {
    window.history.replaceState({}, "", callback);
    const GET = vi.fn(async () => response(flow([], true)));
    const POST = vi.fn(async (_path: string, _options: unknown) => response({ status: "provisioning", retry_after_seconds: 10 }, 202));
    const client = { GET, POST } as unknown as APIClient;
    const initial = render(<DiscoveryCallback client={client} signupEnabled />);
    fireEvent.click(await screen.findByRole("button", { name: "Create organization" }));
    await screen.findByRole("heading", { name: "Preparing access" });
    expect(JSON.stringify(window.history.state)).not.toContain("token");
    const initialCall = POST.mock.calls[0];
    initial.unmount();
    GET.mockImplementation(async () => response({ status: "ready", organizations: [], can_create: false }));
    POST.mockImplementation(async () => response({ status: "ready", next_path: "/" }));
    const navigate = vi.fn();
    render(<DiscoveryCallback client={client} signupEnabled navigate={navigate} />);
    fireEvent.click(await screen.findByRole("button", { name: "Continue" }));
    await waitFor(() => expect(navigate).toHaveBeenCalledWith("/"));
    expect(POST.mock.calls[1]).toEqual(initialCall);
    expect(window.history.state).toEqual({});
  });

  it("shows invitation recovery for an empty chooser and a focused error for expired proof", async () => {
    window.history.replaceState({}, "", callback);
    const GET = vi.fn(async () => response(flow([], false)));
    const ui = render(<DiscoveryCallback client={{ GET } as unknown as APIClient} signupEnabled />);
    expect(await screen.findByText(/invitation email/i)).toBeVisible();
    expect(screen.getByRole("link", { name: "Create free account" })).toHaveAttribute("href", "/sign-up");
    ui.unmount();
    GET.mockImplementation(async () => errorResponse("discovery_expired", 410) as never);
    render(<DiscoveryCallback client={{ GET } as unknown as APIClient} signupEnabled={false} />);
    const error = await screen.findByRole("alert");
    await waitFor(() => expect(error).toHaveFocus());
    expect(error).toHaveTextContent(/expired/i);
    expect(error).not.toHaveTextContent("private details");
    expect(screen.getByRole("link", { name: "Start again" })).toHaveAttribute("href", "/sign-in");
  });
});
