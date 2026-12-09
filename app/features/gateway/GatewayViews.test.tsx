import { act, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";

import { APIProductError, type APIClient } from "../../../apps/web/api/client";
import type { GatewayDecision, GatewayPolicy, GatewayPolicyInput, MCPGatewayServer, MCPGatewayServerInput } from "../../../apps/web/api/gateway-decoders";
import { GUARDRAIL_RULE_IDS, type GuardrailPolicy } from "../../../apps/web/api/decoders";
import { APIProvider } from "../../api/APIProvider";
import { ProductionGuardrailsView } from "../guardrails/ProductionGuardrailsView";
import { createGatewayAPI, GatewayConflict, type GatewayAPI } from "./gateway-api";
import { GatewayActivityCard, GatewayPolicyCard, GatewayServersPanel, HostedGatewaySetupCard } from "./GatewayViews";

const environmentID = "pid_10000003-0000-4000-8000-000000000003";
const serverID = "pid_61000001-0000-4000-8000-000000000001";
const principalID = "pid_50000001-0000-4000-8000-000000000001";

function policy(version: number, changed: Partial<GatewayPolicy> = {}): GatewayPolicy {
  return { environment_id: environmentID, unapproved_servers: "allow", denied_tool_risks: [], requests_per_minute: 600, version, updated_at: version === 0 ? null : "2026-11-14T10:00:00.000000Z", gateway_enabled: true, ...changed };
}

function server(changed: Partial<MCPGatewayServer> = {}): MCPGatewayServer {
  return {
    id: serverID, name: "Tickets", upstream_url: "https://mcp.tickets.test/mcp", upstream_host: "mcp.tickets.test", gateway_path: `/api/v1/gateway/mcp/${serverID}`, identity: "host:mcp.tickets.test", approval: "approved", enabled: true,
    allowed_tools: [], denied_tools: ["delete_ticket"], tools: [{ name: "run_report", risk: "execute", last_seen_at: "2026-11-14T10:00:00.000000Z" }, { name: "search_tickets", risk: "read", last_seen_at: "2026-11-14T10:00:00.000000Z" }], tool_count: 2,
    last_activity_at: "2026-11-14T10:05:00.000000Z", version: 2, created_at: "2026-11-14T09:00:00.000000Z", updated_at: "2026-11-14T10:00:00.000000Z", ...changed,
  };
}

function decision(n: number, changed: Partial<GatewayDecision> = {}): GatewayDecision {
  return {
    id: `pid_6200000${n}-0000-4000-8000-00000000000${n}`, created_at: `2026-11-14T10:0${9 - n}:00.000000Z`, surface: "mcp", operation: "tools/call", direction: "response", decision: "block", reason: "guardrail",
    rules: [{ id: "injection.instruction_override", category: "prompt_injection", mode: "block", count: 1 }], bytes: 412, content_digest: `sha256:${"ab".repeat(32)}`, server_id: serverID, server_name: "Tickets",
    tool_name: "read_page", provider: null, model: null, agent_id: "support-agent", principal_id: principalID, ...changed,
  };
}

function fixtureAPI(overrides: Partial<GatewayAPI> = {}): GatewayAPI {
  return {
    getPolicy: async () => policy(0),
    savePolicy: async (input: GatewayPolicyInput, version: number) => policy(version + 1, input),
    listServers: async () => ({ items: [server()], gateway_enabled: true }),
    saveServer: async (id: string, input: MCPGatewayServerInput, version: number) => server({ id, gateway_path: `/api/v1/gateway/mcp/${id}`, name: input.name, upstream_url: input.upstream_url, enabled: input.enabled, allowed_tools: input.allowed_tools, denied_tools: input.denied_tools, version: version + 1 }),
    removeServer: async () => undefined,
    listActivity: async () => ({ items: [], next_cursor: null }),
    ...overrides,
  };
}

function response(status: number, body: unknown, headers: Record<string, string> = {}) {
  const result = new Response(status === 204 ? null : JSON.stringify(body), { status, headers: { "Content-Type": "application/json", ...headers } });
  return status < 400 ? { data: body, response: result } : { error: body, response: result };
}

describe("Hosted gateway policy", () => {
  it("edits the policy and saves it as a whole against the loaded version", async () => {
    const user = userEvent.setup();
    const savePolicy = vi.fn(fixtureAPI().savePolicy);
    render(<GatewayPolicyCard api={fixtureAPI({ savePolicy })} canWrite />);
    expect(await screen.findByText("Defaults")).toBeInTheDocument();
    const save = screen.getByRole("button", { name: "Save gateway policy" });
    expect(save).toBeDisabled();
    await user.selectOptions(screen.getByLabelText("Unapproved MCP servers"), "refuse");
    await user.click(screen.getByLabelText(/Execute \(runs code or commands\)/));
    await user.click(screen.getByLabelText(/Write \(changes something\)/));
    const rate = screen.getByLabelText("Requests per minute per token");
    await user.clear(rate);
    // A rate that is not a whole number in range cannot be saved.
    await user.type(rate, "12x");
    expect(save).toBeDisabled();
    expect(screen.getByText("Enter a whole number from 0 to 100,000.")).toBeInTheDocument();
    await user.clear(rate);
    await user.type(rate, "120");
    await user.click(save);
    await waitFor(() => expect(savePolicy).toHaveBeenCalledWith({ unapproved_servers: "refuse", denied_tool_risks: ["execute", "write"], requests_per_minute: 120 }, 0));
    expect(await screen.findByRole("status")).toHaveTextContent("Gateway policy saved as version 1.");
    expect(screen.getByText("Version 1")).toBeInTheDocument();
    expect(save).toBeDisabled();
  });

  it("shows the other person's policy after a conflict and applies nothing of the draft", async () => {
    const user = userEvent.setup();
    const getPolicy = vi.fn().mockResolvedValueOnce(policy(2)).mockResolvedValueOnce(policy(3, { unapproved_servers: "refuse" }));
    render(<GatewayPolicyCard api={fixtureAPI({ getPolicy, savePolicy: async () => { throw new GatewayConflict(); } })} canWrite />);
    await screen.findByText("Version 2");
    await user.click(screen.getByLabelText(/^Read$/));
    await user.click(screen.getByRole("button", { name: "Save gateway policy" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("changed by someone else");
    expect(screen.getByText("Version 3")).toBeInTheDocument();
    expect(screen.getByLabelText("Unapproved MCP servers")).toHaveValue("refuse");
    expect(screen.getByLabelText(/^Read$/)).not.toBeChecked();
  });

  it("is read-only without write access, and says when the deployment does not host the gateway", async () => {
    render(<GatewayPolicyCard api={fixtureAPI({ getPolicy: async () => policy(1, { gateway_enabled: false, denied_tool_risks: ["execute"] }) })} canWrite={false} />);
    expect(await screen.findByText("Gateway traffic is off")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Save gateway policy" })).not.toBeInTheDocument();
    expect(screen.getByLabelText("Unapproved MCP servers")).toBeDisabled();
    expect(screen.getByLabelText(/Execute \(runs code or commands\)/)).toBeChecked();
    expect(screen.getByText(/Managing workflows is required to change this policy/)).toBeInTheDocument();
  });

  it("offers a retry when the policy cannot be read", async () => {
    const user = userEvent.setup();
    const getPolicy = vi.fn().mockRejectedValueOnce(new Error("offline")).mockResolvedValueOnce(policy(0));
    render(<GatewayPolicyCard api={fixtureAPI({ getPolicy })} canWrite />);
    expect(await screen.findByRole("alert")).toHaveTextContent("Couldn’t load the gateway policy");
    await user.click(screen.getByRole("button", { name: "Retry" }));
    expect(await screen.findByText("Defaults")).toBeInTheDocument();
  });

  it("explains denied access without presenting an editable policy or a retry loop", async () => {
    const getPolicy = vi.fn().mockRejectedValue(new APIProductError(403, { code: "permission_denied", message: "Restricted", correlation_id: principalID, retryable: false }));
    render(<GatewayPolicyCard api={fixtureAPI({ getPolicy })} canWrite />);
    expect(await screen.findByRole("alert")).toHaveTextContent("Ask an administrator to check your access to this environment.");
    expect(screen.queryByRole("button", { name: "Retry" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Save gateway policy" })).toBeNull();
  });

  it("withdraws the policy editor when saving can’t confirm the active scope", async () => {
    const user = userEvent.setup();
    const getPolicy = vi.fn(fixtureAPI().getPolicy);
    const savePolicy = vi.fn().mockRejectedValue(new APIProductError(409, { code: "scope_stale", message: "Scope changed", correlation_id: principalID, retryable: true }));
    render(<GatewayPolicyCard api={fixtureAPI({ getPolicy, savePolicy })} canWrite />);
    await user.selectOptions(await screen.findByLabelText("Unapproved MCP servers"), "refuse");
    await user.click(screen.getByRole("button", { name: "Save gateway policy" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("couldn’t verify access to this environment");
    expect(screen.queryByRole("button", { name: "Save gateway policy" })).toBeNull();
    await user.click(screen.getByRole("button", { name: "Retry" }));
    expect(await screen.findByLabelText("Unapproved MCP servers")).toHaveValue("allow");
    expect(getPolicy).toHaveBeenCalledTimes(2);
  });
});

describe("MCP servers behind the hosted gateway", () => {
  it("explains how to get a server registered to a reader when traffic routes are disabled", async () => {
    render(<GatewayServersPanel api={fixtureAPI({ listServers: async () => ({ items: [], gateway_enabled: false }) })} canWrite={false} />);
    expect(await screen.findByText(/Ask an administrator to register/)).toBeVisible();
    expect(screen.getByRole("note")).toHaveTextContent("once an operator turns the gateway on");
    expect(screen.queryByText(/After the agent requests tools/)).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Register a server" })).not.toBeInTheDocument();
  });

  it("lists a server with the address for the agent, its registry decision and the tools seen", async () => {
    render(<GatewayServersPanel api={fixtureAPI()} canWrite origin="https://zasp.example" />);
    const table = await screen.findByRole("table", { name: "Gateway MCP servers" });
    const row = within(table).getAllByRole("row")[1];
    expect(within(row).getByText(`https://zasp.example/api/v1/gateway/mcp/${serverID}`)).toBeInTheDocument();
    expect(within(row).getByText("https://mcp.tickets.test/mcp")).toBeInTheDocument();
    expect(within(row).getByText("Approved")).toBeInTheDocument();
    expect(within(row).getByText("run_report · execute")).toBeInTheDocument();
    expect(within(row).getByText("Never: delete_ticket")).toBeInTheDocument();
    expect(within(row).getByText("2026-11-14T10:05:00.000000Z")).toBeInTheDocument();
  });

  it("registers a server and shows the gateway address to paste, without asking for a credential", async () => {
    const user = userEvent.setup();
    const saveServer = vi.fn(fixtureAPI().saveServer);
    render(<GatewayServersPanel api={fixtureAPI({ listServers: async () => ({ items: [], gateway_enabled: true }), saveServer })} canWrite origin="https://zasp.example" />);
    expect(await screen.findByRole("heading", { name: "Connect your first gateway server" })).toBeVisible();
    await user.click(screen.getByRole("button", { name: "Register a server" }));
    const form = screen.getByRole("group", { name: "Register an MCP server" });
    expect(within(form).queryByLabelText(/token|secret|password|credential/i)).not.toBeInTheDocument();
    const register = within(form).getByRole("button", { name: "Register" });
    await user.type(within(form).getByLabelText("Name"), "CRM");
    // An address with a key in its query is refused before it is sent.
    await user.type(within(form).getByLabelText("Server address (https)"), "https://mcp.crm.test/mcp?key=abc");
    expect(register).toBeDisabled();
    expect(within(form).getByText(/The server's token is not entered here/)).toBeInTheDocument();
    await user.clear(within(form).getByLabelText("Server address (https)"));
    await user.type(within(form).getByLabelText("Server address (https)"), "http://mcp.crm.test/mcp");
    expect(register).toBeDisabled();
    await user.clear(within(form).getByLabelText("Server address (https)"));
    await user.type(within(form).getByLabelText("Server address (https)"), "https://mcp.crm.test/mcp");
    await user.type(within(form).getByLabelText("These tools may never be called"), "delete_account, export_all");
    await user.type(within(form).getByLabelText("Only these tools may be called (empty: every tool)"), "delete_account");
    expect(within(form).getByText("A tool cannot be on both lists.")).toBeInTheDocument();
    await user.clear(within(form).getByLabelText("Only these tools may be called (empty: every tool)"));
    await user.click(register);
    await waitFor(() => expect(saveServer).toHaveBeenCalledTimes(1));
    const [id, input, version] = saveServer.mock.calls[0];
    expect(id).toMatch(/^pid_[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
    expect(input).toEqual({ name: "CRM", upstream_url: "https://mcp.crm.test/mcp", enabled: true, allowed_tools: [], denied_tools: ["delete_account", "export_all"] });
    expect(version).toBe(0);
    expect(await screen.findByRole("status")).toHaveTextContent(`CRM is registered. Put https://zasp.example/api/v1/gateway/mcp/${id} in the agent's MCP configuration`);
  });

  it("changes and removes a server against the version it shows", async () => {
    const user = userEvent.setup();
    const saveServer = vi.fn(fixtureAPI().saveServer);
    const removeServer = vi.fn(async () => undefined);
    render(<GatewayServersPanel api={fixtureAPI({ saveServer, removeServer })} canWrite origin="https://zasp.example" />);
    await user.click(await screen.findByRole("button", { name: "Change Tickets" }));
    const form = screen.getByRole("group", { name: "Change the MCP server" });
    expect(within(form).getByLabelText("Server address (https)")).toHaveValue("https://mcp.tickets.test/mcp");
    await user.click(within(form).getByLabelText(/Enabled/));
    await user.click(within(form).getByRole("button", { name: "Save server" }));
    await waitFor(() => expect(saveServer).toHaveBeenCalledWith(serverID, { name: "Tickets", upstream_url: "https://mcp.tickets.test/mcp", enabled: false, allowed_tools: [], denied_tools: ["delete_ticket"] }, 2));
    await user.click(await screen.findByRole("button", { name: "Remove Tickets" }));
    await waitFor(() => expect(removeServer).toHaveBeenCalledWith(serverID, 2));
    expect(await screen.findByRole("status")).toHaveTextContent("Its decision records are kept.");
  });

  it("is read-only without write access and says when the gateway is not hosted", async () => {
    render(<GatewayServersPanel api={fixtureAPI({ listServers: async () => ({ items: [server()], gateway_enabled: false }) })} canWrite={false} />);
    await screen.findByRole("table", { name: "Gateway MCP servers" });
    expect(screen.getByText(/does not host the gateway's traffic routes yet/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Register a server" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Remove Tickets" })).not.toBeInTheDocument();
  });
});

describe("Gateway activity", () => {
  const model = decision(2, { surface: "llm", operation: "chat.completions", direction: "request", decision: "redact", rules: [{ id: "pii.email", category: "sensitive_data", mode: "redact", count: 2 }], server_id: null, server_name: null, tool_name: null, provider: "openai", model: "gpt-test" });

  it("shows decision summaries and keeps technical metadata in the drawer", async () => {
    const user = userEvent.setup();
    render(<GatewayActivityCard api={fixtureAPI({ listActivity: async () => ({ items: [decision(1), model], next_cursor: null }) })} />);
    const table = await screen.findByRole("table", { name: "Gateway activity" });
    const rows = within(table).getAllByRole("row");
    expect(rows).toHaveLength(3);
    const inspect = within(rows[1]).getByRole("button", { name: "View decision for Tickets · read_page" });
    expect(within(rows[1]).getByText("Blocked")).toBeVisible();
    expect(within(rows[1]).getByText("Guardrail rule")).toBeInTheDocument();
    expect(within(rows[2]).getByRole("button", { name: "View decision for openai · gpt-test" })).toBeInTheDocument();
    expect(within(rows[2]).getByText("Redacted")).toBeVisible();
    expect(within(table).queryByText("injection.instruction_override")).toBeNull();
    await user.click(inspect);
    const details = screen.getByRole("dialog", { name: "Gateway decision" });
    expect(within(details).getByText("injection.instruction_override")).toBeVisible();
    expect(within(details).getByText("1 match · Block")).toBeVisible();
    expect(within(details).getByText("412 bytes")).toBeVisible();
    await user.click(within(details).getByText("Record metadata"));
    expect(within(details).getByText(`sha256:${"ab".repeat(32)}`)).toBeVisible();
    await user.keyboard("{Escape}");
    expect(inspect).toHaveFocus();
  });

  it("filters decisions and loads an older page with the current cursor", async () => {
    const user = userEvent.setup();
    const listActivity = vi.fn(async (filter: { before?: string; decision?: string }) => filter.before ? { items: [decision(3, { decision: "allow", reason: "none", rules: [] })], next_cursor: null }
      : filter.decision === "block" ? { items: [decision(1)], next_cursor: null } : { items: [decision(1), model], next_cursor: model.id });
    render(<GatewayActivityCard api={fixtureAPI({ listActivity })} />);
    await user.click(await screen.findByRole("button", { name: "Load older decisions" }));
    await waitFor(() => expect(within(screen.getByRole("table", { name: "Gateway activity" })).getAllByRole("row")).toHaveLength(4));
    expect(listActivity).toHaveBeenLastCalledWith({ limit: 25, before: model.id }, expect.any(AbortSignal));
    expect(screen.queryByRole("button", { name: "Load older decisions" })).not.toBeInTheDocument();
    await user.selectOptions(screen.getByLabelText("Decision"), "block");
    await waitFor(() => expect(listActivity).toHaveBeenLastCalledWith({ decision: "block", limit: 25 }, expect.anything()));
    await waitFor(() => expect(within(screen.getByRole("table", { name: "Gateway activity" })).getAllByRole("row")).toHaveLength(2));
  });

  it("links to setup for new activity, clears no-match filters and retries an unavailable read", async () => {
    const user = userEvent.setup();
    const onOpenSetup = vi.fn();
    const { unmount } = render(<GatewayActivityCard api={fixtureAPI()} onOpenSetup={onOpenSetup} />);
    expect(await screen.findByText("No gateway activity yet")).toBeVisible();
    await user.click(screen.getByRole("button", { name: "View gateway setup" }));
    expect(onOpenSetup).toHaveBeenCalledOnce();
    await user.selectOptions(screen.getByLabelText("Traffic"), "mcp");
    expect(await screen.findByText("No matching decisions")).toBeVisible();
    expect(screen.queryByRole("button", { name: "View gateway setup" })).toBeNull();
    await user.click(screen.getByRole("button", { name: "Clear filters" }));
    expect(await screen.findByText("No gateway activity yet")).toBeVisible();
    unmount();
    const listActivity = vi.fn<GatewayAPI["listActivity"]>().mockRejectedValueOnce(new Error("offline"))
      .mockResolvedValue({ items: [], next_cursor: null });
    render(<GatewayActivityCard api={fixtureAPI({ listActivity })} />);
    expect(await screen.findByRole("alert")).toHaveTextContent("Couldn’t load gateway activity");
    await user.click(screen.getByRole("button", { name: "Retry activity" }));
    expect(await screen.findByText("No gateway activity yet")).toBeVisible();
  });

  it("retains the current results on a failed older page and discards a pending retry when filters change", async () => {
    const user = userEvent.setup();
    let completeOlder: (page: Awaited<ReturnType<GatewayAPI["listActivity"]>>) => void = () => {};
    let pageSignal: AbortSignal | undefined;
    const initial = decision(1);
    const listActivity = vi.fn<GatewayAPI["listActivity"]>().mockResolvedValueOnce({ items: [initial], next_cursor: initial.id })
      .mockRejectedValueOnce(new APIProductError(503, {
        code: "service_unavailable", message: "Gateway activity temporarily unavailable", correlation_id: principalID, retryable: true,
      }))
      .mockImplementationOnce((_params, signal) => {
        pageSignal = signal;
        return new Promise(resolve => { completeOlder = resolve; });
      }).mockResolvedValue({ items: [], next_cursor: null });
    render(<GatewayActivityCard api={fixtureAPI({ listActivity })} />);
    await user.click(await screen.findByRole("button", { name: "Load older decisions" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("The current results are still shown.");
    expect(screen.getByRole("table", { name: "Gateway activity" })).toBeVisible();
    await user.click(screen.getByRole("button", { name: "Retry older decisions" }));
    await user.selectOptions(screen.getByLabelText("Traffic"), "llm");
    expect(await screen.findByText("No matching decisions")).toBeVisible();
    expect(pageSignal?.aborted).toBe(true);
    await act(async () => completeOlder({ items: [decision(2)], next_cursor: null }));
    expect(screen.queryByRole("table", { name: "Gateway activity" })).toBeNull();
  });

  it.each([
    [409, "authorization_changed"],
    [409, "scope_stale"],
    [409, "authorization_pending"],
    [503, "authorization_unavailable"],
    [503, "authorization_pending"],
    [401, "authentication_required"],
    [403, "request_forbidden"],
  ] as const)("clears rows and the open decision when paging returns %s %s", async (status, code) => {
    const user = userEvent.setup();
    const initial = decision(1);
    const older = Promise.withResolvers<Awaited<ReturnType<GatewayAPI["listActivity"]>>>();
    const listActivity = vi.fn<GatewayAPI["listActivity"]>()
      .mockResolvedValueOnce({ items: [initial], next_cursor: initial.id })
      .mockImplementationOnce(() => older.promise)
      .mockResolvedValue({ items: [model], next_cursor: null });
    render(<GatewayActivityCard api={fixtureAPI({ listActivity })} />);
    await user.click(await screen.findByRole("button", { name: "Load older decisions" }));
    await user.click(screen.getByRole("button", { name: "View decision for Tickets · read_page" }));
    expect(screen.getByRole("dialog", { name: "Gateway decision" })).toBeVisible();

    const restricted = status === 401 || status === 403;
    await act(async () => older.reject(new APIProductError(status, {
      code, message: "Activity authorization could not be confirmed", correlation_id: principalID, retryable: !restricted,
    })));
    expect(screen.getByRole("alert")).toHaveTextContent(restricted ? "Gateway activity is restricted" : "Couldn’t load gateway activity");
    expect(screen.queryByRole("table", { name: "Gateway activity", hidden: true })).toBeNull();
    expect(screen.queryByRole("dialog", { name: "Gateway decision" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Retry older decisions" })).toBeNull();
    const retry = screen.queryByRole("button", { name: "Retry activity" });
    if (restricted) {
      expect(retry).toBeNull();
    } else {
      await user.click(screen.getByRole("button", { name: "Retry activity" }));
      expect(await screen.findByRole("button", { name: "View decision for openai · gpt-test" })).toBeVisible();
      expect(listActivity).toHaveBeenLastCalledWith({ limit: 25 }, expect.any(AbortSignal));
    }
  });
});

describe("Hosted gateway on the Guardrails page", () => {
  it("shows the gateway's policy, the setup and the activity beside the guardrail rules", { timeout: 15_000 }, async () => {
    const guardrails: GuardrailPolicy = { environment_id: environmentID, version: 0, updated_at: null, rules: GUARDRAIL_RULE_IDS.map((id) => {
      const injection = id.startsWith("injection.");
      return { id, category: injection ? "prompt_injection" as const : "sensitive_data" as const, description: `Matches ${id}`, mode: injection ? "block" as const : "redact" as const, default_mode: injection ? "block" as const : "redact" as const, redactable: !injection };
    }) };
    const getPolicy = vi.fn(fixtureAPI().getPolicy);
    const listActivity = vi.fn(fixtureAPI().listActivity);
    const onNavigate = vi.fn();
    const user = userEvent.setup();
    render(<APIProvider client={{} as APIClient}><ProductionGuardrailsView canWrite api={{ getPolicy: async () => guardrails, savePolicy: async () => guardrails }} gatewayAPI={fixtureAPI({ getPolicy, listActivity })} origin="https://zasp.example" onNavigate={onNavigate} /></APIProvider>);
    expect(await screen.findByRole("table", { name: "Guardrail rules" })).toBeVisible();
    expect(getPolicy).not.toHaveBeenCalled();
    expect(listActivity).not.toHaveBeenCalled();
    await user.click(await screen.findByRole("tab", { name: "Hosted gateway" }));
    expect(await screen.findByRole("heading", { name: "Hosted gateway policy" })).toBeInTheDocument();
    expect(getPolicy).toHaveBeenCalledOnce();
    expect(listActivity).not.toHaveBeenCalled();
    await user.click(screen.getByRole("tab", { name: "Activity" }));
    expect(screen.getByRole("heading", { name: "Gateway activity" })).toBeInTheDocument();
    await user.click(await screen.findByRole("button", { name: "View gateway setup" }));
    expect(screen.getByRole("tab", { name: "Set up" })).toHaveAttribute("aria-selected", "true");
    expect(screen.getByRole("button", { name: "Hosted gateway" })).toHaveAttribute("aria-expanded", "true");
    expect(screen.getByLabelText("MCP configuration example")).not.toBeVisible();
    await user.click(screen.getByText("Show MCP configuration"));
    expect(screen.getByLabelText("MCP configuration example")).toHaveTextContent("https://zasp.example/api/v1/gateway/mcp/<gateway server id>");
    expect(screen.getByLabelText("MCP configuration example")).toHaveTextContent("X-Zasp-Upstream-Authorization");
    await user.click(screen.getByRole("button", { name: "Open Gateway servers" }));
    expect(onNavigate).toHaveBeenCalledWith("/inventory/tools?tab=gateway");
    await user.selectOptions(screen.getByRole("combobox", { name: "Traffic to route" }), "model");
    expect(screen.queryByLabelText("MCP configuration example")).toBeNull();
    expect(screen.getByLabelText("Model SDK configuration example")).toHaveTextContent("https://zasp.example/api/v1/gateway/llm/v1");
    await user.selectOptions(screen.getByRole("combobox", { name: "Traffic to route" }), "messages");
    expect(screen.getByLabelText("Model SDK configuration example")).toHaveTextContent('base_url = "https://zasp.example/api/v1/gateway/llm"');
  });

  it("offers only the setup destinations available to the operator", () => {
    const links = render(<HostedGatewaySetupCard origin="https://zasp.example" openTools={vi.fn()} />);
    expect(screen.getByText(/Ask your API Access administrator/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Open API Access" })).toBeNull();
    expect(screen.getByRole("button", { name: "Open Gateway servers" })).toBeInTheDocument();
    links.rerender(<HostedGatewaySetupCard origin="https://zasp.example" openAPIAccess={vi.fn()} />);
    expect(screen.getByRole("button", { name: "Open API Access" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Open Gateway servers" })).toBeNull();
  });
});

describe("gateway API client", () => {
  const policyBody = policy(4, { unapproved_servers: "refuse" });
  it("loads compressed defaults and saves the first policy with the strong zero version precondition", async () => {
    const defaults = policy(0, { gateway_enabled: false });
    const input: GatewayPolicyInput = { unapproved_servers: "refuse", denied_tool_risks: [], requests_per_minute: 0 };
    const first = policy(1, { ...input, gateway_enabled: false });
    const metadata = { "Cache-Control": "private, no-store, max-age=0", "Content-Encoding": "br" };
    const GET = vi.fn(async () => response(200, defaults, { ETag: 'W/"0"', ...metadata }));
    const PUT = vi.fn(async () => response(200, first, { ETag: 'W/"1"', ...metadata }));
    const api = createGatewayAPI({ GET, PUT } as unknown as APIClient, environmentID);

    await expect(api.getPolicy()).resolves.toEqual(defaults);
    await expect(api.savePolicy(input, defaults.version)).resolves.toEqual(first);
    expect(PUT).toHaveBeenCalledWith("/api/v1/gateway/policy", {
      body: input,
      params: { header: { "If-Match": '"0"', "Idempotency-Key": expect.any(String) } },
    });
  });

  it.each([
    [403, "plan_required"],
    [409, "scope_stale"],
    [409, "authorization_changed"],
  ] as const)("preserves the typed %s %s response when a policy save cannot proceed", async (status, code) => {
    const problem = { code, message: "The request could not proceed", correlation_id: principalID, retryable: status === 409 };
    const PUT = vi.fn(async () => response(status, problem));
    const api = createGatewayAPI({ PUT } as unknown as APIClient);

    await expect(api.savePolicy({ unapproved_servers: "refuse", denied_tool_risks: [], requests_per_minute: 0 }, 0)).rejects.toMatchObject({
      name: "APIProductError", status, product: problem,
    });
  });

  it("reads and saves the policy with its version, and reports a conflict", async () => {
    const GET = vi.fn(async () => response(200, policy(3), { ETag: '"3"', "Cache-Control": "no-store" }));
    const PUT = vi.fn(async () => response(200, policyBody, { ETag: '"4"', "Cache-Control": "no-store" }));
    const api = createGatewayAPI({ GET, PUT } as unknown as APIClient);
    expect((await api.getPolicy()).version).toBe(3);
    const saved = await api.savePolicy({ unapproved_servers: "refuse", denied_tool_risks: [], requests_per_minute: 600 }, 3);
    expect(saved.version).toBe(4);
    const [path, options] = PUT.mock.calls[0] as unknown as [string, { params: { header: Record<string, string> }; body: unknown }];
    expect(path).toBe("/api/v1/gateway/policy");
    expect(options.params.header["If-Match"]).toBe('"3"');
    expect(options.params.header["Idempotency-Key"]).toMatch(/^[A-Za-z0-9_-]{16,}$/);
    expect(options.body).toEqual({ unapproved_servers: "refuse", denied_tool_risks: [], requests_per_minute: 600 });
    // A saved policy that is not the one sent is not accepted.
    await expect(api.savePolicy({ unapproved_servers: "allow", denied_tool_risks: [], requests_per_minute: 600 }, 3)).rejects.toThrow("different policy");
    PUT.mockResolvedValueOnce(response(409, { code: "operation_conflict", message: "Operation conflicted", correlation_id: principalID, retryable: false }) as never);
    await expect(api.savePolicy({ unapproved_servers: "refuse", denied_tool_risks: [], requests_per_minute: 600 }, 3)).rejects.toBeInstanceOf(GatewayConflict);
    GET.mockResolvedValueOnce(response(200, policy(3), { ETag: '"2"', "Cache-Control": "no-store" }) as never);
    await expect(api.getPolicy()).rejects.toThrow("invalid version metadata");
  });

  it("registers, removes and lists with exact evidence", async () => {
    const created = server({ version: 1 });
    const PUT = vi.fn(async () => response(201, created, { ETag: '"1"' }));
    const DELETE = vi.fn(async () => response(204, undefined));
    const GET = vi.fn(async (path: string) => path === "/api/v1/gateway/activity" ? response(200, { items: [decision(1)], next_cursor: null }) : response(200, { items: [created], gateway_enabled: true }));
    const api = createGatewayAPI({ GET, PUT, DELETE } as unknown as APIClient);
    const input = { name: "Tickets", upstream_url: "https://mcp.tickets.test/mcp", enabled: true, allowed_tools: [], denied_tools: ["delete_ticket"] };
    expect((await api.saveServer(serverID, input, 0)).gateway_path).toBe(`/api/v1/gateway/mcp/${serverID}`);
    const [path, options] = PUT.mock.calls[0] as unknown as [string, { params: { path: { id: string }; header: Record<string, string> } }];
    expect(path).toBe("/api/v1/gateway/mcp-servers/{id}");
    expect(options.params.path.id).toBe(serverID);
    expect(options.params.header["If-Match"]).toBe('"0"');
    await expect(api.saveServer(serverID, { ...input, name: "Other" }, 0)).rejects.toThrow("different server");
    await api.removeServer(serverID, 1);
    expect((DELETE.mock.calls[0] as unknown as [string, { params: { header: Record<string, string> } }])[1].params.header["If-Match"]).toBe('"1"');
    await expect(api.removeServer(serverID, 0)).rejects.toThrow("Invalid gateway version");
    expect((await api.listServers()).items).toHaveLength(1);
    expect((await api.listActivity({ surface: "mcp", serverID, agentID: "support-agent", limit: 10 })).items).toHaveLength(1);
    expect((GET.mock.calls.at(-1) as unknown as [string, { params: { query: unknown } }])[1].params.query).toEqual({ limit: 10, surface: "mcp", server_id: serverID, agent_id: "support-agent" });
    GET.mockResolvedValueOnce(response(200, { items: [decision(1), decision(2)], next_cursor: null }) as never);
    await expect(api.listActivity({ limit: 1 })).rejects.toThrow("more records than asked for");
  });
});
