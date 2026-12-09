import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, expect, it, vi } from "vitest";
import { ZaspProductionApp } from "./ZaspProductionApp";
import { APIProvider } from "../api/APIProvider";
import { SessionProvider, useSession } from "../auth/SessionProvider";

const org="pid_10000001-0000-4000-8000-000000000001", workspace="pid_10000002-0000-4000-8000-000000000002", environment="pid_10000003-0000-4000-8000-000000000003", principal="pid_10000004-0000-4000-8000-000000000004", second="pid_10000005-0000-4000-8000-000000000005";
const json=(body:unknown,status=200)=>new Response(JSON.stringify(body),{status,headers:{"Content-Type":"application/json","Cache-Control":"no-store"}});
const bootstrap=(capabilities:string[], active=environment)=>({principal:{id:principal,organization_id:org,organization_reference:"organization-postlogin",member_reference:"member-postlogin",role:"security_admin",active:true},organization_id:org,workspace_id:workspace,environment_id:active,permissions:[],capabilities,csrf_token:"c".repeat(32),fresh_auth_expires_at:new Date(Date.now()+240_000).toISOString(),correlation_id:principal});
const emptyPage=()=>json({items:[],page_info:{has_more:false,next_cursor:null}});
afterEach(()=>{vi.useRealTimers();vi.unstubAllGlobals();window.history.replaceState({},"","/");});

function expectAutomaticSignIn() {
  expect(within(screen.getByRole("status")).getByRole("heading", { name: "Logging in" })).toBeVisible();
  expect(screen.queryByRole("button", { name: /retry/i })).not.toBeInTheDocument();
  expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  expect(screen.queryByText(/authorization pending|applying your access|retry automatically|retrying the authenticated session/i)).not.toBeInTheDocument();
}

it.each([
  ["/protect/approvals", "Security Agent approvals", "/api/v1/security-agent-approvals"],
  ["/protect/security-agents", "Security agents", "/api/v1/security-agents"],
])("keeps the %s page identifiable during a failed read and retry", async (route, title, failingPath) => {
  window.history.replaceState({}, "", route);
  let available = false;
  const reads: string[] = [];
  vi.stubGlobal("fetch", async (request: Request) => {
    const path = new URL(request.url).pathname;
    if (path === "/api/v1/session/bootstrap") return json(bootstrap(["security-agents.read"]));
    if (path.startsWith("/api/v1/security-agent")) reads.push(path);
    if (path === failingPath && !available) {
      return json({ code: "unavailable", message: "Try again", correlation_id: principal, retryable: true }, 503);
    }
    if (path === "/api/v1/security-agents") return emptyPage();
    return json({ items: [] });
  });
  render(<ZaspProductionApp />);
  expect(await screen.findByRole("alert")).toHaveTextContent(`${title} could not be loaded`);
  expect(screen.getByRole("heading", { level: 1, name: title })).toBeVisible();
  available = true;
  const retry = screen.getByRole("button", { name: "Retry" });
  expect(retry).toHaveClass("button--primary");
  await userEvent.click(retry);
  const empty = route === "/protect/approvals" ? "No pending approvals" : "No Security Agent definitions";
  expect(await screen.findByText(empty)).toBeVisible();
  expect(screen.getByRole("heading", { level: 1, name: title })).toBeVisible();
  if (route === "/protect/approvals") expect(reads).toEqual([failingPath, failingPath]);
}, 10_000);

const executionControls = {
  global: { target: "global", action_key: "*", enabled: true, version: 1 },
  environment: { target: "environment", action_key: "*", enabled: false, version: 0 },
  actions: ["attach_bedrock_guardrail", "create_evidence_export", "create_temporary_policy", "detach_role_administrator_policy",
    "isolate_session", "rerun_test", "revoke_integration_connection", "run_test", "start_attack_lab", "update_finding_response"].map(action_key => ({
    target: "action", action_key, enabled: false, version: 0,
  })),
};

it("keeps available Security Agent tabs usable when execution controls fail", async () => {
  window.history.replaceState({}, "", "/protect/security-agents");
  let controlsAvailable = false;
  let definitionReads = 0;
  let controlReads = 0;
  vi.stubGlobal("fetch", async (request: Request) => {
    const path = new URL(request.url).pathname;
    if (path === "/api/v1/session/bootstrap") return json(bootstrap(["security-agents.read", "security-agents.write", "security-agents.catalog.read", "security-agents.controls.manage"]));
    if (path === "/api/v1/security-agents") { definitionReads++; return emptyPage(); }
    if (path === "/api/v1/security-agent-execution-controls") {
      controlReads++;
      return controlsAvailable ? json(executionControls) : json({ code: "unavailable", message: "Try again", correlation_id: principal, retryable: true }, 503);
    }
    return json({ items: [] });
  });
  render(<ZaspProductionApp />);
  expect(await screen.findByText("No Security Agent definitions")).toBeVisible();
  expect(await screen.findByRole("button", { name: "Create Security Agent" })).toHaveClass("button--primary");
  await userEvent.click(screen.getByRole("tab", { name: /Runs/ }));
  expect(await screen.findByText("No Security Agent runs")).toBeVisible();
  expect(screen.queryByRole("button", { name: "Create Security Agent" })).not.toBeInTheDocument();
  await userEvent.click(screen.getByRole("tab", { name: "Execution controls" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("Execution controls could not be loaded.");
  controlsAvailable = true;
  await userEvent.click(screen.getByRole("button", { name: "Retry" }));
  const control = await screen.findByRole("button", { name: "Enable attach Bedrock guardrail" });
  expect(within(control.closest("li")!).getByText("Disabled")).toBeVisible();
  expect(screen.queryByRole("alert")).toBeNull();
  expect(controlReads).toBe(2);
  expect(definitionReads).toBe(1);
});

it.each([false,true])("keeps a permitted Security Agent visible with catalog authority %s",async(catalogAllowed)=>{
  window.history.replaceState({},"","/protect/security-agents");
  const catalogReads:string[]=[];
  const id="pid_40000001-0000-4000-8000-000000000001";
  const definition={id,name:"Resource-only response",trigger_kind:"finding",trigger_source:"credential",environment_ids:[environment],autonomy:"supervised",max_steps:10,max_duration_seconds:900,temporary_policy_seconds:3600,ai_token_budget:4000,concurrency_limit:2,allowed_actions:["update_finding_response"],verification_kind:"finding_state",definition_version:1,enabled:false};
  vi.stubGlobal("fetch",async(request:Request)=>{
    const path=new URL(request.url).pathname;
    if(path==="/api/v1/session/bootstrap")return json(bootstrap(["security-agents.read","security-agents.write",...(catalogAllowed?["security-agents.catalog.read"]:[])]));
    if(path==="/api/v1/workflow-mutation-receipts")return json({items:[]});
    if(path==="/api/v1/security-agents")return json({items:[definition],page_info:{has_more:false,next_cursor:null}});
    if(path===`/api/v1/security-agents/${id}`)return new Response(JSON.stringify(definition),{headers:{"Content-Type":"application/json","Cache-Control":"no-store",ETag:'"1"'}});
    if(path===`/api/v1/security-agents/${id}/activation`)return json({id,activation:"draft",enabled:false,version:1});
    if(path==="/api/v1/security-agent-runs"||path==="/api/v1/security-agent-approvals")return json({items:[]});
    if(path==="/api/v1/security-agent-templates"||path==="/api/v1/security-actions"){
      catalogReads.push(path);
      return catalogAllowed?json({items:[]}):json({code:"request_forbidden",message:"Environment catalog denied",correlation_id:principal,retryable:false},403);
    }
    throw Error(`Unexpected resource-only request ${path}`);
  });
  render(<ZaspProductionApp/>);
  const open=await screen.findByRole("button",{name:"Open Resource-only response"});
  if(catalogAllowed)expect(screen.getByRole("button",{name:"Create Security Agent"})).toBeVisible();
  else expect(screen.queryByRole("button",{name:"Create Security Agent"})).not.toBeInTheDocument();
  await userEvent.click(open);
  expect(await screen.findByLabelText("Definition name")).toHaveValue("Resource-only response");
  expect(screen.getByRole("button",{name:"Delete definition"})).toBeEnabled();
  if(catalogAllowed){expect(catalogReads.sort()).toEqual(["/api/v1/security-actions","/api/v1/security-agent-templates"].sort());}
  else{expect(catalogReads).toEqual([]);expect(screen.queryByRole("button",{name:"Create Security Agent"})).not.toBeInTheDocument();expect(screen.getAllByText(/Environment catalog access is unavailable/).length).toBeGreaterThan(0);expect(screen.queryByText("This server does not support the configured actions.")).not.toBeInTheDocument();}
});

it.each([false,true])("uses scoped execution-control capability, not organization identity authority (%s)",async(scoped)=>{
  window.history.replaceState({},"","/protect/security-agents");
  let controlReads=0;
  vi.stubGlobal("fetch",async(request:Request)=>{
    const path=new URL(request.url).pathname;
    if(path==="/api/v1/session/bootstrap")return json(bootstrap(["security-agents.read",scoped?"security-agents.controls.manage":"identity.manage"]));
    if(path==="/api/v1/workflow-mutation-receipts")return json({items:[]});
    if(path==="/api/v1/security-agent-execution-controls"){
      controlReads++;
      return new Response(JSON.stringify({global:{target:"global",action_key:"*",enabled:true,version:1},environment:{target:"environment",action_key:"*",enabled:true,version:1},actions:["create_evidence_export","create_temporary_policy","isolate_session","rerun_test","revoke_integration_connection","run_test","start_attack_lab","update_finding_response"].map(action_key=>({target:"action",action_key,enabled:true,version:1}))}),{headers:{"Content-Type":"application/json","Cache-Control":"no-store"}});
    }
    if(path==="/api/v1/security-agents")return emptyPage();
    if(path.startsWith("/api/v1/security-agent")||path==="/api/v1/security-actions")return json({items:[]});
    throw Error(`Unexpected controls request ${path}`);
  });
  render(<ZaspProductionApp/>);
  await screen.findByRole("heading",{name:"Security agents"});
  if(scoped)expect(await screen.findByRole("tab",{name:"Execution controls"})).toBeVisible();
  else await waitFor(()=>expect(screen.queryByText("Loading Security Agents…")).not.toBeInTheDocument());
  expect(controlReads).toBe(scoped?1:0);
  if(!scoped)expect(screen.queryByText("Execution controls")).not.toBeInTheDocument();
});

function PolicyRefreshConsumer(){const session=useSession();return <><span>{session.status === "error" ? session.retryReason : session.status}</span>{session.hasCapability("findings.read")&&<span>Current findings access</span>}<button onClick={()=>void session.retry()}>Refresh policy</button></>;}
it("withdraws earlier capabilities on pending rebootstrap and recovers with current denial",async()=>{
  let phase=0;
  vi.stubGlobal("fetch",async(request:Request)=>{
    expect(new URL(request.url).pathname).toBe("/api/v1/session/bootstrap");
    if(phase===1)return json({code:"authorization_pending",message:"Projection pending",correlation_id:principal,retryable:true},409);
    return json(bootstrap(phase===0?["findings.read"]:[]));
  });
  render(<APIProvider><SessionProvider><PolicyRefreshConsumer/></SessionProvider></APIProvider>);
  expect(await screen.findByText("Current findings access")).toBeVisible();
  phase=1;await userEvent.click(screen.getByRole("button",{name:"Refresh policy"}));
  expect(await screen.findByText("pending")).toBeVisible();expect(screen.queryByText("Current findings access")).not.toBeInTheDocument();
  phase=2;await userEvent.click(screen.getByRole("button",{name:"Refresh policy"}));
  expect(await screen.findByText("authenticated")).toBeVisible();expect(screen.queryByText("Current findings access")).not.toBeInTheDocument();
});

it("shows the same login screen through pending authorization and a temporary outage before recovering",async()=>{
  vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
  let phase=0,switched=false;
  let releaseOutage!: () => void;
  const outage = new Promise<void>((resolve) => { releaseOutage = resolve; });
  vi.stubGlobal("fetch",async(request:Request)=>{
    const path=new URL(request.url).pathname;
    if(path==="/api/v1/session/bootstrap"){
      if(phase===0)return json({code:"authorization_pending",message:"Projection pending",correlation_id:principal,retryable:true},409);
      if(phase===1){
        await outage;
        return json({code:"authorization_unavailable",message:"Authorization unavailable",correlation_id:principal,retryable:true},503);
      }
      return json(bootstrap(switched?["scope.switch","findings.read"]:["scope.switch"],switched?second:environment));
    }
    if(path==="/api/v1/session/scopes")return json({items:[{organization_id:org,workspace_id:workspace,environment_id:environment,label:"Original"},{organization_id:org,workspace_id:workspace,environment_id:second,label:"Second"}]});
    if(path==="/api/v1/session/scope"){expect(request.method).toBe("PUT");expect(request.headers.get("X-CSRF-Token")).toBe("c".repeat(32));expect(await request.json()).toEqual({workspace_id:workspace,environment_id:second});switched=true;return new Response(null,{status:204});}
    if(path==="/api/v1/workflow-mutation-receipts")return json({items:[]});
    if(path==="/api/v1/findings")return emptyPage();
    throw Error(`Unexpected post-login request ${path}`);
  });
  await act(async () => { render(<ZaspProductionApp />); });
  expectAutomaticSignIn();
  expect(screen.queryByRole("navigation",{name:"Main navigation"})).not.toBeInTheDocument();
  phase=1;
  await act(async () => { await vi.advanceTimersByTimeAsync(200); });
  expectAutomaticSignIn();
  await act(async () => { releaseOutage(); });
  expectAutomaticSignIn();
  phase=2;
  await act(async () => { await vi.advanceTimersByTimeAsync(2_000); });
  expect(screen.getByRole("heading",{name:"No product capabilities"})).toBeVisible();
  await act(async () => { fireEvent.change(screen.getByRole("combobox",{name:"Authorized scope"}), { target: { value: `${workspace}/${second}` } }); });
  expect(screen.getByRole("link",{name:"Findings"})).toBeVisible();
  expect(screen.queryByRole("link",{name:"Agents"})).not.toBeInTheDocument();
  expect(screen.getByRole("combobox",{name:"Authorized scope"})).toHaveValue(`${workspace}/${second}`);
});

it.each([
  { code: "authorization_changed", status: 409, failedRead: "bootstrap" },
  { code: "authorization_unavailable", status: 503, failedRead: "bootstrap" },
  { code: "provider_unavailable", status: 503, failedRead: "scopes" },
])("automatically reloads the session after $code on $failedRead", async ({ code, status, failedRead }) => {
  vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
  let failures = 0;
  vi.stubGlobal("fetch", async (request: Request) => {
    const route = new URL(request.url).pathname;
    expect(request.method).toBe("GET");
    if (route === `/api/v1/session/${failedRead}` && failures++ === 0) {
      return json({ code, message: "Try again", correlation_id: principal, retryable: true }, status);
    }
    if (route === "/api/v1/session/bootstrap") return json(bootstrap(["scope.switch"]));
    if (route === "/api/v1/session/scopes") return json({ items: [
      { organization_id: org, workspace_id: workspace, environment_id: environment, label: "Production" },
    ] });
    throw Error(`Unexpected request ${route}`);
  });
  await act(async () => { render(<ZaspProductionApp />); });
  expectAutomaticSignIn();
  expect(screen.queryByRole("combobox", { name: "Authorized scope" })).not.toBeInTheDocument();
  await act(async () => { await vi.advanceTimersByTimeAsync(2_000); });
  expect(screen.getByRole("heading", { name: "No product capabilities" })).toBeVisible();
  expect(failures).toBe(2);
});

it("automatically reloads the session after the transport times out", async () => {
  vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
  let reads = 0;
  vi.stubGlobal("fetch", (request: Request) => {
    expect(new URL(request.url).pathname).toBe("/api/v1/session/bootstrap");
    expect(request.method).toBe("GET");
    if (++reads === 1) {
      return new Promise<Response>((_, reject) => {
        request.signal.addEventListener("abort", () => reject(request.signal.reason), { once: true });
      });
    }
    return Promise.resolve(json(bootstrap([])));
  });
  await act(async () => { render(<ZaspProductionApp />); });
  expectAutomaticSignIn();
  await act(async () => { await vi.advanceTimersByTimeAsync(10_000); });
  expectAutomaticSignIn();
  await act(async () => { await vi.advanceTimersByTimeAsync(2_000); });
  expect(screen.getByRole("heading", { name: "No product capabilities" })).toBeVisible();
  expect(reads).toBe(2);
});

it.each([
  { code: "authorization_pending", status: 409, delaysMs: [200, 500, 1_000, 2_000, 4_000, 8_000, 16_000, 32_000] },
  { code: "provider_unavailable", status: 503, delaysMs: Array<number>(8).fill(2_000) },
])("uses the retry schedule for $code and stops after eight attempts", async ({ code, status, delaysMs }) => {
  vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
  let reads = 0;
  let ready = false;
  vi.stubGlobal("fetch", async (request: Request) => {
    expect(new URL(request.url).pathname).toBe("/api/v1/session/bootstrap");
    reads++;
    return ready ? json(bootstrap([])) : json({ code, message: "Try again", correlation_id: principal, retryable: true }, status);
  });
  await act(async () => { render(<ZaspProductionApp />); });
  for (const [attempt, delayMs] of delaysMs.entries()) {
    expectAutomaticSignIn();
    await act(async () => { await vi.advanceTimersByTimeAsync(delayMs - 1); });
    expect(reads).toBe(attempt + 1);
    await act(async () => { await vi.advanceTimersByTimeAsync(1); });
    expect(reads).toBe(attempt + 2);
  }
  expect(screen.getByRole("heading", { name: "Session unavailable" })).toBeVisible();
  expect(screen.getByText("We couldn’t finish logging you in.")).toBeVisible();
  await act(async () => { await vi.advanceTimersByTimeAsync(40_000); });
  expect(reads).toBe(9);
  ready = true;
  await act(async () => { fireEvent.click(screen.getByRole("button", { name: "Retry" })); });
  expect(reads).toBe(10);
  expect(screen.getByRole("heading", { name: "No product capabilities" })).toBeVisible();
});

it.each([
  { status: 401, retryable: true },
  { status: 403, retryable: true },
  { status: 503, retryable: false },
])("does not retry a session $status with retryable=$retryable", async ({ status, retryable }) => {
  vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
  let reads = 0;
  vi.stubGlobal("fetch", async () => {
    reads++;
    return json({ code: "provider_unavailable", message: "Try again", correlation_id: principal, retryable }, status);
  });
  await act(async () => { render(<ZaspProductionApp />); });
  await act(async () => { await vi.advanceTimersByTimeAsync(20_000); });
  expect(reads).toBe(1);
});

it.each([[true,false],[false,true],[true,true]] as const)("loads only authorized identity subviews (organization %s, environment %s)",async(organizationAllowed,environmentAllowed)=>{
  window.history.replaceState({},"","/administration/identity-access");
  const forbidden:string[]=[];
  vi.stubGlobal("fetch",async(request:Request)=>{
    const path=new URL(request.url).pathname;
    if(path==="/api/v1/session/bootstrap")return json(bootstrap([...(organizationAllowed?["identity.manage"]:[]),...(environmentAllowed?["identity.groups.manage","identity.scopes.manage"]:[])]));
    if(path==="/api/v1/workflow-mutation-receipts")return json({items:[]});
    const orgOnly=["/api/v1/admin/members","/api/v1/admin/roles","/api/v1/admin/sso-connections","/api/v1/admin/scim-connections"].includes(path);
    const envOnly=["/api/v1/admin/group-mappings","/api/v1/workspaces","/api/v1/environments"].includes(path);
    if(orgOnly&&!organizationAllowed||envOnly&&!environmentAllowed){forbidden.push(path);return json({code:"request_forbidden",message:"Request forbidden",correlation_id:principal,retryable:false},403);}
    if(path==="/api/v1/admin/roles")return json({items:[{role:"security_admin",permissions:["manage_identity"]}],page_info:{has_more:false,next_cursor:null}});
    if(path==="/api/v1/organization")return json({id:org,name:"Post-login",domain:"post-login.invalid",version:1});
    if(orgOnly||envOnly)return emptyPage();
    throw Error(`Unexpected identity request ${path}`);
  });
  render(<ZaspProductionApp/>);
  expect(await screen.findByRole("heading",{name:environmentAllowed?"Group mappings":"Members"})).toBeVisible();
  await waitFor(()=>expect(screen.queryByText("Loading identity and access…")).not.toBeInTheDocument());
  expect(screen.queryByRole("heading",{name:"Members"})!==null).toBe(organizationAllowed);
  expect(screen.queryByRole("heading",{name:"Group mappings"})!==null).toBe(environmentAllowed);
  await screen.findByRole("heading",{name:"Organization"});
  if(organizationAllowed) expect(await screen.findByRole("textbox",{name:"Organization display name"})).toBeVisible();
  else { const card = screen.getByRole("heading", { name:"Organization" }).closest("section")!; expect(await within(card).findByText("Post-login")).toBeVisible(); expect(screen.queryByRole("button",{name:"Save organization name"})).toBeNull(); }
  if(environmentAllowed){expect(within(screen.getByRole("combobox",{name:"Mapped role"})).getByRole("option",{name:"read only viewer"})).toBeVisible();expect(await screen.findByRole("button",{name:"Create workspace"})).toBeVisible();}
  expect(screen.queryByText("Identity data could not be loaded")).not.toBeInTheDocument();
  expect(forbidden).toEqual([]);
});

it("keeps the saved organization name visible in member administration and invitation confirmation", async () => {
  window.history.replaceState({}, "", "/administration/identity-access");
  const scope = { id: org, domain: "example.test", name: "Example Team", version: 1 };
  const orgReads: string[] = [];
  vi.stubGlobal("fetch", async (request: Request) => {
    const path = new URL(request.url).pathname;
    if (path === "/api/v1/session/bootstrap") return json(bootstrap(["identity.manage"]));
    if (path === "/api/v1/workflow-mutation-receipts") return json({items: []});
    if (path === "/api/v1/organization") {
      orgReads.push(request.method);
      if (request.method === "PATCH") {
        expect(await request.json()).toEqual({ name: "Renamed Team" });
        return json({ ...scope, name: "Renamed Team", version: 2 });
      }
      return json(scope);
    }
    if (path === "/api/v1/admin/roles") return json({ items: [{ role: "read_only_viewer", permissions: ["view"] }], page_info: { has_more: false, next_cursor: null } });
    if (["/api/v1/admin/members", "/api/v1/admin/sso-connections", "/api/v1/admin/scim-connections"].includes(path)) return emptyPage();
    throw new Error(`Unexpected identity request ${path}`);
  });
  render(<ZaspProductionApp />);
  expect(await screen.findByText("Example Team")).toBeVisible();
  const name = screen.getByRole("textbox", { name: "Organization display name" });
  await userEvent.clear(name);
  await userEvent.type(name, "Renamed Team");
  await userEvent.click(screen.getByRole("button", { name: "Save organization name" }));
  expect(await screen.findByText("Renamed Team")).toBeVisible();
  const invite = await screen.findByRole("button", { name: "Invite member" });
  await waitFor(() => expect(invite).toBeEnabled());
  await userEvent.click(invite);
  expect(screen.getByRole("dialog", { name: "Invite member" })).toHaveTextContent("membership in Renamed Team");
  expect(orgReads).toEqual(["GET", "PATCH"]);
});

it("keeps Settings-only URLs, reloads, the brand and browser Back on permitted pages", async () => {
  const user = userEvent.setup();
  const first = "/administration/external-data-flows", second = "/administration/system-health";
  const forbidden = "/violations?entity_id=" + principal;
  const reads: string[] = [];
  vi.stubGlobal("fetch", async (request: Request) => {
    const path = new URL(request.url).pathname;
    reads.push(path);
    if (path === "/api/v1/session/bootstrap") return json(bootstrap(["system.read"]));
    if (path === "/api/v1/system/status") return json({security_plane_healthy:true, optional_degraded:false, fresh_at:"2026-08-19T00:00:00Z"});
    return json({items:[]});
  });
  window.history.replaceState({}, "", forbidden);
  const mounted = render(<ZaspProductionApp />);
  const atFirst = async () => {
    expect(await screen.findByRole("heading", {name:"External data flows"})).toBeVisible();
    await waitFor(() => expect(window.location.pathname + window.location.search).toBe(first));
  };
  await atFirst();
  mounted.unmount();
  render(<ZaspProductionApp />);
  await atFirst();
  expect(screen.queryByRole("link", {name:"Overview"})).toBeNull();
  await user.click(screen.getByRole("link", {name:"System Health"}));
  await screen.findByRole("heading", {name:"System health"});
  expect(window.location.pathname).toBe(second);
  await user.click(screen.getByRole("button", {name:"Zasp · External Data Flows"}));
  await atFirst();

  // A history entry can outlive the permissions granted to its original user.
  window.history.replaceState({}, "", forbidden);
  await user.click(screen.getByRole("link", {name:"System Health"}));
  await screen.findByRole("heading", {name:"System health"});
  window.history.back();
  await atFirst();
  expect(reads).not.toContain("/api/v1/findings");
  expect(reads).not.toContain("/api/v1/findings/" + principal);
  expect(reads).not.toContain("/api/v1/home/summary");
});

it.each([
  {capabilities:["policies.read"], route:"/policies", heading:"Policies"},
  {capabilities:[], route:"/", heading:"No product capabilities"},
])("resolves a stale inventory URL with capabilities $capabilities", async ({capabilities, route, heading}) => {
  const reads: string[] = [];
  vi.stubGlobal("fetch", async (request: Request) => {
    const path = new URL(request.url).pathname;
    reads.push(path);
    if (path === "/api/v1/session/bootstrap") return json(bootstrap(capabilities));
    return emptyPage();
  });
  window.history.replaceState({}, "", "/discovery/assets?inventory=" + principal + "#stale");
  render(<ZaspProductionApp />);
  expect(await screen.findByRole("heading", {name:heading, level:1})).toBeVisible();
  await waitFor(() => expect(window.location.pathname + window.location.search + window.location.hash).toBe(route));
  expect(reads.some(path => path === "/api/v1/agents" || path.startsWith("/api/v1/agents/") || path === "/api/v1/home/summary")).toBe(false);
});

it.each([
  { applied: true, status: 409, code: "authorization_pending", manualRetry: false },
  { applied: false, status: 409, code: "authorization_pending", manualRetry: true },
  { applied: true, status: 503, code: "provider_unavailable", manualRetry: false },
])("reconciles scope after $code without resubmitting the switch (applied $applied, manual retry $manualRetry)", async ({ applied, status, code, manualRetry }) => {
  vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
  let scopeWrites = 0;
  let switchedBootstrapReads = 0;
  vi.stubGlobal("fetch", async (request: Request) => {
    const pathname = new URL(request.url).pathname;
    if (pathname === "/api/v1/session/scope") {
      expect(request.method).toBe("PUT");
      expect(await request.json()).toEqual({ workspace_id: workspace, environment_id: second });
      scopeWrites++;
      return new Response(null, { status: 204 });
    }
    if (pathname === "/api/v1/session/bootstrap") {
      if (scopeWrites && ++switchedBootstrapReads === 1) {
        return json({ code, message: "Scope temporarily unavailable", correlation_id: principal, retryable: true }, status);
      }
      return json(bootstrap(["scope.switch"], scopeWrites && applied ? second : environment));
    }
    if (pathname === "/api/v1/session/scopes") return json({ items: [
      { organization_id: org, workspace_id: workspace, environment_id: environment, label: "Production" },
      { organization_id: org, workspace_id: workspace, environment_id: second, label: "Staging" },
    ] });
    throw Error("Unexpected endpoint in scope reconciliation");
  });
  await act(async () => { render(<ZaspProductionApp />); });
  await act(async () => { fireEvent.change(screen.getByRole("combobox", { name: "Authorized scope" }), { target: { value: `${workspace}/${second}` } }); });
  expect(screen.getByRole("heading", { name: "Session unavailable" })).toBeVisible();
  expect(screen.getByRole("alert")).toHaveTextContent("The active scope could not be confirmed.");
  const retryScope = screen.getByRole("button", { name: "Retry scope reconciliation" });
  expect(retryScope).toBeEnabled();
  expect(screen.queryByRole("button", { name: "Retry" })).not.toBeInTheDocument();
  expect(screen.queryByRole("combobox", { name: "Authorized scope" })).not.toBeInTheDocument();
  if (manualRetry) {
    await act(async () => { fireEvent.click(retryScope); });
    expect(switchedBootstrapReads).toBe(2);
  }
  await act(async () => { await vi.advanceTimersByTimeAsync(status === 409 ? 200 : 2_000); });
  const selected = screen.getByRole("combobox", { name: "Authorized scope" });
  expect(selected).toHaveValue(`${workspace}/${applied ? second : environment}`);
  if (!applied) expect(screen.getByRole("alert")).toHaveTextContent("Scope switch failed");
  expect(selected).toBeEnabled();
  expect(scopeWrites).toBe(1);
  expect(switchedBootstrapReads).toBe(2);
});

it("keeps one compliance controls read per scope through shell renders and cancels the previous scope", async () => {
  window.history.replaceState({}, "", "/compliance/evidence");
  const firstScope = [org, workspace, environment].join("/");
  const secondScope = [org, workspace, second].join("/");
  let activeEnvironment = environment;
  let releaseControls!: () => void;
  const controlsGate = new Promise<void>(resolve => { releaseControls = resolve; });
  const reads: { scope: string | null; signal: AbortSignal }[] = [];
  const evidence: { scope: string | null; framework: string | null }[] = [];
  vi.stubGlobal("fetch", async (request: Request) => {
    const url = new URL(request.url);
    const scope = request.headers.get("X-Zasp-Expected-Scope");
    if (url.pathname === "/api/v1/session/bootstrap") return json({
      ...bootstrap(["scope.switch", "compliance.read", "compliance.exports"], activeEnvironment), permissions: ["view", "view_audit", "view_compliance"],
    });
    if (url.pathname === "/api/v1/session/scopes") return json({ items: [
      { organization_id: org, workspace_id: workspace, environment_id: environment, label: "Production" },
      { organization_id: org, workspace_id: workspace, environment_id: second, label: "Staging" },
    ] });
    if (url.pathname === "/api/v1/session/scope") {
      expect(request.method).toBe("PUT");
      expect(await request.json()).toEqual({ workspace_id: workspace, environment_id: second });
      activeEnvironment = second;
      return new Response(null, { status: 204 });
    }
    if (url.pathname === "/api/v1/compliance/controls") {
      reads.push({ scope, signal: request.signal });
      await controlsGate;
      return json({ items: [{
        id: "soc2_security-policies", framework: "SOC 2", name: "Policy definitions", freshness: "missing",
        evidence_ids: [], fresh_until: "2026-11-01T00:00:00Z",
      }], page_info: { has_more: false, next_cursor: null } });
    }
    if (url.pathname === "/api/v1/compliance/evidence") {
      evidence.push({ scope, framework: url.searchParams.get("framework") });
      return emptyPage();
    }
    return json({ items: [] });
  });

  render(<ZaspProductionApp />);
  await waitFor(() => expect(reads.some(read => read.scope === firstScope)).toBe(true));
  await userEvent.click(screen.getByRole("button", { name: "Open navigation" }));
  expect(reads.map(read => read.scope)).toEqual([firstScope]);
  expect(reads[0].signal.aborted).toBe(false);
  await userEvent.selectOptions(screen.getByRole("combobox", { name: "Authorized scope" }), `${workspace}/${second}`);
  await waitFor(() => expect(reads.some(read => read.scope === secondScope)).toBe(true));
  await userEvent.click(screen.getByRole("button", { name: "Close navigation" }));
  expect(reads.map(read => read.scope)).toEqual([firstScope, secondScope]);
  expect(reads.map(read => read.signal.aborted)).toEqual([true, false]);

  releaseControls();
  expect(await screen.findByRole("button", { name: "Create evidence export" })).toBeVisible();
  expect(evidence).toEqual([{ scope: secondScope, framework: "soc2_security" }, { scope: secondScope, framework: "hipaa" }]);
});
