import { LegacyIntegrationWorkflow } from "./test/LegacyIntegrationWorkflow";
import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";

import type { APIClient } from "../../../apps/web/api/client";
import type { Integration, IntegrationFreshness, IntegrationSetupStatus } from "../../../apps/web/api/generated";
import { APIProvider } from "../../api/APIProvider";

const integrationID = "pid_20000001-0000-4000-8000-000000000001";
const syncID = "pid_20000002-0000-4000-8000-000000000002";
const snapshotID = "pid_20000003-0000-4000-8000-000000000003";
const integration: Integration = { id: integrationID, connector_key: "github", name: "GitHub", configuration: { authorization_mode: "github_app" }, status: "active", created_at: "2026-08-19T00:00:00Z", updated_at: "2026-08-19T00:01:00Z" };
const manifest = { key: "github", provider: "GitHub", category: "source", description: "GitHub inventory", data_types: ["repositories"], actions: ["inventory_read"], auth_mode: "github_app", setup_schema: [{ key: "installation_reference", label: "Installation reference", type: "reference", required: true, description: "Opaque installation reference" }], access_guidance: "Read-only inventory", test_semantics: "Read-only probe" };
const sync = { id: syncID, integration_id: integrationID, trigger_kind: "manual", status: "succeeded", attempt: 1, requested_at: "2026-08-19T00:00:00Z", started_at: "2026-08-19T00:00:01Z", completed_at: "2026-08-19T00:00:02Z", discovered_count: 10, changed_count: 3, removed_count: 1, snapshot_id: snapshotID, last_error_code: null, retry_at: null };
const queued = { ...sync, status: "queued", attempt: 0, started_at: null, completed_at: null, discovered_count: 0, changed_count: 0, removed_count: 0, snapshot_id: null };
const schedule = { integration_id: integrationID, cadence_seconds: 3600, state: "enabled", time_zone: "UTC", next_run_at: "2026-08-19T01:00:00Z", version: 1, created_at: "2026-08-19T00:00:00Z", updated_at: "2026-08-19T00:00:01Z" };
const freshness = { integration_id: integrationID, version: 7, last_good: { snapshot_id: snapshotID, collected_at: "2026-08-19T00:00:02Z", discovered_count: 10, changed_count: 3, removed_count: 1 }, latest_sync: sync, projections: { risk: { state: "current", snapshot_id: snapshotID, completed_at: "2026-08-19T00:00:03Z", last_error_code: null }, graph: { state: "pending", snapshot_id: snapshotID, completed_at: null, last_error_code: null }, search: { state: "degraded", snapshot_id: snapshotID, completed_at: "2026-08-19T00:00:03Z", last_error_code: "terminal" } }, updated_at: "2026-08-19T00:00:04Z", coverage_gaps: [] as { service: string; name: string; status: "access_denied" | "unavailable" }[] };
const setupStatus: IntegrationSetupStatus = { integration_id: integrationID, connector_key: "github", authorization: { state: "verified", scope_kind: "github_organization", scope_label: "acme", repository_selection: "selected", permissions: ["actions:read", "contents:read", "metadata:read"] }, runtime_coverage: { state: "not_applicable", reason: "not_applicable", sensor_count: 0, healthy_sensor_count: 0 }, updated_at: "2026-08-19T00:00:04Z" };
const receiptHeaders = { ETag: '"1"', "Cache-Control": "no-store", "X-Audit-ID": "pid_30000001-0000-4000-8000-000000000001", "X-Mutation-Receipt-ID": "pid_30000002-0000-4000-8000-000000000002" };

describe("integration discovery for existing records", () => {
  it.each([503, 403])("handles a failed integration detail read (%s) separately from write recovery", async (status) => {
    const user = userEvent.setup();
    const client = discoveryClient();
    const originalGET = client.GET;
    let fail = true;
    const detailRequests = vi.fn();
    client.GET = vi.fn((path, options) => {
      if (path === "/api/v1/integrations/{id}") {
        detailRequests(options?.params?.path?.id);
        if (fail) return Promise.resolve(productError(status, status === 403 ? "authorization_rejected" : "unavailable"));
      }
      return originalGET(path, options);
    }) as APIClient["GET"];
    renderSurface(client);
    await user.click(await screen.findByRole("button", { name: "Open GitHub" }));
    const alert = await screen.findByRole("alert");
    expect(screen.queryByText(/retained operation/)).not.toBeInTheDocument();
    expect(screen.queryByRole("dialog", { name: "GitHub" })).not.toBeInTheDocument();
    if (status === 403) {
      expect(alert).toHaveTextContent("You don’t have access to these integration details.");
      expect(within(alert).queryByRole("button")).not.toBeInTheDocument();
    } else {
      expect(alert).toHaveTextContent("Couldn’t load integration details.");
      fail = false;
      await user.click(within(alert).getByRole("button", { name: "Retry integration details" }));
      expect(await screen.findByRole("dialog", { name: "GitHub" })).toBeVisible();
      expect(detailRequests.mock.calls).toEqual([[integrationID], [integrationID]]);
    }
    expect(client.POST).not.toHaveBeenCalled();
  });

  it("recovers failed provider access and schedule reads without reopening the integration", async () => {
    const user = userEvent.setup();
    const client = discoveryClient();
    const originalGET = client.GET;
    const setupPath = "/api/v1/integrations/{id}/setup-status";
    const schedulePath = "/api/v1/integrations/{id}/schedule";
    const secondaryReads = vi.fn();
    let fail = true;
    client.GET = vi.fn((path, options) => {
      if (path === setupPath || path === schedulePath) {
        secondaryReads(path);
        if (fail) return Promise.resolve(productError(503, "unavailable"));
      }
      return originalGET(path, options);
    }) as APIClient["GET"];
    renderSurface(client);
    await user.click(await screen.findByRole("button", { name: "Open GitHub" }));
    const dialog = screen.getByRole("dialog", { name: "GitHub" });
    expect(await within(dialog).findByText("Provider access and coverage are unavailable. Setup remains incomplete.")).toBeVisible();
    expect(await within(dialog).findByText("Automatic sync schedule is unavailable.")).toBeVisible();
    await user.click(within(dialog).getByRole("button", { name: "Open succeeded sync" }));
    await within(dialog).findByText(/Sync detail: succeeded/);

    fail = false;
    await user.click(within(dialog).getByRole("button", { name: "Refresh discovery status" }));
    expect(await within(dialog).findByText("Selected repositories")).toBeVisible();
    expect(await within(dialog).findByText("Every 3600 seconds · UTC")).toBeVisible();
    expect(await within(dialog).findByText(/Sync detail: succeeded/)).toBeVisible();
    expect(secondaryReads.mock.calls).toEqual([[setupPath], [schedulePath], [setupPath], [schedulePath]]);
    expect(client.POST).not.toHaveBeenCalled();
  });

  it("renders independent freshness, bounded history, and UTC schedule without internal identifiers or errors", async () => {
    const user = userEvent.setup();
    renderSurface(discoveryClient());
    await user.click(await screen.findByRole("button", { name: "Open GitHub" }));
    const dialog = screen.getByRole("dialog", { name: "GitHub" });

    expect(await within(dialog).findByText("Risk projection: current")).toBeVisible();
    expect(within(dialog).getByText("Graph projection: pending")).toBeVisible();
    // Every service was read: the coverage list is not rendered at all.
    expect(within(dialog).queryByRole("heading", { name: "Agent discovery coverage" })).not.toBeInTheDocument();
    expect(within(dialog).queryByRole("list", { name: "Agent discovery coverage" })).not.toBeInTheDocument();
    expect(within(dialog).getByText("Search projection: degraded")).toBeVisible();
    expect(within(dialog).getByText("Every 3600 seconds · UTC")).toBeVisible();
    expect(within(dialog).getByRole("button", { name: "Open succeeded sync" })).toBeVisible();
    expect(dialog).not.toHaveTextContent(syncID);
    expect(dialog).not.toHaveTextContent(snapshotID);
    expect(dialog).not.toHaveTextContent("retryable");
  });

  it("renders provider-specific authoritative scope and keeps incomplete Kubernetes runtime coverage actionable", async () => {
    const user = userEvent.setup();
    const githubView = renderSurface(discoveryClient());
    await user.click(await screen.findByRole("button", { name: "Open GitHub" }));
    const githubDialog = screen.getByRole("dialog", { name: "GitHub" });
    expect(await within(githubDialog).findByText("acme")).toBeVisible();
    expect(within(githubDialog).getByText("Selected repositories")).toBeVisible();
    expect(within(githubDialog).getByText("actions:read, contents:read, metadata:read")).toBeVisible();
    expect(within(githubDialog).getByText("Validate organization and repository scope").closest("li")).toHaveTextContent("Complete");
    githubView.unmount();

    const kubernetes: Integration = { ...integration, connector_key: "kubernetes", name: "Production cluster", configuration: { connection_reference: "ref:kubernetes/connection/production-0001" } };
    const kubernetesManifest = { ...manifest, key: "kubernetes", provider: "Kubernetes", auth_mode: "kubernetes_service_account", setup_schema: [{ key: "connection_reference", label: "Connection reference", type: "reference", required: true, description: "Opaque connection reference" }] };
    const kubernetesStatus: IntegrationSetupStatus = { ...setupStatus, connector_key: "kubernetes", authorization: { state: "verified", scope_kind: "kubernetes_cluster", scope_label: "production-us-west", repository_selection: null, permissions: [] }, runtime_coverage: { state: "awaiting_heartbeat", reason: "missing_gateway", sensor_count: 3, healthy_sensor_count: 1 } };
    const navigate = vi.fn();
    const kubernetesView = renderSurface(discoveryClient({ catalog: kubernetesManifest, integration: kubernetes, setupStatus: kubernetesStatus }), true, navigate);
    await user.click(await screen.findByRole("button", { name: "Open Production cluster" }));
    const kubernetesDialog = screen.getByRole("dialog", { name: "Production cluster" });
    expect(await within(kubernetesDialog).findByText("production-us-west")).toBeVisible();
    expect(within(kubernetesDialog).getByText("Environment Runtime sensors")).toBeVisible();
    expect(within(kubernetesDialog).getByText("1 of 3 healthy")).toBeVisible();
    expect(within(kubernetesDialog).getByRole("alert", { name: "" })).toHaveTextContent("heartbeat is missing");
    expect(within(kubernetesDialog).getByText("Verify heartbeat").closest("li")).toHaveTextContent("Current");
    await user.click(within(kubernetesDialog).getByRole("button", { name: "Enroll or repair Runtime sensors" }));
    expect(navigate).toHaveBeenCalledWith("/integrations/sensors");
    expect(kubernetesDialog).not.toHaveTextContent("ref:kubernetes/connection/production-0001");
    kubernetesView.unmount();

    const okta: Integration = { ...integration, connector_key: "okta", name: "Corporate Okta", configuration: { authorization_mode: "oauth_pkce" } };
    const oktaManifest = { ...manifest, key: "okta", provider: "Okta", auth_mode: "okta_oauth_pkce" };
    const oktaStatus: IntegrationSetupStatus = { ...setupStatus, connector_key: "okta", authorization: { state: "verified", scope_kind: "okta_tenant", scope_label: "acme.okta.com", repository_selection: null, permissions: ["offline_access", "okta.apps.read", "okta.groups.read", "okta.users.read"] } };
    renderSurface(discoveryClient({ catalog: oktaManifest, integration: okta, setupStatus: oktaStatus }));
    await user.click(await screen.findByRole("button", { name: "Open Corporate Okta" }));
    const oktaDialog = screen.getByRole("dialog", { name: "Corporate Okta" });
    expect(await within(oktaDialog).findByText("acme.okta.com")).toBeVisible();
    expect(within(oktaDialog).getByText("This secures your Okta directory integration; it is separate from Zasp sign-in.")).toBeVisible();
  });

  it("gates manual sync on active first-party inventory authority and write permission", async () => {
    const user = userEvent.setup();
    const noInventory = { ...manifest, actions: ["connection_test"] };
    const view = renderSurface(discoveryClient({ catalog: noInventory }), true);
    await user.click(await screen.findByRole("button", { name: "Open GitHub" }));
    expect(screen.queryByRole("button", { name: "Sync inventory now" })).not.toBeInTheDocument();

    view.unmount();
    renderSurface(discoveryClient(), false);
    await user.click(await screen.findByRole("button", { name: "Open GitHub" }));
    expect(screen.queryByRole("button", { name: "Sync inventory now" })).not.toBeInTheDocument();
  });

  it("keeps sync pending until the canonical 202 receipt and then shows only a safe result", async () => {
    const user = userEvent.setup();
    const accepted = deferred<ReturnType<typeof jsonResult>>();
    const client = discoveryClient({ POST: vi.fn(() => accepted.promise) });
    renderSurface(client);
    await user.click(await screen.findByRole("button", { name: "Open GitHub" }));
    await user.click(await screen.findByRole("button", { name: "Sync inventory now" }));
    expect(screen.getByRole("button", { name: "Sync inventory now" })).toBeDisabled();
    expect(screen.queryByText(/Sync queued/)).not.toBeInTheDocument();

    accepted.resolve(jsonResult(queued, 202, receiptHeaders));
    expect(await screen.findByRole("status")).toHaveTextContent("Inventory sync queued. Audit pid_30000001-0000-4000-8000-000000000001");
    expect(document.body.innerHTML).not.toContain(syncID);
    expect(document.body.innerHTML).not.toContain(snapshotID);
  });

  it("refreshes queued discovery from authoritative history, detail and projection readback", async () => {
    const user = userEvent.setup();
    let completed = false;
    const client = discoveryClient();
    const originalGET = client.GET;
    client.GET = vi.fn(async (path, options) => {
      if (path === "/api/v1/integrations/{id}/syncs") return jsonResult({ items: [completed ? sync : queued], page_info: { next_cursor: null, has_more: false } }, 200, { "Cache-Control": "no-store" });
      if (path === "/api/v1/integrations/{id}/syncs/{syncId}") return jsonResult(completed ? sync : queued, 200, { ETag: '"1"', "Cache-Control": "no-store" });
      if (path === "/api/v1/integrations/{id}/freshness") return jsonResult(completed ? freshness : { ...freshness, last_good: null, latest_sync: queued }, 200, { ETag: '"7"', "Cache-Control": "no-store" });
      return originalGET(path, options);
    }) as APIClient["GET"];
    renderSurface(client);
    await user.click(await screen.findByRole("button", { name: "Open GitHub" }));
    await user.click(await screen.findByRole("button", { name: "Sync inventory now" }));
    await user.click(await screen.findByRole("button", { name: "Open queued sync" }));
    expect(await screen.findByText(/Sync detail: queued/)).toBeVisible();
    completed = true;
    await user.click(screen.getByRole("button", { name: "Refresh discovery status" }));
    expect(await screen.findByRole("button", { name: "Open succeeded sync" })).toBeVisible();
    expect(await screen.findByText(/Sync detail: succeeded/)).toHaveTextContent("10 discovered");
    expect(await screen.findByText(/Last good inventory: 10 discovered/)).toBeVisible();
    expect(screen.getByText("Graph projection: pending")).toBeVisible();
    expect(screen.getByText("Search projection: degraded")).toBeVisible();
  });

  it("does not show an old sync detail after closing and reopening its integration", async () => {
    const user = userEvent.setup();
    const pending = deferred<ReturnType<typeof jsonResult>>();
    const client = discoveryClient();
    const originalGET = client.GET;
    client.GET = vi.fn((path, options) => path === "/api/v1/integrations/{id}/syncs/{syncId}" ? pending.promise : originalGET(path, options)) as APIClient["GET"];
    renderSurface(client);
    await user.click(await screen.findByRole("button", { name: "Open GitHub" }));
    await user.click(await screen.findByRole("button", { name: "Open succeeded sync" }));
    await user.click(screen.getAllByRole("button", { name: "Close" })[0]);
    await user.click(screen.getByRole("button", { name: "Open GitHub" }));
    await screen.findByRole("button", { name: "Open succeeded sync" });
    await act(async () => { pending.resolve(jsonResult(sync, 200, { ETag: '"1"', "Cache-Control": "no-store" })); });
    await waitFor(() => expect(screen.queryByText(/Sync detail: succeeded/)).not.toBeInTheDocument());
  });

  it("keeps the latest sync selected when an earlier detail request finishes last", async () => {
    const user = userEvent.setup();
    const first = deferred<ReturnType<typeof jsonResult>>();
    const newer = { ...sync, id: "pid_20000002-0000-4000-8000-000000000004", status: "failed", discovered_count: 0, changed_count: 0, removed_count: 0, snapshot_id: null, last_error_code: "denied" };
    const client = discoveryClient();
    const originalGET = client.GET;
    client.GET = vi.fn((path, options) => {
      if (path === "/api/v1/integrations/{id}/syncs") return Promise.resolve(jsonResult({ items: [sync, newer], page_info: { next_cursor: null, has_more: false } }, 200, { "Cache-Control": "no-store" }));
      if (path === "/api/v1/integrations/{id}/syncs/{syncId}") return options?.params?.path?.syncId === syncID ? first.promise : Promise.resolve(jsonResult(newer, 200, { ETag: '"1"', "Cache-Control": "no-store" }));
      return originalGET(path, options);
    }) as APIClient["GET"];
    renderSurface(client);
    await user.click(await screen.findByRole("button", { name: "Open GitHub" }));
    await user.click(await screen.findByRole("button", { name: "Open succeeded sync" }));
    await user.click(screen.getByRole("button", { name: "Open failed sync" }));
    expect(await screen.findByText(/Sync detail: failed/)).toBeVisible();
    await act(async () => { first.resolve(jsonResult(sync, 200, { ETag: '"1"', "Cache-Control": "no-store" })); });
    expect(screen.getByText(/Sync detail: failed/)).toBeVisible();
    expect(screen.queryByText(/Sync detail: succeeded/)).not.toBeInTheDocument();
  });

  it("refuses to invent discovery completion on refresh failure and permits an authoritative retry", async () => {
    const user = userEvent.setup();
    let fail = false;
    const client = discoveryClient();
    const originalGET = client.GET;
    client.GET = vi.fn((path, options) => fail && path === "/api/v1/integrations/{id}/freshness" ? Promise.resolve(productError(503, "unavailable")) : originalGET(path, options)) as APIClient["GET"];
    renderSurface(client);
    await user.click(await screen.findByRole("button", { name: "Open GitHub" }));
    await screen.findByText(/Last good inventory/);
    fail = true;
    await user.click(screen.getByRole("button", { name: "Refresh discovery status" }));
    expect(await screen.findByText("Discovery freshness is unavailable.")).toBeVisible();
    expect(screen.queryByText(/Last good inventory/)).not.toBeInTheDocument();
    fail = false;
    await user.click(screen.getByRole("button", { name: "Refresh discovery status" }));
    expect(await screen.findByText(/Last good inventory/)).toBeVisible();
  });

  it("shows the shared plan sync window without hiding existing sync history", async () => {
    const user = userEvent.setup();
    const error = { code: "plan_sync_cooldown", message: "request rejected", correlation_id: integrationID, retryable: true, next_eligible_at: "2026-08-20T00:00:00Z" };
    const POST = vi.fn(async () => ({ error, response: new Response(JSON.stringify(error), { status: 429, headers: { "Retry-After": "120" } }) }));
    renderSurface(discoveryClient({ POST }));
    await user.click(await screen.findByRole("button", { name: "Open GitHub" }));
    await user.click(await screen.findByRole("button", { name: "Sync inventory now" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Next eligible sync: 20 Aug 2026, 00:00 UTC");
    expect(screen.getByRole("button", { name: "Open succeeded sync" })).toBeVisible();
    expect(POST).toHaveBeenCalledTimes(1);
  });

  it("uses organization capacity metadata when a connection request reaches the plan cap", async () => {
    const user = userEvent.setup();
    const creation = { code: "plan_limit_reached", message: "request rejected", correlation_id: integrationID, retryable: false, resource: "discovery_connections", limit: 5, use: 5 };
    const POST = vi.fn(async () => ({ error: creation, response: new Response(JSON.stringify(creation), { status: 409 }) }));
    renderSurface(discoveryClient({ POST }));
    await user.click(await screen.findByRole("button", { name: "Configure GitHub" }));
    const dialog = screen.getByRole("dialog", { name: "Configure GitHub" });
    await user.type(within(dialog).getByRole("textbox", { name: /^Installation reference/ }), "ref:github/installation/test");
    await user.click(within(dialog).getByRole("button", { name: "Save integration" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("This organization uses 5 of 5 connections");
    expect(screen.getByRole("alert")).toHaveTextContent("Cancel an unused setup or delete an integration you no longer need to free a slot.");
    expect(POST).toHaveBeenCalledTimes(1);
  });

  it("keeps a sync 409 locked until the authoritative integration refetch succeeds", async () => {
    const user = userEvent.setup();
    const changed = { ...integration, name: "GitHub current", updated_at: "2026-08-19T00:02:00Z" };
    const POST = vi.fn(async () => productError(409, "conflict"));
    renderSurface(discoveryClient({ POST, details: [integration, changed] }));
    await user.click(await screen.findByRole("button", { name: "Open GitHub" }));
    await user.click(await screen.findByRole("button", { name: "Sync inventory now" }));

    expect(await screen.findByRole("alert")).toHaveTextContent("Discovery settings changed. Review the latest settings before retrying.");
    expect(screen.getByRole("dialog", { name: "GitHub current" })).toBeVisible();
    expect(screen.queryByText(/Inventory sync queued/)).not.toBeInTheDocument();
    expect(POST).toHaveBeenCalledOnce();
  });

  it("updates and deletes the singleton only after canonical mutation receipts", async () => {
    const user = userEvent.setup();
    const updated = { ...schedule, cadence_seconds: 7200, version: 2, next_run_at: "2026-08-19T02:00:00Z", updated_at: "2026-08-19T00:00:02Z" };
    const PUT = vi.fn(async () => jsonResult(updated, 200, { ...receiptHeaders, ETag: '"2"' }));
    const DELETE = vi.fn(async () => ({ response: new Response(null, { status: 204, headers: { ...receiptHeaders, ETag: '"3"' } }) }));
    renderSurface(discoveryClient({ PUT, DELETE }));
    await user.click(await screen.findByRole("button", { name: "Open GitHub" }));
    await user.click(await screen.findByText("Automatic sync schedule", { selector: "summary" }));
    const cadence = await screen.findByLabelText("Automatic sync cadence seconds");
    fireEvent.change(cadence, { target: { value: "7200" } });
    await user.click(screen.getByRole("button", { name: "Save automatic sync" }));
    expect(await screen.findByRole("status")).toHaveTextContent("Automatic sync schedule saved");
    expect(screen.getByText("Every 7200 seconds · UTC")).toBeVisible();
    await user.click(screen.getByRole("button", { name: "Delete automatic sync" }));
    expect(await screen.findByRole("status")).toHaveTextContent("Automatic sync schedule deleted");
    await waitFor(() => expect(screen.queryByText(/Every 7200 seconds/)).not.toBeInTheDocument());
  });

  it("names the AI services whose agents an AWS collection could not list and what to add to the read role", async () => {
    const user = userEvent.setup();
    const aws: Integration = { ...integration, connector_key: "aws", name: "Production AWS", configuration: { role_arn: "arn:aws:iam::123456789012:role/zasp-discovery", external_id_reference: "ref:aws/external-id/customer-0001", region: "us-east-1" } };
    const awsManifest = {
      ...manifest, key: "aws", provider: "Amazon Web Services", data_types: ["identity", "policy", "resource"], actions: ["inventory_read", "posture_read"], auth_mode: "aws_assume_role",
      setup_schema: [
        { key: "role_arn", label: "Read role ARN", type: "string", required: true, description: "Customer read role" },
        { key: "external_id_reference", label: "External ID", type: "secret_reference", required: true, description: "Opaque trust reference" },
        { key: "region", label: "Home region", type: "string", required: true, description: "Inventory region" },
      ],
      access_guidance: "Grant the documented read-only policy to one external-ID-bound role.", test_semantics: "Assume the role and verify the returned account identity.",
    };
    const base = freshness as unknown as IntegrationFreshness;
    const gapped: IntegrationFreshness = { ...base, integration_id: aws.id, latest_sync: base.latest_sync && { ...base.latest_sync, integration_id: aws.id }, coverage_gaps: [
      { service: "bedrock-agent", name: "Amazon Bedrock Agents", status: "access_denied" },
      { service: "bedrock-agentcore", name: "Amazon Bedrock AgentCore", status: "access_denied" },
      { service: "comprehend", name: "Amazon Comprehend", status: "access_denied" },
      { service: "foundry-agents", name: "Azure AI Foundry agents", status: "access_denied" },
      { service: "lambda", name: "AWS Lambda", status: "access_denied" },
      { service: "mcp-link-configmaps", name: "MCP server links from ConfigMaps", status: "access_denied" },
      { service: "mcp-links", name: "MCP server links", status: "access_denied" },
      { service: "runtime-observations", name: "Runtime agent discovery", status: "access_denied" },
      { service: "sagemaker", name: "Amazon SageMaker", status: "unavailable" },
      { service: "vpc-flow-logs", name: "VPC Flow Logs", status: "unavailable" },
    ] };
    renderSurface(discoveryClient({ catalog: awsManifest, integration: aws, freshness: gapped }));

    await user.click(await screen.findByRole("button", { name: "Open Production AWS" }));
    const dialog = screen.getByRole("dialog", { name: "Production AWS" });
    const section = within(dialog).getByRole("region", { name: "Automatic discovery" });
    expect(await within(section).findByRole("heading", { name: "Agent discovery coverage" })).toBeVisible();
    expect(within(within(section).getByRole("list", { name: "Agent discovery coverage" })).getAllByRole("listitem").map((item) => item.textContent)).toEqual([
      "Amazon Bedrock Agents: permission missing. Add bedrock:ListAgents, bedrock:GetAgent to the read role.",
      "Amazon Bedrock AgentCore: permission missing. Add bedrock-agentcore:ListAgentRuntimes, bedrock-agentcore:GetAgentRuntime, bedrock-agentcore:ListGateways to the read role.",
      "Amazon Comprehend: permission missing. Add this service's list and read actions to the read role.",
      "Azure AI Foundry agents: permission missing. Assign the application the Azure AI User role on the AI Foundry account or its projects; the agents of a project are listed on the project's own endpoint.",
      "AWS Lambda: permission missing. Add lambda:ListFunctions to the read role.",
      "MCP server links from ConfigMaps: the discovery credential may not list ConfigMaps, so an agent is related to an MCP server only when its arguments or environment values name the server. Allow list on configmaps for the discovery identity.",
      "MCP server links: the discovery credential may not list Services, so no agent is related to the MCP servers that run in the cluster. Allow list on services for the discovery identity.",
      "Runtime agent discovery: the discovery credential may not list ConfigMaps, so what the node sensor saw workloads call at run time is not counted. Allow list on configmaps for the discovery identity.",
      "Amazon SageMaker: not offered in this account's regions.",
      "VPC Flow Logs: not delivered to CloudWatch Logs. Create a VPC flow log with a CloudWatch Logs destination; it confirms that a workload connected to the model API it resolved.",
    ]);
  });

  it("names the Google APIs a Google Cloud collection could not read and the role that reads each", async () => {
    const user = userEvent.setup();
    const gcp: Integration = { ...integration, connector_key: "gcp", name: "Acme Google Cloud", configuration: { identity_reference: "ref:gcp/service-account-key/customer-0001", scope: "organizations/123456789012" } };
    const gcpManifest = {
      ...manifest, key: "gcp", provider: "Google Cloud", category: "cloud", data_types: ["agent", "identity", "resource"], actions: ["inventory_read", "posture_read"], auth_mode: "gcp_service_account",
      setup_schema: [
        { key: "scope", label: "Organization, folder or project", type: "string", required: true, description: "What to read" },
        { key: "identity_reference", label: "Service account", type: "secret_reference", required: true, description: "How the service account is reached" },
        { key: "audience", label: "Workload identity provider", type: "string", required: false, description: "Required with federation" },
      ],
      access_guidance: "Create a read-only service account.", test_semantics: "Obtain a token and read the named scope.",
    };
    const base = freshness as unknown as IntegrationFreshness;
    const gapped: IntegrationFreshness = { ...base, integration_id: gcp.id, latest_sync: base.latest_sync && { ...base.latest_sync, integration_id: gcp.id }, coverage_gaps: [
      { service: "agent-engine", name: "Vertex AI Agent Engine", status: "access_denied" },
      { service: "audit-logs", name: "Cloud Audit Logs (Vertex AI data access)", status: "access_denied" },
      { service: "cloud-run", name: "Cloud Run", status: "unavailable" },
      { service: "iam", name: "Service accounts and IAM policy", status: "access_denied" },
      { service: "iam-inherited", name: "Inherited IAM roles (folders and organization)", status: "access_denied" },
    ] };
    const status: IntegrationSetupStatus = { ...setupStatus, connector_key: "gcp", authorization: { state: "verified", scope_kind: "gcp_scope", scope_label: "organizations/123456789012", repository_selection: null, permissions: [] } };
    renderSurface(discoveryClient({ catalog: gcpManifest, integration: gcp, freshness: gapped, setupStatus: status }));

    await user.click(await screen.findByRole("button", { name: "Open Acme Google Cloud" }));
    const dialog = screen.getByRole("dialog", { name: "Acme Google Cloud" });
    const section = within(dialog).getByRole("region", { name: "Automatic discovery" });
    expect(await within(section).findByRole("heading", { name: "Agent discovery coverage" })).toBeVisible();
    expect(within(within(section).getByRole("list", { name: "Agent discovery coverage" })).getAllByRole("listitem").map((item) => item.textContent)).toEqual([
      "Vertex AI Agent Engine: at least one project refused the read-only service account. Grant it roles/aiplatform.viewer on the organization, folder or project.",
      "Cloud Audit Logs (Vertex AI data access): at least one project refused the read-only service account. Grant it roles/logging.privateLogViewer on the organization, folder or project.",
      "Cloud Run: the API is switched off in every project that was read, so there was nothing to list there.",
      "Service accounts and IAM policy: at least one project refused the read-only service account. Grant it roles/iam.securityReviewer on the organization, folder or project.",
      "Inherited IAM roles (folders and organization): the IAM policy of a folder or of the organization above at least one project could not be read, so roles a service account holds through inheritance are not checked. Grant the read-only service account roles/iam.securityReviewer on the organization.",
    ]);
    expect(await within(dialog).findByText("organizations/123456789012")).toBeVisible();
    expect(dialog).toHaveTextContent("Google Cloud scope");
  });

  it("keeps denied AWS coverage incomplete and gives exact read-role remediation", async () => {
    const user = userEvent.setup();
    const aws: Integration = { ...integration, connector_key: "aws", name: "Production AWS", configuration: { role_arn: "arn:aws:iam::123456789012:role/zasp-discovery", external_id_reference: "ref:aws/external-id/customer-0001", region: "us-east-1" }, status: "degraded" };
    const awsManifest = {
      ...manifest, key: "aws", provider: "Amazon Web Services", data_types: ["identity", "policy", "resource"], actions: ["inventory_read", "posture_read"], auth_mode: "aws_assume_role",
      setup_schema: [
        { key: "role_arn", label: "Read role ARN", type: "string", required: true, description: "Customer read role" },
        { key: "external_id_reference", label: "External ID", type: "secret_reference", required: true, description: "Opaque trust reference" },
        { key: "region", label: "Home region", type: "string", required: true, description: "Inventory region" },
      ],
      access_guidance: "Grant the documented read-only policy to one external-ID-bound role.", test_semantics: "Assume the role and verify the returned account identity.",
    };
    const failed = { ...sync, integration_id: aws.id, trigger_kind: "manual" as const, status: "failed" as const, snapshot_id: null, discovered_count: 0, changed_count: 0, removed_count: 0, last_error_code: "denied" as const };
    const deniedFreshness = { ...freshness, integration_id: aws.id, last_good: null, latest_sync: failed, projections: {
      risk: { state: "unavailable", snapshot_id: null, completed_at: null, last_error_code: null },
      graph: { state: "unavailable", snapshot_id: null, completed_at: null, last_error_code: null },
      search: { state: "unavailable", snapshot_id: null, completed_at: null, last_error_code: null },
    } } satisfies IntegrationFreshness;
    renderSurface(discoveryClient({ catalog: awsManifest, integration: aws, freshness: deniedFreshness }));

    await user.click(await screen.findByRole("button", { name: "Open Production AWS" }));
    const dialog = screen.getByRole("dialog", { name: "Production AWS" });
    expect(await within(dialog).findByText("AWS read role was denied. Add the documented read-only permissions, then run Test connection again.")).toBeVisible();
    expect(within(dialog).getByText("Review coverage").closest("li")).toHaveTextContent("Pending");
    expect(document.body.innerHTML).not.toContain("ref:aws/external-id/customer-0001");
  });
});

function renderSurface(client: APIClient, canWrite = true, navigate?: (target: string) => void) {
  return render(<APIProvider client={client}><LegacyIntegrationWorkflow canWrite={canWrite} navigate={navigate} /></APIProvider>);
}

function discoveryClient(overrides: { catalog?: typeof manifest; integration?: Integration; freshness?: IntegrationFreshness; setupStatus?: IntegrationSetupStatus; POST?: ReturnType<typeof vi.fn>; PUT?: ReturnType<typeof vi.fn>; DELETE?: ReturnType<typeof vi.fn>; details?: Integration[] } = {}): APIClient {
  let detail = 0;
  const currentIntegration = overrides.integration ?? integration;
  const GET = vi.fn(async (path: string) => {
    if (path === "/api/v1/integration-catalog") return jsonResult({ items: [overrides.catalog ?? manifest] });
    if (path === "/api/v1/integrations") return jsonResult({ items: [currentIntegration], page_info: { next_cursor: null, has_more: false } });
    if (path === "/api/v1/integrations/{id}") return jsonResult(overrides.details?.[Math.min(detail++, overrides.details.length - 1)] ?? currentIntegration, 200, { ETag: detail > 1 ? '"6"' : '"5"' });
    if (path === "/api/v1/integrations/{id}/freshness") return jsonResult(overrides.freshness ?? freshness, 200, { ETag: '"7"', "Cache-Control": "no-store" });
    if (path === "/api/v1/integrations/{id}/setup-status") return jsonResult(overrides.setupStatus ?? setupStatus, 200, { "Cache-Control": "no-store" });
    if (path === "/api/v1/integrations/{id}/schedule") return jsonResult(schedule, 200, { ETag: '"1"', "Cache-Control": "no-store" });
    if (path === "/api/v1/integrations/{id}/syncs") return jsonResult({ items: [sync], page_info: { next_cursor: null, has_more: false } }, 200, { "Cache-Control": "no-store" });
    if (path === "/api/v1/integrations/{id}/syncs/{syncId}") return jsonResult(sync, 200, { ETag: '"1"', "Cache-Control": "no-store" });
    throw new Error(`unexpected GET ${path}`);
  });
  return { GET, POST: overrides.POST ?? vi.fn(async () => jsonResult(queued, 202, receiptHeaders)), PUT: overrides.PUT, DELETE: overrides.DELETE } as unknown as APIClient;
}

function productError(status: number, code: string) {
  const error = { code, message: "request rejected", correlation_id: "pid_90000001-0000-4000-8000-000000000001", retryable: false };
  return { error, response: new Response(JSON.stringify(error), { status, headers: { "Content-Type": "application/json" } }) };
}

function jsonResult(data: unknown, status = 200, headers: Record<string, string> = {}) {
  return { data, response: new Response(JSON.stringify(data), { status, headers: { "Content-Type": "application/json", ...headers } }) };
}

function deferred<T>() {
  let resolve!: (value: T) => void;
  const promise = new Promise<T>((done) => { resolve = done; });
  return { promise, resolve };
}
