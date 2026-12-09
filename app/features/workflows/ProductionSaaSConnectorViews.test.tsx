import { act, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";

import type { APIClient } from "../../../apps/web/api/client";
import type { ConnectorManifest, Integration } from "../../../apps/web/api/generated";
import { APIProvider } from "../../api/APIProvider";
import { SessionProvider } from "../../auth/SessionProvider";
import { ProductionIntegrationsView } from "./ProductionWorkflowViews";
import { createNangoIntegrationsAPI } from "./api";
import { WorkflowMutationProvider } from "./useRetainedWorkflowMutation";

// "acme_ai" is a platform this web app has never heard of. The catalog entry
// is all it knows: a platform the API registers needs no web code.
const manifest = {
	key: "saas-acme_ai", platform: "acme_ai", provider: "Acme AI", category: "saas",
	description: "Inventory the agents and AI apps of one Acme account through a Nango connection.",
	data_types: ["agent", "application"], actions: ["inventory_read"], auth_mode: "nango_connection",
	setup_schema: [
		{ key: "tenant_id", label: "Account ID", type: "string", required: true, description: "The account id shown in Acme settings." },
		{ key: "connection_reference", label: "Nango connection", type: "connection_reference", required: true, description: "Opaque reference to the Nango connection created for this tenant." },
	],
	access_guidance: "Authorize a read-only Acme connection in Nango.",
	test_semantics: "Ask the platform, through the Nango connection, which tenant the connection reaches and require it to be the configured tenant.",
};
const { platform: _platform, ...withoutPlatform } = manifest;
const awsManifest = { ...withoutPlatform, key: "aws", provider: "Amazon Web Services", category: "cloud", auth_mode: "aws_assume_role" };
const githubManifest = {
	...withoutPlatform, key: "github", provider: "GitHub", category: "developer",
	description: "Discover selected repositories through a GitHub App.",
	data_types: ["repository"], auth_mode: "github_app_oauth",
	setup_schema: [{ key: "authorization_mode", label: "Authorization mode", type: "string", required: true, description: "Fixed GitHub App authorization mode." }],
	access_guidance: "Authorize only the repositories you want Zasp to read.",
	test_semantics: "Verify the read-only GitHub App installation.",
};
const connection = "ref:nango/connection/11111111-1111-4111-8111-111111111111";
const configuration = { tenant_id: "acct-42", connection_reference: connection, platform: "acme_ai" };
const created: Integration = {
	id: "pid_20000001-0000-4000-8000-000000000001", connector_key: "saas", name: "Acme production", configuration, status: "pending_authorization",
	created_at: "2026-08-19T00:00:00Z", updated_at: "2026-08-19T00:01:00Z",
};
const receiptHeaders = { ETag: '"1"', "X-Audit-ID": "pid_30000001-0000-4000-8000-000000000001", "X-Mutation-Receipt-ID": "pid_30000002-0000-4000-8000-000000000002" };

function jsonResult(data: unknown, status = 200, headers: Record<string, string> = {}) {
	return { data, response: new Response(JSON.stringify(data), { status, headers: { "Content-Type": "application/json", ...headers } }) };
}

function sessionBootstrap() {
	return {
		principal: { id: "pid_10000004-0000-4000-8000-000000000004", organization_id: "pid_10000001-0000-4000-8000-000000000001", organization_reference: "org-production", member_reference: "member-production", role: "admin", active: true },
		organization_id: "pid_10000001-0000-4000-8000-000000000001", workspace_id: "pid_10000002-0000-4000-8000-000000000002", environment_id: "pid_10000003-0000-4000-8000-000000000003",
		permissions: ["view", "manage_workflows"], capabilities: ["integrations.read", "integrations.write"], csrf_token: "csrf_12345678901234567890123456789012",
		fresh_auth_expires_at: new Date(Date.now() + 60_000).toISOString(), correlation_id: "pid_10000005-0000-4000-8000-000000000005",
	};
}

function renderIntegrations(client: APIClient, location = "/connectors", canWrite = true, navigateAuthorization?: (target: string) => void) {
	return render(<APIProvider client={client}><SessionProvider><WorkflowMutationProvider scopeKey="organization/workspace-a/environment-a"><ProductionIntegrationsView canWrite={canWrite} location={location} navigateAuthorization={navigateAuthorization} /></WorkflowMutationProvider></SessionProvider></APIProvider>);
}

describe("Nango integration workflow", () => {
	it("shows only returned Nango integrations even when an older API supplies native sources", async () => {
		const native: Integration = { ...created, connector_key: "aws", name: "Legacy AWS",
			configuration: { role_arn: "arn:aws:iam::123456789012:role/zasp-discovery", external_id_reference: "ref:aws/external-id/customer-0001", region: "us-east-1" } };
		const GET = vi.fn(async (path: string) => {
			if (path === "/api/v1/session/bootstrap") return jsonResult(sessionBootstrap());
			if (path === "/api/v1/integration-catalog") return jsonResult({ items: [awsManifest, manifest] });
			if (path === "/api/v1/integrations") return jsonResult({ items: [native], page_info: { next_cursor: null, has_more: false } });
			throw new Error(`unexpected GET ${path}`);
		});
		renderIntegrations({ GET } as unknown as APIClient, "/connectors#add-source");
		expect(await screen.findByRole("button", { name: "Configure Acme AI" })).toBeVisible();
		expect(screen.queryByRole("button", { name: "Configure Amazon Web Services" })).toBeNull();
		await waitFor(() => expect(screen.getByRole("searchbox", { name: "Filter connectors" })).toHaveFocus());
		expect(await screen.findByText("No integrations")).toBeVisible();
		expect(screen.queryByRole("button", { name: "Open Legacy AWS" })).toBeNull();
		expect(screen.queryByRole("heading", { name: "Slack" })).toBeNull();
		expect(screen.queryByRole("button", { name: "Native connectors" })).toBeNull();
		expect(screen.queryByText("Kubernetes")).toBeNull();
	});

	it("creates and verifies a Nango-managed AWS connection while filtering the native configuration", async () => {
		const user = userEvent.setup();
		const managed = {
			...awsManifest, auth_mode: "nango_connection",
			setup_schema: [
				{ key: "role_arn", label: "Read role ARN", type: "string", required: true, description: "The role used for discovery." },
				{ key: "external_id_reference", label: "External ID reference", type: "secret_reference", required: true, description: "Reference for the read role's external ID." },
				{ key: "region", label: "AWS region", type: "string", required: true, description: "The region where the connection is configured." },
				{ key: "connection_reference", label: "Nango connection", type: "connection_reference", required: true, description: "Reference for the AWS connection in Nango." },
			],
		};
		const nativeConfig = { role_arn: "arn:aws:iam::123456789012:role/zasp-discovery", external_id_reference: "ref:aws/external-id/customer-0001", region: "us-east-1" };
		const native: Integration = { ...created, connector_key: "aws", name: "Legacy AWS", configuration: nativeConfig };
		const managedIntegration: Integration = { ...native, id: "pid_20000002-0000-4000-8000-000000000002", name: managed.provider, configuration: { ...nativeConfig, connection_reference: connection } };
		let saved: Integration | undefined;
		const GET = vi.fn(async (path: string) => {
			if (path === "/api/v1/session/bootstrap") return jsonResult(sessionBootstrap());
			if (path === "/api/v1/integration-catalog") return jsonResult({ items: [managed] });
			if (path === "/api/v1/integrations") return jsonResult({ items: [native, ...(saved ? [saved] : [])], page_info: { next_cursor: null, has_more: false } });
			if (path === "/api/v1/integrations/{id}") return jsonResult(saved, 200, { ETag: '"2"' });
			if (path === "/api/v1/integrations/{id}/setup-status") return jsonResult({
				integration_id: managedIntegration.id, connector_key: "aws",
				authorization: saved?.status === "active" ? { state: "verified", scope_kind: "aws_account", scope_label: "123456789012", repository_selection: null, permissions: [] }
					: { state: "pending", scope_kind: "none", scope_label: null, repository_selection: null, permissions: [] },
				runtime_coverage: { state: "not_applicable", reason: "not_applicable", sensor_count: 0, healthy_sensor_count: 0 }, updated_at: managedIntegration.updated_at,
			}, 200, { "Cache-Control": "no-store" });
			return jsonResult(null, 404);
		});
		const POST = vi.fn(async (path: string) => {
			if (path === "/api/v1/integrations") {
				saved = managedIntegration;
				return jsonResult(saved, 201, receiptHeaders);
			}
			saved = { ...managedIntegration, status: "active" };
			return jsonResult(saved, 200, { ...receiptHeaders, ETag: '"2"', "Cache-Control": "no-store" });
		});
		renderIntegrations({ GET, POST } as unknown as APIClient);
		expect(await screen.findByText("Nango connection")).toBeVisible();
		await user.click(await screen.findByRole("button", { name: `Configure ${managed.provider}` }));
		const setup = screen.getByRole("dialog", { name: `Configure ${managed.provider}` });
		expect(within(setup).getByText("Connect in Nango")).toBeVisible();
		for (const field of managed.setup_schema) {
			const value = managedIntegration.configuration[field.key];
			await user.click(within(setup).getByLabelText(new RegExp(`^${field.label}`)));
			await user.paste(value);
		}
		await user.click(within(setup).getByRole("button", { name: "Save integration" }));
		const detail = await screen.findByRole("dialog", { name: managed.provider });
		expect(screen.queryByRole("button", { name: "Open Legacy AWS" })).toBeNull();
		expect(within(detail).getByLabelText("connection reference")).toHaveValue("Configured reference");
		await user.click(within(detail).getByRole("button", { name: "Authorize AWS reference" }));
		expect(await within(detail).findByText("Reference authorization is active.")).toBeVisible();
		expect(POST).toHaveBeenCalledTimes(2);
		expect(POST).toHaveBeenNthCalledWith(1, "/api/v1/integrations", expect.objectContaining({
			body: { connector_key: "aws", name: managed.provider, configuration: managedIntegration.configuration },
		}));
		expect(POST).toHaveBeenNthCalledWith(2, "/api/v1/integrations/{id}/reference-authorization", expect.objectContaining({
			params: expect.objectContaining({ path: { id: managedIntegration.id } }),
		}));
		await user.click(within(detail).getByText("Close"));
		await user.click(await screen.findByRole("button", { name: `Open ${managed.provider}` }));
		expect(await screen.findByText("Reference authorization is active.")).toBeVisible();
		expect(await screen.findByText(/AWS account scope/)).toBeVisible();
		expect(document.body.innerHTML).not.toContain(connection);
	});

	it("offers Slack discovery once and keeps the saved workspace authorization accessible", async () => {
		const user = userEvent.setup();
		const managed = { ...withoutPlatform, key: "slack", provider: "Slack", category: "collaboration", auth_mode: "managed_oauth" };
		const discovery = { ...manifest, key: "saas-slack", platform: "slack", provider: "Slack", description: "Discover approved AI apps." };
		const legacy = { ...created, connector_key: "slack", name: "Previously authorized workspace", configuration: { workspace_label: "Engineering" } };
		const GET = vi.fn(async (path: string) => {
			if (path === "/api/v1/session/bootstrap") return jsonResult(sessionBootstrap());
			if (path === "/api/v1/integration-catalog") return jsonResult({ items: [managed, discovery] });
			if (path === "/api/v1/integrations") return jsonResult({ items: [legacy], page_info: { next_cursor: null, has_more: false } });
			if (path === "/api/v1/integrations/{id}") return jsonResult(legacy, 200, { ETag: '"1"' });
			throw new Error(`unexpected GET ${path}`);
		});
		renderIntegrations({ GET } as unknown as APIClient);
		expect(await screen.findByRole("button", { name: "Configure Slack" })).toBeVisible();
		expect(screen.getByText("Discover approved AI apps.")).toBeVisible();
		expect(screen.queryByText("Workspace authorization only")).toBeNull();
		await user.click(await screen.findByRole("button", { name: "Open Previously authorized workspace" }));
		expect(await screen.findByRole("button", { name: "Authorize Slack" })).toBeVisible();
	});

	it("saves and authorizes a GitHub source from the production catalog", async () => {
		const user = userEvent.setup();
		const navigateAuthorization = vi.fn();
		const configuration = { authorization_mode: "github_app" };
		const github: Integration = { ...created, connector_key: "github", name: "GitHub", configuration };
		const target = "https://github.com/apps/zasp-discovery/installations/new?state=opaque-state";
		let saved = false;
		const GET = vi.fn(async (path: string) => {
			if (path === "/api/v1/session/bootstrap") return jsonResult(sessionBootstrap());
			if (path === "/api/v1/integration-catalog") return jsonResult({ items: [githubManifest] });
			if (path === "/api/v1/integrations") return jsonResult({ items: saved ? [github] : [], page_info: { next_cursor: null, has_more: false } });
			if (path === "/api/v1/integrations/{id}") return jsonResult(github, 200, { ETag: '"1"' });
			return jsonResult(null, 404);
		});
		const POST = vi.fn(async (path: string) => {
			if (path === "/api/v1/integrations") {
				saved = true;
				return jsonResult(github, 201, receiptHeaders);
			}
			if (path !== "/api/v1/integrations/{id}/authorize") throw new Error(`unexpected POST ${path}`);
			return jsonResult({
				authorization_attempt_id: "pid_70000002-0000-4000-8000-000000000002",
				authorization_url: target,
				expires_at: new Date(Date.now() + 10 * 60_000).toISOString(),
			}, 200, { "Cache-Control": "no-store", "Referrer-Policy": "no-referrer" });
		});
		renderIntegrations({ GET, POST } as unknown as APIClient, "/connectors#add-source", true, navigateAuthorization);

		await user.click(await screen.findByRole("button", { name: "Configure GitHub" }));
		const setup = screen.getByRole("dialog", { name: "Configure GitHub" });
		expect(within(setup).getByLabelText(/^Authorization mode/)).toHaveValue("github_app");
		await user.click(within(setup).getByRole("button", { name: "Save integration" }));
		const detail = await screen.findByRole("dialog", { name: "GitHub" });
		await user.click(within(detail).getByText("Close"));
		await user.click(await screen.findByRole("button", { name: "Open GitHub" }));
		await user.click(await screen.findByRole("button", { name: "Authorize GitHub" }));

		expect(POST).toHaveBeenNthCalledWith(1, "/api/v1/integrations", expect.objectContaining({
			body: { connector_key: "github", name: "GitHub", configuration },
		}));
		expect(navigateAuthorization).toHaveBeenCalledWith(target);
	});

	it("tells a read-only member who can connect the first source", async () => {
		const GET = vi.fn(async (path: string) => path === "/api/v1/session/bootstrap" ? jsonResult(sessionBootstrap()) :
			path === "/api/v1/integration-catalog" ? jsonResult({ items: [manifest] }) :
			jsonResult({ items: [], page_info: { next_cursor: null, has_more: false } }));
		renderIntegrations({ GET } as unknown as APIClient, "/connectors", false);
		expect(await screen.findByText(/Ask an environment administrator to connect a Nango source/)).toBeVisible();
		await waitFor(() => expect(screen.queryByText("Loading integration catalog…")).toBeNull());
		expect(screen.queryByRole("alert")).toBeNull();
		expect(screen.queryByText("Add a source")).toBeNull();
	});

	it("hides saved integrations until their provider returns to the live catalog", async () => {
		let providerEnabled = false;
		const GET = vi.fn(async (path: string) => {
			if (path === "/api/v1/session/bootstrap") return jsonResult(sessionBootstrap());
			if (path === "/api/v1/integration-catalog") return jsonResult({ items: providerEnabled ? [awsManifest, manifest] : [awsManifest] });
			if (path === "/api/v1/integrations") return jsonResult({ items: [created], page_info: { next_cursor: null, has_more: false } });
			throw new Error(`unexpected GET ${path}`);
		});
		renderIntegrations({ GET } as unknown as APIClient);
		expect(await screen.findByText(/No Nango integrations are available/)).toBeVisible();
		expect(screen.getByText("./zasp --profile kubernetes nango dashboard")).toBeVisible();
		expect(screen.getByText("aws-multi-service")).toBeVisible();
		expect(screen.getByRole("button", { name: "Refresh sources" })).toBeEnabled();
		expect(await screen.findByText("No integrations")).toBeVisible();
		expect(screen.queryByRole("button", { name: "Open Acme production" })).toBeNull();
		expect(screen.queryByRole("button", { name: "Configure Acme AI" })).toBeNull();
		providerEnabled = true;
		await userEvent.click(screen.getByRole("button", { name: "Refresh sources" }));
		expect(await screen.findByRole("button", { name: "Open Acme production" })).toBeVisible();
	});

	it("requires a current catalog match even when a saved detail is requested directly", async () => {
		let saved: Integration = created;
		let catalog: readonly ConnectorManifest[] = [manifest];
		const GET = vi.fn(async (path: string) => path === "/api/v1/integrations/{id}"
			? jsonResult(saved, 200, { ETag: '"1"' }) : jsonResult({ items: catalog }));
		const api = createNangoIntegrationsAPI({ GET } as unknown as APIClient);
		await expect(api.getIntegration(saved.id)).resolves.toMatchObject({ value: saved });
		saved = { ...created, configuration: { ...configuration, platform: "retired" } };
		await expect(api.getIntegration(saved.id)).rejects.toThrow("unavailable in the current integration catalog");
		saved = { ...created, connector_key: "github", configuration: { authorization_mode: "github_app" } };
		await expect(api.getIntegration(saved.id)).rejects.toThrow("unavailable in the current integration catalog");
		catalog = [githubManifest];
		await expect(api.getIntegration(saved.id)).resolves.toMatchObject({ value: saved });
	});

	it("checks all saved pages and hides a revoking record while its catalog is reloading", async () => {
		let current = true;
		let finish: (() => void) | undefined;
		const GET = vi.fn(async (path: string, options?: {params?: {query?: {cursor?: string}}}) => {
			if (path === "/api/v1/session/bootstrap") return jsonResult(sessionBootstrap());
			if (path === "/api/v1/integration-catalog") {
				if (!current) await new Promise<void>(resolve => { finish = resolve; });
				return jsonResult({ items: current ? [manifest] : [] });
			}
			if (path === "/api/v1/integrations") {
				if (!options?.params?.query?.cursor) return jsonResult({ items: [{ ...created, configuration: { ...configuration, platform: "retired" }, name: "Retired account" }], page_info: { has_more: true, next_cursor: "cGFnZTI" } });
				return jsonResult({ items: [{ ...created, id: "pid_20000002-0000-4000-8000-000000000002", status: "revoking" }], page_info: { has_more: false, next_cursor: null } });
			}
			throw new Error(`unexpected GET ${path}`);
		});
		renderIntegrations({ GET } as unknown as APIClient);
		expect(await screen.findByRole("button", { name: "Open Acme production" })).toBeVisible();
		expect(screen.queryByText("Retired account")).toBeNull();
		current = false;
		await userEvent.click(screen.getByRole("button", { name: "Refresh sources" }));
		await waitFor(() => expect(finish).toBeTypeOf("function"));
		expect(screen.queryByRole("button", { name: "Open Acme production" })).toBeNull();
		expect(screen.queryByText("No integrations")).toBeNull();
		await act(async () => { finish!(); });
		expect(await screen.findByText("No integrations")).toBeVisible();
	});

	it("keeps a pending deletion recoverable when its provider disappears without showing the saved configuration", async () => {
		let enabled = true;
		const GET = vi.fn(async (path: string) => {
			if (path === "/api/v1/session/bootstrap") return jsonResult(sessionBootstrap());
			if (path === "/api/v1/integration-catalog") return jsonResult({ items: enabled ? [manifest] : [] });
			if (path === "/api/v1/integrations") return jsonResult({ items: [created], page_info: { has_more: false, next_cursor: null } });
			if (path === "/api/v1/integrations/{id}") return jsonResult(created, 200, receiptHeaders);
			return jsonResult(null, 404);
		});
		const DELETE = vi.fn()
			.mockResolvedValueOnce(jsonResult({ ...created, status: "revoking" }, 202, { ...receiptHeaders, "Retry-After": "1" }))
			.mockResolvedValueOnce({ response: new Response(null, { status: 204, headers: receiptHeaders }) });
		const client = { GET, DELETE } as unknown as APIClient;
		const surface = (show: boolean) => <APIProvider client={client}><SessionProvider><WorkflowMutationProvider scopeKey="organization/workspace-a/environment-a">
			{show ? <ProductionIntegrationsView canWrite location="/connectors" /> : null}
		</WorkflowMutationProvider></SessionProvider></APIProvider>;
		const view = render(surface(true));
		await userEvent.click(await screen.findByRole("button", { name: "Open Acme production" }));
		await userEvent.click(await screen.findByRole("button", { name: "Delete integration" }));
		expect(await screen.findByText(/Provider revocation is pending/)).toBeVisible();
		view.rerender(surface(false));
		enabled = false;
		view.rerender(surface(true));
		expect(await screen.findByText("No integrations")).toBeVisible();
		expect(screen.queryByRole("dialog", { name: "Acme production" })).toBeNull();
		expect(screen.queryByText("Acme production")).toBeNull();
		expect(screen.queryByRole("button", { name: "Retry retained integration operation" })).toBeNull();
		const retry = screen.getByRole("button", { name: "Retry pending integration deletion" });
		await waitFor(() => expect(retry).toBeEnabled(), { timeout: 2500 });
		await userEvent.click(retry);
		expect(await screen.findByText(/Integration deleted/)).toBeVisible();
		expect(DELETE).toHaveBeenCalledTimes(2);
	});

	it("lists a platform from the catalog and saves its integration with the saas connector key", async () => {
		const user = userEvent.setup();
		const GET = vi.fn(async (path: string) => {
			if (path === "/api/v1/session/bootstrap") return jsonResult(sessionBootstrap());
			if (path === "/api/v1/integration-catalog") return jsonResult({ items: [manifest] });
			if (path === "/api/v1/integrations") return jsonResult({ items: [], page_info: { next_cursor: null, has_more: false } });
			throw new Error(`unexpected GET ${path}`);
		});
		const POST = vi.fn(async () => jsonResult(created, 201, receiptHeaders));
		renderIntegrations({ GET, POST } as unknown as APIClient);

		await user.click(await screen.findByRole("button", { name: "Configure Acme AI" }));
		const dialog = screen.getByRole("dialog", { name: "Configure Acme AI" });
		expect(dialog).toHaveTextContent("Authorize a read-only Acme connection in Nango.");
		// The form asks for the entry's fields only; the platform is not a question.
		expect(within(dialog).queryByLabelText(/platform/i)).toBeNull();
		expect(within(dialog).getByRole("button", { name: "Save integration" })).toBeDisabled();
		await user.clear(within(dialog).getByLabelText("Integration name"));
		await user.paste("Acme production");
		await user.click(within(dialog).getByLabelText(/^Account ID/));
		await user.paste("acct-42");
		await user.click(within(dialog).getByLabelText(/^Nango connection/));
		await user.paste(connection);
		await user.click(within(dialog).getByRole("button", { name: "Save integration" }));

		const detail = await screen.findByRole("dialog", { name: "Acme production" });
		expect(POST).toHaveBeenCalledOnce();
		const [path, options] = POST.mock.calls[0] as unknown as [string, { body: unknown }];
		expect(path).toBe("/api/v1/integrations");
		// The integration is of the saas connector; the entry's platform is its configuration.
		expect(options.body).toEqual({ connector_key: "saas", name: "Acme production", configuration });
		// The saved integration finds its catalog entry by platform: it is
		// authorized by reference, under the platform's name.
		expect(within(detail).getByRole("button", { name: "Authorize Acme AI reference" })).toBeVisible();
		expect(within(detail).getByLabelText("connection reference")).toHaveValue("Configured reference");
		expect(within(detail).getByLabelText("connection reference")).toBeDisabled();
		expect(within(detail).getByLabelText("platform")).toHaveValue("acme_ai");
		expect(within(detail).getByLabelText("platform")).toBeDisabled();
		expect(within(detail).getByLabelText("tenant id")).toBeEnabled();
		expect(within(detail).getByText("Authorization uses the configured reference without exposing its value.")).toBeVisible();
		expect(document.body.innerHTML).not.toContain(connection);
	});

	it("shows a saved SaaS integration under its platform and its bound tenant", async () => {
		const user = userEvent.setup();
		const active: Integration = { ...created, status: "active" };
		const GET = vi.fn(async (path: string) => {
			if (path === "/api/v1/session/bootstrap") return jsonResult(sessionBootstrap());
			if (path === "/api/v1/integration-catalog") return jsonResult({ items: [awsManifest, manifest] });
			if (path === "/api/v1/integrations") return jsonResult({ items: [active], page_info: { next_cursor: null, has_more: false } });
			if (path === "/api/v1/integrations/{id}") return jsonResult(active, 200, { ETag: '"2"' });
			if (path === "/api/v1/integrations/{id}/setup-status") return jsonResult({
				integration_id: active.id, connector_key: "saas",
				authorization: { state: "verified", scope_kind: "saas_tenant", scope_label: "acme_ai/acct-42", repository_selection: null, permissions: [] },
				runtime_coverage: { state: "not_applicable", reason: "not_applicable", sensor_count: 0, healthy_sensor_count: 0 }, updated_at: "2026-08-19T00:02:00Z",
			}, 200, { "Cache-Control": "no-store" });
			// Freshness, schedule and sync history are not part of this test.
			return jsonResult({ code: "not_found", message: "not found", correlation_id: "pid_90000001-0000-4000-8000-000000000001", retryable: false }, 404);
		});
		renderIntegrations({ GET } as unknown as APIClient);

		const row = await screen.findByRole("button", { name: "Open Acme production" });
		// The list names the platform, not the generic connector.
		expect(row).toHaveTextContent("acme_ai");
		expect(row).not.toHaveTextContent("saas");
		await user.click(row);
		const detail = await screen.findByRole("dialog", { name: "Acme production" });
		const setup = await within(detail).findByRole("region", { name: "Acme AI setup" });
		await waitFor(() => expect(setup).toHaveTextContent("Tenant acme_ai/acct-42"));
		expect(within(detail).getByText("Reference authorization is active.")).toBeVisible();
		expect(within(detail).queryByRole("button", { name: /Authorize/ })).toBeNull();
	});
});
