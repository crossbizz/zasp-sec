"use client";

import { useState } from "react";

import { CopyableCode } from "../../components/CopyableCode";
import { Button, Select } from "../../components/ui";

const gatewayGuide = "https://zasp.docs.buildwithfern.com/guides/hosted-gateway";
type Traffic = "mcp" | "model" | "messages";

export function HostedGatewaySetupCard({ origin, openAPIAccess, openTools, onOpenActivity }: { origin?: string; openAPIAccess?(): void; openTools?(): void; onOpenActivity?(): void }) {
  const base = origin ?? (typeof window === "undefined" ? "https://your-zasp.example" : window.location.origin);
  const [traffic, setTraffic] = useState<Traffic>("mcp");
  const mcp = traffic === "mcp";
  const messages = traffic === "messages";
  const code = mcp ? JSON.stringify({ mcpServers: { tickets: {
    type: "http",
    url: `${base}/api/v1/gateway/mcp/<gateway server id>`,
    headers: {
      Authorization: "Bearer <platform token>",
      "X-Zasp-Upstream-Authorization": "Bearer <MCP server token>",
      "X-Zasp-Agent-Id": "<agent ID>",
    },
  } } }, null, 2) : [
    `base_url = "${base}/api/v1/gateway/llm${messages ? "" : "/v1"}"`,
    `${messages ? "auth_token" : "api_key"} = "<platform token>"`,
    'default_headers = {"X-Zasp-Upstream-Authorization": "Bearer <provider key>"}',
  ].join("\n");

  return <div className="guardrails-setup__guide">
    <ol className="guardrails-setup__steps">
      <li><h4>Create a gateway token</h4>
        <p>{openAPIAccess ? "In API Access, choose “Hosted gateway only” when creating a token." : "Ask your API Access administrator for a “Hosted gateway only” token."}</p>
        {openAPIAccess && <Button type="button" variant="primary" onClick={openAPIAccess}>Open API Access</Button>}
      </li>
      <li><h4>Configure the agent</h4>
        <Select label="Traffic to route" value={traffic} onChange={event => setTraffic(event.target.value as Traffic)}>
          <option value="mcp">MCP server</option>
          <option value="model">Model · Chat completions or Responses</option>
          <option value="messages">Model · Messages</option>
        </Select>
        {mcp ? <>
          <p>Register the MCP server and use its gateway address in your agent’s MCP configuration.</p>
          {openTools ? <Button type="button" onClick={openTools}>Open Gateway servers</Button> : <p>Ask a workspace administrator to open Gateway servers.</p>}
        </> : <p>Set the SDK base URL and use the gateway token for Zasp. Pass the provider key in the upstream authorization header.</p>}
        <details>
          <summary>Show {mcp ? "MCP" : "model"} configuration</summary>
          <CopyableCode label={mcp ? "MCP configuration example" : "Model SDK configuration example"} code={code} copyLabel="Copy configuration" />
        </details>
      </li>
      <li><h4>Check the first decision</h4>
        <p>Send a request from the configured agent, then check Activity for a decision.</p>
        {onOpenActivity && <Button type="button" onClick={onOpenActivity}>Open gateway activity</Button>}
      </li>
    </ol>
    <a href={gatewayGuide} target="_blank" rel="noreferrer">Hosted gateway guide</a>
  </div>;
}
