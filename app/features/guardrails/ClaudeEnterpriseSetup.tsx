"use client";

import { useState } from "react";

import { CopyableCode } from "../../components/CopyableCode";
import { Button, Field } from "../../components/ui";

const integrationProductID = /^pid_[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const dnsLabel = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i;

function receiverHostname(value: string): boolean {
  const labels = value.split(".");
  const suffix = labels[labels.length - 1];
  return value.length <= 253 && labels.length >= 2 && labels.every(label => dnsLabel.test(label)) &&
    /^[a-z]/i.test(suffix) && !/\.(localhost|local|internal|home\.arpa)$/i.test(value);
}

export function ClaudeEnterpriseSetup({ openAPIAccess, openPolicies }: {
  openAPIAccess?: () => void;
  openPolicies?: () => void;
}) {
  const [host, setHost] = useState("");
  const [integrationID, setIntegrationID] = useState("");
  const hostValid = receiverHostname(host);
  const idValid = integrationProductID.test(integrationID);

  return <div className="guardrails-setup__guide">
    <ol className="guardrails-setup__steps" aria-label="Claude Enterprise setup steps">
      <li><h4>Create a dedicated token</h4>
        <p>Use <code>decide_actions</code> as the only permission. Leave agent and runtime session bindings empty. Ask a token administrator to create it if you need help.</p>
        {openAPIAccess && <Button type="button" variant="primary" onClick={openAPIAccess}>Open API Access</Button>}
      </li>
      <li><h4>Build the callback URL</h4>
        <p>Use the public hostname of the Zasp API and a stable integration ID.</p>
        <div className="guardrails-setup__fields">
          <Field label="Public receiver hostname" value={host} onChange={event => setHost(event.target.value)} maxLength={253} placeholder="hooks.company.com" autoComplete="off" spellCheck={false} aria-invalid={!!host && !hostValid} error={host && !hostValid ? "Enter the public DNS hostname without a scheme, port or path." : undefined} />
          <Field label="Integration product ID" value={integrationID} onChange={event => setIntegrationID(event.target.value)} maxLength={100} placeholder="pid_…" autoComplete="off" spellCheck={false} aria-invalid={!!integrationID && !idValid} error={integrationID && !idValid ? "Enter the integration’s canonical pid_ UUID." : undefined} />
        </div>
        {hostValid && idValid && <CopyableCode label="Claude Enterprise callback URL" code={`https://${host.toLowerCase()}/api/v1/runtime/provider-hooks/claude-enterprise/${integrationID}`} copyLabel="Copy callback URL" />}
      </li>
      <li><h4>Connect and verify</h4>
        <p>Give the callback URL to the Claude administrator. Start Claude in shadow mode and the Zasp runtime policy in monitor mode. Compare both sides after Claude’s connection test.</p>
        <details>
          <summary>Deployment operator instructions</summary>
          <p>Use your secret manager to transfer the provider tenant ID and signing secret. Mount the provider details, Zasp scope and integration IDs, credential ID and token, and an independent 32-byte Base64 reference key in an owner-controlled, read-only secret file. Point <code>ZASP_CLAUDE_ENTERPRISE_HOOK_FILE</code> at it, disable request-body capture, and restart the API replicas. See <code>docs/operations/claude-enterprise-hooks.md</code> for the file format.</p>
          <p>Verify the timeout and failure policy in staging before enabling enforcement.</p>
        </details>
        {openPolicies && <Button type="button" onClick={openPolicies}>Open runtime policies</Button>}
      </li>
    </ol>
    <a href="https://platform.claude.com/docs/en/manage-claude/inference-hooks-configuration" target="_blank" rel="noreferrer">Anthropic setup instructions</a>
  </div>;
}
