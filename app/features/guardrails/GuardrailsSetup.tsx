"use client";

import { useId, useState, type ReactNode, type Ref } from "react";
import { Cable, ChevronDown, Radio, ShieldCheck } from "lucide-react";

import { CopyableCode } from "../../components/CopyableCode";
import { Button, Card } from "../../components/ui";
import { HostedGatewaySetupCard } from "../gateway/HostedGatewaySetupCard";
import { ClaudeEnterpriseSetup } from "./ClaudeEnterpriseSetup";
import "./guardrails-setup.css";

const decisionGuide = "https://zasp.docs.buildwithfern.com/guides/decision-api";
export type SetupMethod = "hosted" | "existing" | "claude";

export function GuardrailsSetup({ active, onChange, headingRef, origin, hostedGateway, openAPIAccess, openTools, openPolicies, onOpenActivity }: {
  active: SetupMethod | null;
  onChange(method: SetupMethod | null): void;
  headingRef: Ref<HTMLHeadingElement>;
  origin?: string;
  hostedGateway: boolean;
  openAPIAccess?(): void;
  openTools?(): void;
  openPolicies?(): void;
  onOpenActivity?(): void;
}) {
  const prefix = useId();
  const [visited, setVisited] = useState<ReadonlySet<SetupMethod>>(() => new Set());
  const choices: { id: SetupMethod; title: string; description: string; icon: ReactNode; content: ReactNode }[] = [];
  if (hostedGateway) choices.push({ id: "hosted", title: "Hosted gateway", description: "Route MCP or model traffic through Zasp.", icon: <Radio size={19} />,
    content: <HostedGatewaySetupCard origin={origin} openAPIAccess={openAPIAccess} openTools={openTools} onOpenActivity={onOpenActivity} /> });
  choices.push(
    { id: "existing", title: "Your existing gateway", description: "Call Zasp’s decision API from a gateway you run.", icon: <Cable size={19} />,
      content: <ExistingGatewaySetup origin={origin} openAPIAccess={openAPIAccess} /> },
    { id: "claude", title: "Claude Enterprise", description: "Connect the inference hook with your Claude administrator.", icon: <ShieldCheck size={19} />,
      content: <ClaudeEnterpriseSetup openAPIAccess={openAPIAccess} openPolicies={openPolicies} /> },
  );
  return <Card className="guardrails-setup" title={<h2 ref={headingRef} tabIndex={-1}>Connect your traffic</h2>}>
    <div className="guardrails-setup__body">
      <p>Choose the setup that matches how your agents run.</p>
      <div className="guardrails-setup__options">
        {choices.map(choice => {
          const expanded = choice.id === active;
          const panelID = `${prefix}-${choice.id}`;
          return <section className="guardrails-setup__option" key={choice.id}>
            <h3><button className="guardrails-setup__trigger" type="button" aria-expanded={expanded} aria-controls={panelID} aria-labelledby={`${panelID}-title`} aria-describedby={`${panelID}-description`} onClick={() => {
              setVisited(previous => new Set([...previous, choice.id]));
              onChange(expanded ? null : choice.id);
            }}>
              <span className="guardrails-setup__icon" aria-hidden="true">{choice.icon}</span>
              <span><strong id={`${panelID}-title`}>{choice.title}</strong><span id={`${panelID}-description`}>{choice.description}</span></span>
              <ChevronDown size={17} aria-hidden="true" />
            </button></h3>
            <div id={panelID} hidden={!expanded}>{(expanded || visited.has(choice.id)) && choice.content}</div>
          </section>;
        })}
      </div>
    </div>
  </Card>;
}

function ExistingGatewaySetup({ origin, openAPIAccess }: { origin?: string; openAPIAccess?(): void }) {
  const base = origin ?? (typeof window === "undefined" ? "https://your-zasp.example" : window.location.origin);
  const request = [
    `curl -sS -X POST '${base}/api/v1/guardrails/decisions'`,
    '-H "Authorization: Bearer $ZASP_GUARDRAIL_TOKEN"',
    '-H "Content-Type: application/json"',
    `-d '{"direction":"input","text":"<text to assess>","agent_id":"support-agent"}'`,
  ].join(" \\\n  ");

  return <div className="guardrails-setup__guide">
    <ol className="guardrails-setup__steps">
      <li><h4>Create a decision token</h4>
        <p>{openAPIAccess ? "In API Access, choose “Guardrail decisions only” when creating a token." : "Ask your API Access administrator for a “Guardrail decisions only” token."}</p>
        {openAPIAccess && <Button type="button" variant="primary" onClick={openAPIAccess}>Open API Access</Button>}
      </li>
      <li><h4>Connect the decision endpoint</h4>
        <p>Submit input or output from your gateway. Use the response to allow, redact, or block the interaction. Zasp uses the text for that request only.</p>
        <details><summary>Show example request</summary><CopyableCode label="Decision request example" code={request} copyLabel="Copy request" /></details>
      </li>
    </ol>
    <a href={decisionGuide} target="_blank" rel="noreferrer">Decision API guide</a>
  </div>;
}
