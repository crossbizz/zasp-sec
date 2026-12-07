"use client";

import { useCallback, useState } from "react";

import type { workforceAPI } from "../../../apps/web/api/workforce-inventory";
import { useAPIQuery } from "../../api/query";
import { Time } from "../../components/time";
import { Button, Card } from "../../components/ui";
import "./inventory-detail.css";

export function WorkforceInventory({ list, onViewSecurityAgents }: { list: ReturnType<typeof workforceAPI>; onViewSecurityAgents?: () => void }) {
  const [history, setHistory] = useState<string[]>([]);
  const cursor = history.at(-1);
  const load = useCallback((signal?: AbortSignal) => list(cursor, signal), [list, cursor]);
  const query = useAPIQuery(`workforce:${cursor ?? ""}`, load);
  const next = query.data?.next_cursor;

  return <section aria-label="Security workforce">
    {query.status === "loading" && <p role="status">Loading registered security agents…</p>}
    {["error", "stale", "forbidden"].includes(query.status) && <p role="alert">
      Workforce inventory is unavailable. <Button onClick={() => void query.retry()}>Retry inventory</Button>
    </p>}
    {query.status === "success" && query.data && query.data.items.length > 0 && <Card>
      <table className="data-table inventory-record-table workforce-table" role="table" aria-label="Registered security agents">
        <thead><tr role="row">
          <th scope="col" role="columnheader">Agent</th><th scope="col" role="columnheader">Registration</th><th scope="col" role="columnheader">Trigger</th><th scope="col" role="columnheader">Locked purpose</th>
        </tr></thead>
        <tbody>{query.data.items.map(agent => <tr role="row" key={agent.id + agent.source}>
          <th scope="row" role="rowheader">{agent.name}</th>
          <td data-label="Registration">{agent.source === "studio" ? "Custom Studio" : "Built-in workflow"}<small>Revision {agent.revision}</small></td>
          <td data-label="Trigger">
            <span className="inventory-capitalize">{agent.trigger.replaceAll("_", " ")}</span>
            {agent.source === "studio" && agent.trigger === "finding_opened" && <small>{agent.trigger_receipts} opening receipts</small>}
          </td>
          <td data-label="Locked purpose">
            <details className="workforce-purpose">
              <summary>{agent.mission}</summary>
              <dl>
                <div><dt>Read tools</dt><dd>{agent.read_tools.map(tool => tool.replaceAll("_", " ")).join(", ") || "None declared"}</dd></div>
                <div><dt>{agent.source === "studio" ? "Approval-gated proposal" : "Registered actions"}</dt><dd>{agent.actions.map(action => action.replaceAll("_", " ")).join(", ") || "None"}</dd></div>
                <div><dt>Registered</dt><dd><Time value={agent.updated_at} /></dd></div>
              </dl>
            </details>
          </td>
        </tr>)}</tbody>
      </table>
    </Card>}
    {query.status === "empty" && (cursor
      ? <p>No registered security agents on this page.</p>
      : <div className="setup-guide">
        <header>
          <h2>Build your security workforce</h2>
          <p>This inventory shows the security workflows registered in this environment, including their triggers and allowed actions.</p>
        </header>
        <div className="capture-guide-body">
          <p>{onViewSecurityAgents ? "Open Security agents to review workflow definitions. A new definition appears here once it is saved." : "Ask an environment administrator to register a workflow in Security agents or check your access to an existing one."}</p>
          {onViewSecurityAgents && <Button onClick={onViewSecurityAgents}>View security agents</Button>}
        </div>
      </div>)}
    {(history.length > 0 || next) && <nav aria-label="Security workforce pages" className="table-pagination">
      <span aria-current="page">Page {history.length + 1}</span>
      <div className="table-pagination__controls">
        {history.length > 0 && <Button onClick={() => setHistory(items => items.slice(0, -1))}>Previous agents</Button>}
        {next && <Button onClick={() => setHistory(items => [...items, next])}>Next agents</Button>}
      </div>
    </nav>}
  </section>;
}
