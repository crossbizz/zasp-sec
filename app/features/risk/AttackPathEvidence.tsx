"use client";

import { useCallback, useState } from "react";
import { useAPIQuery } from "../../api/query";
import type { ActivityScope } from "../../domain/activity-links";
import { RelationshipExplorer } from "./RelationshipExplorer";
import type { RelationshipReader } from "../../../apps/web/api/relationship-graph";
import type { AttackPath, BreakOption } from "../../../apps/web/api/generated";
import { EvidenceGraph, type EvidenceEdge } from "../../components/EvidenceGraph";
import { Button } from "../../components/ui";
import type { PathNode, ProductionRiskAPI } from "./api";

function pathNodeLabel(node: PathNode): string {
  if (node.kind === "agent") return "Agent";
  if (node.kind === "identity") return "Identity";
  if (node.kind === "runtime") return "Runtime";
  if (node.sourceKind.endsWith("_mcp_tool")) return "MCP tool";
  if (node.sourceKind.endsWith("_mcp_server") || node.sourceKind === "aws_agentcore_gateway") return "MCP server";
  if (node.sourceKind === "aws_data_store") return "Data store";
  return node.kind === "tool" ? "Tool" : "Asset";
}

type Navigation = { activityScope?: ActivityScope; onNavigate?: (path: string) => void };
export function AttackPathEvidence({ path, nodes, read, showDetails = true, ...navigation }: {
  path: AttackPath; nodes: Readonly<Record<string, PathNode>>; read?: RelationshipReader; showDetails?: boolean;
} & Navigation) {
  const [selected, setSelected] = useState(path.entry_id);
  const steps = path.node_ids.map(id => ({
    id, kind: nodes[id]?.kind, expandable: Boolean(nodes[id]), label: nodes[id] ? pathNodeLabel(nodes[id]) + " · " + nodes[id].name : "Object outside your access",
  }));
  const edges: EvidenceEdge[] = path.node_ids.slice(1).map((id, index) => ({
    source: path.node_ids[index], target: id,
    kind: path.state === "blocked" && path.blocked_edge === index ? "blocked" : "inferred",
  }));
  return <>
    {showDetails && <p><span className="label">Path state</span> {path.state}{path.state === "blocked" && ` · blocked edge ${path.blocked_edge}`}</p>}
    {read ? <RelationshipExplorer read={read} rootID={path.entry_id} rootLabel={steps[0].label} focus={{ nodes: steps, edges }} {...navigation} /> :
      <><EvidenceGraph label="Attack path" nodes={steps} edges={edges} selectedID={selected} onSelect={setSelected} />
        <p aria-live="polite"><span className="label">Selected object</span> <code>{selected}</code></p></>}
    {showDetails && path.evidence_ids.length > 0 && <details className="evidence-disclosure">
      <summary>Path evidence ({path.evidence_ids.length})</summary>
      <ul className="evidence-disclosure__items">{path.evidence_ids.map(id => <li key={id}><code>{id}</code></li>)}</ul>
    </details>}
  </>;
}

export function FindingRelationshipEvidence({ pathID, agentID, agentName, api, ...navigation }: {
  pathID?: string; agentID?: string; agentName?: string; api: ProductionRiskAPI;
} & Navigation) {
  const load = useCallback(async (signal?: AbortSignal) => {
    if (!pathID) return null;
    const path = await api.getAttackPath(pathID, signal);
    if (path.id !== pathID) throw new Error("Attack path identity mismatch");
    const nodes = await api.describePathNodes?.(path.node_ids, signal) ?? {};
    return { path, nodes };
  }, [api, pathID]);
  const query = useAPIQuery("risk:finding-path:" + pathID, load, Boolean(pathID));
  if (!api.readRelationships) return null;
  if (pathID && (query.status === "loading" || query.status === "idle")) return <p role="status">Loading attack path…</p>;
  if (query.data) return <AttackPathEvidence path={query.data.path} nodes={query.data.nodes} read={api.readRelationships} {...navigation} />;
  return <>{pathID && <p role="alert">Attack path unavailable.</p>}
    {agentID && <RelationshipExplorer rootID={agentID} rootLabel={agentName ?? "Affected agent"} read={api.readRelationships} {...navigation} />}
  </>;
}

export function PathBreakOptions({ options, nodes, error, onRetry }: {
  options: readonly BreakOption[] | null; nodes: Readonly<Record<string, PathNode>>; error: string | null; onRetry: () => void;
}) {
  return <section className="risk-detail-section" aria-label="Break path"><h3>Break path</h3>
    {error ? <div className="risk-detail-feedback"><p role="alert">{error}</p><Button type="button" onClick={onRetry}>Retry break options</Button></div>
      : options === null ? <p role="status">Loading break options…</p>
      : options.length === 0 ? <p>No supported options to break this path.</p>
      : options.map(option => <details className="risk-detail-disclosure" key={option.kind + option.target_id}>
        <summary>{option.rank}. {option.kind === "remove_node" ? "Remove node" : "Enforce policy"} at {nodes[option.target_id]?.name ?? option.target_id}</summary>
        <dl className="detail-facts">
          <div><dt>Target</dt><dd><code>{option.target_id}</code></dd></div>
          <div><dt>Supporting evidence</dt><dd><code>{option.evidence_id}</code></dd></div>
        </dl>
      </details>)}
  </section>;
}
