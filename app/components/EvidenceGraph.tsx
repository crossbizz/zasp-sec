"use client";

import { lazy, Suspense, useEffect, useRef, useState } from "react";
import { List, Workflow } from "lucide-react";
import "./evidence-graph.css";

export type EvidenceNode = Readonly<{ id: string; label: string; detail?: string; group?: string; kind?: string; expandable?: boolean }>;
export type EvidenceEdge = Readonly<{
  id?: string;
  source: string;
  target: string;
  kind: "observed" | "inferred" | "blocked" | "configured" | "grant" | "removed" | "unknown";
  label?: string;
}>;
export type EvidenceGraphProps = Readonly<{
  label: string;
  nodes: readonly EvidenceNode[];
  edges: readonly EvidenceEdge[];
  selectedID?: string;
  onSelect?: (id: string) => void;
  grouped?: boolean;
  listLabel?: string;
}>;

const Canvas = lazy(() => import("./EvidenceGraphCanvas"));
const edgeLabels = {
  observed: "Observed", inferred: "Possible reach", blocked: "Blocked", configured: "Workflow sequence",
  grant: "Configured", removed: "Removed", unknown: "Unknown",
} as const;

export function EvidenceGraph(props: EvidenceGraphProps) {
  const host = useRef<HTMLDivElement>(null);
  const [width, setWidth] = useState(0);
  const [view, setView] = useState<"graph" | "objects">("graph");
  const kinds = [...new Set(props.edges.map(edge => edge.kind))];
  const groups = props.grouped ? [...new Set(props.nodes.map(node => node.group ?? "Other objects"))] : [];
  const graphAvailable = width > 0 && props.nodes.length > 0;
  const showGraph = graphAvailable && view === "graph";
  const list = (nodes: readonly EvidenceNode[], label: string) => <ol aria-label={label} className="evidence-graph__steps">{nodes.map(node => <li key={node.id}>
    {props.onSelect
      ? <button type="button" disabled={node.expandable === false} aria-pressed={props.selectedID === node.id} onClick={() => props.onSelect?.(node.id)}>{node.label}</button>
      : <span>{node.label}</span>}
  </li>)}</ol>;

  useEffect(() => {
    if (!host.current || typeof ResizeObserver === "undefined") return;
    const observer = new ResizeObserver(([entry]) => setWidth(entry.contentRect.width));
    observer.observe(host.current);
    return () => observer.disconnect();
  }, []);

  return <section className="evidence-graph" aria-label={props.label}>
    {(graphAvailable || kinds.length > 0) && <div className="evidence-graph__toolbar">
      {graphAvailable && <div className="evidence-graph__views" role="group" aria-label="Relationship view">
        <button type="button" aria-pressed={view === "graph"} onClick={() => setView("graph")}><Workflow size={14} aria-hidden="true" /> Graph</button>
        <button type="button" aria-pressed={view === "objects"} onClick={() => setView("objects")}><List size={15} aria-hidden="true" /> List</button>
      </div>}
      {kinds.length > 0 && <div className="evidence-graph__legend">{kinds.map(kind => <span key={kind} data-kind={kind}>{edgeLabels[kind]}</span>)}</div>}
    </div>}
    <div ref={host}>{showGraph
      ? <Suspense fallback={<div className="evidence-graph__loading" role="status">Loading graph…</div>}><Canvas {...props} width={width} /></Suspense>
      : <div className="evidence-graph__objects">{groups.length ? groups.map(group => <div key={group}>
        <strong>{group}</strong>{list(props.nodes.filter(node => (node.group ?? "Other objects") === group), group + " objects")}
      </div>) : list(props.nodes, props.listLabel ?? "Path steps")}</div>}
    </div>
  </section>;
}
