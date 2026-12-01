"use client";

import { lazy, Suspense, useEffect, useRef, useState } from "react";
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
  const kinds = [...new Set(props.edges.map(edge => edge.kind))];
  const groups = props.grouped ? [...new Set(props.nodes.map(node => node.group ?? "Other objects"))] : [];
  const list = (nodes: readonly EvidenceNode[], label: string) => <ol aria-label={label} className="evidence-graph__steps">{nodes.map(node => <li key={node.id}>
    {props.onSelect
      ? <button type="button" className="button button--secondary" disabled={node.expandable === false} aria-pressed={props.selectedID === node.id} onClick={() => props.onSelect?.(node.id)}>{node.label}</button>
      : <span>{node.label}</span>}
  </li>)}</ol>;

  useEffect(() => {
    if (!host.current || typeof ResizeObserver === "undefined") return;
    const observer = new ResizeObserver(([entry]) => setWidth(entry.contentRect.width));
    observer.observe(host.current);
    return () => observer.disconnect();
  }, []);

  return <section className="evidence-graph" aria-label={props.label}>
    <div className="evidence-graph__legend">{kinds.map(kind => <span key={kind} data-kind={kind}>{edgeLabels[kind]}</span>)}</div>
    <div ref={host}>{width > 0 && <Suspense fallback={null}><Canvas {...props} width={width} /></Suspense>}</div>
    {groups.length ? groups.map(group => <div key={group}>
      <strong>{group}</strong>{list(props.nodes.filter(node => (node.group ?? "Other objects") === group), group + " objects")}
    </div>) : list(props.nodes, props.listLabel ?? "Path steps")}
  </section>;
}
