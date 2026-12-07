"use client";

import { useMemo, useRef } from "react";
import dagre from "@dagrejs/dagre";
import { BaseEdge, Handle, MarkerType, ReactFlow, Position, type Node, type Edge, type EdgeProps, type NodeProps, type ReactFlowInstance } from "@xyflow/react";
import { Bot, Box, Container, Focus, KeyRound, LockKeyhole, Minus, Plus, Wrench } from "lucide-react";
import "@xyflow/react/dist/style.css";
import type { EvidenceGraphProps } from "./EvidenceGraph";

type LayoutEdge = Edge<{ points: { x: number; y: number }[]; labelX: number; labelY: number }>;
type ObjectNode = Node<{ label: string; kind?: string; locked: boolean }>;

const objectKinds = {
  agent: { icon: Bot, label: "Agent" },
  asset: { icon: Box, label: "Asset" },
  identity: { icon: KeyRound, label: "Identity" },
  runtime: { icon: Container, label: "Runtime" },
  tool: { icon: Wrench, label: "Tool" },
};

function GraphObject({ data, targetPosition = Position.Left, sourcePosition = Position.Right }: NodeProps<ObjectNode>) {
  const type = objectKinds[data.kind as keyof typeof objectKinds];
  const Icon = data.locked ? LockKeyhole : type?.icon ?? Box;
  return <>
    <Handle type="target" position={targetPosition} />
    <span className="evidence-graph__object-icon" data-kind={data.kind}><Icon size={16} /></span>
    <span className="evidence-graph__object-copy" title={data.label}>
      {type && !data.label.startsWith(type.label + " · ") && <small>{type.label}</small>}
      <strong>{data.label}</strong>
    </span>
    <Handle type="source" position={sourcePosition} />
  </>;
}

function RoutedEdge({ id, data, sourceX, sourceY, targetX, targetY, label, style, markerEnd }: EdgeProps<LayoutEdge>) {
  if (!data) return null;
  const points = [{ x: sourceX, y: sourceY }, ...data.points.slice(1, -1), { x: targetX, y: targetY }];
  const path = points.map(({ x, y }, i) => `${i === 0 ? "M" : "L"}${x} ${y}`).join(" ");
  return <BaseEdge id={id} path={path} label={label} labelX={data.labelX} labelY={data.labelY}
    style={style} markerEnd={markerEnd} labelStyle={{ fontSize: 11, fontWeight: 500, fill: "var(--text)" }}
    labelBgStyle={{ fill: "var(--surface)", stroke: "var(--line)" }} labelBgPadding={[5, 3]} labelBgBorderRadius={4} />;
}
const edgeTypes = { routed: RoutedEdge };
const nodeTypes = { object: GraphObject };
const nodeSize = { width: 190, height: 76 };
const fitOptions = { padding: 0.13, minZoom: 0.15, maxZoom: 1 };
const edgeColors = {
  observed: "var(--green)", inferred: "var(--purple)", blocked: "var(--critical)",
  configured: "var(--blue)", grant: "var(--blue)", removed: "var(--muted)", unknown: "var(--high)",
};

export default function EvidenceGraphCanvas({ nodes, edges, selectedID, onSelect, grouped, width }: EvidenceGraphProps & { width: number }) {
  const graphInstance = useRef<Pick<ReactFlowInstance, "zoomIn" | "zoomOut" | "fitView">>(null);
  const vertical = width < 560;
  const drawing = useMemo(() => {
    // Two grants can join exactly the same endpoints. Keep both their labels and their routes.
    const graph = new dagre.graphlib.Graph({ multigraph: true, compound: Boolean(grouped) });
    graph.setGraph({ rankdir: vertical ? "TB" : "LR", ranksep: 40, nodesep: 24, edgesep: 24, marginx: 12, marginy: 16 });
    graph.setDefaultNodeLabel(() => ({}));
    const groups = new Set<string>();
    for (const node of nodes) {
      graph.setNode(node.id, { ...nodeSize });
      if (grouped) {
        const group = node.group ?? "Other objects";
        groups.add(group);
        graph.setParent(node.id, "group:" + group);
      }
    }
    const routes = edges.map((edge, i) => ({ ...edge, id: edge.id ?? JSON.stringify([edge.source, edge.target, i]) }));
    for (const edge of routes) {
      graph.setEdge(edge.source, edge.target, { width: (edge.label?.length ?? 0) * 6, height: edge.label ? 18 : 0, labelpos: "c" }, edge.id);
    }
    dagre.layout(graph);
    const groupNodes: Node[] = [...groups].map(group => {
      const id = "group:" + group;
      const { x, y, width, height } = graph.node(id);
      return { id, data: { label: group }, position: { x: x - width / 2, y: y - height / 2 }, width, height,
        className: "evidence-graph__group", selectable: false, connectable: false, zIndex: -1 };
    });
    const sourcePosition = vertical ? Position.Bottom : Position.Right;
    const targetPosition = vertical ? Position.Top : Position.Left;
    // Give Flow the known anchor positions so node selection and data updates can redraw edges immediately.
    const handles: Node["handles"] = [
      { type: "source", position: sourcePosition, x: vertical ? nodeSize.width / 2 : nodeSize.width,
        y: vertical ? nodeSize.height : nodeSize.height / 2, width: 0, height: 0 },
      { type: "target", position: targetPosition, x: vertical ? nodeSize.width / 2 : 0,
        y: vertical ? 0 : nodeSize.height / 2, width: 0, height: 0 },
    ];
    const objectNodes: ObjectNode[] = nodes.map(node => {
      const { x, y } = graph.node(node.id);
      return { id: node.id, type: "object", data: { label: node.label, kind: node.kind, locked: node.expandable === false },
        position: { x: x - nodeSize.width / 2, y: y - nodeSize.height / 2 }, ...nodeSize, measured: nodeSize, handles,
        className: "evidence-graph__node", selected: node.id === selectedID, selectable: Boolean(onSelect) && node.expandable !== false,
        targetPosition, sourcePosition };
    });
    return {
      nodes: [...groupNodes, ...objectNodes],
      edges: routes.map((edge): LayoutEdge => {
        const { points, x, y } = graph.edge(edge.source, edge.target, edge.id);
        const middle = points[Math.floor(points.length / 2)];
        return { id: edge.id, source: edge.source, target: edge.target, type: "routed", label: edge.label,
          data: { points, labelX: x ?? middle.x, labelY: y ?? middle.y },
          markerEnd: { type: MarkerType.ArrowClosed, color: edgeColors[edge.kind], width: 14, height: 14 },
          style: { stroke: edgeColors[edge.kind], strokeWidth: 1.8,
            strokeDasharray: edge.kind === "inferred" || edge.kind === "removed" ? "5 4" : edge.kind === "unknown" ? "2 4" : undefined } };
      }),
      width: graph.graph().width ?? 0,
      height: graph.graph().height ?? 0,
    };
  }, [nodes, edges, selectedID, onSelect, grouped, vertical]);

  const height = Math.max(144, Math.min(350, drawing.height + 30));
  const showNavigation = drawing.width > width - 32 || drawing.height > height - 24;
  return <div className="evidence-graph__canvas">
    <div aria-hidden="true" style={{ height }}>
      <ReactFlow key={JSON.stringify([vertical, grouped, nodes.map(node => node.id), edges.map(edge => edge.id)])}
        nodes={drawing.nodes} edges={drawing.edges} edgeTypes={edgeTypes} nodeTypes={nodeTypes}
        fitView fitViewOptions={fitOptions} minZoom={fitOptions.minZoom}
        onInit={instance => { graphInstance.current = instance; }}
        nodesDraggable={false} nodesConnectable={false} nodesFocusable={false} edgesFocusable={false}
        zoomOnScroll={false} zoomOnDoubleClick={false} panOnDrag={showNavigation} preventScrolling={false}
        onNodeClick={(_, node) => { if (node.selectable !== false) onSelect?.(node.id); }} proOptions={{ hideAttribution: true }} />
    </div>
    {showNavigation && <div className="evidence-graph__controls" role="group" aria-label="Graph navigation">
      <button type="button" aria-label="Zoom in" title="Zoom in" onClick={() => void graphInstance.current?.zoomIn()}><Plus size={16} aria-hidden="true" /></button>
      <button type="button" aria-label="Zoom out" title="Zoom out" onClick={() => void graphInstance.current?.zoomOut()}><Minus size={16} aria-hidden="true" /></button>
      <button type="button" aria-label="Fit graph" title="Fit graph" onClick={() => void graphInstance.current?.fitView(fitOptions)}><Focus size={16} aria-hidden="true" /></button>
    </div>}
  </div>;
}
