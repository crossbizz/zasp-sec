"use client";

import { useMemo } from "react";
import dagre from "@dagrejs/dagre";
import { BaseEdge, MarkerType, ReactFlow, Position, type Node, type Edge, type EdgeProps } from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import type { EvidenceGraphProps } from "./EvidenceGraph";

type LayoutEdge = Edge<{ points: { x: number; y: number }[]; labelX: number; labelY: number }>;

function RoutedEdge({ id, data, sourceX, sourceY, targetX, targetY, label, style, markerEnd }: EdgeProps<LayoutEdge>) {
  if (!data) return null;
  const points = [{ x: sourceX, y: sourceY }, ...data.points.slice(1, -1), { x: targetX, y: targetY }];
  const path = points.map(({ x, y }, i) => `${i === 0 ? "M" : "L"}${x} ${y}`).join(" ");
  return <BaseEdge id={id} path={path} label={label} labelX={data.labelX} labelY={data.labelY}
    style={style} markerEnd={markerEnd} labelBgPadding={[3, 2]} labelBgBorderRadius={3} />;
}
const edgeTypes = { routed: RoutedEdge };

export default function EvidenceGraphCanvas({ nodes, edges, selectedID, onSelect, grouped, width }: EvidenceGraphProps & { width: number }) {
  const vertical = width < 560 || nodes.length > 5;
  const drawing = useMemo(() => {
    // Two grants can join exactly the same endpoints. Keep both their labels and their routes.
    const graph = new dagre.graphlib.Graph({ multigraph: true, compound: Boolean(grouped) });
    graph.setGraph({ rankdir: vertical ? "TB" : "LR", ranksep: 32, nodesep: 24, edgesep: 24, marginx: 12, marginy: 16 });
    graph.setDefaultNodeLabel(() => ({}));
    const groups = new Set<string>();
    for (const node of nodes) {
      graph.setNode(node.id, { width: 126, height: 52 });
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
    const objectNodes: Node[] = nodes.map(node => {
      const { x, y } = graph.node(node.id);
      return { id: node.id, data: { label: node.label }, position: { x: x - 63, y: y - 26 }, width: 126, height: 52,
        className: "evidence-graph__node", selected: node.id === selectedID, selectable: node.expandable !== false,
        targetPosition: vertical ? Position.Top : Position.Left, sourcePosition: vertical ? Position.Bottom : Position.Right };
    });
    return {
      nodes: [...groupNodes, ...objectNodes],
      edges: routes.map((edge): LayoutEdge => {
        const { points, x, y } = graph.edge(edge.source, edge.target, edge.id);
        const middle = points[Math.floor(points.length / 2)];
        return { id: edge.id, source: edge.source, target: edge.target, type: "routed", label: edge.label,
          data: { points, labelX: x ?? middle.x, labelY: y ?? middle.y },
          markerEnd: { type: MarkerType.ArrowClosed },
          style: { stroke: edge.kind === "blocked" ? "var(--critical)" : edge.kind === "removed" ? "var(--muted)" : "var(--blue)", strokeWidth: 2,
            strokeDasharray: edge.kind === "inferred" || edge.kind === "removed" ? "5 4" : edge.kind === "unknown" ? "2 4" : undefined } };
      }),
      height: Math.max(120, Math.min(420, graph.graph().height ?? 120)),
    };
  }, [nodes, edges, selectedID, grouped, vertical]);

  return <div aria-hidden="true" style={{ height: drawing.height }} className="evidence-graph__canvas">
    <ReactFlow key={JSON.stringify([vertical, grouped, nodes.map(node => node.id), edges.map(edge => edge.id)])}
      nodes={drawing.nodes} edges={drawing.edges} edgeTypes={edgeTypes} fitView fitViewOptions={{ padding: 0.14, maxZoom: 1 }}
      nodesDraggable={false} nodesConnectable={false} nodesFocusable={false} edgesFocusable={false}
      zoomOnScroll={false} zoomOnDoubleClick={false} panOnDrag={false} preventScrolling={false}
      onNodeClick={(_, node) => { if (node.selectable !== false) onSelect?.(node.id); }} proOptions={{ hideAttribution: true }} />
  </div>;
}
