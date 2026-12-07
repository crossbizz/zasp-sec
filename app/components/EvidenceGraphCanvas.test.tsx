import { render } from "@testing-library/react";
import { expect, it, vi } from "vitest";
import { ReactFlow, type Edge, type Node } from "@xyflow/react";
import EvidenceGraphCanvas from "./EvidenceGraphCanvas";

vi.mock("@xyflow/react", async importOriginal => ({
  ...await importOriginal<typeof import("@xyflow/react")>(),
  ReactFlow: vi.fn(() => null),
}));

it("lays out two differently evidenced routes between the same objects and groups their nodes", () => {
  render(<EvidenceGraphCanvas width={600} label="Pilot grants" grouped
    nodes={[{ id: "agent", label: "Pilot agent", group: "Microsoft" }, { id: "file", label: "Pilot file", group: "Microsoft" }]}
    edges={[{ id: "grant-a", source: "agent", target: "file", kind: "removed", label: "Read · removed" },
      { id: "grant-b", source: "agent", target: "file", kind: "grant", label: "Read · configured" }]} />);
  const { nodes, edges } = vi.mocked(ReactFlow).mock.calls[0][0] as { nodes: Node[]; edges: Edge[] };
  expect(nodes.map(n => n.id)).toEqual(["group:Microsoft", "agent", "file"]);
  expect(nodes.every(n => Number.isFinite(n.position.x) && Number.isFinite(n.position.y))).toBe(true);
  expect(nodes[1].position.x).toBeLessThan(nodes[2].position.x);
  expect(nodes[1].handles?.map(handle => handle.position)).toEqual(["right", "left"]);
  expect(edges.map(e => e.id)).toEqual(["grant-a", "grant-b"]);
  expect(edges[0].data?.points).not.toEqual(edges[1].data?.points);
  expect(edges.map(e => e.label)).toEqual(["Read · removed", "Read · configured"]);
});
