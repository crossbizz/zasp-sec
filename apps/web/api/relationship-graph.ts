import { requireAPIData, type APIClient } from "./client";
import type { RelationshipGraphCoverage, RelationshipGraphEdge, RelationshipGraphObservation, RelationshipGraphPage } from "./generated";

export type GraphDirection = "incoming" | "outgoing" | "both";
export type GraphState = "present" | "removed" | "unknown";
export type RelationshipQuery = Readonly<{ rootID: string; direction: GraphDirection; state?: GraphState; cursor?: string }>;
export type RelationshipReader = (query: RelationshipQuery, signal: AbortSignal) => Promise<RelationshipGraphPage>;

const productID = /^pid_[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const states: readonly GraphState[] = ["present", "removed", "unknown"];
const capabilities = new Set(["discovery", "identity_attribution", "activity", "enforcement", "verification"]);
const text = (value: unknown) => typeof value === "string" && value.length > 0;
const timestamp = (value: unknown) => typeof value === "string" && Number.isFinite(Date.parse(value));

function validObservation(row: RelationshipGraphObservation) {
  return row && states.includes(row.state) && text(row.change) && text(row.coverage) && text(row.source)
    && text(row.record_id) && timestamp(row.observed_at) && (row.run_id === undefined || productID.test(row.run_id));
}

function validEdge(edge: RelationshipGraphEdge, query: RelationshipQuery) {
  if (!edge || !edge.from || !edge.to || !productID.test(edge.id) || !productID.test(edge.from_id) || !productID.test(edge.to_id)) return false;
  const outgoing = edge.from_id === query.rootID && query.direction !== "incoming";
  const incoming = edge.to_id === query.rootID && query.direction !== "outgoing";
  if (!incoming && !outgoing || !states.includes(edge.state) || query.state && edge.state !== query.state) return false;
  const fields = [edge.from.name, edge.to.name, edge.from.provider, edge.to.provider, edge.type,
    edge.authority_scope, edge.record_id, edge.evidence_kind, edge.coverage, edge.provider];
  return fields.every(text) && timestamp(edge.checked_at)
    && (edge.capabilities === undefined || Array.isArray(edge.capabilities) && edge.capabilities.every(c => capabilities.has(c)))
    && (edge.observed_at === undefined || timestamp(edge.observed_at)) && (edge.fresh_until === undefined || timestamp(edge.fresh_until))
    && Array.isArray(edge.history) && edge.history.length <= 25 && edge.history.every(validObservation);
}

function validCoverage(row: RelationshipGraphCoverage, query: RelationshipQuery) {
  return row && row.entity_id === query.rootID && [row.provider, row.authority_scope, row.record_id, row.coverage].every(text)
    && (row.capability === undefined || capabilities.has(row.capability)) && timestamp(row.checked_at);
}

function decodePage(value: unknown, query: RelationshipQuery): RelationshipGraphPage {
  const page = value as RelationshipGraphPage;
  if (!page || !Array.isArray(page.items) || page.items.length > 10 || !Number.isSafeInteger(page.total_count)
    || page.total_count < page.items.length || !page.page_info || !Array.isArray(page.coverage)) throw new TypeError("Invalid graph page");
  const info = page.page_info;
  if (info.has_more ? !text(info.next_cursor) || info.next_cursor === query.cursor : info.has_more !== false || info.next_cursor !== null) {
    throw new TypeError("Invalid graph pagination");
  }
  if (!page.items.every(edge => validEdge(edge, query)) || new Set(page.items.map(edge => edge.id)).size !== page.items.length
    || !page.coverage.every(c => validCoverage(c, query))) throw new TypeError("Invalid graph evidence");
  return page;
}

export function createRelationshipReader(client: APIClient): RelationshipReader {
  return async (query, signal) => requireAPIData(await client.GET("/api/v1/relationship-graph", {
    params: { query: { root_id: query.rootID, direction: query.direction, state: query.state, cursor: query.cursor, limit: 10 } }, signal,
  }), value => decodePage(value, query));
}
