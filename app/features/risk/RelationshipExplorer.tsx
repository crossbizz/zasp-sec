"use client";

import { useCallback, useEffect, useId, useMemo, useRef, useState } from "react";
import type { RelationshipGraphCoverage, RelationshipGraphEdge, RelationshipGraphObservation, RelationshipGraphPage } from "../../../apps/web/api/generated";
import { createRelationshipReader, type GraphDirection, type GraphState, type RelationshipReader } from "../../../apps/web/api/relationship-graph";
import { useAPI } from "../../api/APIProvider";
import { EvidenceGraph, type EvidenceEdge, type EvidenceNode } from "../../components/EvidenceGraph";
import { Time } from "../../components/time";
import { activityLink, type ActivityScope } from "../../domain/activity-links";

type ExplorerProps = {
  rootID: string;
  rootLabel: string;
  direction?: GraphDirection;
  activityScope?: ActivityScope;
  onNavigate?: (path: string) => void;
};
type Focus = Readonly<{ nodes: readonly EvidenceNode[]; edges: readonly EvidenceEdge[] }>;
type Expansion = Readonly<{
  root: string; direction: GraphDirection; pages: readonly RelationshipGraphPage[];
  loading: boolean; error?: string;
}>;
const words = (value: string) => value.replaceAll("_", " ");
const providerNames: Record<string, string> = { aws: "AWS", code_cloud: "Code to cloud", microsoft: "Microsoft", gcp: "Google Cloud", github: "GitHub", mcp: "MCP", saas: "SaaS", kubernetes: "Kubernetes", salesforce: "Salesforce", okta: "Okta" };
const providerName = (value: string) => providerNames[value] ?? value;
const evidenceNames: Record<string, string> = { observed: "Observed activity", configured: "Configured", inventory: "Inventory relationship", runtime: "Observed activity", gateway_decision: "Gateway decision", destination_result: "Observed destination result" };

function statusLabel(edge: RelationshipGraphEdge) {
  if (edge.state === "unknown") return "Currently unknown";
  if (edge.state === "removed") return "Removed";
  if (edge.coverage === "projection_pending") return "Graph projection pending";
  return evidenceNames[edge.evidence_kind] ?? words(edge.evidence_kind);
}

function edgeKind(edge: RelationshipGraphEdge): EvidenceEdge["kind"] {
  if (edge.state !== "present") return edge.state;
  if (edge.evidence_kind === "gateway_decision" && edge.type === "denied_at_gateway") return "blocked";
  if (["observed", "runtime", "gateway_decision", "destination_result"].includes(edge.evidence_kind)) return "observed";
  return edge.evidence_kind === "configured" ? "grant" : "inferred";
}

function observationCell(row: RelationshipGraphObservation | undefined) {
  return row ? <><strong>{words(row.state)}</strong><div><Time value={row.observed_at} /></div><code>{row.record_id}</code></> : "Earlier observation unavailable";
}

function ObservationDetails({ edge, stale, activityScope, onNavigate }: {
  edge: RelationshipGraphEdge; stale: boolean;
} & Pick<ExplorerProps, "activityScope" | "onNavigate">) {
  const [open, setOpen] = useState(false);
  const panel = useId();
  const change = edge.history.findLast(h => h.change === "recurrence" || h.change === "removed");
  const transition = edge.history.findLastIndex((row, i, history) =>
    row.prior_state ? row.prior_state !== row.state || row.prior_record_id !== row.record_id : i > 0 && row.state !== history[i - 1].state);
  const after = transition >= 0 ? transition : edge.history.length - 1;
  const changeRecord = edge.history[after];
  const before = changeRecord?.prior_state
    ? <><strong>{changeRecord.prior_state}</strong><div>Recorded in the same run</div><code>{changeRecord.prior_record_id}</code></>
    : observationCell(edge.history[after - 1]);
  // Only evidence attached to this exact relationship can identify activity on its route.
  const kinds = new Set([edge.evidence_kind, ...edge.history.flatMap(row => row.evidence_kind && row.state === "present" ? [row.evidence_kind] : [])]);
  const runtime = [...kinds].filter(kind => ["runtime", "observed", "destination_result"].includes(kind) && kind !== edge.evidence_kind);
  return <div className="relationship-explorer__row">
    <button type="button" className="row-title" aria-expanded={open} aria-controls={panel} onClick={() => setOpen(!open)}>{edge.from.name} → {edge.to.name} · {words(edge.type)} · <strong>{statusLabel(edge)}</strong>{stale && " · stale"}{change?.change === "recurrence" && " · recurrence"}{runtime.map(kind => " · " + evidenceNames[kind]).join("")} · <code>{edge.record_id}</code></button>
    <div id={panel} hidden={!open}>
    <dl className="detail-facts">
      <div><dt>Source</dt><dd>{providerName(edge.provider)} · {evidenceNames[edge.evidence_kind] ?? words(edge.evidence_kind)}</dd></div>
      <div><dt>Authority scope</dt><dd><code>{edge.authority_scope}</code></dd></div>
      {edge.capabilities && edge.capabilities.length > 0 && <div><dt>Connection capabilities evidenced here</dt><dd>{edge.capabilities.map(words).join(", ")}</dd></div>}
      {edge.operation && <div><dt>Operation</dt><dd><code>{edge.operation}</code></dd></div>}
      <div><dt>Provider record</dt><dd><code>{edge.record_id}</code></dd></div>
      {edge.integration_id && <div><dt>Connection</dt><dd><code>{edge.integration_id}</code></dd></div>}
      <div><dt>Last confirmed observation</dt><dd><Time value={edge.observed_at} /></dd></div>
      <div><dt>Last checked</dt><dd><Time value={edge.checked_at} /> · {words(edge.coverage)}</dd></div>
      {edge.fresh_until && <div><dt>Fresh until</dt><dd><Time value={edge.fresh_until} /></dd></div>}
    </dl>
    {edge.history.length > 0 ? <>
      <table className="data-table" aria-label="Before and after verification"><thead><tr><th>Before</th><th>After</th></tr></thead>
        <tbody><tr><td>{before}</td><td>{observationCell(changeRecord)}</td></tr></tbody></table>
      <h5>Verification history</h5>
      {edge.history.length === 25 && <p>Showing up to 25 observations, including changes and the latest check.</p>}
      <ol className="relationship-explorer__history">{edge.history.map((observation, index) => {
        const previous = edge.history[index - 1];
        return <li key={JSON.stringify([observation.generation, observation.observed_at, index])}>
          <strong>{words(observation.change)}</strong> · {previous && previous.state !== observation.state && previous.state + " → "}{observation.state}
          <div><Time value={observation.observed_at} /> · {words(observation.coverage)}</div>
          <div>{observation.origin && words(observation.origin) + " · "}{observation.source} · <code>{observation.record_id}</code></div>
          {observation.authority_scope && <div>Authority scope <code>{observation.authority_scope}</code></div>}
          {observation.grant_record_id && observation.grant_record_id !== observation.record_id && <div>Grant <code>{observation.grant_record_id}</code></div>}
          {observation.evidence_kind && <div>{evidenceNames[observation.evidence_kind] ?? words(observation.evidence_kind)}</div>}
          {observation.actor && <div>Actor <code>{observation.actor}</code></div>}
          {observation.approval_id && <div>Approval <code>{observation.approval_id}</code></div>}
          {observation.sync_id && <div>Discovery sync <code>{observation.sync_id}</code></div>}
          {observation.snapshot_id && <div>Snapshot <code>{observation.snapshot_id}</code></div>}
          {observation.run_id && <div>{activityScope && onNavigate
            ? <button type="button" className="row-title" onClick={() => onNavigate(activityLink({ kind: "run", id: observation.run_id! }, activityScope))}>Open Zasp run {observation.run_id}</button>
            : <>Zasp run <code>{observation.run_id}</code></>}</div>}
        </li>;
      })}</ol>
    </> : <p>No verification history is recorded for this relationship.</p>}
    </div>
  </div>;
}

export function ConnectedRelationshipExplorer(props: ExplorerProps) {
  const { client, queryScopeKey, queryGeneration } = useAPI();
  const read = useMemo(() => createRelationshipReader(client), [client]);
  return queryScopeKey === null ? <p role="status">Revalidating relationship access…</p> :
    <RelationshipExplorer key={JSON.stringify([queryScopeKey, queryGeneration, props.rootID])} {...props} read={read} />;
}

export function RelationshipExplorer(props: ExplorerProps & { read: RelationshipReader; focus?: Focus }) {
  const [state, setState] = useState<GraphState | "">("");
  const [grouped, setGrouped] = useState(false);
  const [revision, setRevision] = useState(0);
  return <section aria-label="Relationship explorer" className="relationship-explorer">
    <h3>Relationships and verification</h3>
    <div className="relationship-explorer__filters">
      <label>Relationship state <select value={state} onChange={event => setState(event.target.value as GraphState | "")}>
        <option value="">All states</option><option value="present">Present</option><option value="removed">Removed</option><option value="unknown">Unknown</option>
      </select></label>
      <label><input type="checkbox" checked={grouped} onChange={event => setGrouped(event.target.checked)} /> Group objects by provider</label>
      <button type="button" className="button button--secondary" onClick={() => setRevision(revision + 1)}>Refresh observations</button>
    </div>
    <GraphExpansion key={JSON.stringify([state, props.rootID, revision])} {...props} state={state || undefined} grouped={grouped} />
  </section>;
}

function GraphExpansion({ rootID, rootLabel, read, direction = "both", state, grouped, focus, activityScope, onNavigate }: ExplorerProps & {
  read: RelationshipReader; state?: GraphState; grouped: boolean; focus?: Focus;
}) {
  const [selection, select] = useState(rootID);
  const [unavailable, setUnavailable] = useState<ReadonlySet<string>>(new Set());
  const [expansions, setExpansions] = useState<Record<string, Expansion>>({});
  const [expandedQueries, setExpandedQueries] = useState<ReadonlySet<string>>(new Set());
  const [forbidden, setForbidden] = useState(false);
  const [now, setNow] = useState(() => Date.now());
  const requests = useRef(new Map<string, AbortController>());
  const focusIDs = JSON.stringify(focus?.nodes.filter(node => node.expandable !== false).map(node => node.id) ?? [rootID]);

  const load = useCallback(async (root: string, queryDirection: GraphDirection, cursor?: string) => {
    const key = JSON.stringify([root, queryDirection]);
    if (requests.current.has(key)) return;
    const controller = new AbortController();
    requests.current.set(key, controller);
    const update = (fn: (old: Expansion) => Expansion) => setExpansions(old => ({
      ...old, [key]: fn(old[key] ?? { root, direction: queryDirection, pages: [], loading: false }),
    }));
    update(old => ({ ...old, loading: true, error: undefined }));
    try {
      const page = await read({ rootID: root, direction: queryDirection, state, cursor }, controller.signal);
      if (controller.signal.aborted) return;
      setUnavailable(old => {
        if (!old.has(root)) return old;
        const visible = new Set(old);
        visible.delete(root);
        return visible;
      });
      update(old => ({ ...old, loading: false, pages: cursor ? [...old.pages, page] : [page] }));
    } catch (error) {
      if (controller.signal.aborted) return;
      if (error && typeof error === "object" && "status" in error && (error.status === 401 || error.status === 403)) {
        for (const active of requests.current.values()) active.abort();
        setExpansions({}); setForbidden(true);
      } else if (error && typeof error === "object" && "status" in error && error.status === 404) {
        setUnavailable(old => new Set([...old, root]));
        update(old => ({ ...old, pages: [], loading: false, error: "This object is unavailable in the current scope." }));
      } else update(old => ({ ...old, loading: false, error: "Could not read these relationships." }));
    } finally {
      if (requests.current.get(key) === controller) requests.current.delete(key);
    }
  }, [read, state]);

  useEffect(() => {
    let active = true;
    const pending = requests.current;
    queueMicrotask(() => {
      if (active) for (const id of new Set<string>(JSON.parse(focusIDs))) void load(id, direction);
    });
    const timer = window.setInterval(() => setNow(Date.now()), 60_000);
    return () => {
      active = false;
      window.clearInterval(timer);
      for (const controller of pending.values()) controller.abort();
      pending.clear();
    };
  }, [focusIDs, direction, load]);

  if (forbidden) return <p role="alert">Relationship evidence is unavailable with your current access.</p>;
  const objects = new Map<string, EvidenceNode>((focus?.nodes ?? [{ id: rootID, label: rootLabel }]).map(node => [node.id, node]));
  const relationships = new Map<string, RelationshipGraphEdge>();
  const coverage = new Map<string, RelationshipGraphCoverage>();
  const focusPair = (edge: RelationshipGraphEdge) => focus?.edges.some(hop => hop.source === edge.from_id && hop.target === edge.to_id);
  for (const expansion of Object.values(expansions)) {
    if (unavailable.has(expansion.root)) continue;
    for (const page of expansion.pages) {
      for (const edge of page.items) {
        if (unavailable.has(edge.from_id) || unavailable.has(edge.to_id)) continue;
        if (focus && !focusPair(edge) && !expandedQueries.has(JSON.stringify([expansion.root, expansion.direction]))) continue;
        const prior = relationships.get(edge.id);
        if (!prior || Date.parse(prior.checked_at) < Date.parse(edge.checked_at)) relationships.set(edge.id, edge);
        for (const [id, node] of [[edge.from_id, edge.from], [edge.to_id, edge.to]] as const) {
          objects.set(id, { id, label: node.name, group: providerName(node.provider), detail: node.source_kind, kind: node.kind });
        }
      }
      for (const receipt of page.coverage) {
        const key = JSON.stringify([receipt.provider, receipt.integration_id, receipt.entity_id, receipt.authority_scope]);
        const previous = coverage.get(key);
        if (!previous || Date.parse(receipt.checked_at) >= Date.parse(previous.checked_at)) coverage.set(key, receipt);
      }
    }
  }
  for (const id of unavailable) {
    if (objects.has(id)) objects.set(id, { id, label: "Object outside your access", expandable: false });
  }
  const selected = !objects.has(selection) || objects.get(selection)?.expandable === false ? [...objects.values()].find(n => n.expandable !== false)?.id : selection;
  const rows = [...relationships.values()];
  const incompleteCount = [...coverage.values()].filter(item => item.coverage !== "complete").length;
  const legacyEdges = state ? [] : (focus?.edges ?? []).filter(edge => !rows.some(row => row.from_id === edge.source && row.to_id === edge.target));
  const edges: EvidenceEdge[] = [...legacyEdges, ...rows.map(edge => ({
    id: edge.id, source: edge.from_id, target: edge.to_id, kind: edgeKind(edge), label: words(edge.type) + " · " + statusLabel(edge),
  }))];
  const expand = (queryDirection: GraphDirection) => {
    if (!selected) return;
    setExpandedQueries(old => new Set([...old, JSON.stringify([selected, queryDirection])]));
    void load(selected, queryDirection);
  };

  return <>
    <EvidenceGraph label={focus ? "Focused relationship graph" : "Relationship graph"} nodes={[...objects.values()]} edges={edges}
      selectedID={selected} onSelect={select} grouped={grouped} listLabel={focus ? "Path steps" : "Graph objects"} />
    {selected ? <p aria-live="polite"><span className="label">Selected object</span> {objects.get(selected)?.label} · <code>{selected}</code></p>
      : <p role="status">No objects on this path are available for expansion.</p>}
    <div className="button-row">
      <button type="button" className="button button--secondary" disabled={!selected} onClick={() => expand("outgoing")}>What can this {selected && objects.get(selected)?.kind === "agent" ? "agent" : "object"} reach?</button>
      <button type="button" className="button button--secondary" disabled={!selected} onClick={() => expand("incoming")}>Which agents can reach this resource?</button>
    </div>
    <div aria-live="polite">{Object.entries(expansions).map(([key, expansion]) => {
      const page = expansion.pages.at(-1);
      const next = page?.page_info.next_cursor ?? undefined;
      const rootName = unavailable.has(expansion.root) ? "Unavailable object" : objects.get(expansion.root)?.label ?? expansion.root;
      const count = new Set(expansion.pages.flatMap(p => p.items.filter(row => !unavailable.has(row.from_id) && !unavailable.has(row.to_id)).map(row => row.id))).size;
      return <div key={key}>
        {expansion.loading ? <p role="status">Loading {rootName} relationships…</p> : expansion.error
          ? <p role="alert">{expansion.error} <button type="button" onClick={() => void load(expansion.root, expansion.direction, next)}>Retry {rootName}</button></p>
          : page && <p>{rootName} · {expansion.direction === "both" ? "both directions" : expansion.direction} · {count}{unavailable.size === 0 && ` of ${page.total_count}`} relationships loaded
            {next && <> · <button type="button" onClick={() => void load(expansion.root, expansion.direction, next)}>Load more for {rootName}</button></>}
          </p>}
      </div>;
    })}</div>
    <h4>Access and changes</h4>
    {rows.length > 0 ? rows.map(edge => <ObservationDetails key={edge.id} edge={edge}
      stale={Boolean(edge.fresh_until && Date.parse(edge.fresh_until) < now)} activityScope={activityScope} onNavigate={onNavigate} />)
      : Object.values(expansions).length > 0 && Object.values(expansions).every(e => !e.loading && !e.error) && <p>No relationship evidence shown for this selection.</p>}
    {coverage.size > 0 && <details><summary>Connector coverage ({coverage.size}{incompleteCount > 0 && `, ${incompleteCount} incomplete`})</summary>
      <ul>{[...coverage.entries()].map(([key, item]) => <li key={key}>{providerName(item.provider)}{item.capability && " · " + words(item.capability)} · <code>{item.authority_scope}</code> · {words(item.coverage)} · <Time value={item.checked_at} />
        <div>Source record <code>{item.record_id}</code>{item.sync_id && <> · Sync <code>{item.sync_id}</code></>}</div>
      </li>)}</ul></details>}
  </>;
}
