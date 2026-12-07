"use client";

import { useCallback, useEffect, useId, useRef, useState } from "react";
import { Columns3, ListFilter } from "lucide-react";

import { useAPIQuery } from "../../api/query";
import { Time, formatTime } from "../../components/time";
import { Badge, Button, Card, Field, MetricGrid, Modal, SearchBox, Select } from "../../components/ui";
import { CaptureGettingStarted } from "../onboarding/CaptureGettingStarted";
import type { AdvisoryInventoryReader, AdvisorySourceLinkReviewer } from "../../../apps/web/api/advisory-inventory";
import { AdvisoryInventory } from "./AdvisoryInventory";
import {
  findingBuckets, findingPriorities, findingQueues, findingSurfaces, findingTypes,
  type FindingBucket, type FindingOccurrence, type FindingQueueFilters, type FindingQueuePage, type GroupedFinding,
} from "../../../apps/web/api/finding-queue";

import "./finding-queue.css";

type ListFindingQueue = (filters: FindingQueueFilters, cursor?: string, signal?: AbortSignal) => Promise<FindingQueuePage>;
type OpenFinding = (id: string, occurrenceID?: string) => void;
type TableUnit = "group" | "occurrence";
type DisplayFinding = (finding: GroupedFinding) => { title: string; owner?: string; location?: string };

export type FindingQueuePosition = Readonly<{
  authority: string;
  filters: FindingQueueFilters;
  cursors: readonly (string | undefined)[];
  unit: TableUnit;
  scrollTop: number;
  findingID: string;
  occurrenceID?: string;
  drawer?: boolean;
}>;

const historyKey = "zaspFindingQueue";

export function writeFindingQueuePosition(position: FindingQueuePosition) {
  window.history.replaceState({ ...window.history.state, [historyKey]: position }, "");
}

export function readFindingQueuePosition(authority?: string): FindingQueuePosition | undefined {
  if (!authority || typeof window === "undefined" || window.location.pathname !== "/violations") return;
  const position = (window.history.state as { [historyKey]?: FindingQueuePosition } | null)?.[historyKey];
  if (position?.authority === authority) return position;
}

const defaultFilters = { view: "refined" } as const;
const breakdown = [
  ["prioritized", "prioritized_groups", "Open groups with evidence that supports prioritization"],
  ["awaiting_context", "awaiting_context_groups", "Groups that need evidence to classify"],
  ["fully_suppressed", "fully_suppressed_groups", "Every location has an active suppression or exception"],
  ["verified", "verified_groups", "Groups whose required evidence verifies closure"],
] as const;

const statuses = { open: "Open", under_review: "Under review", resolved: "Resolved", accepted: "Accepted" } as const;
const dispositions = { active: "Active", auto_ignored: "Auto-ignored", accepted_exception: "Accepted exception", verified: "Verified" } as const;

function plural(count: number, singular: string, multiple = `${singular}s`) {
  return `${count} ${count === 1 ? singular : multiple}`;
}

function filterScope(filters: FindingQueueFilters) {
  return JSON.stringify([filters.q, filters.advisory, filters.team, filters.application, filters.type, filters.surface, filters.priority]);
}

export function FindingQueueView({ list, readAdvisoryInventory, reviewAdvisorySourceLink, describeFinding, onOpen, onNavigate, authority, restore, drawerOpen, initialFilters }: {
  list: ListFindingQueue;
  readAdvisoryInventory?: AdvisoryInventoryReader;
  reviewAdvisorySourceLink?: AdvisorySourceLinkReviewer;
  describeFinding: DisplayFinding;
  onOpen(id: string, occurrenceID?: string, position?: FindingQueuePosition): void;
  onNavigate(path: string): void;
  authority?: string;
  restore?: FindingQueuePosition;
  drawerOpen?: boolean;
  initialFilters?: FindingQueueFilters;
}) {
  const [filters, setFilters] = useState<FindingQueueFilters>(restore?.filters ?? initialFilters ?? defaultFilters);
  const [cursors, setCursors] = useState<readonly (string | undefined)[]>(restore?.cursors ?? [undefined]);
  const [unit, setUnit] = useState<TableUnit>(restore?.unit ?? "group");
  const [why, setWhy] = useState(false);
  const [filtersOpen, setFiltersOpen] = useState(false);
  const [showColumns, setShowColumns] = useState(false);
  const filtersID = useId();
  const restored = useRef(false);
  const cursor = cursors.at(-1);
  const scopeKey = filterScope(filters);
  const read = useCallback(async (signal?: AbortSignal) => ({
    page: await list(filters, cursor, signal),
    filters,
    cursor,
    scopeKey,
  }), [list, filters, cursor, scopeKey]);
  const request = useAPIQuery("risk:findings", read);
  const data = request.data?.filters === filters && request.data?.cursor === cursor ? request.data.page : undefined;
  const summary = request.data?.scopeKey === scopeKey ? request.data.page.summary : undefined;

  useEffect(() => {
    if (!data || !restore || drawerOpen || restored.current) return;
    restored.current = true;
    const row = Array.from(document.querySelectorAll<HTMLButtonElement>("button[data-finding-queue-row]"))
      .find(button => button.dataset.findingQueueRow === (restore.occurrenceID ?? restore.findingID));
    row?.focus({ preventScroll: true });
    const main = document.getElementById("main-content");
    if (main) main.scrollTop = restore.scrollTop;
  }, [data, restore, drawerOpen]);

  const openFinding: OpenFinding = (findingID, occurrenceID) => {
    const main = document.getElementById("main-content");
    const position = authority ? { authority, filters, cursors, unit, findingID, occurrenceID, scrollTop: main?.scrollTop ?? 0 } : undefined;
    onOpen(findingID, occurrenceID, position);
  };
  const filter = (next: FindingQueueFilters) => {
    setFilters(next);
    setCursors([undefined]);
  };
  const change = <K extends keyof FindingQueueFilters>(key: K, value: FindingQueueFilters[K]) => filter({ ...filters, [key]: value });
  const drill = (criteria: Pick<FindingQueueFilters, "view" | "queue" | "recent" | "verified_recent">) => {
    filter({ ...filters, recent: undefined, verified_recent: undefined, queue: undefined, ...criteria });
  };
  const explain = (bucket?: FindingBucket) => {
    drill(bucket === "prioritized" ? { view: "refined" } : { view: "all", queue: bucket });
    setWhy(false);
  };

  if (request.status === "forbidden") return <p role="alert">Findings are not authorized in this scope.</p>;

  const reportingWindow = summary && `${formatTime(summary.window_start)} to ${formatTime(summary.window_end)} (end excluded)`;
  const reserveFilters = Boolean(filters.q || filters.advisory || filters.team || filters.application || filters.type || filters.surface || filters.priority || filters.queue || filters.recent || filters.verified_recent);
  return <>
    {summary && <div className="finding-queue-summary"><MetricGrid metrics={[
      { label: "Open groups", value: summary.open_groups, onClick: () => drill({ view: "all", queue: "open" }) },
      { label: "Auto-ignored", value: summary.auto_ignored_groups, onClick: () => drill({ view: "all", queue: "auto_ignored" }) },
      { label: "New groups", value: summary.new_groups, onClick: () => drill({ view: "all", recent: true }) },
      { label: "Verified", value: summary.recently_verified_groups, onClick: () => drill({ view: "all", queue: "verified", verified_recent: true }) },
    ]} /></div>}
    <Card className="finding-queue">
      <div className="finding-queue__toolbar">
        <div role="group" aria-label="Findings view" className="button-row">
          <Button type="button" variant={filters.view === "refined" ? "secondary" : "ghost"} aria-pressed={filters.view === "refined"} onClick={() => change("view", "refined")}>Zasp refined</Button>
          <Button type="button" variant={filters.view === "all" ? "secondary" : "ghost"} aria-pressed={filters.view === "all"} onClick={() => change("view", "all")}>All findings</Button>
        </div>
        <Button type="button" variant="ghost" aria-haspopup="dialog" disabled={!summary} onClick={() => setWhy(true)}>Why refined?</Button>
      </div>
      <div className="finding-queue__search">
        <SearchBox aria-label="Filter findings" placeholder="Search findings" maxLength={128}
          value={filters.q ?? ""} onChange={event => change("q", event.target.value)} />
        <Button type="button" icon={<ListFilter size={16} aria-hidden="true" />} aria-expanded={filtersOpen} aria-controls={filtersID}
          onClick={() => setFiltersOpen(!filtersOpen)}>Filters</Button>
        <Button type="button" variant={filters.recent ? "secondary" : "ghost"} aria-pressed={Boolean(filters.recent)}
          onClick={() => change("recent", !filters.recent)}>Recently discovered</Button>
      </div>
      <div id={filtersID} hidden={!filtersOpen} className="finding-queue__filters">
        <Field label="Team" value={filters.team ?? ""} maxLength={128} onChange={event => change("team", event.target.value)} />
        <Field label="Application" value={filters.application ?? ""} maxLength={128} onChange={event => change("application", event.target.value)} />
        <Field label="Advisory ID" value={filters.advisory ?? ""} maxLength={64} onChange={event => {
          const advisory = event.target.value.trim();
          if (!advisory || /^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$/.test(advisory)) change("advisory", advisory || undefined);
        }} />
        <FilterSelect label="Finding type" choices={findingTypes} value={filters.type} onChange={value => change("type", value)} />
        <FilterSelect label="Evidence surface" choices={findingSurfaces} value={filters.surface} onChange={value => change("surface", value)} />
        <FilterSelect label="Priority" choices={findingPriorities} value={filters.priority} onChange={value => change("priority", value)} />
        <FilterSelect label="Queue" choices={findingQueues} value={filters.queue} onChange={value => change("queue", value)} />
      </div>
      {reserveFilters && <div className="finding-queue__chips" role="group" aria-label="Active finding filters">
        <FilterChip label="Search" value={filters.q} remove={() => change("q", undefined)} />
        <FilterChip label="Advisory ID" value={filters.advisory} remove={() => change("advisory", undefined)} />
        <FilterChip label="Team" value={filters.team} remove={() => change("team", undefined)} />
        <FilterChip label="Application" value={filters.application} remove={() => change("application", undefined)} />
        <FilterChip label="Finding type" value={filters.type && findingTypes[filters.type]} remove={() => change("type", undefined)} />
        <FilterChip label="Evidence surface" value={filters.surface && findingSurfaces[filters.surface]} remove={() => change("surface", undefined)} />
        <FilterChip label="Priority" value={filters.priority && findingPriorities[filters.priority]} remove={() => change("priority", undefined)} />
        <FilterChip label="Queue" value={filters.queue && findingQueues[filters.queue]} remove={() => change("queue", undefined)} />
        <FilterChip label="Recently discovered" active={filters.recent} remove={() => change("recent", undefined)} />
        <FilterChip label="Recently verified" active={filters.verified_recent} remove={() => change("verified_recent", undefined)} />
      </div>}
      {filters.advisory && readAdvisoryInventory && <AdvisoryInventory key={filters.advisory} advisory={filters.advisory} list={readAdvisoryInventory} openFinding={openFinding} review={reviewAdvisorySourceLink} />}
      <div className="finding-queue__toolbar finding-queue__table-toolbar">
        <div role="group" aria-label="Table unit" className="button-row">
          <Button type="button" aria-pressed={unit === "group"} onClick={() => setUnit("group")}>Grouped</Button>
          <Button type="button" aria-pressed={unit === "occurrence"} onClick={() => setUnit("occurrence")}>Occurrences</Button>
        </div>
        <div className="finding-queue__table-options">
          <span role="status">
            {data && `${plural(data.summary.filtered_groups, "group")} · ${plural(data.summary.filtered_occurrences, "occurrence")}`}
            {!data && request.status !== "error" && request.status !== "stale" && "Loading authorized findings…"}
          </span>
          {!!data?.items.length && <Button type="button" variant="ghost" icon={<Columns3 size={16} aria-hidden="true" />} aria-pressed={showColumns}
            onClick={() => setShowColumns(!showColumns)}>Columns</Button>}
        </div>
      </div>
      {(request.status === "error" || request.status === "stale") && <div role="alert" className="finding-queue__message">
        <p>{data ? "Showing stale findings. Reload to check current evidence." : "Findings are unavailable."}</p>
        <Button type="button" onClick={() => void request.retry()}>Retry</Button>
        {cursors.length > 1 && <Button type="button" onClick={() => setCursors([undefined])}>Return to first page</Button>}
      </div>}
      {data && data.items.length > 0 && <FindingQueueTable items={data.items} unit={unit} showColumns={showColumns} describeFinding={describeFinding} onOpen={openFinding} />}
      {data && data.items.length === 0 && (reserveFilters || data.summary.total_groups > 0) && <div className="finding-queue__message">
        {reserveFilters ? <><p>Nothing matches the current filters.</p><Button type="button" onClick={() => filter({ view: filters.view })}>Clear filters</Button></>
          : <p>{filters.view === "refined" ? "No groups are prioritized in this scope." : "No finding groups in this scope."}</p>}
      </div>}
      {data && (cursors.length > 1 || data.page_info.has_more) && <nav aria-label="Findings pages" className="table-pagination">
        <span aria-current="page">Page {cursors.length}</span>
        <span className="table-pagination__controls">
          <Button type="button" disabled={cursors.length === 1} onClick={() => setCursors(cursors.slice(0, -1))}>Previous</Button>
          <Button type="button" disabled={!data.page_info.next_cursor} onClick={() => {
            if (data.page_info.next_cursor) setCursors([...cursors, data.page_info.next_cursor]);
          }}>Next</Button>
        </span>
      </nav>}
    </Card>
    {request.status === "success" && data?.summary.total_groups === 0 && !reserveFilters &&
      <CaptureGettingStarted kind="findings" onNavigate={onNavigate} />}
    {summary && <Modal title="Why refined?" open={why} onClose={() => setWhy(false)}>
      <p>Each group in this scope is counted once. Open a group to review its decision and supporting evidence.</p>
      <p>New and verified groups use the reporting window {reportingWindow}.</p>
      <ul className="finding-queue__breakdown">
        <li><Button type="button" onClick={() => explain()}>All finding groups · {summary.total_groups}</Button></li>
        {breakdown.map(([bucket, count, description]) => <li key={bucket}>
          <Button type="button" onClick={() => explain(bucket)}>{findingBuckets[bucket]} · {summary[count]}</Button>
          <span>{description}</span>
        </li>)}
      </ul>
    </Modal>}
  </>;
}

function FilterSelect<T extends string>({ label, choices, value, onChange }: {
  label: string;
  choices: Readonly<Record<T, string>>;
  value?: T;
  onChange(value?: T): void;
}) {
  return <Select label={label} value={value ?? ""} onChange={event => {
    const selected = event.target.value as T;
    onChange(Object.hasOwn(choices, selected) ? selected : undefined);
  }}>
    <option value="">Any</option>
    {Object.keys(choices).map(key => <option key={key} value={key}>{choices[key as T]}</option>)}
  </Select>;
}

function FilterChip({ label, value, active, remove }: { label: string; value?: string; active?: boolean; remove(): void }) {
  if (!value && !active) return null;
  const text = value ? `${label}: ${value}` : label;
  return <Button type="button" variant="ghost" aria-label={`Remove ${label} filter`} onClick={remove}>{text} ×</Button>;
}

function compactLocation(location: string): string {
  const preview = location.replace(/\b(sha(?:1|256|384|512):)([a-f0-9]{20,})/gi,
    (_, algorithm: string, digest: string) => `${algorithm}${digest.slice(0, 12)}…${digest.slice(-6)}`);
  if (preview.length <= 62) return preview;
  const parts = preview.replace(/^[a-z][a-z\d+.-]*:\/\//i, "").split("/").filter(Boolean);
  const path = parts.length > 2 ? `${preview.startsWith("/") ? "/" : ""}${parts[0]}/…/${parts.at(-1)}` : preview;
  return path.length > 62 ? `${path.slice(0, 36)}…${path.slice(-24)}` : path;
}

function FindingQueueTable({ items, unit, showColumns, describeFinding, onOpen }: {
  items: readonly GroupedFinding[];
  unit: TableUnit;
  showColumns: boolean;
  describeFinding: DisplayFinding;
  onOpen: OpenFinding;
}) {
  const row = (finding: GroupedFinding, occurrence?: FindingOccurrence) => {
    const display = describeFinding(finding);
    const firstLocation = occurrence ?? finding.occurrences?.[0];
    const location = firstLocation?.location || display.location;
    const locations = finding.occurrences?.length ?? 0;
    return <tr role="row" key={occurrence ? `${finding.id}/${occurrence.id}` : finding.id}>
      <td className="finding-queue__finding">
        <button type="button" className="row-title finding-queue__title" data-finding-queue-row={occurrence?.id ?? finding.id}
          aria-label={occurrence ? `Open ${display.title} at ${occurrence.location}` : `Open ${display.title}`} title={display.title}
          onClick={() => onOpen(finding.id, occurrence?.id)}><span>{display.title}</span></button>
        {location && <div className="finding-queue__location">
          <span className="finding-queue__location-text" title={location}>
            <span className="finding-queue__full-location">{location}</span>
            <span aria-hidden="true">{compactLocation(location)}</span>
          </span>
          {!occurrence && locations > 1 && <span className="finding-queue__more" title={plural(locations, "occurrence")}>+{locations - 1} more</span>}
        </div>}
      </td>
      <td><Badge tone={finding.priority}>{findingPriorities[finding.priority]}</Badge>
        {showColumns && occurrence && <small>Source severity {occurrence.original_severity ?? occurrence.severity}</small>}
      </td>
      <td>{occurrence ? dispositions[occurrence.disposition] : statuses[finding.status]}
        {showColumns && !occurrence && <small>{findingBuckets[finding.refinement.bucket]}</small>}
      </td>
      <td className="finding-queue__owner"><span title={display.owner}>{display.owner || "No owner"}</span>
        {showColumns && finding.application && <small title={finding.application}>{finding.application}</small>}
      </td>
      {showColumns && <>
        <td className="finding-queue__extra"><span className="finding-queue__mobile-label" aria-hidden="true">Category</span>
          {findingTypes[finding.finding_type]}
          {firstLocation && <small>{findingSurfaces[firstLocation.surface]}</small>}
          {!occurrence && locations > 0 && <small>{plural(locations, "occurrence")}</small>}
        </td>
        <td className="finding-queue__extra"><span className="finding-queue__mobile-label" aria-hidden="true">Discovered</span>
          <Time value={occurrence?.first_seen ?? finding.first_seen} />
        </td>
        <td className="finding-queue__extra"><span className="finding-queue__mobile-label" aria-hidden="true">SLA due</span>
          <Time value={finding.sla_due} />
        </td>
      </>}
    </tr>;
  };
  return <div className="table-scroll" role="region" aria-label="Findings table">
    <table role="table" className={`data-table finding-queue__table${showColumns ? " finding-queue__table--expanded" : ""}`}><thead><tr role="row">
      <th role="columnheader" scope="col">Finding</th>
      <th role="columnheader" scope="col">Priority</th>
      <th role="columnheader" scope="col">Status</th>
      <th role="columnheader" scope="col">Owner</th>
      {showColumns && <>
        <th role="columnheader" scope="col">Category</th>
        <th role="columnheader" scope="col">First discovered</th>
        <th role="columnheader" scope="col">SLA due</th>
      </>}
    </tr></thead><tbody>{unit === "group"
      ? items.map(finding => row(finding))
      : items.flatMap(finding => (finding.occurrences ?? []).map(occurrence => row(finding, occurrence)))}</tbody></table>
  </div>;
}
