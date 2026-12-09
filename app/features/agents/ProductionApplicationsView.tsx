"use client";

import { useCallback, useRef, useState } from "react";

import { requireAPIData } from "../../../apps/web/api/client";
import { decodeApplicationDetail, decodeApplicationPage } from "../../../apps/web/api/decoders";
import type { CodeCloudApplicationDetail, CodeCloudApplicationMember } from "../../../apps/web/api/generated";
import { loadAllCursorPages } from "../../../apps/web/api/pagination";
import { useAPI } from "../../api/APIProvider";
import { useAPIQuery } from "../../api/query";
import { useDetailTabs } from "../../components/section-tabs";
import { PagedTable } from "../../components/table-tools";
import { Time } from "../../components/time";
import { Button, Card, Drawer, PageHeader } from "../../components/ui";
import { activityLink, applicationInventoryPath, findingApplicationLink, repositoryInventoryPath, type ActivityScope } from "../../domain/activity-links";
import { InventoryAssetDetail } from "./InventoryAssetDetail";
import "./inventory-detail.css";

const memberLabels = { repository: "Repository", workload: "Workload", image: "Image", agent: "Agent", asset: "Cloud asset", tool: "Tool" } as const;
const inventoryPaths = {
  repository: repositoryInventoryPath,
  workload: "/inventory/runtimes",
  agent: "/discovery/assets",
  tool: "/inventory/tools",
} as const;

export function ProductionApplicationsView({ scope, selectedID, canReadFindings, onNavigate }: {
  scope: ActivityScope;
  selectedID?: string;
  canReadFindings: boolean;
  onNavigate(path: string): void;
}) {
  const { client } = useAPI();
  const load = useCallback(async (signal?: AbortSignal) => (await loadAllCursorPages(
    async (cursor) => requireAPIData(await client.GET("/api/v1/applications", { params: { query: { cursor, limit: 100 } }, signal }), decodeApplicationPage),
    { maximumItems: 10_000, maximumPages: 100, signal },
  )).items, [client]);
  const read = useCallback(async (signal?: AbortSignal) => {
    if (!selectedID) throw new Error("Select an application");
    return requireAPIData(await client.GET("/api/v1/applications/{id}", { params: { path: { id: selectedID } }, signal }),
      value => decodeApplicationDetail(value, selectedID));
  }, [client, selectedID]);
  const [visitedList, setVisitedList] = useState(() => !selectedID);
  if (!selectedID && !visitedList) setVisitedList(true);
  // Keep a visited list mounted so the drawer can return focus to its row.
  const listVisible = !selectedID || visitedList;
  const list = useAPIQuery("inventory:applications", load, listVisible, { clearOnReload: true });
  const detail = useAPIQuery(`inventory:applications:${selectedID ?? ""}`, read, Boolean(selectedID), { clearOnReload: true });
  const close = () => onNavigate(applicationInventoryPath);
  const open = (id: string) => onNavigate(activityLink({ kind: "application", id }, scope));

  return <div className="page">
    <PageHeader title="Applications" description="Review owning teams and the assets linked to each application." />
    {selectedID && (detail.status === "success" && detail.data
      ? <ApplicationDrawer key={selectedID} detail={detail.data} onNavigate={onNavigate} onClose={close}
        onOpenFindings={canReadFindings ? () => onNavigate(findingApplicationLink(selectedID, scope)) : undefined} />
      : <>
        <Button type="button" onClick={close}>Back to applications</Button>
        {detail.status === "loading" || detail.status === "idle" ? <p role="status">Loading application…</p>
          : <p role="alert">The application is unavailable in this environment.</p>}
      </>)}
    {listVisible && (list.status === "loading" || list.status === "idle" ? <p role="status">Loading applications…</p>
      : list.status === "forbidden" ? <p role="alert">You don’t have access to applications in this environment.</p>
        : !list.data ? <div role="alert">
          <p>Applications could not be loaded.</p><Button type="button" onClick={() => void list.retry()}>Retry</Button>
        </div>
          : list.data.length === 0 ? <Card><p>No applications are visible in this environment.</p></Card>
            : <Card className="inventory-application-list">
              <PagedTable items={list.data} text={application => `${application.name} ${application.owner}`} label="applications" placeholder="Application or owner"
                head={<tr><th scope="col">Application</th><th scope="col">Owner</th><th scope="col" className="numeric">Linked assets</th><th scope="col">Updated</th></tr>}
                row={application => <tr key={application.id}><td><button type="button" className="row-title" title={application.name} onClick={() => open(application.id)}>{application.name}</button></td>
                  <td className="inventory-owner-cell"><span className="inventory-cell-preview" title={application.owner || undefined}>{application.owner || "Unassigned"}</span></td>
                  <td className="numeric">{application.asset_count}</td><td><Time value={application.updated_at} /></td></tr>} />
            </Card>)}
  </div>;
}

function ApplicationDrawer({ detail, onNavigate, onClose, onOpenFindings }: {
  detail: CodeCloudApplicationDetail;
  onNavigate(path: string): void;
  onClose(): void;
  onOpenFindings?(): void;
}) {
  const { application, build_lineage: lineage } = detail;
  const { navigation, panels } = useDetailTabs([
    { id: "overview", label: "Overview", content: <section aria-label="Application summary">
      <h3 className="inventory-section-title">Application summary</h3>
      <dl className="detail-facts inventory-facts">
        <div><dt>Owner</dt><dd>{application.owner || "Unassigned"}</dd></div>
        <div><dt>Updated</dt><dd><Time value={application.updated_at} /></dd></div>
        <div><dt>Linked assets</dt><dd>{application.asset_count}</dd></div>
      </dl>
    </section> },
    { id: "members", label: "Assets", content: <ApplicationMembers detail={detail} onNavigate={onNavigate} /> },
    !!lineage && (lineage.items.length > 0 || !lineage.complete) && { id: "lineage", label: "Build lineage", content: <ApplicationBuildLineage detail={detail} /> },
  ], "overview");

  return <Drawer open width="medium" title={application.name} onClose={onClose} navigation={navigation}
    footer={onOpenFindings && <Button type="button" onClick={onOpenFindings}>Open application findings</Button>}>
    {panels}
  </Drawer>;
}

function ApplicationMembers({ detail, onNavigate }: { detail: CodeCloudApplicationDetail; onNavigate(path: string): void }) {
  const { client } = useAPI();
  const [selectedAssetID, setSelectedAssetID] = useState<string>();
  const assetTrigger = useRef<HTMLButtonElement | null>(null);
  const selectedAsset = detail.members.find(member => member.id === selectedAssetID && (member.kind === "asset" || member.kind === "image"));

  function openMember(member: CodeCloudApplicationMember, trigger: HTMLButtonElement) {
    if (member.kind === "asset" || member.kind === "image") {
      assetTrigger.current = trigger;
      setSelectedAssetID(member.id);
      return;
    }
    onNavigate(`${inventoryPaths[member.kind]}?inventory=${encodeURIComponent(member.id)}`);
  }

  return <section aria-label="Linked assets" className="inventory-detail-stack">
    <h3 className="inventory-section-title">Linked assets</h3>
    {detail.members.length === 0 && <p>No linked assets are visible in this environment.</p>}
    {!detail.complete && <p>Showing {detail.members.length} of {detail.application.asset_count} linked assets.</p>}
    {selectedAsset && <InventoryAssetDetail key={selectedAsset.id} asset={selectedAsset} client={client} onNavigate={onNavigate} onClose={() => {
      setSelectedAssetID(undefined);
      assetTrigger.current?.focus();
    }} />}
    {detail.members.length > 0 && <Card>
      <PagedTable items={detail.members} pageSize={8} label="application assets" placeholder="Asset name or type"
        text={member => `${member.name} ${memberLabels[member.kind]}`}
        head={<tr><th scope="col">Asset</th><th scope="col">Observed</th><th scope="col">Evidence</th></tr>}
        row={member => <tr key={member.id}>
          <td className="inventory-asset-cell">
            <button type="button" className="row-title" onClick={event => openMember(member, event.currentTarget)}>{member.name}</button>
            <small>{memberLabels[member.kind]}</small>
          </td>
          <td className="inventory-observed-cell"><Time value={member.observed_at} /></td>
          <td className="inventory-evidence-cell"><details><summary>View evidence</summary><code>{member.evidence_id}</code></details></td>
        </tr>} />
    </Card>}
  </section>;
}

function ApplicationBuildLineage({ detail }: { detail: CodeCloudApplicationDetail }) {
  const lineage = detail.build_lineage;
  if (!lineage || (lineage.items.length === 0 && lineage.complete)) return null;
  const names = new Map(detail.members.map(member => [member.id, member.name]));

  return <section aria-label="Verified build lineage">
    <h3 className="inventory-section-title">Verified build lineage</h3>
    {!lineage.complete && <p>This view shows only part of the build evidence.</p>}
    {lineage.items.length > 0 && <Card>
      <PagedTable items={lineage.items} pageSize={8} label="verified builds" placeholder="Repository, workload, or commit"
        text={link => `${names.get(link.repository_id)} ${names.get(link.workload_id)} ${link.commit}`}
        head={<tr><th scope="col">Build path</th></tr>}
        row={link => <tr key={link.receipt}>
          <td className="inventory-lineage-cell">
            <span className="inventory-build-path">{names.get(link.repository_id)} → {names.get(link.workload_id)}</span>
            <details>
              <summary>View build evidence</summary>
              <dl>
                <div><dt>Commit</dt><dd><code>{link.commit}</code></dd></div>
                <div><dt>Image digest</dt><dd><code>{link.image_digest}</code></dd></div>
                <div><dt>Build receipt</dt><dd><code>{link.receipt}</code></dd></div>
              </dl>
            </details>
          </td>
        </tr>} />
    </Card>}
  </section>;
}
