"use client";

import { useCallback, useRef, useState } from "react";

import { requireAPIData } from "../../../apps/web/api/client";
import { decodeApplicationDetail, decodeApplicationPage } from "../../../apps/web/api/decoders";
import type { CodeCloudApplicationDetail, CodeCloudApplicationMember } from "../../../apps/web/api/generated";
import { loadAllCursorPages } from "../../../apps/web/api/pagination";
import { useAPI } from "../../api/APIProvider";
import { useAPIQuery } from "../../api/query";
import { PagedTable } from "../../components/table-tools";
import { Time } from "../../components/time";
import { Button, Card, Drawer, PageHeader } from "../../components/ui";
import { activityLink, applicationInventoryPath, findingApplicationLink, repositoryInventoryPath, type ActivityScope } from "../../domain/activity-links";
import { InventoryAssetDetail } from "./InventoryAssetDetail";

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
  const list = useAPIQuery("inventory:applications", load, !selectedID, { clearOnReload: true });
  const detail = useAPIQuery(`inventory:applications:${selectedID ?? ""}`, read, Boolean(selectedID), { clearOnReload: true });
  const close = () => onNavigate(applicationInventoryPath);
  const open = (id: string) => onNavigate(activityLink({ kind: "application", id }, scope));

  return <div className="page">
    <PageHeader title="Applications" description="Review owning teams and the assets linked to each application." />
    {selectedID ? <>
      <Button type="button" onClick={close}>Back to applications</Button>
      {detail.status === "loading" || detail.status === "idle" ? <p role="status">Loading authorized application…</p>
        : detail.status !== "success" || !detail.data ? <p role="alert">The application is unavailable in this scope.</p>
          : <Drawer open title={detail.data.application.name} onClose={close}>
            <section aria-label="Application ownership">
              <h3>Owner</h3><p>{detail.data.application.owner || "Unassigned"}</p>
              <p>Updated <Time value={detail.data.application.updated_at} /></p>
              {canReadFindings && <Button type="button" onClick={() => onNavigate(findingApplicationLink(selectedID, scope))}>Open application findings</Button>}
            </section>
            <ApplicationMembers key={selectedID} detail={detail.data} onNavigate={onNavigate} />
            <ApplicationBuildLineage detail={detail.data} />
          </Drawer>}
    </> : list.status === "loading" || list.status === "idle" ? <p role="status">Loading authorized applications…</p>
      : list.status === "forbidden" ? <p role="alert">Applications are unavailable in this scope.</p>
        : !list.data ? <div role="alert">
          <p>Applications could not be loaded.</p><Button type="button" onClick={() => void list.retry()}>Retry</Button>
        </div>
          : list.data.length === 0 ? <Card><p>No applications are visible in this scope.</p></Card>
            : <Card>
              <PagedTable items={list.data} text={application => `${application.name} ${application.owner}`} label="applications" placeholder="Application or owner"
                head={<tr><th scope="col">Application</th><th scope="col">Owner</th><th scope="col">Authorized assets</th><th scope="col">Updated</th></tr>}
                row={application => <tr key={application.id}><td><button type="button" className="row-title" onClick={() => open(application.id)}>{application.name}</button></td>
                  <td>{application.owner || "Unassigned"}</td><td>{application.asset_count}</td><td><Time value={application.updated_at} /></td></tr>} />
            </Card>}
  </div>;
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

  return <section aria-label="Authorized members">
    <h3>Authorized members</h3>
    {detail.members.length === 0 && <p>No linked inventory assets are visible in this scope.</p>}
    {!detail.complete && <p>Showing {detail.members.length} of {detail.application.asset_count} linked assets in this scope.</p>}
    <ul>{detail.members.map(member => <li key={member.id}>
      <button type="button" className="row-title" onClick={event => openMember(member, event.currentTarget)}>{member.name}</button>
      <p>{memberLabels[member.kind]} · Observed <Time value={member.observed_at} /></p>
      <p>Evidence <code>{member.evidence_id}</code></p>
    </li>)}</ul>
    {selectedAsset && <InventoryAssetDetail key={selectedAsset.id} asset={selectedAsset} client={client} onNavigate={onNavigate} onClose={() => {
      setSelectedAssetID(undefined);
      assetTrigger.current?.focus();
    }} />}
  </section>;
}

function ApplicationBuildLineage({ detail }: { detail: CodeCloudApplicationDetail }) {
  const lineage = detail.build_lineage;
  if (!lineage || (lineage.items.length === 0 && lineage.complete)) return null;
  const names = new Map(detail.members.map(member => [member.id, member.name]));

  return <section aria-label="Verified build lineage">
    <h3>Verified build lineage</h3>
    <ul>{lineage.items.map(link => <li key={link.receipt}>
      <p>{names.get(link.repository_id)} → {names.get(link.workload_id)}</p>
      <p>Commit <code>{link.commit}</code></p>
      <p>Image digest <code>{link.image_digest}</code></p>
      <p>Build receipt <code>{link.receipt}</code></p>
    </li>)}</ul>
    {!lineage.complete && <p>Additional authorized evidence may be outside this response.</p>}
  </section>;
}
