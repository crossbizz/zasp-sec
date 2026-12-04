"use client";

import { useCallback, useEffect, useRef } from "react";

import { APITransportError, requireAPIData, type APIClient } from "../../../apps/web/api/client";
import { decodeInventoryDetail } from "../../../apps/web/api/decoders";
import { useAPIQuery } from "../../api/query";
import { Button, Card } from "../../components/ui";
import { InventoryRelationships } from "./InventoryRelationships";
import "./inventory-asset-detail.css";

export function InventoryAssetDetail({ asset, client, className, onClose, onNavigate }: {
  asset: { id: string; name: string };
  client: APIClient;
  className?: string;
  onClose(): void;
  onNavigate(path: string): void;
}) {
  const heading = useRef<HTMLHeadingElement>(null);
  useEffect(() => { heading.current?.focus(); }, []);
  const read = useCallback(async (signal?: AbortSignal) => {
    const detail = requireAPIData(await client.GET("/api/v1/assets/{id}", { params: { path: { id: asset.id } }, signal }), decodeInventoryDetail);
    if (detail.summary.kind !== "asset" || detail.summary.id !== asset.id) throw new APITransportError("invalid_response", "Unexpected asset");
    return detail;
  }, [asset.id, client]);
  const detail = useAPIQuery(`inventory-asset:${asset.id}`, read, true, { clearOnReload: true });
  const visible = detail.status === "success" ? detail.data : undefined;
  return <Card className={className} title={<h2 ref={heading} tabIndex={-1}>{asset.name}</h2>} action={<Button onClick={onClose}>Close asset details</Button>}>
    {detail.status === "loading" && <p role="status">Loading asset details…</p>}
    {["error", "forbidden", "stale"].includes(detail.status) && <p role="alert">Asset details could not be refreshed. <Button onClick={() => void detail.retry()}>Retry</Button></p>}
    {visible && <dl className="inventory-asset-detail">
      <dt>Asset ID</dt><dd><code>{visible.summary.id}</code></dd>
      <dt>Owner</dt><dd>{visible.summary.owner || "Unassigned"}</dd>
      <dt>Team</dt><dd>{visible.summary.team || "Unassigned"}</dd>
      <dt>Source observations</dt><dd>{visible.sources.length}</dd>
    </dl>}
    {visible && <InventoryRelationships key={asset.id} item={visible.summary} onNavigate={onNavigate} />}
  </Card>;
}
