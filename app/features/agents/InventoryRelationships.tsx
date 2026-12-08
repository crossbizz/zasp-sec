"use client";

import { useState } from "react";
import type { InventorySummary } from "../../../apps/web/api/generated";
import { useOptionalSession } from "../../auth/SessionProvider";
import { ConnectedRelationshipExplorer } from "../risk/RelationshipExplorer";

type InventoryRelationshipProps = { item: InventorySummary; onNavigate(path: string): void };

export function InventoryRelationshipPanel({ item, onNavigate }: InventoryRelationshipProps) {
  const session = useOptionalSession();
  return <ConnectedRelationshipExplorer rootID={item.id} rootLabel={item.name}
    direction={item.kind === "agent" ? "outgoing" : "incoming"}
    activityScope={session?.status === "authenticated" ? session : undefined} onNavigate={onNavigate} />;
}

export function InventoryRelationships(props: InventoryRelationshipProps) {
  const [expanded, setExpanded] = useState(false);
  return <details onToggle={event => setExpanded(event.currentTarget.open)}>
    <summary>Investigate relationships</summary>
    {expanded && <InventoryRelationshipPanel {...props} />}
  </details>;
}
