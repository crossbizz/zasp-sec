"use client";

import { useState } from "react";
import type { InventorySummary } from "../../../apps/web/api/generated";
import { useOptionalSession } from "../../auth/SessionProvider";
import { ConnectedRelationshipExplorer } from "../risk/RelationshipExplorer";

export function InventoryRelationships({ item, onNavigate }: { item: InventorySummary; onNavigate(path: string): void }) {
  const [expanded, setExpanded] = useState(false);
  const session = useOptionalSession();
  return <details onToggle={event => setExpanded(event.currentTarget.open)}>
    <summary>Investigate relationships</summary>
    {expanded && <ConnectedRelationshipExplorer rootID={item.id} rootLabel={item.name}
      direction={item.kind === "agent" ? "outgoing" : "incoming"}
      activityScope={session?.status === "authenticated" ? session : undefined} onNavigate={onNavigate} />}
  </details>;
}
