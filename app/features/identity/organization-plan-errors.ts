import { APIProductError } from "../../../apps/web/api/client";
import { formatTime } from "../../components/time";

const resourceNames = { discovery_connections: "connections", workspaces: "workspaces", environments: "environments" };

export const discoveryConnectionCapacityHelp = "Cancel an unused setup or delete an integration you no longer need to free a slot.";

export function organizationPlanMessage(error: unknown): string | undefined {
  if (!(error instanceof APIProductError)) return;
  const { code, resource, limit, use, next_eligible_at } = error.product;
  switch (code) {
    case "plan_limit_reached":
      if (resource === undefined || limit === undefined || use === undefined) return "This organization has reached its plan limit.";
      return `This organization uses ${use} of ${limit} ${resourceNames[resource]}.${resource === "discovery_connections" ? ` ${discoveryConnectionCapacityHelp}` : ""}`;
    case "plan_sync_cooldown":
      return next_eligible_at ? `Next eligible sync: ${formatTime(next_eligible_at)}.` : "This source is still within its plan’s sync window.";
    case "plan_required":
      return "This action is unavailable on the organization’s current plan.";
  }
}
