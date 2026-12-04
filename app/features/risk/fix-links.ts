import { activityLink, parseActivityLink, type ActivityScope } from "../../domain/activity-links";

export const fixPath = "/risk/fix";

export function fixLocation(findingID: string, scope: ActivityScope): string {
  const findingLink = activityLink({ kind: "finding", id: findingID }, scope);
  return fixPath + findingLink.slice("/violations".length);
}

export function parseFixLocation(location: string, scope: ActivityScope) {
  if (location === fixPath) return { state: "none" } as const;
  if (!location.startsWith(`${fixPath}?`)) return { state: "invalid" } as const;
  const activity = parseActivityLink(`/violations${location.slice(fixPath.length)}`, scope);
  return activity.state === "finding_queue" || activity.state === "finding_application" ? { state: "invalid" } as const : activity;
}
