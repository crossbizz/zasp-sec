import type { Finding, FindingPage } from "./generated";

export const findingTypes = {
  code: "Code",
  dependencies: "Dependencies",
  containers: "Containers",
  cloud: "Cloud",
  ai_tools: "AI & tools",
} as const;

export const findingSurfaces = {
  repository: "Repository",
  image: "Image",
  runtime: "Runtime",
  cloud: "Cloud",
  ci: "CI",
  external: "External",
  agent: "Agent",
} as const;

export const findingPriorities = { critical: "Critical", high: "High", medium: "Medium", low: "Low" } as const;
export const findingBuckets = {
  prioritized: "Prioritized",
  awaiting_context: "Awaiting context",
  fully_suppressed: "Fully suppressed",
  verified: "Verified",
} as const;

export type FindingPriority = keyof typeof findingPriorities;
export type FindingType = keyof typeof findingTypes;
export type FindingSurface = keyof typeof findingSurfaces;
export type FindingBucket = keyof typeof findingBuckets;
export type FindingQueue = FindingBucket | "open" | "auto_ignored";

export const findingQueues = { open: "Open groups", auto_ignored: "Auto-ignored", ...findingBuckets } as const;

export type FindingQueueFilters = Readonly<{
  view: "refined" | "all";
  recent?: boolean;
  verified_recent?: boolean;
  queue?: FindingQueue;
  q?: string;
  advisory?: string;
  team?: string;
  application?: string;
  type?: FindingType;
  surface?: FindingSurface;
  priority?: FindingPriority;
}>;

export type FindingOccurrence = NonNullable<Finding["occurrences"]>[number];
export type GroupedFinding = Finding & Required<Pick<Finding, "priority" | "refinement" | "finding_type" | "first_seen">>;

export function isGroupedFinding(finding: Finding): finding is GroupedFinding {
  return Boolean(finding.refinement && finding.priority && finding.finding_type && finding.first_seen);
}

export type FindingQueuePage = Pick<FindingPage, "page_info"> & Readonly<{
  items: readonly GroupedFinding[];
  summary: NonNullable<FindingPage["summary"]>;
}>;
