import { requireAPIData, type APIClient } from "./client";
import type { AdvisoryInventoryPage } from "./generated";

export type AdvisoryInventoryReader = (advisory: string, cursor?: string, signal?: AbortSignal) => Promise<AdvisoryInventoryPage>;

const productID = /^pid_[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const digest = /^sha256:[0-9a-f]{64}$/;
const container = /^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$/;
const timestamp = (value: unknown) => typeof value === "string" && Number.isFinite(Date.parse(value));

function decodePage(value: unknown, advisory: string, priorCursor?: string): AdvisoryInventoryPage {
  const page = value as AdvisoryInventoryPage;
  const paging = page?.page_info;
  if (page?.advisory !== advisory || !Array.isArray(page.items) || page.items.length > 25 || !paging ||
      (paging.has_more ? typeof paging.next_cursor !== "string" || !paging.next_cursor || paging.next_cursor === priorCursor
        : paging.has_more !== false || paging.next_cursor !== null)) throw new TypeError("Invalid advisory inventory page");
  let previous = "";
  for (const row of page.items) {
    const e = row?.evidence;
    if (!row || !productID.test(row.workload_id) || row.workload_id <= previous || typeof row.workload_name !== "string" ||
        !row.workload_name.trim() || row.workload_name.length > 256 || !["runtime", "asset"].includes(row.workload_kind) ||
        !["affected", "unknown"].includes(row.impact) || (row.impact === "affected" && !e) ||
        (e && (!productID.test(e.finding_id) || !productID.test(e.occurrence_id) || typeof e.container_name !== "string" || !container.test(e.container_name) || !digest.test(e.digest) ||
          e.impact !== (row.impact === "affected" ? "affected" : "assessed_without_match") ||
          !timestamp(e.deployment_observed_at) || !timestamp(e.assessment_observed_at) || !timestamp(e.fresh_until) ||
          Date.parse(e.fresh_until) <= Date.parse(e.deployment_observed_at) || Date.parse(e.fresh_until) <= Date.parse(e.assessment_observed_at))) || e === null) {
      throw new TypeError("Invalid advisory evidence");
    }
    previous = row.workload_id;
  }
  return page;
}

export function createAdvisoryInventoryReader(client: APIClient): AdvisoryInventoryReader {
  return async (advisory, cursor, signal) => requireAPIData(await client.GET("/api/v1/advisory-impact", {
    params: { query: { advisory, cursor, limit: 25 } }, signal,
  }), value => decodePage(value, advisory, cursor));
}
