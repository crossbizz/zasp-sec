import { requireAPIData, type APIClient } from "./client";
import type { AdvisoryInventoryPage, AdvisorySourceLink, AdvisorySourceLinkReceipt, AdvisorySourceLinkReviewInput, AdvisorySourceLinkSuggestion } from "./generated";

export type AdvisoryInventoryReader = (advisory: string, cursor?: string, signal?: AbortSignal) => Promise<AdvisoryInventoryPage>;
export type AdvisorySourceLinkReview = Readonly<{ link: AdvisorySourceLinkSuggestion; reason: string }>;
export type AdvisorySourceLinkReviewer = (review: AdvisorySourceLinkReview, idempotencyKey: string) => Promise<AdvisorySourceLinkReceipt>;


const productID = /^pid_[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const digest = /^sha256:[0-9a-f]{64}$/;
const container = /^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$/;
const timestamp = (value: unknown) => typeof value === "string" && Number.isFinite(Date.parse(value));

function decodeSourceLink(value: unknown, workloadID: string): AdvisorySourceLink {
  const link = value as AdvisorySourceLink;
  const fields = value as Partial<AdvisorySourceLinkReceipt>;
  if (!link || link.workload_id !== workloadID || !productID.test(link.repository_id) ||
      typeof link.repository_name !== "string" || !link.repository_name.trim() || link.repository_name.length > 256 ||
      link.basis !== "workload_repository_name_match" || !digest.test(link.basis_digest)) {
    throw new TypeError("Invalid workload source association");
  }
  if (link.kind === "suggestion" && link.version === 1 && fields.receipt_id === undefined &&
      fields.reason === undefined && fields.reviewer_id === undefined && fields.reviewed_at === undefined) return link;
  if (link.kind === "human_source_association" && link.version === 2 && typeof link.receipt_id === "string" &&
      productID.test(link.receipt_id) && typeof link.reviewer_id === "string" && productID.test(link.reviewer_id) &&
      typeof link.reason === "string" && link.reason.trim() === link.reason && link.reason.length > 0 && link.reason.length <= 512 &&
      timestamp(link.reviewed_at)) return link;
  throw new TypeError("Invalid workload source association receipt");
}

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
    if (row.source_link !== undefined) decodeSourceLink(row.source_link, row.workload_id);
    previous = row.workload_id;
  }
  return page;
}

export function createAdvisoryInventoryReader(client: APIClient): AdvisoryInventoryReader {
  return async (advisory, cursor, signal) => requireAPIData(await client.GET("/api/v1/advisory-impact", {
    params: { query: { advisory, cursor, limit: 25 } }, signal,
  }), value => decodePage(value, advisory, cursor));
}

export function createAdvisorySourceLinkReviewer(client: APIClient): AdvisorySourceLinkReviewer {
  return async ({ link, reason }, idempotencyKey) => {
    const body: AdvisorySourceLinkReviewInput = { basis_digest: link.basis_digest, reason };
    const result = await client.POST("/api/v1/advisory-impact/{workloadId}/source-links/{repositoryId}/review", {
      params: {
        path: { workloadId: link.workload_id, repositoryId: link.repository_id },
        header: { "If-Match": `"${link.version}"`, "Idempotency-Key": idempotencyKey, "X-CSRF-Token": "" },
      },
      body,
    });
    return requireAPIData(result, value => {
      const reviewed = decodeSourceLink(value, link.workload_id);
      if (reviewed.kind !== "human_source_association" || reviewed.repository_id !== link.repository_id ||
          reviewed.basis_digest !== link.basis_digest || reviewed.reason !== reason) {
        throw new TypeError("Workload source association receipt does not match the review");
      }
      return reviewed;
    });
  };
}
