import { APITransportError, requireAPIData, type APIClient } from "../../../apps/web/api/client";
import type { FindingFixAttempt, FindingFixReview, FindingFixSubmission, FindingFixWork } from "../../../apps/web/api/generated";
import { executeWorkflowMutation, type WorkflowMutationAttempt } from "../workflows/api";

export type FindingFixAPI = Readonly<{
  read(id: string, signal?: AbortSignal): Promise<FindingFixWork>;
  submit(id: string, version: number, body: FindingFixSubmission, attempt: WorkflowMutationAttempt): Promise<FindingFixAttempt>;
  review(id: string, version: number, body: FindingFixReview, attempt: WorkflowMutationAttempt): Promise<FindingFixAttempt>;
}>;

function requireAttempt(value: FindingFixAttempt, id: string, attemptID?: string): FindingFixAttempt {
  if (value.finding_id !== id || attemptID !== undefined && value.id !== attemptID || value.verification !== "pending" ||
    !Array.isArray(value.selection?.occurrence_ids) || !Array.isArray(value.available_actions) ||
    value.cloud_plan !== undefined && (value.cloud_plan.revision !== value.revision || value.selection.occurrence_ids.length !== 1 ||
      value.cloud_plan.occurrence_id !== value.selection.occurrence_ids[0])) {
    throw new APITransportError("invalid_response", "Fix attempt authority did not match the requested finding");
  }
  return value;
}

function headers(version: number, attempt: WorkflowMutationAttempt) {
  return { "If-Match": `"${version}"`, "Idempotency-Key": attempt.idempotencyKey, "X-CSRF-Token": "" };
}

export function createFindingFixAPI(client: APIClient): FindingFixAPI {
  return {
    async read(id, signal) {
      const value = requireAPIData<FindingFixWork>(await client.GET("/api/v1/findings/{id}/fix", { params: { path: { id } }, signal }));
      if (!Array.isArray(value.items) || !Array.isArray(value.attempts) || !Array.isArray(value.writable_proposal_ids) ||
        value.items.some((proposal) => proposal.finding_id !== id) || value.writable_proposal_ids.some((proposal) => !value.items.some((item) => item.id === proposal))) {
        throw new APITransportError("invalid_response", "Fix proposals did not match the requested finding");
      }
      value.attempts.forEach((attempt) => requireAttempt(attempt, id));
      return value;
    },
    async submit(id, version, body, attempt) {
      return executeWorkflowMutation(async (active) => {
        const result = await client.POST("/api/v1/findings/{id}/fix", { params: { path: { id }, header: headers(version, active) }, body });
        const value = requireAttempt(requireAPIData<FindingFixAttempt>(result), id);
        if (value.proposal_id !== body.proposal_id || value.revision !== body.revision || value.proposal_version !== version ||
          (value.selection.candidate_id ?? "") !== (body.candidate_id ?? "") ||
          [...value.selection.occurrence_ids].sort().join("/") !== [...body.occurrence_ids].sort().join("/")) {
          throw new APITransportError("invalid_response", "Fix attempt did not retain the reviewed selection");
        }
        return value;
      }, attempt);
    },
    async review(id, version, body, attempt) {
      return executeWorkflowMutation(async (active) => {
        const result = await client.PATCH("/api/v1/findings/{id}/fix", { params: { path: { id }, header: headers(version, active) }, body });
        return requireAttempt(requireAPIData<FindingFixAttempt>(result), id, body.attempt_id);
      }, attempt);
    },
  };
}
