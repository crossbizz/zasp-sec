"use client";

import { useCallback, useState } from "react";

import { requireAPIData } from "../../../apps/web/api/client";
import { decodeGitHubRepositoryCoverage, decodeGitHubRepositoryAssessment, type GitHubRepositoryPullChecks } from "../../../apps/web/api/decoders";
import type { GitHubRepositoryAssessmentInput, GitHubRepositoryAssessmentReceipt } from "../../../apps/web/api/generated";
import { useAPI } from "../../api/APIProvider";
import { useAPIQuery } from "../../api/query";
import { Time } from "../../components/time";
import { Button, Field, MetricGrid } from "../../components/ui";
import { activityLink, repositoryInventoryPath, type ActivityScope } from "../../domain/activity-links";
import { useRetainedWorkflowMutation } from "./useRetainedWorkflowMutation";

type Repository = ReturnType<typeof decodeGitHubRepositoryCoverage>["items"][number];
type AssessmentIntent = { repositoryID: string; body: GitHubRepositoryAssessmentInput };
const coverageLabels = {
  unassessed: "Unassessed", queued: "Queued", running: "Running", complete: "Complete",
  partial: "Partial", unknown: "Unknown", stale: "Access unconfirmed",
} as const;
const checkLabels = { waiting: "Waiting for a pull request", queued: "Queued", running: "Running", complete: "Advisory check published",
  partial: "Partial coverage", unavailable: "Access unconfirmed", disabled: "Disabled" } as const;
const enforcementLabels = { required: "Required", disabled: "Disabled", unverified: "Enforcement unverified" } as const;
const checkReasons = {
  comparison_unverified: "The base and head could not both be assessed.", analysis_deadline: "The assessment reached its time limit.",
  pull_request_access_unverified: "Confirm pull request read access.", pull_request_revision_changed: "The pull request revision changed during assessment.",
  checks_access_unverified: "Confirm access for the Checks App.", publication_pending: "Awaiting confirmation from GitHub.",
  repository_access_unverified: "Confirm repository access in the GitHub installation.",
} as const;

function PullCheckCoverage({ checks }: { checks: GitHubRepositoryPullChecks }) {
  return <details>
    <summary>PR checks · {checkLabels[checks.state]}</summary>
    {checks.head_sha && <p>PR head <code>{checks.head_sha}</code></p>}
    {checks.advisory_run_id !== undefined && <p>Advisory run <code>{checks.advisory_run_id}</code></p>}
    {checks.reason && <p>{checkReasons[checks.reason]}</p>}
    {checks.required_branches.length > 0 && <ul>{checks.required_branches.map(branch => <li key={branch.branch}>
      <p><code>{branch.branch}</code> · {enforcementLabels[branch.status]}</p>
      <p>{branch.check_name}{branch.checked_at && <> · Reviewed <Time value={branch.checked_at} /></>}
        {branch.check_run_id !== undefined && <> · Run <code>{branch.check_run_id}</code></>}</p>
    </li>)}</ul>}
  </details>;
}
const nativeCoverageLabels = { complete: "Complete", partial: "Partial", unknown: "Unknown", not_applicable: "No supported files" } as const;

function NativeAssessmentCoverage({ assessment }: { assessment: NonNullable<Repository["native_assessment"]> }) {
  return <section aria-label="Native source assessment">
    <p>Rule pack <code>{assessment.rule_pack}</code></p>
    <dl className="detail-facts">
      <div><dt>Go source</dt><dd>{nativeCoverageLabels[assessment.code.coverage]} · Opengrep {assessment.code.version} · {assessment.code.files} files checked</dd></div>
      <div><dt>Dockerfile IaC</dt><dd>{nativeCoverageLabels[assessment.iac.coverage]} · Trivy {assessment.iac.version} · {assessment.iac.files} files checked</dd></div>
    </dl>
    <p>{assessment.excluded_files} excluded · {assessment.unsupported_files} outside the supported checks</p>
    {assessment.archive_partial && <p>Source archive coverage is incomplete.</p>}
    <p>IaC findings describe the selected source. Live resource attribution requires matching resource and state evidence.</p>
  </section>;
}

function coverageReason(reason: string) {
  if (reason === "repository_access_unverified") return "Confirm repository access in the GitHub installation.";
  if (reason === "missing_lockfile") return "Select a revision and path with an npm lockfile.";
  if (reason === "advisory_lookup_unavailable") return "The advisory source is unavailable. Retry the same revision when it recovers.";
  if (reason === "scan_disabled") return "Enable assessments for this repository.";
  if (reason === "assessment_interrupted") return "The assessment was interrupted. Awaiting worker recovery.";
  return reason.replaceAll("_", " ");
}

function hasPriorAssessment(item: Repository) {
  return item.coverage !== "unassessed" || item.assessment_id !== undefined || item.revision !== undefined;
}

export function GitHubRepositoryCoverage({ integrationID, repositoryID, scope, canWrite, onNavigate }: {
  integrationID: string; repositoryID?: string; scope: ActivityScope; canWrite: boolean; onNavigate(path: string): void;
}) {
  const { client, invalidate } = useAPI();
  const key = `github:repositories:${integrationID}`;
  const read = useCallback(async (signal?: AbortSignal) => requireAPIData(await client.GET("/api/v1/integrations/{id}/repositories",
    { params: { path: { id: integrationID } }, signal }), decodeGitHubRepositoryCoverage), [client, integrationID]);
  const query = useAPIQuery(key, read, true, { clearOnReload: true });
  const attempt = useRetainedWorkflowMutation<AssessmentIntent>(`github:assessment:${integrationID}`, canWrite);
  const [target, setTarget] = useState<Repository>();
  const [revision, setRevision] = useState("");
  const [lockfile, setLockfile] = useState("package-lock.json");
  const [owner, setOwner] = useState("");
  const [receipt, setReceipt] = useState<GitHubRepositoryAssessmentReceipt>();
  const [error, setError] = useState("");
  const reload = () => invalidate([key]);
  const request = async (intent: AssessmentIntent) => {
    setError(""); setReceipt(undefined);
    try {
      const result = await attempt.execute(intent, async (submitted, key) => {
        const response = await client.POST("/api/v1/integrations/{id}/repositories/{repositoryId}/assessments", {
          params: { path: { id: integrationID, repositoryId: submitted.repositoryID },
            header: { "Idempotency-Key": key.idempotencyKey, "X-CSRF-Token": "" } },
          body: submitted.body,
        });
        return requireAPIData(response, value => decodeGitHubRepositoryAssessment(value, submitted.repositoryID, submitted.body));
      });
      setReceipt(result);
      setTarget(undefined);
      reload();
    } catch { setError("The assessment request could not be confirmed."); }
  };
  const retry = async () => {
    setError("");
    try {
      setReceipt(await attempt.retry<GitHubRepositoryAssessmentReceipt>());
      setTarget(undefined);
      reload();
    } catch { setError("The retained assessment request could not be confirmed."); }
  };
  const repositories = query.data?.items.filter(item => !repositoryID || item.id === repositoryID) ?? [];
  const visibleTarget = target && repositories.find(item => item.id === target.id && item.coverage !== "stale");
  const confirmed = repositories.filter(item => item.coverage !== "stale");
  const complete = confirmed.filter(item => item.coverage === "complete");
  const enabled = confirmed.filter(item => item.scan_enabled);

  return <section aria-label="Repository assessment coverage" className="form-stack">
    <h3>Repository assessment coverage</h3>
    {query.status === "forbidden" || query.status === "error" ? <>
      <p>Current repository coverage is unavailable.</p>
      {!repositoryID && <p>Authorized repository count unknown.</p>}
    </>
      : !query.data ? <p role="status">Loading repository coverage…</p> : <>
        {!repositoryID && (confirmed.length === 0 ? <p>Authorized repository count unknown.</p> : <MetricGrid columns={3} metrics={[
          { label: "Authorized repositories", value: confirmed.length, note: "Confirmed installation access" },
          { label: "Scan-enabled", value: enabled.length, note: "Selected repository assessments" },
          { label: "Assessed", value: complete.length, note: "Latest request complete" },
        ]} />)}
        {repositories.length === 1000 && <p>Showing the first 1,000 repository records. Counts cover the rows shown.</p>}
        {repositories.length === 0 ? <p>No authorized repositories are available. Confirm the GitHub installation and repository selection.</p>
          : <ul>{repositories.map(item => <li key={item.id}>
            {!repositoryID && <div><button type="button" className="row-title" onClick={() => onNavigate(`${repositoryInventoryPath}?inventory=${item.id}`)}>{item.full_name}</button></div>}
            <p>{coverageLabels[item.coverage]} · {item.scan_enabled ? "Scan enabled" : "Scan disabled"} · Owner {item.owner || "unassigned"}</p>
            {item.owner_suggestion && item.owner_suggestion !== item.owner && <p>Suggested owner {item.owner_suggestion} · Awaiting review</p>}
            {item.reason && <p>{coverageReason(item.reason)}</p>}
            {item.assessment_id && <p>Latest assessment <code>{item.assessment_id}</code></p>}
            {item.revision && <p>Requested revision <code>{item.revision}</code></p>}
            {item.lockfile_path && <p>Requested lockfile <code>{item.lockfile_path}</code></p>}
            {item.last_complete_revision && <p>Last complete revision <code>{item.last_complete_revision}</code></p>}
            {item.last_completed_at && <p>Last completed <Time value={item.last_completed_at} /></p>}
            {item.pull_checks && <PullCheckCoverage checks={item.pull_checks} />}
            {item.native_assessment ? <NativeAssessmentCoverage assessment={item.native_assessment} /> : item.scan_enabled && item.coverage !== "stale" && <p>Native check coverage not reported.</p>}
            {item.application_id && <Button type="button" onClick={() => onNavigate(activityLink({ kind: "application", id: item.application_id! }, scope))}>Open application</Button>}
            {canWrite && item.coverage !== "stale" && <div className="button-row">
              <Button type="button" disabled={attempt.isUnresolved} onClick={() => {
                setTarget(item);
                setRevision(item.revision ?? "");
                setLockfile(item.lockfile_path ?? (hasPriorAssessment(item) ? "" : "package-lock.json"));
                setOwner(item.owner ?? "");
              }}>Assess {item.full_name}</Button>
              {item.scan_enabled && <Button type="button" disabled={attempt.isUnresolved} onClick={() => void request({ repositoryID: item.id, body: { scan_enabled: false } })}>Disable assessments for {item.full_name}</Button>}
            </div>}
          </li>)}</ul>}
      </>}
    <Button type="button" disabled={query.status === "loading" || attempt.isUnresolved} onClick={() => void query.retry()}>Refresh assessment coverage</Button>
    {visibleTarget && canWrite && <form className="form-stack" aria-label={`Assess ${visibleTarget.full_name}`} onSubmit={event => {
      event.preventDefault();
      const routing = owner.trim();
      void request({ repositoryID: visibleTarget.id, body: { scan_enabled: true, revision, lockfile_path: lockfile, ...(routing ? { owner: routing } : {}) } });
    }}>
      <h4>Assess {visibleTarget.full_name}</h4>
      <Field label="Commit SHA" value={revision} required pattern="[0-9a-f]{40}" maxLength={40} disabled={attempt.isUnresolved} onChange={event => setRevision(event.target.value)} />
      <Field label="npm lockfile path" value={lockfile} required maxLength={512} disabled={attempt.isUnresolved} onChange={event => setLockfile(event.target.value)}
        hint={hasPriorAssessment(visibleTarget) && !visibleTarget.lockfile_path ? "The previous path is unavailable. Enter the lockfile path before requesting an assessment." : undefined} />
      <Field label="Confirmed owner" value={owner} maxLength={128} disabled={attempt.isUnresolved} onChange={event => setOwner(event.target.value)}
        hint="Leave blank to continue with an unassigned repository." />
      {visibleTarget.owner_suggestion && visibleTarget.owner_suggestion !== owner &&
        <Button type="button" disabled={attempt.isUnresolved} onClick={() => setOwner(visibleTarget.owner_suggestion!)}>
          Use suggested owner {visibleTarget.owner_suggestion}
        </Button>}
      <Button type="submit" variant="primary" disabled={attempt.isUnresolved || !lockfile.trim()}>Request assessment</Button>
      <Button type="button" disabled={attempt.isUnresolved} onClick={() => setTarget(undefined)}>Cancel</Button>
    </form>}
    {receipt && repositories.some(item => item.id === receipt.repository_id) && <p role="status">{receipt.status === "disabled" ? "Assessments disabled." : <>Assessment {receipt.status} · Receipt <code>{receipt.id}</code></>}</p>}
    {error && <p role="alert">{error}</p>}
    {attempt.canRetry && repositories.some(item => item.id === attempt.retainedIntent?.repositoryID && item.coverage !== "stale") &&
      <Button type="button" onClick={() => void retry()}>Retry retained assessment request</Button>}
  </section>;
}
