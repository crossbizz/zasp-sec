"use client";

import { useCallback, useState } from "react";

import { requireAPIData } from "../../../apps/web/api/client";
import { decodeGitHubRepositoryCoverage, decodeGitHubRepositoryAssessment } from "../../../apps/web/api/decoders";
import type { GitHubRepositoryAssessmentInput, GitHubRepositoryAssessmentReceipt, GitHubRepositoryCoverageList } from "../../../apps/web/api/generated";
import { useAPI } from "../../api/APIProvider";
import { useAPIQuery } from "../../api/query";
import { Time } from "../../components/time";
import { Button, Field, MetricGrid } from "../../components/ui";
import { activityLink, repositoryInventoryPath, type ActivityScope } from "../../domain/activity-links";
import { useRetainedWorkflowMutation } from "./useRetainedWorkflowMutation";

type Repository = GitHubRepositoryCoverageList["items"][number];
type AssessmentIntent = { repositoryID: string; body: GitHubRepositoryAssessmentInput };
const coverageLabels = {
  unassessed: "Unassessed", queued: "Queued", running: "Running", complete: "Complete",
  partial: "Partial", unknown: "Unknown", stale: "Access unconfirmed",
} as const;

function coverageReason(reason: string) {
  if (reason === "repository_access_unverified") return "Confirm repository access in the GitHub installation.";
  if (reason === "missing_lockfile") return "Select a revision and path with an npm lockfile.";
  if (reason === "advisory_lookup_unavailable") return "The advisory source is unavailable. Retry the same revision when it recovers.";
  if (reason === "scan_disabled") return "Enable assessments for this repository.";
  if (reason === "assessment_interrupted") return "The assessment was interrupted. Awaiting worker recovery.";
  return reason.replaceAll("_", " ");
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
      : !query.data ? <p role="status">Loading authorized repositories…</p> : <>
        {!repositoryID && (confirmed.length === 0 ? <p>Authorized repository count unknown.</p> : <MetricGrid columns={3} metrics={[
          { label: "Authorized repositories", value: confirmed.length, note: "Confirmed installation access" },
          { label: "Scan-enabled", value: enabled.length, note: "Requested npm and secret checks" },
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
            {item.last_complete_revision && <p>Last complete revision <code>{item.last_complete_revision}</code></p>}
            {item.last_completed_at && <p>Last completed <Time value={item.last_completed_at} /></p>}
            {item.application_id && <Button type="button" onClick={() => onNavigate(activityLink({ kind: "application", id: item.application_id! }, scope))}>Open application</Button>}
            {canWrite && item.coverage !== "stale" && <div className="button-row">
              <Button type="button" disabled={attempt.isUnresolved} onClick={() => {
                setTarget(item); setRevision(item.revision || ""); setLockfile("package-lock.json"); setOwner(item.owner ?? "");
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
      <Field label="npm lockfile path" value={lockfile} required maxLength={512} disabled={attempt.isUnresolved} onChange={event => setLockfile(event.target.value)} />
      <Field label="Confirmed owner" value={owner} maxLength={128} disabled={attempt.isUnresolved} onChange={event => setOwner(event.target.value)}
        hint="Leave blank to continue with an unassigned repository." />
      {visibleTarget.owner_suggestion && visibleTarget.owner_suggestion !== owner &&
        <Button type="button" disabled={attempt.isUnresolved} onClick={() => setOwner(visibleTarget.owner_suggestion!)}>
          Use suggested owner {visibleTarget.owner_suggestion}
        </Button>}
      <Button type="submit" disabled={attempt.isUnresolved}>Request assessment</Button>
      <Button type="button" disabled={attempt.isUnresolved} onClick={() => setTarget(undefined)}>Cancel</Button>
    </form>}
    {receipt && repositories.some(item => item.id === receipt.repository_id) && <p role="status">{receipt.status === "disabled" ? "Assessments disabled." : <>Assessment {receipt.status} · Receipt <code>{receipt.id}</code></>}</p>}
    {error && <p role="alert">{error}</p>}
    {attempt.canRetry && repositories.some(item => item.id === attempt.retainedIntent?.repositoryID && item.coverage !== "stale") &&
      <Button type="button" onClick={() => void retry()}>Retry retained assessment request</Button>}
  </section>;
}
