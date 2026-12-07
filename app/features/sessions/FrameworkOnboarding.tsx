"use client";

import { FileUp } from "lucide-react";
import { useEffect, useId, useRef, useState } from "react";
import { APIProductError, type APIClient } from "../../../apps/web/api/client";
import { frameworkCoverageAPI, type CatalogEdition, type FrameworkImportInput } from "../../../apps/web/api/framework-coverage";
import { Button, Drawer } from "../../components/ui";
import type { ComplianceBoundary } from "./ComplianceEvidenceView";
import { maxFrameworkBytes, previewFramework } from "./framework-import-preview";
import "./framework-import.css";

type Props = { client: APIClient; boundary: ComplianceBoundary; onImported(edition: CatalogEdition): void };

function importError(error: unknown): string {
  if (error instanceof APIProductError) {
    if (error.status === 401 || error.product.code === "fresh_auth_required") return "Renew your sign-in before importing this edition.";
    if (error.status === 403) return "Your current organization must grant you administrator access to import frameworks.";
    if (error.product.code === "scope_stale") return "Your active organization or environment changed. Reopen Compliance and review the file again.";
    if (error.status === 409) return "This edition already exists with different content. Use a new edition value for the revision.";
    if (error.status === 413) return "This edition is too large to import or export. Shorten the metadata or use smaller editions.";
    if (error.status === 429) return "The organization import limit was reached. Check your existing editions before retrying.";
    if (error.status === 400) return "The server rejected this framework file. Check the fields against the JSON template.";
  }
  return "The import could not be confirmed. You can retry this same file without creating a duplicate edition.";
}

export function FrameworkOnboarding({ client, boundary, onImported }: Props) {
  const [open, setOpen] = useState(false);
  if (!boundary.permitted || !boundary.canImportFramework || !boundary.isCurrent()) return null;
  return <>
    <Button type="button" icon={<FileUp size={16} aria-hidden="true" />} aria-haspopup="dialog" onClick={() => setOpen(true)}>Import framework</Button>
    {open && <FrameworkImportDrawer client={client} boundary={boundary} onClose={() => setOpen(false)} onImported={edition => {
      setOpen(false);
      onImported(edition);
    }} />}
  </>;
}

function FrameworkImportDrawer({ client, boundary, onClose, onImported }: Props & { onClose(): void }) {
  const [file, setFile] = useState<File | null>(null);
  const [pack, setPack] = useState<FrameworkImportInput | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const request = useRef<AbortController | null>(null);
  const formID = useId(), fileHint = useId(), setupTitle = useId(), previewTitle = useId();
  useEffect(() => () => request.current?.abort(), []);

  useEffect(() => {
    if (!file || file.size === 0 || file.size > maxFrameworkBytes) return;
    const reader = new FileReader();
    reader.onload = () => {
      try {
        const bytes = reader.result as ArrayBuffer;
        let text: string;
        try { text = new TextDecoder("utf-8", { fatal: true }).decode(bytes); }
        catch { throw new Error("Save the framework file as UTF-8 JSON."); }
        setPack(previewFramework(text));
      } catch (invalid) {
        setError(invalid instanceof Error ? invalid.message : "The file could not be read.");
      }
    };
    reader.onerror = () => setError("The file could not be read. Choose it again.");
    reader.readAsArrayBuffer(file);
    return () => { reader.onload = reader.onerror = null; reader.abort(); };
  }, [file]);

  function choose(next: File | null) {
    setPack(null);
    setError(next && (next.size === 0 || next.size > maxFrameworkBytes) ? "Choose a nonempty JSON file up to 512 KiB." : "");
    setFile(next);
  }

  async function publish() {
    if (!pack || !boundary.canImportFramework || !boundary.permitted || !boundary.fresh || !boundary.isCurrent() || request.current) return;
    const controller = new AbortController();
    request.current = controller;
    setBusy(true);
    setError("");
    try {
      const expectedScope = [boundary.organizationID, boundary.workspaceID, boundary.environmentID].join("/");
      const edition = await frameworkCoverageAPI(client).importEdition(pack, controller.signal, expectedScope);
      if (!controller.signal.aborted && boundary.isCurrent()) onImported(edition);
    } catch (failed) {
      if (!controller.signal.aborted && boundary.isCurrent()) setError(importError(failed));
    } finally {
      request.current = null;
      if (!controller.signal.aborted) setBusy(false);
    }
  }

  const footer = <>
    <Button type="button" disabled={busy} onClick={onClose}>Cancel</Button>
    <Button type="submit" form={formID} variant="primary" disabled={!pack || busy || !boundary.fresh}>{busy ? "Importing edition…" : "Import edition"}</Button>
  </>;
  return <Drawer title="Import framework" width="medium" open closeDisabled={busy} onClose={onClose} footer={footer}>
    <form id={formID} className="framework-import" onSubmit={event => { event.preventDefault(); void publish(); }}>
      <section aria-labelledby={setupTitle}>
        <h3 id={setupTitle} className="framework-import__heading">Framework file</h3>
        <p>Enter your framework’s name, edition, source, license and control IDs in the JSON template.</p>
        <a href="/templates/framework-edition.json" download="framework-edition.json">Download JSON template</a>
        <div className="framework-import__upload">
          <label className="field">
            <span>Choose a JSON file</span>
            <input type="file" accept=".json,application/json" disabled={busy} aria-describedby={fileHint} onChange={event => choose(event.target.files?.[0] ?? null)} />
          </label>
          <small className="muted" id={fileHint}>Up to 1,000 controls · 512 KiB maximum</small>
        </div>
      </section>
      {error && <p role="alert">{error}</p>}
      {!boundary.fresh && <div className="framework-import__notice"><p>Renew your sign-in to publish an edition.</p>{boundary.reauthenticate && <Button type="button" onClick={boundary.reauthenticate}>Renew sign-in</Button>}</div>}
      {pack && <section className="framework-import__review" aria-labelledby={previewTitle}>
        <h3 id={previewTitle} className="framework-import__heading">Review edition</h3>
        <dl className="framework-import__fields">
          <dt>Framework</dt><dd>{pack.name}</dd>
          <dt>Framework key</dt><dd><code>{pack.key}</code></dd>
          <dt>Edition</dt><dd>{pack.edition}</dd>
          <dt>Source</dt><dd>{pack.source_url}</dd>
          <dt>License</dt><dd>{pack.license}</dd>
        </dl>
        <div className="framework-import__controls">
          <strong>{pack.controls.length.toLocaleString()} {pack.controls.length === 1 ? "control" : "controls"}</strong>
          <ul className="framework-import__control-list">{pack.controls.slice(0, 5).map(control => <li key={control.id}><code>{control.id}</code> {control.title}</li>)}</ul>
          {pack.controls.length > 5 && <small>Showing the first 5 controls.</small>}
        </div>
        <p>Members with compliance access in <strong>{boundary.organizationReference || boundary.organizationID}</strong> will see this edition across its environments. Once imported, revisions need a new edition value.</p>
      </section>}
    </form>
  </Drawer>;
}
