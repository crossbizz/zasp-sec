"use client";

import { useRef, useState, type FormEvent } from "react";
import { decodeAssessmentProducerGrant } from "../../../apps/web/api/administration-decoders";
import { APIProductError, requireAPIData, type APIClient } from "../../../apps/web/api/client";
import type { AssessmentProducerGrantInput, AssessmentProducerGrantReceipt } from "../../../apps/web/api/generated";
import { Button, Card, Field, Select } from "../../components/ui";
import type { APIAccessToken } from "./APIAccessView";

type GrantAttempt = { id: string; input: AssessmentProducerGrantInput };

export function AssessmentProducerGrant({ client, fresh, tokens }: { client: APIClient; fresh: boolean; tokens: readonly APIAccessToken[] }) {
  const [tokenID, setTokenID] = useState("");
  const [application, setApplication] = useState("");
  const [repository, setRepository] = useState("");
  const [owner, setOwner] = useState("");
  const [publicKey, setPublicKey] = useState("");
  const [kind, setKind] = useState<"repository" | "image">("repository");
  const [digest, setDigest] = useState("");
  const [attempt, setAttempt] = useState<GrantAttempt | null>(null);
  const [receipt, setReceipt] = useState<AssessmentProducerGrantReceipt | null>(null);
  const [error, setError] = useState("");
  const [saving, setSaving] = useState(false);
  const inFlight = useRef(false);
  const selected = tokens.find(token => token.id === tokenID);
  const editing = fresh && !saving && attempt === null;

  async function send(retained: GrantAttempt) {
    if (!fresh || inFlight.current) return;
    inFlight.current = true;
    setSaving(true);
    setError("");
    try {
      const result = requireAPIData(await client.PUT("/api/v1/assessment-producer-grants/{id}", {
        params: { path: { id: retained.id }, header: { "X-CSRF-Token": "" } },
        body: retained.input,
      }), decodeAssessmentProducerGrant);
      if (result.producer_id !== retained.id || result.version !== retained.input.expected_version + 1 ||
          result.status !== ("revoke" in retained.input.grant ? "revoked" : "active")) {
        throw new Error("The assessment producer grant response did not match the request");
      }
      setReceipt(result);
    } catch (cause) {
      if (cause instanceof APIProductError && cause.status === 400 && retained.input.expected_version === 0) {
        setAttempt(null);
        setError("The grant was rejected. Check the signing key, application and report subject.");
      } else {
        setError(retained.input.expected_version === 0 ? "The grant could not be confirmed. Retry the same enrollment." : "Revocation could not be confirmed. Retry revocation or revoke the API token.");
      }
    } finally {
      inFlight.current = false;
      setSaving(false);
    }
  }

  function enroll(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!editing || !selected) return;
    const retained: GrantAttempt = {
      id: `pid_${crypto.randomUUID()}`,
      input: {
        expected_version: 0,
        grant: {
          credential_id: selected.id,
          application_id: `pid_${crypto.randomUUID()}`,
          application_name: application.trim(),
          ...(owner.trim() ? { owner: owner.trim() } : {}),
          public_key: publicKey.trim().toLowerCase(),
          subject: kind === "repository" ? { repository_id: repository.trim() || `pid_${crypto.randomUUID()}` } : { image_digest: digest.trim() },
          expires_at: selected.expiresAt,
        },
      },
    };
    setAttempt(retained);
    void send(retained);
  }

  return <Card title={<h2>CI assessment producers</h2>}>
    {error && <p role="alert">{error}</p>}
    {receipt && attempt && "application_id" in attempt.input.grant ? <>
      <p role="status">Assessment producer grant {receipt.status}</p>
      <dl>
        <dt>Producer ID</dt><dd><code>{receipt.producer_id}</code></dd>
        <dt>Application ID</dt><dd><code>{attempt.input.grant.application_id}</code></dd>
        <dt>Report subject</dt><dd><code>{attempt.input.grant.subject.repository_id ?? attempt.input.grant.subject.image_digest}</code></dd>
      </dl>
      {receipt.status === "active" && <Button disabled={!fresh || saving} variant="danger" onClick={() => void send({ id: receipt.producer_id, input: { expected_version: receipt.version, grant: { revoke: true } } })}>Revoke producer grant</Button>}
      <Button disabled={saving} onClick={() => { setReceipt(null); setAttempt(null); setError(""); }}>Enroll another producer</Button>
    </> : attempt ? <Button disabled={!fresh || saving} onClick={() => void send(attempt)}>Retry producer enrollment</Button> : tokens.length === 0 ? <p>Create a signed CI assessment token to enroll a producer.</p> : <form onSubmit={enroll}>
      <div className="identity-form-grid">
        <Select label="CI assessment token" disabled={!editing} value={tokenID} onChange={event => setTokenID(event.target.value)}>
          <option value="">Choose a token</option>
          {tokens.map(token => <option key={token.id} value={token.id}>{token.name}</option>)}
        </Select>
        <Field label="Application name" value={application} required maxLength={128} disabled={!editing} onChange={event => setApplication(event.target.value)} />
        <Field label="Owner product ID (optional)" value={owner} maxLength={40} disabled={!editing} onChange={event => setOwner(event.target.value)} />
        <Field label="Ed25519 public key (hex)" value={publicKey} required minLength={64} maxLength={64} pattern="[0-9a-fA-F]{64}" disabled={!editing} onChange={event => setPublicKey(event.target.value)} />
        <Select label="Report subject type" value={kind} disabled={!editing} onChange={event => setKind(event.target.value === "image" ? "image" : "repository")}>
          <option value="repository">Declared CI repository</option>
          <option value="image">Image digest</option>
        </Select>
        {kind === "repository" ? <Field label="Declared repository ID (optional)" value={repository} maxLength={40} disabled={!editing} onChange={event => setRepository(event.target.value)} /> :
          <Field label="Image digest" required value={digest} maxLength={71} pattern="sha256:[0-9a-f]{64}" disabled={!editing} onChange={event => setDigest(event.target.value)} />}
      </div>
      <Button type="submit" variant="primary" disabled={!editing || !selected || !application.trim()}>Enroll CI producer</Button>
    </form>}
  </Card>;
}
