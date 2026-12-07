import { readFileSync } from "node:fs";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import type { APIClient } from "../../../apps/web/api/client";
import type { ComplianceBoundary } from "./ComplianceEvidenceView";
import { FrameworkOnboarding } from "./FrameworkOnboarding";
import { maxFrameworkBytes, previewFramework } from "./framework-import-preview";

const template = readFileSync("public/templates/framework-edition.json", "utf8");
const input = JSON.parse(template);
const edition = { framework: input.key, edition: input.edition, name: input.name, total_controls: 2, source_digest: "sha256:" + "a".repeat(64) };
const boundary: ComplianceBoundary = {
  principalID: "pid_10000000-0000-4000-8000-000000000001", organizationID: "pid_20000000-0000-4000-8000-000000000001",
  workspaceID: "pid_30000000-0000-4000-8000-000000000001", environmentID: "pid_40000000-0000-4000-8000-000000000001",
  generation: 1, organizationReference: "Example Organization", fresh: true, canImportFramework: true,
  permitted: true, isCurrent: () => true,
};

function file(contents: string) {
  fireEvent.change(screen.getByLabelText("Choose a JSON file"), {
    target: { files: [new File([contents], "edition.json", { type: "application/json" })] },
  });
}

function setup(overrides: Partial<ComplianceBoundary> = {}) {
  const post = vi.fn().mockResolvedValue({ data: edition, response: new Response(null, { status: 201 }) });
  const onImported = vi.fn();
  const reauthenticate = vi.fn();
  const result = render(<FrameworkOnboarding client={{ POST: post } as unknown as APIClient} boundary={{ ...boundary, reauthenticate, ...overrides }} onImported={onImported} />);
  return { post, onImported, reauthenticate, ...result };
}

describe("custom framework file preview", () => {
  it("reads the downloadable template and preserves rows and source metadata", () => {
    expect(previewFramework(template)).toEqual(input);
    const escaped = { ...input, name: 'Internal "policy": controls', controls: [{ id: "AC-02", title: "Check \\ and \"quoted\" text" }] };
    expect(previewFramework(JSON.stringify(escaped))).toEqual(escaped);
  });
  it("rejects reserved keys, ambiguous IDs, offsets, unsafe URLs and unrecognized fields", () => {
    for (const bad of [
      { key: "mitre_atlas" }, { key: "custom_12" }, { edition: "2026.1 " }, { name: "Private\u0000standard" },
      { source_url: "https://login@example.org/source" }, { source_url: "javascript:alert(1)" },
      { unexpected: true }, { controls: [input.controls[0], input.controls[0]] },
      { controls: [{ id: "AC-1", title: "Title", finding: true }] }, { controls: Array(1001).fill(input.controls[0]) },
    ]) expect(() => previewFramework(JSON.stringify({ ...input, ...bad }))).toThrow();
    expect(() => previewFramework(template.replace('"edition":', '"edition":"a","edi\\u0074ion":'))).toThrow("only once");
    expect(() => previewFramework(" ".repeat(maxFrameworkBytes) + template)).toThrow("512 KiB");
  });
});

describe("organization framework import", () => {
  it("offers the action only when the current compliance boundary grants import", () => {
    const denied = setup({ canImportFramework: false });
    expect(screen.queryByRole("button", { name: "Import framework" })).toBeNull();
    denied.unmount();
    setup({ isCurrent: () => false });
    expect(screen.queryByRole("button", { name: "Import framework" })).toBeNull();
  });
  it("previews a file locally and publishes only after confirmation in the same organization", async () => {
    const { post, onImported } = setup();
    fireEvent.click(screen.getByRole("button", { name: "Import framework" }));
    const dialog = screen.getByRole("dialog", { name: "Import framework" });
    expect(within(dialog).getByRole("link", { name: "Download JSON template" })).toHaveAttribute("download", "framework-edition.json");
    expect(within(dialog).getByRole("button", { name: "Import edition" })).toBeDisabled();
    file(template);
    await within(dialog).findByText("Review edition");
    expect(within(dialog).getByText("Example Organization")).toBeVisible();
    expect(within(dialog).getByText("2 controls")).toBeVisible();
    expect(post).not.toHaveBeenCalled();
    fireEvent.click(within(dialog).getByRole("button", { name: "Import edition" }));
    await waitFor(() => expect(onImported).toHaveBeenCalledWith(edition));
    expect(post).toHaveBeenCalledTimes(1);
    expect(screen.queryByRole("dialog")).toBeNull();
  });
  it("cancels a preview and restores focus to the import action", async () => {
    const { post } = setup();
    const trigger = screen.getByRole("button", { name: "Import framework" });
    trigger.focus();
    fireEvent.click(trigger);
    file(template);
    await screen.findByText("Review edition");
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(screen.queryByRole("dialog")).toBeNull();
    await waitFor(() => expect(trigger).toHaveFocus());
    expect(post).not.toHaveBeenCalled();
    fireEvent.click(trigger);
    expect(screen.queryByText("Review edition")).toBeNull();
    expect(screen.getByRole("button", { name: "Import edition" })).toBeDisabled();
  });
  it("keeps an immutable-edition conflict editable through a replacement file", async () => {
    const { post, onImported } = setup();
    post.mockResolvedValueOnce({error: { code: "operation_conflict", message: "Conflict", correlation_id: boundary.principalID, retryable: false }, response: new Response(null, { status: 409 })});
    fireEvent.click(screen.getByRole("button", { name: "Import framework" }));
    file(template);
    await screen.findByText("Review edition");
    fireEvent.click(screen.getByRole("button", { name: "Import edition" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Use a new edition value");
    expect(onImported).not.toHaveBeenCalled();
    file(JSON.stringify({ ...input, edition: "2026.2" }));
    expect(await screen.findByText("2026.2")).toBeVisible();
    expect(screen.queryByRole("alert")).toBeNull();
  });
  it("discards a previous valid preview when a replacement file fails validation", async () => {
    const { post } = setup();
    fireEvent.click(screen.getByRole("button", { name: "Import framework" }));
    file(template);
    await screen.findByText("Review edition");
    file("{}");
    await screen.findByRole("alert");
    expect(screen.queryByText("Review edition")).toBeNull();
    expect(screen.getByRole("button", { name: "Import edition" })).toBeDisabled();
    expect(post).not.toHaveBeenCalled();
  });
  it("requests renewed authentication for a stale session without submitting the preview", async () => {
    const { post, reauthenticate } = setup({ fresh: false });
    fireEvent.click(screen.getByRole("button", { name: "Import framework" }));
    file(template);
    await screen.findByText("Review edition");
    expect(screen.getByRole("button", { name: "Import edition" })).toBeDisabled();
    fireEvent.click(screen.getByRole("button", { name: "Renew sign-in" }));
    expect(reauthenticate).toHaveBeenCalledOnce();
    expect(post).not.toHaveBeenCalled();
  });
});
