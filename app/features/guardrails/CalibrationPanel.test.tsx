import { fireEvent, render, screen } from "@testing-library/react";
import { expect, it, vi } from "vitest";

import type { APIClient } from "../../../apps/web/api/client";
import type { AnalystFeedback, CalibrationMetrics } from "../../../apps/web/api/generated";
import { APIProvider } from "../../api/APIProvider";
import { CalibrationPanel } from "./CalibrationPanel";

it("keeps calibration review tasks focused and saves the label for the selected decision", async () => {
  const rule = "injection.instruction_override";
  const decision = "pid_10000002-0000-4000-8000-000000000002";
  let label: AnalystFeedback["label"] | null = null;
  const get = vi.fn(async (path: string) => {
    const metrics: CalibrationMetrics = {
      environment_id: "pid_10000001-0000-4000-8000-000000000001", days: 30, evaluated: 1, labelled: label === null ? 0 : 1,
      brier: null, ece: null, discovery: { tp: 0, fp: 0, fn: 0, precision: null, recall: null }, bins: [], thresholds: [],
      recent: [{ rule_id: rule, decision_id: decision, occurred_at: "2026-11-14T10:00:00Z", label }],
    };
    const data = path === "/api/v1/calibration/metrics" ? metrics : {
      rule_id: rule, rule_class: "heuristic", mode: "shadow", version: 1, eligible: false,
      shadow_labels: 12, false_alerts_avoided: 3, serious_total: 2, serious_missed: 1,
    };
    return { data, response: new Response(null, { status: 200 }) };
  });
  const post = vi.fn(async (_path: string, { body }: { body: AnalystFeedback }) => {
    label = body.label;
    return { data: body, response: new Response(null, { status: 200 }) };
  });
  render(<APIProvider client={{ GET: get, POST: post } as unknown as APIClient}><CalibrationPanel ruleIDs={[rule]} canWrite /></APIProvider>);

  fireEvent.click(await screen.findByRole("button", { name: "Review decisions" }));
  expect(screen.getByRole("tab", { name: "Analyst feedback" })).toHaveAttribute("aria-selected", "true");
  expect(screen.queryByRole("heading", { name: "Detection reliability" })).toBeNull();
  fireEvent.click(screen.getByRole("button", { name: "Mark false positive" }));
  expect(await screen.findByText("Decision label saved.")).toBeVisible();
  expect(post).toHaveBeenCalledWith("/api/v1/feedback", expect.objectContaining({
    body: { decision_id: decision, rule_id: rule, label: "mark_fp" },
  }));
  expect(screen.getByText("False positive", { exact: true })).toBeVisible();

  expect(get.mock.calls.every(([path]) => path === "/api/v1/calibration/metrics")).toBe(true);
  fireEvent.click(screen.getByRole("tab", { name: "Suppression" }));
  expect(await screen.findByText("This rule is still collecting evidence for a suppression decision.")).toBeVisible();
  expect(screen.queryByRole("button", { name: "Activate suppression" })).toBeNull();
  expect(screen.getByRole("button", { name: "Turn suppression off" })).toBeEnabled();
  expect(screen.queryByRole("tab", { name: "Exports" })).toBeNull();
});
