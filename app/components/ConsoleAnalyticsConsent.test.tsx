import { act, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, expect, it } from "vitest";
import { setConsoleAnalyticsSession } from "../analytics/browser";
import { ConsoleAnalyticsConsent } from "./ConsoleAnalyticsConsent";

afterEach(() => {
  setConsoleAnalyticsSession(null);
  document.cookie = "zasp_analytics_consent=; Path=/; Max-Age=0";
});

it("shows cookie options only when app analytics is available and lets the user change either choice", async () => {
  const user = userEvent.setup();
  render(<ConsoleAnalyticsConsent />);
  expect(screen.queryByRole("button", { name: "Cookie settings" })).not.toBeInTheDocument();

  act(() => setConsoleAnalyticsSession(JSON.stringify({
    token: "phc_fixture",
    host: "https://posthog.test",
    distinctId: "c".repeat(64),
    replaySampleRate: 0,
    errorTracking: false,
    featureFlags: false,
  })));
  expect(screen.getByRole("region", { name: "Analytics cookies" })).toBeVisible();
  await user.click(screen.getByRole("button", { name: "Decline analytics" }));
  expect(screen.queryByRole("region", { name: "Analytics cookies" })).not.toBeInTheDocument();
  expect(document.cookie).toContain("zasp_analytics_consent=declined");

  const settings = screen.getByRole("button", { name: "Cookie settings" });
  expect(settings).toHaveFocus();
  await user.click(settings);
  expect(screen.getByRole("button", { name: "Decline analytics" })).toHaveAttribute("aria-pressed", "true");
  await user.click(screen.getByRole("button", { name: "Accept analytics" }));
  expect(document.cookie).toContain("zasp_analytics_consent=accepted");
  expect(settings).toHaveAttribute("aria-expanded", "false");
});
