import { render, screen } from "@testing-library/react";
import { expect, it } from "vitest";
import { FindingTicketReference } from "./FindingTicketReference";

it("T-E05 links the retained Linear issue and preserves plain ticket receipts", () => {
  const issue = "https://linear.app/security/issue/SEC-12";
  const { rerender } = render(<FindingTicketReference id={issue} />);
  expect(screen.getByRole("link", { name: "SEC-12 in Linear" })).toHaveAttribute("href", issue);
  for (const id of ["SEC-12", "https://linear.app.example.test/security/issue/SEC-12", "https://linear.app/security/issue/SEC-12?redirect=other", "https://linear.app/security/issue/SEC-12/other"]) {
    rerender(<FindingTicketReference id={id} />);
    expect(screen.getByText(id)).toBeInTheDocument();
    expect(screen.queryByRole("link")).toBeNull();
  }
});
