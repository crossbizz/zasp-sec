import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, it, expect } from "vitest";
import { CLIReleaseDownloads, type CLIRelease } from "./CLIReleaseDownloads";

const release: CLIRelease = {
  version: "v1.2.3", commit: "a".repeat(40), manifest_sha256: "b".repeat(64),
  assets: [{ name: "zaspctl-windows-amd64.exe", bytes: 1024, sha256: "c".repeat(64) }],
};
describe("signed CLI downloads", () => {
  it("uses the source guidance until a bundle is staged", () => {
    render(<CLIReleaseDownloads release={{version:"",commit:"",manifest_sha256:"",assets:[]}} />);
    expect(screen.getByText(/Go 1.26 or later/)).toBeVisible();
    expect(screen.getByText("go install -C cmd/zaspctl .")).toBeVisible();
    expect(screen.queryByRole("link")).toBeNull();
  });
  it("offers the pinned platform and keeps verification and source setup available", async () => {
    const user = userEvent.setup();
    render(<CLIReleaseDownloads release={release} />);
    expect(screen.getByRole("link", { name: "Windows x64" })).toHaveAttribute("href", "/downloads/zaspctl/v1.2.3/zaspctl-windows-amd64.exe");
    expect(screen.getByText("Verify your download").closest("details")).not.toHaveAttribute("open");
    await user.click(screen.getByText("Verify your download"));
    expect(screen.getByRole("link", { name: "manifest" })).toHaveAttribute("href", "/downloads/zaspctl/v1.2.3/manifest.json");
    expect(screen.getByRole("link", { name: "signature" })).toHaveAttribute("href", "/downloads/zaspctl/v1.2.3/manifest.ed25519");
    expect(screen.getByRole("button", { name: "Copy signature command" })).toBeVisible();
    await user.click(screen.getByText("Set up the verified download"));
    expect(screen.getByText("zaspctl.exe")).toBeVisible();
    await user.click(screen.getByText("Build from source instead"));
    expect(screen.getByRole("button", { name: "Copy source install command" })).toBeVisible();
  });
  it("rejects forwarded URLs or a noncanonical version", () => {
    const { rerender } = render(<CLIReleaseDownloads release={{ ...release, version: "../other" }} />);
    expect(screen.queryByRole("link")).toBeNull();
    rerender(<CLIReleaseDownloads release={{ ...release, assets: [{ ...release.assets[0], name: "https://example.invalid/tool" }] }} />);
    expect(screen.queryByRole("link")).toBeNull();
  });
});
