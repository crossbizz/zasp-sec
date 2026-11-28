import { describe, expect, it } from "vitest";
import { catalogLink, parseCatalogLink } from "../../../app/domain/coverage-links";
import { createAPIClient } from "./client";
import { decodeEditions, frameworkCoverageAPI, frameworkLabel, type FrameworkImportInput } from "./framework-coverage";

const scope = {
  organizationID: "pid_10000001-0000-4000-8000-000000000001",
  workspaceID: "pid_10000002-0000-4000-8000-000000000002",
  environmentID: "pid_10000003-0000-4000-8000-000000000003",
};
const expectedScope = [scope.organizationID, scope.workspaceID, scope.environmentID].join("/");
const pack: FrameworkImportInput = {
  key: "custom_change_review", name: "Change review", edition: "1.2",
  source_url: "https://example.org/policies", license: "Organization owned",
  controls: [{ id: "CH.1", title: "Review changes" }],
};
const receipt = { framework: pack.key, edition: pack.edition, total_controls: 1, name: pack.name, source_digest: "sha256:" + "e".repeat(64) };
const signal = new AbortController().signal;

describe("framework edition contracts", () => {
  it("retains published control IDs, imported names and the scope of catalog links", () => {
    const editions = decodeEditions({ items: [
      { ...receipt, framework: "mitre_attack_mobile", edition: "20.1" },
      { ...receipt, framework: "mitre_attack_ics", edition: "20.1" },
      receipt,
    ] });
    expect(editions.map(edition => frameworkLabel(edition.framework, edition.name))).toEqual(["MITRE Mobile ATT&CK", "MITRE ICS ATT&CK", "Change review"]);
    for (const target of [
      { framework: "nist_ai_rmf_1_0", edition: "1.0", upstream_id: "GOVERN 1.6" },
      { framework: "eu_ai_act", edition: "2026-07-27", upstream_id: "Article 4a" },
      { framework: "hipaa_security_rule", edition: "2025-10-01", upstream_id: "164.308(a)(1)(ii)(A)" },
      { framework: "custom_change_review", edition: "1.2", upstream_id: "CH.1" },
    ] as const) {
      const href = catalogLink(target, scope);
      expect(parseCatalogLink(href, scope)).toEqual({ state: "selected", target });
      expect(parseCatalogLink(href, { ...scope, organizationID: scope.workspaceID }).state).toBe("scope_mismatch");
    }
    for (const framework of ["custom_../x", "unregistered", "constructor"]) {
      expect(() => decodeEditions({ items: [{ ...receipt, framework }] })).toThrow();
    }
    expect(() => decodeEditions({ items: [{ ...receipt, name: undefined }] })).toThrow();
  });

  it("pins a framework import to the scope of its preview and validates the returned edition", async () => {
    let result = receipt;
    const client = createAPIClient({
      getCSRFToken: () => "x".repeat(32),
      getExpectedScope: () => [scope.workspaceID, scope.workspaceID, scope.environmentID].join("/"),
      fetch: async request => {
        expect(request.method).toBe("POST");
        expect(new URL(request.url).pathname).toBe("/api/v1/compliance/editions");
        expect(request.headers.get("X-Zasp-Expected-Scope")).toBe(expectedScope);
        expect(request.headers.get("X-CSRF-Token")).toBe("x".repeat(32));
        expect(await request.json()).toEqual(pack);
        return Response.json(result, { status: 201 });
      },
    });
    const api = frameworkCoverageAPI(client);
    await expect(api.importEdition(pack, signal, expectedScope)).resolves.toEqual(receipt);
    result = { ...receipt, framework: "custom_another" };
    await expect(api.importEdition(pack, signal, expectedScope)).rejects.toMatchObject({ kind: "invalid_response" });
  });
});
