import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import test from "node:test";
import { createSignupBrowserProvider, signupFixtureProject, signupFixtureSecret, signupFixturePublicToken } from "./signup-browser-provider.mjs";

const origin = "https://product.example.test";
const auth = `Basic ${Buffer.from(`${signupFixtureProject}:${signupFixtureSecret}`).toString("base64")}`;

async function call(fixture, method, endpoint, body, authorization = auth) {
  const result = { status: undefined, headers: undefined, body: undefined };
  const response = {
    writeHead(status, headers) { Object.assign(result, { status, headers }); },
    end(data) { if (data) result.body = JSON.parse(data); },
  };
  await fixture.handle({ method, headers: { authorization } }, response, new URL(endpoint, origin), async () => JSON.stringify(body));
  return result;
}

const verifier = randomBytes(32).toString("base64url");
const begin = (fixture, redirect = origin) => {
  const callback = new URL("/auth/discovery/callback", redirect);
  callback.searchParams.set("state", randomBytes(32).toString("base64url"));
  const query = new URLSearchParams({ public_token: signupFixturePublicToken, discovery_redirect_url: callback.toString(), pkce_code_challenge: createHash("sha256").update(verifier).digest("base64url") });
  return call(fixture, "GET", `/v1/b2b/public/oauth/google/discovery/start?${query}`);
};

test("signup fixture enforces browser callback origin and one-time PKCE proof", async () => {
  const fixture = createSignupBrowserProvider(origin);
  assert.equal((await begin(fixture, "https://other.example.test")).status, 400);
  const start = await begin(fixture);
  assert.equal(start.status, 302);
  assert.equal(start.headers["referrer-policy"], "no-referrer");
  const token = new URL(start.headers.location).searchParams.get("token");
  const authenticate = input => call(fixture, "POST", "/v1/b2b/oauth/discovery/authenticate", input);
  const proof = { discovery_oauth_token: token, pkce_code_verifier: verifier };
  assert.equal((await authenticate(proof)).status, 200);
  assert.equal((await authenticate(proof)).status, 401);
  assert.deepEqual(fixture.counts(), { starts: 1, verifies: 2, creates: 0, exchanges: 0, invitations: 0, verifiedSessions: 0 });
});

test("signup fixture requires provider verification after a verified organization's session exchange", async () => {
  const fixture = createSignupBrowserProvider(origin);
  fixture.includePaidMemberships();
  const start = await begin(fixture);
  const token = new URL(start.headers.location).searchParams.get("token");
  const verified = await call(fixture, "POST", "/v1/b2b/oauth/discovery/authenticate", { discovery_oauth_token: token, pkce_code_verifier: verifier });
  const exchange = { intermediate_session_token: verified.body.intermediate_session_token, organization_id: "organization-test-local" };
  const session = await call(fixture, "POST", "/v1/b2b/discovery/intermediate_sessions/exchange", exchange);
  assert.equal(session.status, 200);
  assert.equal((await call(fixture, "POST", "/v1/b2b/discovery/intermediate_sessions/exchange", exchange)).status, 401);
  const reverified = await call(fixture, "POST", "/v1/b2b/sessions/authenticate", { session_jwt: session.body.session_jwt });
  assert.equal(reverified.status, 200);
  assert.equal(reverified.body.member_session.organization_id, "organization-test-local");
  assert.equal(reverified.body.member_session.authentication_factors.length, 1);
  assert.equal(fixture.counts().verifiedSessions, 1);
});
