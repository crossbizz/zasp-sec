import { createHash, randomBytes } from "node:crypto";

export const signupFixtureProject = "project-test-local";
export const signupFixtureSecret = "secret-test-local";
export const signupFixturePublicToken = "public-token-test-local";
const identities = { personal: "alex@example.test", team: "sam@example.test", foreign: "lee@example.test" };
const orgID = /^pid_[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/;
const opaque = () => randomBytes(32).toString("base64url");

export function createSignupBrowserProvider(origin) {
  const organizations = new Map();
  const callbackProofs = new Map();
  const intermediates = new Map();
  const sessions = new Map();
  const pinnedProofs = new Set();
  const invitationProofs = new Set();
  const calls = { starts: 0, verifies: 0, creates: 0, exchanges: 0, invitations: 0, verifiedSessions: 0 };
  let identity = "personal";
  let breakCallback = false;
  let paidMemberships = false;
  const addMember = (organization, identityName, memberID) => {
    organization.members.set(identityName, {
      organization_id: organization.view.organization_id,
      member_id: memberID,
      email_address: identities[identityName],
      status: "active",
      email_address_verified: true,
    });
  };
  const addOrganization = (id, view = {}) => {
    const organization = { view: { organization_id: id, ...view }, members: new Map() };
    organizations.set(id, organization);
    return organization;
  };
  const northstar = addOrganization("organization-test-local");
  addMember(northstar, "personal", "member-test-local");
  const fieldTeam = addOrganization("organization-foreign-e2e");
  addMember(fieldTeam, "personal", "member-foreign-e2e");
  const unregistered = addOrganization("organization-unregistered-e2e");
  addMember(unregistered, "personal", "member-unregistered-e2e");

  const json = (response, status, data = {}) => {
    response.writeHead(status, { "content-type": "application/json", "cache-control": "no-store" });
    response.end(JSON.stringify({ status_code: status, ...data }));
  };
  const fullSession = (response, organization, member) => {
    const jwt = `${opaque()}.${opaque()}.${opaque()}`;
    sessions.set(jwt, member);
    return json(response, 200, { member_authenticated: true, organization: organization.view, member_id: member.member_id, member, session_jwt: jwt });
  };
  const spendIntermediate = input => {
    const token = input.intermediate_session_token;
    const selected = intermediates.get(token);
    intermediates.delete(token);
    return selected;
  };

  return {
    useIdentity(name) {
      if (!Object.hasOwn(identities, name)) throw new TypeError("Unknown fixture identity");
      identity = name;
    },
    breakNextCallback() { breakCallback = true; },
    includePaidMemberships() { paidMemberships = true; },
    invitationPath() {
      const proof = opaque();
      invitationProofs.add(proof);
      return `/auth/callback?${new URLSearchParams({ stytch_token_type: "multi_tenant_magic_links", token: proof })}`;
    },
    counts: () => ({ ...calls }),
    async handle(request, response, target, readBody) {
      const route = target.pathname;
      if (request.method === "GET" && route === "/v1/b2b/public/oauth/google/start") {
        const callback = new URL(target.searchParams.get("login_redirect_url"));
        if (callback.origin !== origin || callback.pathname !== "/auth/callback" ||
          !callback.searchParams.has("state") || target.searchParams.get("organization_id") !== northstar.view.organization_id ||
          target.searchParams.get("public_token") !== signupFixturePublicToken) return json(response, 400);
        const token = opaque();
        pinnedProofs.add(token);
        callback.searchParams.set("token", token);
        response.writeHead(302, { location: callback.toString(), "referrer-policy": "no-referrer", "cache-control": "no-store" });
        return response.end();
      }
      if (request.method === "GET" && route === "/v1/b2b/public/oauth/google/discovery/start") {
        const callback = new URL(target.searchParams.get("discovery_redirect_url"));
        const challenge = target.searchParams.get("pkce_code_challenge");
        if (callback.origin !== origin || callback.pathname !== "/auth/discovery/callback" ||
          callback.searchParams.getAll("state").length !== 1 || !/^[\w-]{43}$/.test(challenge ?? "") ||
          target.searchParams.get("public_token") !== signupFixturePublicToken) return json(response, 400);
        calls.starts++;
        const token = opaque();
        callbackProofs.set(token, { selected: identity, challenge });
        callback.searchParams.set("token", token);
        callback.searchParams.set("stytch_token_type", "discovery_oauth");
        if (breakCallback) {
          breakCallback = false;
          callback.searchParams.set("state", opaque());
        }
        response.writeHead(302, { location: callback.toString(), "referrer-policy": "no-referrer", "cache-control": "no-store" });
        return response.end();
      }
      const authorization = `Basic ${Buffer.from(`${signupFixtureProject}:${signupFixtureSecret}`).toString("base64")}`;
      if (request.headers.authorization !== authorization) return json(response, 401);
      const input = request.method === "POST" ? JSON.parse(await readBody(request)) : {};

      if (request.method === "POST" && route === "/v1/b2b/oauth/authenticate") {
        if (!pinnedProofs.delete(input.oauth_token)) return json(response, 401);
        return fullSession(response, northstar, northstar.members.get("personal"));
      }
      if (request.method === "POST" && route === "/v1/b2b/magic_links/authenticate") {
        calls.invitations++;
        if (!invitationProofs.delete(input.magic_links_token)) return json(response, 401);
        return fullSession(response, northstar, northstar.members.get("personal"));
      }
      if (request.method === "POST" && route === "/v1/b2b/organizations/members/search") {
        return json(response, 200, { members: [] });
      }
      if (request.method === "POST" && route === "/v1/b2b/oauth/discovery/authenticate") {
        calls.verifies++;
        const proof = callbackProofs.get(input.discovery_oauth_token);
        callbackProofs.delete(input.discovery_oauth_token);
        if (!proof || typeof input.pkce_code_verifier !== "string" ||
          createHash("sha256").update(input.pkce_code_verifier).digest("base64url") !== proof.challenge) return json(response, 401);
        const intermediate = opaque();
        intermediates.set(intermediate, proof.selected);
        const choices = [...organizations.values()]
          .filter(item => paidMemberships || ![northstar, fieldTeam].includes(item))
          .filter(item => item.members.has(proof.selected))
          .map(item => ({ organization: item.view, member_authenticated: true, membership: { type: "active_member", member: item.members.get(proof.selected) } }));
        choices.push({ organization: { organization_id: "organization-domain-e2e" }, member_authenticated: false, membership: { type: "eligible_to_join" } });
        return json(response, 200, {
          intermediate_session_token: intermediate,
          intermediate_session_token_expires_at: new Date(Date.now() + 480_000).toISOString(),
          email_address: identities[proof.selected],
          provider_type: "Google",
          discovered_organizations: choices,
        });
      }

      if (request.method === "POST" && route === "/v1/b2b/discovery/organizations/create") {
        calls.creates++;
        const selected = spendIntermediate(input);
        const external = input.organization_external_id;
        if (!selected || !orgID.test(external ?? "") || [...organizations.values()].some(item => item.view.organization_external_id === external) ||
          ![input.email_jit_provisioning, input.oauth_tenant_jit_provisioning, input.sso_jit_provisioning].every(value => value === "NOT_ALLOWED") ||
          !/^[a-f0-9]{64}$/.test(input.trusted_metadata?.zasp_signup_nonce ?? "")) return json(response, 400);
        const organization = addOrganization(`organization-signup-${selected}`, {
          organization_external_id: external,
          organization_slug: input.organization_slug,
          organization_name: input.organization_name,
          trusted_metadata: input.trusted_metadata,
          email_jit_provisioning: input.email_jit_provisioning,
          oauth_tenant_jit_provisioning: input.oauth_tenant_jit_provisioning,
          sso_jit_provisioning: input.sso_jit_provisioning,
        });
        addMember(organization, selected, `member-signup-${selected}`);
        return fullSession(response, organization, organization.members.get(selected));
      }

      if (request.method === "POST" && route === "/v1/b2b/discovery/intermediate_sessions/exchange") {
        calls.exchanges++;
        const selected = spendIntermediate(input);
        const organization = organizations.get(input.organization_id);
        const member = organization?.members.get(selected);
        if (!member) return json(response, 401);
        return fullSession(response, organization, member);
      }

      if (request.method === "POST" && route === "/v1/b2b/sessions/authenticate") {
        const member = sessions.get(input.session_jwt);
        if (!member) return false;
        calls.verifiedSessions++;
        return json(response, 200, {
          member,
          member_session: {
            member_session_id: `member-session-${member.member_id}`,
            member_id: member.member_id,
            organization_id: member.organization_id,
            started_at: new Date().toISOString(),
            expires_at: new Date(Date.now() + 3_600_000).toISOString(),
            authentication_factors: [{ type: "oauth_google" }],
          },
        });
      }

      if (request.method === "GET" && route.startsWith("/v1/b2b/organizations/")) {
        const [, , , , reference, collection, memberReference] = route.split("/");
        if (collection === "members") {
          const member = [...(organizations.get(reference)?.members.values() ?? [])].find(item => item.member_id === memberReference);
          return member ? json(response, 200, { member }) : json(response, 404);
        }
        if (orgID.test(reference ?? "")) {
          const organization = [...organizations.values()].find(item => item.view.organization_external_id === reference);
          return organization ? json(response, 200, { organization: organization.view }) : json(response, 404);
        }
        const organization = organizations.get(reference);
        if (organization) return json(response, 200, { organization: organization.view });
      }

      return false;
    },
  };
}
