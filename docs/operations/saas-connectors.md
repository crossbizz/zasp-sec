# SaaS connectors

One discovery provider, `saas`, serves every SaaS platform that is read through
Nango. A platform is a definition in Go: data and one mapping function per list
endpoint. Adding a platform changes one file and one test. It needs no SQL, no
OpenAPI change and no web code.

The connector is agentless. Nango holds the provider token. Zasp stores a
reference to a Nango connection and sends read requests through the Nango
proxy, inside an allow-list the platform definition declares.

## How it fits together

| Part | Where | What it does |
| --- | --- | --- |
| Platform definition | `services/platform/connectors/saasdiscovery/platforms/<platform>.go` | Everything specific to one platform |
| Registry | `platforms.All()` in `platforms/registry.go` | The list of platforms. The collector, the authorization probe and the connector catalog read it |
| Collector | `services/platform/connectors/saasdiscovery` | Runs a definition: tenant lookup, list endpoints, paging, failure classes, canonical output |
| Test kit | `saasdiscovery/saastest` | Collects a platform against a stand-in Nango server to a typed snapshot |

Inventory kinds: `saas_tenant` (asset), `saas_agent` (agent, the platform's API
names it an agent), `saas_ai_application` (agent, inferred from signals the
API states), `saas_mcp_server` (tool). Every entity carries `platform` and
`tenant`. The subject of an integration is `saas_tenant` with the id
`<platform>/<tenant id>`.

## What a definition contains

`saasdiscovery.Platform`:

- `Token`: lowercase platform token (`databricks`). It is the first half of the
  subject id, the `platform` field and the discovery platform.
- `DisplayName`, `Description`, `AccessGuidance`, `TenantLabel`, `TenantHint`:
  the text of the catalog entry and the setup form.
- `Nango`: the Nango integration key (the Provider-Config-Key), the provider
  host, the auth mode and the proxy rules. A rule is a `GET`, or the `POST`
  of a GraphQL query (see "GraphQL lists"). A request that no rule allows is
  never sent. A rule also lists the provider headers a request may carry
  (`HeaderKeys`).
- `NangoProvider` names the Nango provider template if its identifier differs from the integration key.
- `HostTemplate`, with `Nango.HostPattern` and `Nango.HostSuffixes`: only for
  a platform whose API host differs per tenant. See "Per-tenant hosts".
- `SignIn`: only for a platform a person can sign in to from the product.
  See "Connect a tenant".
- `RequiredScopes`: the provider scopes the Nango connection needs.
- `TenantPattern`: the grammar of the platform's tenant id.
- `Tenant`: the one request that says which tenant a connection reaches, and
  a function that reads the tenant id and name from the response (`Map`). It
  runs at authorization and as the first page of every collection. A
  connection that reaches another tenant than the integration names is
  refused. Where the API does not state the tenant id as one value, `Confirm`
  is given the tenant id and says whether the response confirms it (OpenAI:
  the id is one of the organizations listed; Databricks: the workspace's own
  host answered). The path may name the tenant: `/api/v4/groups/{tenant}`.
- `Lists`: the list endpoints. Each has a path, fixed query parameters, the
  place of the items in the response, a paging style and a mapping function.
  The path may contain `{tenant}`.
- `Failure` (optional): reads a provider error out of a 200 response.

Paging styles: `PagingNone`, `PagingCursor` (a token in the response, sent
back in a query parameter; `MorePath` names a `has_more` flag for an API that
states a token on its last page too; `LastItemPath`, in place of `NextPath`,
for an API that states no token and continues after the id of the last item,
as OpenAI's lists do), `PagingOffset` (offset and limit),
`PagingPage` (page number and page size) and `PagingLink` (the `Link`
header's `rel="next"`, followed only on the endpoint's own path).

List shapes beyond a plain list:

- `Single`: the response is one object, the one item of the endpoint (the
  group whose settings say an AI feature is on).
- `Distinct`: the endpoint is a log that names the same object many times,
  on one page and across pages (an activity report). Each object is reported
  once. The collector remembers what it reported in the collection cursor,
  at most 96 objects for one endpoint; a tenant with more ends the collection
  as a terminal failure, not as an incomplete inventory.
- `Parent` and `MapChild`: a nested list, read once for every object of a
  parent list, with `{parent}` in its path (the service accounts of every
  project). The parent list is walked one object at a time, so a tenant with
  N parents costs up to 2N provider requests.
- `Absent`: the statuses that mean the tenant does not have the feature
  (404; 400 only for an API that answers so for an object type that is not
  installed). The endpoint then contributes nothing.
- `Parent` with `Single`: the parent is one object and not a list (the site
  whose cloud id a later request needs).
- `Headers`: fixed provider request headers of an endpoint or of the tenant
  lookup (a version header, the project a key belongs to). A value of
  `{tenant}` is replaced by the tenant id. Nango forwards them; the product
  sends each as `Nango-Proxy-<name>`. The rule of the path must list the
  names. `Authorization`, `Cookie`, `Host` and the proxy's own headers are
  never forwarded.

### GraphQL lists

Some platforms list their agents only through GraphQL, which is a `POST`.
`ListEndpoint.GraphQL` makes an endpoint such a query: `Document` is the
whole query text, `Variables` its fixed variables (a value may hold
`{tenant}` or `{parent}`), and the endpoint's `Paging` names the variables
that carry the continuation and the page size. `ErrorsAbsent` says that an
answer with GraphQL errors means "this tenant does not have the feature".

It is still a read, and the definition cannot make it anything else:

- the document must be one `query` operation. A document that names a
  mutation or a subscription, holds a second operation or a comment, or is
  not printable one-line text is refused when the platform is registered;
- the Nango rule of the path lists the exact documents
  (`GraphQLDocuments`). The adapter refuses a `POST` whose body is not
  `{"query": <a listed document>, "variables": {...}}`: another query, an
  extra member, a batch or nested variables never reach Nango;
- a `POST` rule that is not the path of one of the platform's GraphQL lists
  is refused.

The values of a tenant travel only as variables; the query text is constant.

The mapping function turns one provider item into a `saasdiscovery.Entity`:
kind, native id, display name, object type, status, optional model and agent
type, the posture facts the API states, and discovery signals from the
`agentsignals` catalog. It returns `false` for an item that is not an AI
agent, AI application or MCP server. It must not copy secrets, prompts or
payloads. A posture fact the API does not state stays `false`.

## Per-tenant hosts

Most platforms have one API host. Some have one per tenant:
`acme.service-now.com`, `acme.atlassian.net`, a Databricks workspace address.
Such a definition has no `Nango.ProviderHost`. It declares:

- `HostTemplate`: the host with `{tenant}` in place of the tenant id
  (`{tenant}.service-now.com`), or `{tenant}` alone where the tenant id is
  the host (Databricks);
- `Nango.HostPattern`: the pattern the whole host must match;
- `Nango.HostSuffixes`: the provider's own domains (`.service-now.com`). A
  host must end with one of them, so a loose pattern cannot admit another
  domain.

Every request of the platform is then sent to the tenant's host and to no
other. The Nango adapter refuses a host that does not match, an address, a
cluster or local name, and a host that resolves to anything but public
addresses (private, loopback, link-local, shared address space, reserved and
IPv4-embedding IPv6 ranges are refused). It tells Nango to send the request
to exactly that host (the `Base-Url-Override` proxy header), so the host a
connection was created with cannot redirect it. A tenant id whose host the
platform does not allow is refused when the integration is saved.

The public-address check is made by the product before it calls Nango; Nango
makes the connection. Keep Nango's own egress limited to the providers
(`nango.providerEgressCIDRs`); a per-tenant platform needs the provider's
address ranges there.

## Configure an existing provider

For the standard Kubernetes deployment, run `./zasp --profile kubernetes nango dashboard` from your workstation. In the private dashboard, select the linked environment (normally **prod**) and create the integration using the key below. Enter provider credentials in Nango. [Kubernetes setup](../getting-started/administrator.md#set-up-nango-in-this-cluster)

| Zasp source | Nango integration key | Nango provider template |
| --- | --- | --- |
| AWS | `aws` or `aws-multi-service` | `aws-multi-service` |
| Anthropic | `anthropic-admin` | `anthropic-admin` |
| Atlassian | `jira-basic` | `jira-basic` |
| Atlassian organization | `atlassian-admin` | `atlassian-admin` |
| Databricks | `databricks` | `databricks-workspace` |
| GitLab | `gitlab` | `gitlab` |
| Google Cloud | `google-service-account` | `google-service-account` |
| Google Workspace | `google-workspace-admin` | `google-workspace-admin` |
| OpenAI organization | `openai-admin` | `openai-admin` |
| OpenAI project | `openai` | `openai` |
| ServiceNow | `servicenow` | `servicenow` |
| Slack AI apps | `slack` | `slack` |

Open **Integrations** in Zasp to check the catalog. The API reads the configured integrations using the Nango environment service key. It lists a source when its integration key, provider template and enabled Zasp adapter match. The separate Slack workspace authorization remains available in deployments that only enable that adapter.

AWS and Google Cloud use dedicated inventory collectors. Create their connections in Nango and enter the connection references in Zasp. [AWS account setup](production-aws-runbook.md#use-a-nango-connection) · [Google Cloud setup](google-cloud-connector.md#setting-it-up)

## Add a platform

1. In Nango, create the integration for the provider. Note its key.
2. Add `platforms/<platform>.go` with a function that returns the
   `saasdiscovery.Platform`. If the API shape is from memory, say so in a
   comment headed `UNVERIFIED` and list what to check against a real tenant.
3. Add the function to `platforms.All()`.
4. Add `platforms/<platform>_test.go` (see below).
5. Run `go test ./connectors/saasdiscovery/...` in `services/platform`.

The catalog entry, the setup form, the authorization probe and the collector
pick the platform up from the registry.

## How it is tested

A platform test declares the provider's responses per path and collects the
platform with `saastest`:

```go
standIn := saastest.NewNango(t, registry, map[string]saastest.Route{
    "/api/2.0/serving-endpoints": saastest.Static(`{"endpoints":[…]}`),
})
snapshot := saastest.Collect(t, standIn, registry, platform, tenantID)
```

`Collect` runs the real collector, the real allow-listed Nango adapter and the
real Nango proxy client against a stand-in Nango HTTP server. It fails unless
the collection ends in a typed snapshot, every entity is bound to the platform
and the tenant and is canonical JSON, and no stored artifact holds the
connection reference or a token. The test then asserts on the entities.
`saastest.Run` returns the raw outcome, for failure cases.

A test against a fake proves the definition is consistent. It does not prove
the provider answers that way. A platform stays marked `UNVERIFIED` until it
has been collected from a real tenant.

## Enable it in a deployment

The provider is off by default. Set `discovery.saasCollectorVersion:
collector_v1` in the chart values (environment variable
`ZASP_DISCOVERY_SAAS_COLLECTOR_VERSION` for the API and the discovery worker).
The worker then also receives the Nango address, environment and service key
and may reach Nango; it gets no route to the SaaS providers. Add each
platform's addresses to `nango.providerEgressCIDRs`.

## Connect a tenant

A platform whose definition declares `SignIn` is connected from the
Integrations page (catalog entry with `auth_mode` `nango_sign_in`):

1. Configure the platform with its tenant id. The integration is saved with
   the configuration `{platform, tenant_id}`.
2. Choose "Sign in to <platform>". The API asks Nango for the provider's
   authorization address and sends the browser there. It refuses any address
   that is not the page the definition declares (`AuthorizationHost`, or the
   tenant's own host, and `AuthorizationPath`).
3. The provider returns the browser to the product
   (`/api/v1/integrations/oauth/callback`). The API hands the code to Nango,
   which exchanges it and keeps the token. The API then asks the platform
   which tenant the new connection reaches. A connection that does not reach
   the tenant the integration names is deleted from Nango and the sign-in
   fails.
4. The browser is sent back to the Integrations page with the id of the
   connection. The page stores `ref:nango/connection/<id>` in the integration
   with an ordinary update, in the tab that started the sign-in only.
5. Authorize the integration. This is the reference authorization every saas
   integration has: it needs fresh authentication and checks the tenant
   again.

A sign-in is recorded in `zasp_saas_sign_in_attempts` by the SHA-256 of the
provider's state value and of the browser session cookie. It is taken once,
by the person and the session that started it, within ten minutes. The
product never receives a provider token.

A platform without `SignIn` (an API key or an API token held by Nango:
OpenAI, Anthropic, Atlassian; and Databricks, whose connection parameter name
is not known to its definition) is connected as before: create the connection
in Nango for the platform's integration key, then create the integration with
the tenant id and `ref:nango/connection/<connection id>`, and authorize it.
Every platform accepts that form through the API.

Sign-in needs completion.sql section `ws6_saas_sign_in` in the database. An
API whose database does not have it starts without sign-in and still offers
the reference form.

The browser returns to `/connectors`, the route of the Integrations page.
(Until this was corrected the API returned it to `/integrations`, which is
not a route of the web application: the application rewrote the address to
the home page and the sign-in was lost.)

### Deleting the connection a sign-in created

A connection that a sign-in created is deleted from Nango when the product
stops using it:

- when the integration is deleted, every connection its sign-ins created is
  deleted, whether or not it was ever stored in the integration;
- when the integration is given another connection (a second sign-in, or a
  reference typed in), every connection its sign-ins created except the one
  it now names is deleted.

A connection the product did not create is never deleted: a reference a
person pasted names a connection made in Nango, and the product holds no
record that it created it. Delete those in Nango.

How it works, and what to expect:

1. The transaction that deletes the integration or changes its connection
   also writes one row per connection to `zasp_saas_connection_releases`
   (a trigger on the integration's record, completion.sql section
   `ws10_saas_connection_release`). The row holds the connection's reference,
   never a token. A stopped API cannot separate the deletion from the row.
2. A worker in the API server claims rows under a 60 second lease, every 15
   seconds, and deletes the connection through the Nango connection client.
   The client asks Nango for the connection of this integration's end user
   only, so a connection that belongs to another end user is refused, and a
   connection that is already gone counts as deleted.
3. If the API stops after the claim, the lease expires and the row is claimed
   again. If Nango refuses or cannot be reached, the row records
   `nango_unavailable` and is tried again after 30 seconds, then 1, 2, 4, 8,
   16, 32 minutes, then every hour: fifty attempts in all, about two days.
   After the fiftieth the row is `failed`.
4. A connection that another live saas integration of the same Environment
   still names when its turn comes is kept (`retained`). It has its turn
   again when an integration that names it is deleted or given another
   connection.

To see what is waiting or failed, with a database role that may read the
table (it belongs to the product's schema owner and is not granted to the
service logins):

```sql
SELECT organization_id, environment_id, integration_id, platform, connection_reference,
       reason, status, attempt, last_error_code, available_at, finished_at
FROM zasp_saas_connection_releases
WHERE status IN ('pending', 'failed', 'retained')
ORDER BY created_at;
```

Delete a `failed` connection in Nango by hand. `last_error_code`
is `nango_unavailable` (Nango refused, could not be reached, or holds the
connection for another end user), `platform_unavailable` (this deployment no
longer serves the platform's sign-in) or `attempts_exhausted` (the last
attempt ended without an outcome).

The worker runs only where sign-in does (the saas collector version, Nango
and a public HTTPS origin are configured) and the database has the release
section. A database that has the section lists connections wherever it runs;
without the worker the rows stay `pending` until an API with sign-in starts.

Deleting an authorized saas integration first revokes it: the integration
shows `revoking` until the API's connector reconciler has finished, a few
seconds to a minute later, and its connections are listed at that moment.
(Before this was corrected that reconciler took the revocation of a saas,
Microsoft or Salesforce integration for an OAuth revocation, found no
provider for it, and left the integration `revoking` until it was
quarantined.)

## Limits

- Requests are `GET`, or the `POST` of an allow-listed GraphQL query, and a
  response is at most 1 MiB. The proxy refuses
  a response whose text contains `access_token`, `refresh_token`,
  `client_secret`, `private_key` or `password`; the collection is then
  retried and nothing of that response is stored.
- One page of a collection is one provider request; the first page of each
  parent of a nested list is two.
- A 429 without a usable `Retry-After` header is a rate limit with a wait of
  one minute. (Other providers' collectors still treat it as malformed.)
- A Databricks tenant id is the workspace address, not the numeric workspace
  id: the address is what decides the host.

## Platforms

Each definition file says which of its API shapes were taken from the
provider's documentation or official SDK (`DOCUMENTED:` with the address)
and which are written from memory (`UNVERIFIED`, with the list of what to
check against a real tenant). None has been run against a real tenant.

| Platform | Tenant id | Host | Connected by | What is listed |
| --- | --- | --- | --- | --- |
| `anthropic` | organization UUID | `api.anthropic.com` | reference (admin key) | workspaces, API keys (id, name, status; never a key value or its hint) |
| `atlassian` | site name | `<site>.atlassian.net` | reference (API token) | installed AI apps and Rovo apps; the Rovo agents that installed apps ship; Studio-built Rovo agents only once Atlassian lets an API token list them, see below |
| `atlassian_org` | organization id | `api.atlassian.com` | reference (organization API key) | the Rovo agents people built in Rovo Studio, reconstructed from the organization's audit log: id, name, creator's account id, time, deleted or active |
| `databricks` | workspace address | the workspace address | reference | serving endpoints and served agents |
| `gitlab` | group id | `gitlab.com` | sign-in | GitLab Duo for the group and its availability setting, the Duo agents and flows enabled in the group (GraphQL `aiCatalogConfiguredItems`), the MCP servers of those agents, projects tagged or named as AI |
| `gitlab_self_managed` | `<host>_<group id>` | the customer's host | reference (group access token) | the same as `gitlab`, for a self-managed or Dedicated instance |
| `google_workspace` | customer id | `admin.googleapis.com` | sign-in | third-party AI apps granted OAuth access (token activity report), Gemini usage |
| `openai` | organization id | `api.openai.com` | reference (admin key) | projects, service accounts |
| `openai_project` | project id | `api.openai.com` | reference (project key) | the assistants and agents of one project: id, name, model, tool kinds; never instructions |
| `servicenow` | instance name | `<instance>.service-now.com` | sign-in | Now Assist AI agents, installed AI applications |
| `slack` | workspace id | `slack.com` | sign-in | approved AI apps |

OpenAI assistants and agents belong to a project and are listed only with a
key of that project; the organization's admin key cannot call the two
endpoints. `openai_project` is therefore a second platform, with the Nango
integration `openai` and one connection per project (a project service
account key with read access). The project is the tenant: every request
names it in the `OpenAI-Project` header, and a key of another project is
refused by OpenAI, which is how the connection is bound to the tenant.

Rovo agents. Two reads. The agents that installed Forge apps ship (the
`rovo:agent` module) are listed through the gateway's
`extensionContext.extensionsByType`, which Atlassian's published schema
marks as callable with an API token, for the site's Jira and Confluence
contexts; a module's properties, which hold its prompt, are not selected.
The agents people build in Rovo Studio are behind `agentStudio_getAgents`,
which the same schema marks as callable with a browser session only: not
with an API token, not with OAuth, and no public API exists yet (ROVO-516
and ROVO-479 are open). The definition sends that query in the schema's form
and expects it to be refused today; the list is then empty and the rest of
the site is collected. Until Atlassian opens the field, the site connection
does not find Studio-built agents; the organization connection below does.

Studio-built Rovo agents from the audit log. `atlassian_org` is a second
platform because the site's API token cannot call the organization API: it
needs an organization API key (Atlassian Administration, Settings, API keys),
held by a Nango connection of the integration `atlassian-admin`, and its
tenant is the organization id (`admin.atlassian.com/o/<organization id>`).
Atlassian records in the organization's audit log that a Rovo agent was
created, updated or deleted. The definition:

1. reads the organization's catalog of audit log actions
   (`GET /admin/v1/orgs/{id}/event-actions`) and takes the ids of the three
   actions whose display name is "Created Rovo agent", "Updated Rovo agent"
   and "Deleted Rovo agent". The ids themselves are not written in the
   definition: they could not be checked;
2. reads the events of each action (`GET /admin/v1/orgs/{id}/events?action=`),
   deletions first, then creations, then updates, and reports each agent at
   its first event. So a deleted agent is listed with the status `deleted`
   and `deleted_at`; an agent created within the log is listed `active` with
   `created_by` (the account id, never a name or an address),
   `created_by_source` `audit_log` and
   `created_at`; an agent older than the log that was changed since is
   listed `active` with `updated_at`.

What to know before relying on it:

- Retention. The log goes back 180 days, 365 with Atlassian Guard. An agent
  created before that and not changed since has no event and is not listed.
  An empty list does not mean the organization has no agents.
- Plan. Atlassian's pages state the plan differently (Guard Standard for
  "Rovo admin actions", Guard Premium for "Rovo user actions"). An
  organization whose catalog does not have the three actions lists nothing;
  one whose plan has no audit log at all fails the collection (reported as
  402), it is not read as "no agents".
- Cap. At most 96 agents are reported (the bound of every activity-log
  reader, the same as the Google Workspace token report). An organization
  whose log names more ends the collection as a failure, not as a partial
  inventory.
- Rate. Atlassian allows 10 requests a minute on the events path. Updates
  can be many pages; a throttled page is retried by the collection.
- Scope. The events name the organization, not a site: agents of all its
  sites are listed under the organization. Nothing ties them to the objects
  of an `atlassian` site integration.
- Not read: who may create agents and which products have Rovo switched on.
  No documented API for those settings was found.
- Every response shape of this platform is UNVERIFIED (see the file); the
  endpoint, its parameters and the activity names are from Atlassian's pages
  as returned by web searches.

Customer-hosted platforms. A self-managed GitLab (and GitLab Dedicated) runs
on a host the customer owns, which no provider suffix can describe. A
definition says so explicitly, in two places: `Nango.CustomerHosted` (a
`HostPattern`, no `HostSuffixes`) and `TenantSplit`, which separates a tenant
id into the host and the tenant on that host. For `gitlab_self_managed` the
tenant id is `<host>_<group id>` (`gitlab.example.com_4242`): requests go to
the host, and paths, queries and variables carry the group id.

- The host must be a public DNS name: at least two labels and an alphabetic
  top-level domain. An address in any notation, a single label, `localhost`,
  `.local`, `.internal`, `.svc`, `.cluster.local`, `.lan`, `.home`, `.corp`,
  a port, a path or user information is refused when the integration is
  saved and again before every request.
- Before a request the adapter resolves the host and sends nothing unless
  every address is public, exactly as for a provider's per-tenant host.
- The host is part of the integration's subject
  (`gitlab_self_managed/<host>_<group id>`). It is fixed when the integration
  is created and is what the connection was authorized against; a different
  host is a different subject, which needs its own integration and its own
  authorization.
- There is no sign-in from the product for a customer-hosted platform (the
  authorization page would be on a host the customer chose). The connection
  is a group access token held by Nango.
- The limit named under "Per-tenant hosts" applies with more weight here:
  the product checks the addresses, Nango makes the connection. Keep Nango's
  egress limited to public addresses.

GitLab MCP servers. The catalog's own list (`aiCatalogMcpServers`) takes no
group or project, so the servers are read where GitLab's schema ties them to
the group: under the latest version of each agent configured in it. Each is
listed once, as an MCP server with its host, transport and whether it
authenticates, and appears on the MCP servers page. Each agent is related to
the servers it uses (`depends_on`, the relation the MCP servers page and an
agent's access view already read for the other providers): the query states
of every agent the fields the catalog list reads, so the agent is named
exactly as that list reports it. A relation whose agent the catalog list did
not report (deleted between the two reads) is dropped.

Relating two objects of a tenant. A list with `ChildrenPath` whose children
are MCP servers can set `ChildUser`, which names the agent each item is; the
collector then relates that agent to each of the item's servers. It is the
only relation between two saas objects, and it needed no new inventory kind
and no rule catalog change.

Parents chosen from a catalog. `ParentList.Select` is for a parent list that
answers everything in one response of which a few objects are parents (the
audit log actions that concern agents). It returns the parents in the order
to read them, each with a label the mapping is given; the parent's id can be
the value of one query parameter (`"action": "{parent}"`).

The two Nango proxy headers the product relies on are taken from Nango's own
SDK (`@nangohq/node`): `Base-Url-Override`, which pins a per-tenant host, and
`Nango-Proxy-<name>`, which forwards a provider header. The pinned Nango OAuth endpoint receives per-tenant connection parameters in `params[<name>]`, including the ServiceNow subdomain. Register the Zasp callback address for provider sign-in at `<public origin>/api/v1/integrations/oauth/callback`. [Nango OAuth controller](https://github.com/NangoHQ/nango/blob/7faf2c303bbb0322333f526e9ca31c0fe95ef58e/packages/server/lib/controllers/oauth.controller.ts)
