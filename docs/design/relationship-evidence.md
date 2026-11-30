# Connector evidence for relationship verification

An edge answers a question about two identified objects at a particular time. A configured grant answers which permission a provider recorded. Evidence of a successful call must identify the caller, destination, operation and result. Two grants with the same endpoints can be independently removed and must have different relationship identities.

## Emitting a relationship

Use the normal connector collection and typed snapshot path. Extend the provider's entity, relationship and endpoint allowlists in `services/platform/connectors/internal/providercollection/client.go`. A new entity kind also needs an inventory identity rule in the Go catalog and the installed SQL catalog. Existing connectors can continue to emit inventory relationships.

Use `providercollection.RelationshipRecord` for the normalized relationship. Supply the provider's stable logical route in `source_native_id`, the typed endpoint IDs, the normalized kind, and the following attributes.

| Attribute | Value to record |
| --- | --- |
| `type` | The provider-specific meaning, such as `app_role_assignment` or `conditional_project_iam_binding`. The graph uses the normalized kind when this field is absent. |
| `authority_scope` | The exact enumeration boundary whose read can establish that this route disappeared. Include the tenant, principal, project, role or other provider-native discriminator needed to distinguish independently readable scopes. |
| `record_id` | A provider record a reviewer can locate. This can change across a regrant while the logical route ID stays stable. For an IAM binding without a native assignment ID, identify its policy, role, member and condition. |
| `evidence_kind` | One of `inventory`, `configured`, `runtime`, `gateway_decision` or `destination_result`. The collection schema must admit the kind for this provider. Legacy records default to `inventory`. |
| `operation` | The role, operation or attachment the provider actually returned. Preserve a role ID when the API establishes only the role ID. |

For example, Entra's logical route includes the principal ID, resource ID and app-role ID. Its record ID names the particular assignment under the principal's `appRoleAssignments` endpoint. If an administrator removes and recreates the assignment, the new assignment can appear on the same route with its new provider record ID. Discovery binds the route to the organization, workspace, environment, integration and source. Use explicit evidence linking both endpoints for cross-provider identity attribution. Names and matching email addresses alone cannot establish that binding.

## Declaring coverage and capabilities

Emit a coverage marker on a typed entity in the same snapshot, including when the read finds zero grants. Set its `authority_scope` to the relationship's exact boundary and its `coverage_record` to the provider API or record used. Declare one marker per independently assessed scope and give each scope its own entity when a collector needs multiple markers. Conflicting markers yield incomplete coverage.

| Marker | Meaning for a previously observed grant omitted from this read |
| --- | --- |
| `complete` | The collector successfully enumerated the exact scope, including every required page. The absence verifies removal. |
| `eventual` | A successful enumeration may lag the provider change. The first omission yields unknown. An uninterrupted sequence of eventual absences spanning at least ten minutes can verify removal. A positive, denied, partial or missing read restarts the interval. |
| `partial` | A page, revision, required endpoint identity or part of the response could not be verified. The omitted grant is currently unknown. A positively observed route can still be present. |
| `denied` | The needed read was refused. The grant is currently unknown and keeps its last confirmed observation time. |

A missing marker also yields unknown on omission. Check returned scope, pagination tokens, duplicate pages, collection bounds and required fields before declaring completeness. A failed sync with a reserved generation records a gap even when no snapshot was committed. A separate successful scope keeps its own result. A provider may establish discovery capability while lacking verification capability for a particular grant.

The public API derives capabilities from each connection's observed edges. Present configured or inventory records evidence discovery. Present ownership or recognized identity links evidence identity attribution. Runtime and destination observations evidence activity, and gateway decisions evidence enforcement. A configured grant with a known state and complete or eventual coverage evidences verification. A root's own coverage marker can report a denied verification read before any grant has ever been observed.

## Provider boundaries

| Provider | Evidence available |
| --- | --- |
| Microsoft Entra | The paginated Graph `servicePrincipals/{id}/appRoleAssignments` response verifies an application-role assignment for that principal and resource. Each result retains the assignment ID and app-role ID. Successful complete reads use the eventual-consistency rule. Existing issued tokens and sessions require separate observations. |
| Google Cloud IAM | Resource Manager `projects/{project}:getIamPolicy` requests policy version 3. Each edge identifies a directly bound, discovered service account, the project and role. Conditional routes include a digest of the condition expression. Effective access can additionally depend on condition evaluation, ancestor policies, deny policies and other principals. This edge verifies the project binding. |
| Google Cloud Run | The connector follows reconciled traffic statuses with positive traffic or a tag, including zero-percent tagged revisions. A revision GET identifies its configured service account. It records the revision and reported traffic/tag separately from any actual request. A denied or unusable revision response leaves its identity association unknown. |
| AWS | IAM inventory records the role ARN and exact managed-policy ARN. A verified detach receipt concerns that attachment. A later independent discovery can confirm it or see it recur. Bedrock `GetAgent` records the guardrail identifier and version on the working draft. An alias deployment, a particular inference's guardrail behavior and effective permissions from other policies require their own evidence. |
| MCP | Tool listing, the decision on a `tools/call`, and the correlated upstream response are separate observations. Keys include the registered server, a digest of the upstream route, and tool name. Caller attribution uses a bound session/agent or the authenticated gateway credential. Success requires a matching valid upstream result. A gateway allow alone establishes only the gateway decision. The upstream principal remains unobserved. |
| Salesforce, Kubernetes, GitHub, OpenAI and Anthropic | Inventory relationships retain the meaning and source supplied by the connector. SaaS sources such as OpenAI and Anthropic share the generic SaaS collector. Scoped grant removal and successful destination use each require the corresponding evidence above. |

## Persistence, reads and tests

The snapshot writer commits graph observations in the inventory transaction. When a worker attaches a discovery manifest, the immutable snapshot projection items become the evidence source. Direct typed snapshot writers retain the graph records in `zasp_graph.direct_items`. Reconciliation orders checks by source generation. Replaying a sync or delivering an older generation leaves the newest conclusion in place. Both the last verification time (`observed_at`) and latest attempted check (`checked_at`) remain visible. A confirmed removal followed by positive evidence is a recurrence. The API can add schedule-based freshness when the reviewer may read the enabled discovery schedule.

Use `GET /api/v1/relationship-graph` with `root_id`, `direction`, optional `state`, `limit` and the returned cursor. The API checks both endpoints before filtering, counting and paging. Linked runs, approvals and syncs have separate visibility checks. Read each edge's history to distinguish an external observation from a Zasp action receipt. A response returns up to 25 history records per edge. The inventory history retains changes and their before-images alongside the latest read.

The connector acceptance scenarios live in `services/platform/apiserver/relationship_two_routes_postgres_test.go`. They drive Entra and Google Cloud HTTP fixtures through collection and PostgreSQL. The scoped reconciliation tests in `services/platform/migrations/baseline/relationship_graph_test.go` cover denied reads, scoped omissions, recurrence, older generations, legacy data and scope isolation. Live-provider trials and timed human review require separately recorded results.
