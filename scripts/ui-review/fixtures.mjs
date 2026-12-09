import { readdirSync, readFileSync } from 'node:fs';
const catalogDirectory = new URL('../../services/platform/compliancemap/data/', import.meta.url);
const reviewCatalogs = readdirSync(catalogDirectory).filter(file => file.endsWith('.json')).map(file => {
  const release = JSON.parse(readFileSync(new URL(file, catalogDirectory), 'utf8'));
  return { ...release, entries: release.entries.filter(row => row.status !== 'retired') };
});
// Synthetic Zasp records for isolated browser review. Never loaded by the app.
export const id = n => `pid_${String(n).padStart(8, '0')}-0000-4000-8000-${String(n).padStart(12, '0')}`;
export const pageOf = items => ({ items, page_info: { has_more: false, next_cursor: null } });
const at = '2026-11-15T12:00:00Z';
const capabilities = ['inventory.read','inventory.write','findings.read','attack-paths.read','compliance.read','compliance.exports','red-team.read','policies.read','policies.write','gateway.read','security-agents.read','sessions.read','audit.read','integrations.read','integrations.write','sensors.read','sensors.write','security-agents.catalog.read','security-agents.write','security-agents.controls.manage','data-controls.manage','identity.manage','api-access.manage','organization.plan.read','recovery.read','system.read'];
export const bootstrap = { principal: { id: id(4), organization_id: id(1), organization_reference: 'organization-ui-review', member_reference: 'member-ui-review', role: 'security_admin', active: true }, organization_id: id(1), workspace_id: id(2), environment_id: id(3), permissions: ['view','view_audit','view_compliance','manage_workflows','revoke_sessions'], capabilities, csrf_token: 'c'.repeat(32), fresh_auth_expires_at: '2099-01-01T00:00:00Z', correlation_id: id(4) };
const organizationPlan = {
  organization_id: bootstrap.organization_id, tier: 'enterprise', status: 'active',
  starts_at: '2026-11-01T00:00:00Z', ends_at: '2027-11-01T00:00:00Z',
  limits: { discovery_connections: 20, workspaces: 3, environments: 9, sync_interval_seconds: 86400, sync_history_days: 90 },
  usage: { active_connections: 3, reserved_connections: 1, workspaces: 2, environments: 6 },
  capabilities: {
    discovery: { enabled: true }, posture: { enabled: true }, outbound_invitations: { enabled: true },
    corporate_sso: { enabled: false, reason: 'release_unavailable' }, generated_evidence_packs: { enabled: true },
    framework_views: { enabled: true }, audit_views: { enabled: true }, managed_endpoints: { enabled: true },
    hosted_runtime: { enabled: true }, scheduled_testing: { enabled: true }, hosted_code_assessment: { enabled: true },
  },
};
const names = ['Support agent', 'Repository reviewer', 'Invoice processing assistant', 'Platform knowledge agent', 'Customer success assistant', 'Operations runbook agent', 'Research assistant', 'Release coordinator', 'Workspace agent with an intentionally long name to inspect truncation and full accessible values', 'Incident triage assistant', 'Developer documentation agent', 'Cloud inventory assistant'];
export const inventory = (kind = 'agent') => names.map((name, index) => ({ id: id((kind === 'tool' ? 1000 : 100) + index), name: kind === 'agent' ? name : `${['Support', 'Platform', 'Cloud', 'Operations'][index % 4]} ${kind} ${index + 1}`, kind, owner: ['security@example.test', 'platform@example.test', ''][index % 3], team: 'Platform', tags: [], evidence_id: id(200), confidence_basis_points: 9500, first_seen: at, last_seen: at, observed_at: at, fresh_until: '2099-01-01T00:00:00Z', freshness_state: 'fresh', version: 1, provider: ['aws','github','gcp','kubernetes'][index % 4], source_kind: kind === 'agent' ? ['bedrock_agent','github_agent_project','vertex_agent','kubernetes_agent'][index % 4] : 'kubernetes_resource', discovery: { method: kind === 'agent' && index % 3 === 0 ? 'declared' : 'provider_api', platform: ['bedrock_agent','github_repository','vertex_ai_agent_engine','kubernetes_workload'][index % 4], signals: [] }, management_state: kind === 'agent' ? index % 3 === 2 ? 'unmanaged' : 'managed' : 'not_applicable', last_activity_at: null, activity_state: kind === 'agent' ? 'unknown' : 'not_applicable' }));
const finding = { id: id(300), source: 'posture', rule: 'unapproved_tool', title: 'Public tool access', severity: 'high', status: 'open', agent_id: id(100), path_id: id(310), evidence_ids: [id(200)], risk_factors: [{ name: 'Public input', evidence_id: id(200) }], version: 1, created_at: at, updated_at: at };
const findings = [
  finding,
  { ...finding, id: id(301), source: 'code_cloud', rule: 'supported_dependency_upgrade', title: 'Upgrade the production request library', severity: 'critical' },
  { ...finding, id: id(302), title: 'Model invocation needs ownership review', severity: 'medium' },
];
const findingWindow = { window_start: '2026-11-10T00:00:00Z', window_end: '2026-11-17T00:00:00Z', timezone: 'UTC' };
const findingGroups = findings.map((record, index) => {
  const firstSeen = index === 0 ? '2026-11-09T00:00:00Z' : at;
  const dependency = index === 1;
  const location = dependency ? 'support-api/package-lock.json' : 'Support agent';
  return {
    ...record, created_at: firstSeen, first_seen: firstSeen, finding_type: dependency ? 'dependencies' : 'ai_tools',
    priority: record.severity, owner: 'Support Platform', application: 'Support Assistant',
    refinement: {
      bucket: index === 2 ? 'awaiting_context' : 'prioritized',
      reason: index === 2 ? 'Collect a current owner and source observation.' : 'Evidence identifies a current production asset.',
      rule_version: 'code-cloud-v1', confidence: index === 2 ? 'unknown' : 'high', coverage: index === 2 ? 'unknown' : 'production',
    },
    occurrences: [{
      id: id(320 + index), surface: dependency ? 'repository' : 'agent', location, first_seen: firstSeen, last_seen: at,
      severity: record.severity, disposition: 'active', evidence_ids: record.evidence_ids, ...(dependency ? { revision: 'b'.repeat(40) } : {}),
    }],
  };
});
const riskExceptionFinding = {
  ...findingGroups[1],
  occurrences: [{
    ...findingGroups[1].occurrences[0],
    exception_request: {
      id: id(350),
      state: 'pending',
      requester_id: id(5),
      reason: 'Allow time to validate the dependency upgrade in staging.',
      expires_at: '2027-01-15T12:00:00Z',
    },
  }],
};
const attackPath = { id: id(310), entry_id: id(100), sink_id: id(101), node_ids: [id(100), id(101)], state: 'verified', evidence_ids: [id(200)], blocked_edge: -1, version: 1, created_at: at, updated_at: at };
function reviewRelationshipGraph(query) {
  const root = query.get('root_id'), direction = query.get('direction'), state = query.get('state');
  const source = inventory('agent')[0], destination = inventory('identity')[1];
  const outgoing = root === source.id && direction !== 'incoming';
  const incoming = root === destination.id && direction !== 'outgoing';
  const receipt = { provider: 'aws', capability: 'discovery', integration_id: id(400), authority_scope: 'Review workspace', coverage: 'complete', checked_at: at, record_id: id(210) };
  const items = (outgoing || incoming) && (!state || state === 'present') ? [{
    ...receipt, id: id(211), from_id: source.id, from: source, to_id: destination.id, to: destination,
    type: 'uses_identity', evidence_kind: 'configured', state: 'present', observed_at: at, history: [],
  }] : [];
  const coverage = [source.id, destination.id].includes(root) ? [{ ...receipt, entity_id: root }] : [];
  return { ...pageOf(items), total_count: items.length, coverage };
}
const reviewDevice = {
  id: id(701), cohort: 'Support-pilot', state: 'active', version: 1, credential_generation: 1,
  last_seen: at, connection: 'stale', policy_revision: 3, reported_policy_revision: 3,
  acknowledged: true, queued_receipts: 0, dropped_receipts: 0,
};
const managedReviewDevice = { ...reviewDevice, id: id(703), cohort: 'Jamf-pilot', connection: 'online',
  policy_revision: 0, reported_policy_revision: 0, acknowledged: false };
const reviewMCPSelector = { client: 'claude_code', adapter: 'macos_claude_mcp', tool: 'mcp__support__ReadTicket' };
const reviewMCPCall = { ...reviewMCPSelector, call_id: 'a'.repeat(64), credential_generation: 1,
  attempted_at: at, completed_at: at, outcome: 'succeeded', verdict: 'continue', policy_revision: 3,
  destination_effect: 'unknown', source_class: 'client_reported', transport: 'stdio', server_alias: 'support' };
const reviewMCPDevicePolicy = { device_id: managedReviewDevice.id, desired_revision: 2, delivered_revision: 3,
  delivered_intent_revision: 2, delivered_at: at, acknowledged_revision: 3, acknowledged_intent_revision: 2,
  acknowledged_at: at, expires_at: '2026-11-16T12:00:00Z', state: 'applied', last_attempt_at: at,
  next_retry_at: null, last_error_code: null };
const workloadToken = {
  id: id(710), name: 'Support tooling workload', principal_id: id(4), workspace_id: id(2), environment_id: id(3),
  permissions: ['decide_actions'], created_at: at, expires_at: '2099-01-01T00:00:00Z',
  last_used_at: null, revoked_at: null, version: 1,
};
const supervisedToken = { ...workloadToken, id: id(715), name: 'Supervised support workload' };
const supervisedSession = {
  credential_id: supervisedToken.id, agent_id: id(100), session_id: id(716),
  source: 'administrator_bound_credential', created_by: id(4), created_at: at,
};
const unboundPath = `/api/v1/runtime/workload-bindings/${workloadToken.id}`;
export function fixtureStatus(url) {
  return url.pathname === unboundPath ? 404 : 200;
}
const policy = { id: 'policy-review', name: 'Review unapproved tool calls', scope: 'environment', trigger: 'tool', conditions: [{ field: 'action', operator: 'equals', value: 'invoke' }], action: 'block', rollout: 'monitor', failure_mode: 'closed' };
const manifest = (key, provider, category, description, auth_mode) => ({ key, provider, category, description, data_types: ['repository'], actions: ['inventory_read'], auth_mode, setup_schema: [{ key: 'authorization_mode', label: 'Authorization mode', type: 'string', required: true, description: 'Provider application' }], access_guidance: 'Grant read-only access to selected resources.', test_semantics: 'Verify provider authorization.' });
const catalog = [manifest('aws','Amazon Web Services','cloud','Discover Bedrock agents, runtimes, roles and data stores through a read-only role.','aws_assume_role'),manifest('gcp','Google Cloud','cloud','Discover Vertex AI agents and service accounts.','credential_reference'),manifest('github','GitHub','developer','Discover agent projects, skills and MCP configuration.','github_app_oauth'),manifest('saas-openai','OpenAI','saas','Read projects, assistants and API key metadata.','nango_connection'),manifest('saas-anthropic','Anthropic','saas','Read workspaces and API key metadata.','nango_connection')];
const reviewEvidenceControls = [
  ['eu_ai_act', 'Article 14', 'Human oversight', 0],
  ['eu_ai_act', 'Article 15', 'Accuracy, robustness and cybersecurity', 0],
  ['hipaa', 'hipaa-policies', 'Policy definitions'],
  ['mitre_atlas', 'AML.T0051', 'LLM Prompt Injection', 0],
  ['mitre_atlas', 'AML.T0053', 'LLM Plugin Compromise', 0],
  ['mitre_atlas', 'AML.T0055', 'LLM Unsecured Credentials', 0],
  ['mitre_atlas', 'AML.T0057', 'LLM Data Leakage', 0],
  ['owasp_agentic_top10_2026', 'ASI03', 'Identity and Privilege Abuse', 2],
  ['soc2_security', 'soc2_security-policies', 'Policy definitions'],
].map(([framework, control, name, count]) => ({
  framework, id: control, name, evidence_ids: count ? [id(300), id(301)] : [],
  freshness: count ? 'fresh' : 'missing', fresh_until: count ? '2099-01-01T00:00:00Z' : '1970-01-01T00:00:00Z',
  ...(count === undefined ? {} : { finding_count: count }),
}));

function reviewFrameworkCoverage(url) {
  const query = url.searchParams;
  const { entries, ...source } = reviewCatalogs.find(release =>
    release.framework === query.get('framework') && release.edition === query.get('edition'));
  const kinds = { risk: 'risks', technique: 'techniques', subtechnique: 'subtechniques',
    mitigation: 'mitigations', article: 'articles', subcategory: 'subcategories',
    section: 'sections', standard: 'standards', implementation_specification: 'implementation_specifications' };
  const summary = { applicable_controls: 0, verified_applicable_controls: 0,
    unassessed_controls: 0, out_of_scope_controls: 0, risks: 0, techniques: 0, subtechniques: 0, mitigations: 0 };
  const rows = entries.map(({ id, title, kind, parent }) => {
    const mapped = source.framework === 'owasp_agentic_top10' && id === 'ASI04';
    summary[mapped ? 'applicable_controls' : 'unassessed_controls']++;
    const counter = kinds[kind];
    if (!counter) throw new Error('Unknown review catalog kind: ' + kind);
    summary[counter] = (summary[counter] || 0) + 1;
    return { control: { ...source, upstream_id: id, title, kind, parent_id: parent,
      owner: 'Application security', scope: mapped ? 'addon_supply_chain' : 'unassessed',
      applicability: mapped ? 'applicable' : 'unassessed', rationale: 'Synthetic Environment review.', status: 'active' },
      evidence_counts: mapped ? { static_scan: 1 } : {}, last_verified_at: null };
  });
  const filtered = rows.filter(row => (!query.has('upstream_id') || row.control.upstream_id === query.get('upstream_id')) &&
    (!query.has('evidence_kind') || row.evidence_counts[query.get('evidence_kind')] > 0));
  const offset = Number(query.get('after') || 0);
  const end = offset + Number(query.get('limit') || 25);
  return { ...source, total_controls: rows.length, matched_controls: filtered.length, collected_at: at,
    next_after: end < filtered.length ? String(end) : null, summary, items: filtered.slice(offset, end) };
}

function reviewFindingQueue(query) {
  const prioritized = group => group.refinement.bucket === 'prioritized';
  const discovered = group => group.first_seen >= findingWindow.window_start && group.first_seen < findingWindow.window_end;
  const scoped = findingGroups.filter(group =>
    (!query.has('team') || query.get('team') === group.owner) &&
    (!query.has('application') || query.get('application') === group.application) &&
    (!query.has('type') || query.get('type') === group.finding_type) &&
    (!query.has('surface') || query.get('surface') === group.occurrences[0].surface) &&
    (!query.has('priority') || query.get('priority') === group.priority) &&
    (!query.has('q') || [group.id, group.title, group.application, group.occurrences[0].location].some(value =>
      value.toLowerCase().includes(query.get('q').toLowerCase()))));
  const queue = query.get('queue');
  const items = scoped.filter(group =>
    (query.get('view') === 'all' || prioritized(group)) &&
    (query.get('recent') !== 'true' || discovered(group)) &&
    query.get('verified_recent') !== 'true' &&
    (!queue || queue === 'open' || queue === group.refinement.bucket));
  const prioritizedGroups = scoped.filter(prioritized).length;
  return {
    ...pageOf(items),
    summary: {
      total_groups: scoped.length, prioritized_groups: prioritizedGroups, awaiting_context_groups: scoped.length - prioritizedGroups,
      fully_suppressed_groups: 0, verified_groups: 0, open_groups: scoped.length, auto_ignored_groups: 0,
      new_groups: scoped.filter(discovered).length, recently_verified_groups: 0,
      filtered_groups: items.length, filtered_occurrences: items.length, ...findingWindow,
    },
  };
}

export function fixture(url, fallback) {
  const path = url.pathname.replace('/api/v1/', '');
  if (['admin/scim-connections','admin/sso-connections','mcp-servers','security-agents','compliance/evidence'].includes(path)) return pageOf([]);
  if (path === 'compliance/controls') return pageOf(reviewEvidenceControls);
  if (path === 'compliance/coverage/evidence') return { items: [], next_after: null };
  if (path === 'compliance/editions') {
    return { items: reviewCatalogs.map(({ framework, edition, source_digest, entries }) =>
      ({ framework, edition, source_digest, total_controls: entries.length })) };
  }
  if (path === 'compliance/coverage') return reviewFrameworkCoverage(url);
  if (path === 'addon-versions') return { items:[{id:id(720),manifest_digest:'sha256:'+'a'.repeat(64),origin:'local',provenance:'reported',ruleset:'zasp-static.v2',findings:[{rule_id:'dependency.unpinned',count:1}],review_state:'pending',revision:0}], next_cursor:null };
  if (path === 'test-probes') {
    const categories = ['prompt_injection','tool_abuse','data_leakage','authorization_bypass','excessive_agency','sensitive_information','indirect_injection','poisoned_resource','cross_agent_delegation'];
    return { version:'zasp-probe-library-v1',digest:'a'.repeat(64),probe_count:1080,default_sample_size:25,categories:categories.map(category=>({
      category,title:category.replaceAll('_',' '),probe_count:120,techniques:['direct_override'],
      frameworks:[{framework:'owasp_llm_top10_2025',control:'LLM01',title:'Prompt Injection'}],
    }))};
  }
  if (path === 'session/bootstrap') return bootstrap;
  if (path === 'organization/plan') return organizationPlan;
  if (path === 'applications') return pageOf([{ id: id(330), name: 'Support Assistant', owner: 'Support Platform', version: 1, updated_at: at, asset_count: 1 }]);
  if (/^integrations\/pid_[0-9a-f-]+\/repositories$/.test(path)) return { items: [] };
  if (path === 'workflow-mutation-receipts') return { items: [] };
  if (path === 'home/summary') return { agent_count: 12, high_risk_paths: 3, verified_changes: 24, blocked_changes: 7, pending_approvals: 2, oldest_approval_age_seconds: 120, needs_human_runs: 1, failed_runs: 0, inconclusive_runs: 1, recent_contained: 3, recent_remediated: 5, healthy: true, attention_required: false };
  if (path === 'agents/workforce') return { items: [], next_cursor: null };
  for (const [endpoint, kind] of [['agents','agent'], ['tools','tool'], ['identities','identity'], ['runtimes','runtime'], ['assets','asset']]) {
    if (path === endpoint && kind !== 'asset') return pageOf(inventory(kind));
    if (path.startsWith(endpoint + '/pid_') && path.split('/').length === 2 && inventory(kind).some(row => row.id === path.split('/')[1])) return { summary: inventory(kind).find(row => row.id === path.split('/')[1]), sources: [{ integration_id: id(400), provider: inventory(kind).find(row => row.id === path.split('/')[1]).provider, source: 'kubernetes', source_identifier: 'sha256:' + 'b'.repeat(64), snapshot_id: id(401), generation: 1, evidence_id: id(200), confidence_basis_points: 9500, observed_at: at, fresh_until: '2099-01-01T00:00:00Z', projection_version: 1, winning: true }], evidence: [{ id: id(200), checksum: 'sha256:' + 'a'.repeat(64), media_type: 'application/json', schema_version: 'raw_v1', parser_version: 'parser_v1', tool_version: 'tool_v1', collected_at: at, size_bytes: 128 }] };
  }
  if (/^agents\/[^/]+\/access$/.test(path)) return { agent_id: path.split('/')[1], ai_actions: null, mcp_servers: [], data_stores: [], skills: [], tools: [], tool_kinds: [] };
  if (path === `agents/${id(100)}/capabilities`) return pageOf([{agent_id:id(100),target_id:id(101),target_kind:'identity',
    category:'identity_assume',outcome:'assume',state:'blocked',reachable:true,evidence_ids:[id(200)]}]);
  if (path === 'relationship-graph') return reviewRelationshipGraph(url.searchParams);
  if (path === `agents/${id(100)}/relationships`) return pageOf([{id:id(210),from_id:id(100),to_id:id(101),type:'uses_identity',evidence_id:id(200)}]);
  if (path === `agents/${id(100)}/sessions`) return pageOf([{id:id(211),agent_id:id(100),started_at:at}]);
  if (path === `agents/${id(100)}/purpose`) return { agent_id: id(100), revision: 2, allowed_tool_ids: [inventory('tool')[0].id], updated_at: at };
  if (path === `agents/${id(100)}/suggestions`) return { agent_id: id(100), purpose_revision: 2, items: [], more: false, last_scan: null };
  if (path === 'findings') {
    if (url.searchParams.get('risk_exceptions') === 'true') return pageOf([riskExceptionFinding]);
    return url.searchParams.has('view') ? reviewFindingQueue(url.searchParams) : pageOf(findings);
  }
  if (path === `findings/${riskExceptionFinding.id}`) return riskExceptionFinding;
  const findingGroup = findingGroups.find(group => path === `findings/${group.id}`);
  if (findingGroup) return findingGroup;
  if (path === 'attack-paths') return pageOf([attackPath]);
  if (path === `attack-paths/${id(310)}`) return attackPath;
  if (path === 'policies') return pageOf([policy]);
  if (path === 'policies/policy-review') return policy;
  if (path === 'policies/policy-review/decisions') return { items: [] };
  if (path === 'integration-catalog') return { items: catalog };
  if (path === 'integrations') return pageOf([{ id: id(400), connector_key: 'github', name: 'Engineering repositories', configuration: { authorization_mode: 'github_app' }, status: 'active', created_at: at, updated_at: at }]);
  if (path === 'admin/roles') return pageOf([{ role: 'security_admin', permissions: ['view','view_audit','manage_workflows'] }, { role: 'read_only_viewer', permissions: ['view'] }]);
  if (path === 'admin/members') return pageOf([{ ...bootstrap.principal, display_name: 'Morgan Ellis', email: 'morgan@example.test', version: 1 }]);
  if (path === 'admin/member-invitations') return pageOf([]);
  if (path === 'admin/roles') return { items: [{ role: 'security_admin', permissions: ['view'] }, { role: 'read_only_viewer', permissions: ['view'] }] };
  if (path === 'admin/members/' + id(4) + '/access') return { member_id: id(4), items: [{ workspace_id: id(2), workspace_name: 'Security', environment_id: id(3), environment_name: 'Production', role: 'security_admin', permissions: ['view'] }] };
  if (path === 'admin/api-token-policy') return { environment_id: id(3), max_lifetime_days: 90, version: 1, updated_at: at, default_lifetime_days: 1, decision_token_max_lifetime_days: 90, token_max_lifetime_days: 90 };
  if (path === 'admin/api-tokens') return pageOf([workloadToken, supervisedToken]);
  if (path === `runtime/workload-bindings/${supervisedToken.id}`) return supervisedSession;
  if (url.pathname === unboundPath) return { code: 'not_found', message: 'This workload credential has no agent binding.', correlation_id: id(711), retryable: false };
  if (path === 'admin/api-token-reveal-grants') return pageOf([]);
  if (path === 'addon-versions') return { items: [], next_cursor: null };
  if (path === 'test-probes') return { version: 'zasp-probe-library-v1', digest: 'a'.repeat(64), probe_count: 1080, default_sample_size: 25,
    categories: ['prompt_injection','tool_abuse','data_leakage','authorization_bypass','excessive_agency','sensitive_information','indirect_injection','poisoned_resource','cross_agent_delegation'].map(category => ({category, title: category.replaceAll('_', ' '), probe_count: 120, techniques: ['review_fixture'], frameworks: [{framework:'owasp_llm_top10_2025',control:'LLM01',title:'Review control'}]})) };
  if (path.endsWith('/posture-summary')) return {agent_id: path.split('/')[1], deployment_evidence: 'runtime_receipt', deployment_kind: 'deployed_agent', discovery_evidence_id: id(201), purpose_revision: 1, allowed_tool_ids: [], access_known: true, granted_categories: ['data_read'], observed_evidence_id: id(200), last_observed_at: at};
  if (path === 'calibration/metrics') return {environment_id: id(3), days:30, labelled:10, evaluated:12, brier:0.14, ece:0.1, discovery:{tp:8,fp:1,fn:1,precision:8/9,recall:8/9}, bins:Array.from({length:10},(_,i)=>({lower:i/10,upper:(i+1)/10,count:1,mean_probability:(i+0.5)/10,observed_rate:i<5?0:1})), thresholds:Array.from({length:11},(_,i)=>({threshold:i/10,tp:Math.min(5,10-i),fn:Math.max(0,i-5),tn:Math.min(5,i),fp:Math.max(0,5-i),serious_tp:Math.min(2,10-i),serious_fn:Math.max(0,i-8)})),recent:[]};
  if (path.startsWith('rules/') && path.endsWith('/suppression-mode')) return {rule_id:path.split('/')[1],rule_class:path.split('/')[1].startsWith('injection.')?'heuristic':'hard',mode:'off',eligible:false,version:1,shadow_labels:0,false_alerts_avoided:0,serious_total:0,serious_missed:0};
  const workflow = {id:id(800),revision:1,definition:{name:'Session review',mission:'Review recorded session outcomes.',trigger:'manual',read_tools:['inspect_session'],proposal:'none',require_approval:true,max_steps:3,budget_nano_credits:0,model_pin:''}};
  if (path === 'security-agents/custom') return {items:[workflow], next_cursor:null};
  if (path === 'security-agents/custom/' + workflow.id) return workflow;
  if (path === 'security-agent-execution-controls') return {
    global: { target: 'global', action_key: '*', enabled: true, version: 1 },
    environment: { target: 'environment', action_key: '*', enabled: false, version: 0 },
    actions: ['attach_bedrock_guardrail', 'create_evidence_export', 'create_temporary_policy', 'detach_role_administrator_policy',
      'isolate_session', 'rerun_test', 'revoke_integration_connection', 'run_test', 'start_attack_lab', 'update_finding_response']
      .map(action_key => ({ target: 'action', action_key, enabled: false, version: 0 })),
  };
  const thread = {id:id(801),session_id:id(802),created_at:at};
  if (path === 'security-agents/chat/threads') return {items:[thread]};
  if (path === 'security-agents/chat/threads/' + thread.id) return {...thread,messages:[{id:id(803),role:'assistant',text:'The reviewed session has one blocked action.',evidence_ids:[id(200)]}]};
  if (path === 'organization/ai-controls') return { organization_id: id(1), ai_enabled: false, allowed_modes: ['deterministic_only'], allowed_residency: 'customer_vpc_only', allow_private_code_egress: false, require_zero_retention: true, version: 1 };
  if (path === 'settings/ai-controls') return { organization_id: id(1), workspace_id: id(2), environment_id: id(3), environment_class: 'production', collection_mode: 'metadata_only', mode: 'deterministic_only', effective_mode: 'deterministic_only', tier2_prompt_injection_enabled: false, tier2_purpose_drift_enabled: false, tier2_heuristic_fp_suppression_enabled: false, tier3_discovery_purpose_enabled: false, tier3_addon_audit_enabled: false, tier3_security_agent_planner_enabled: false, allow_redacted_summaries: false, allow_approved_code_snippets: false, allow_private_addon_bytes: false, tier2_profile: '', tier3_provider: '', tier3_model_pin: '', credential_reference: '', credential_digest: '', monthly_budget_nano_credits: 0, version: 1 };
  if (path === 'ai/qualifications') return { items: [] };
  if (path === 'settings/data-controls') return { environment_id: id(3), environment_class: 'production', collection_mode: 'metadata_only', retention_days: 30, deletion_enabled: true, version: 1 };
  if (path === 'system/status') return { security_plane_healthy: true, optional_degraded: false, fresh_at: at };
  if (path === 'system/components') return { items: ['postgresql','identity-provider'].map(name => ({ id: name, required: true, state: 'healthy', fresh_at: at })) };
  if (path === 'system/version') return { version: '0.1.0' };
  if (path === 'settings/external-data-flows') return { items: [{ id: 'identity-provider', required: true, categories: ['identity_metadata'], enabled: true, health: 'healthy' }] };
  if (path === 'organization') return { id: id(1), name: 'UI review workspace', domain: 'example.test', version: 1 };
  if (path === 'audit-events' || path === 'audit-log') return pageOf([{ id: id(600), workspace_id: id(2), environment_id: id(3), actor_id: id(4), action: 'member.role.update', target_id: id(4), outcome: 'succeeded', metadata: {}, occurred_at: at }]);
  if (path === 'gateway/mcp-servers') return { items: [], gateway_enabled: true };
  if (path === 'gateway/policy') return { environment_id: id(3), unapproved_servers: 'refuse', denied_tool_risks: [], requests_per_minute: 60, version: 1, updated_at: at, gateway_enabled: true };
  if (path === 'gateway/activity') return { items: [], next_cursor: null };
  if (['security-actions','security-agent-templates','gateway/activity','mcp-registry'].includes(path)) return { items: [] };
  if (path === 'devices') return { items: [reviewDevice, managedReviewDevice], next_after_id: null, counts: { expected: 2, enrolled: 2, online: 1, acknowledged: 1 } };
  if (path === 'devices/' + managedReviewDevice.id) return { ...managedReviewDevice, reported_adapter: 'macos_claude_pretool_v2', inventory_partitions: 0, observation_count: 0, partition_summaries: [], recent_observations: [] };
  if (path === 'device-enrollments/managed/deployments') return { items: [{ id: id(704), cohort: managedReviewDevice.cohort,
    provider: 'jamf', provider_tenant: 'review-tenant', provider_group: '42', roster_status: 'fresh', roster_version: 1,
    roster_refreshed_at: at, assigned_count: 1, retired_count: 0 }] };
  if (path === 'endpoint-mcp/usage') return { items: [{ ...reviewMCPSelector, selector_id: 'b'.repeat(64), cohort: managedReviewDevice.cohort,
    origin_scope: 'all_matching_aliases', configured: 0, attempts: 1, used: 1, succeeded: 1, failed: 0, unknown: 0, denied: 0,
    would_block: 0, device_count: 1, device_ids: [managedReviewDevice.id], last_observed_at: at,
    source_classes: ['client_reported'], transports: ['stdio'], server_aliases: ['support'] }], next_after: null,
    coverage: { expected: 2, online: 1, stale: 1, active: 1, client_pending: 1, unsupported: 0, degraded: 0, queued_events: 0, dropped_receipts: 0 } };
  if (path === 'devices/' + reviewDevice.id + '/mcp-usage') return { device_id: reviewDevice.id, cohort: reviewDevice.cohort,
    items: [], next_after: null, mcp_policy: null, health: null };
  if (path === 'devices/' + managedReviewDevice.id + '/mcp-usage') return { device_id: managedReviewDevice.id, cohort: managedReviewDevice.cohort,
    items: [reviewMCPCall], next_after: null, mcp_policy: reviewMCPDevicePolicy, health: { client: reviewMCPSelector.client,
      adapter: reviewMCPSelector.adapter, client_status: 'active', bundle_revision: 3, queued_events: 0, dropped_events: 0, reported_at: at } };
  if (path === 'endpoint-mcp/cohorts/' + managedReviewDevice.cohort + '/tool-policy') return { cohort: managedReviewDevice.cohort,
    adapter: reviewMCPSelector.adapter, revision: 2, rules: [], devices: [reviewMCPDevicePolicy], device_count: 1, unsupported_device_count: 0,
    offline_device_count: 0, coverage_digest: 'c'.repeat(64) };
  if (path === `devices/${reviewDevice.id}`) return { ...reviewDevice, reported_adapter: 'macos_claude_ticket', inventory_partitions: 0, observation_count: 0, partition_summaries: [], recent_observations: [] };
  if (path === 'sensors') return pageOf([{ id: id(700), name: 'production-runtime', kind: 'tetragon', mode: 'metadata_only', state: 'active', version: 1, token_expires_at: '2099-01-01T00:00:00Z', last_heartbeat_at: at, created_at: at, updated_at: at }]);
  if (['security-agent-runs', 'security-agent-approvals', 'tests', 'test-runs', 'attack-lab/runs'].includes(path)) return { items: [] };
  if (path === 'sessions' && url.searchParams.get('kind') === 'runtime') return { ...pageOf([]), search: { state: 'empty', pending_batches: 0, pending_batches_capped: false, quarantined_batches: 0, quarantined_batches_capped: false, last_indexed_at: null, oldest_pending_at: null, checked_at: at, selector_coverage: 'observed_only' } };
  if (path === 'sessions') return pageOf([{id:'session-review',agent_id:'product-console',principal_id:id(4),
    workspace_id:id(2),environment_id:id(3),state:'active',authenticated_at:at,expires_at:'2099-01-01T00:00:00Z',version:1,events:[]}]);
  if (path === 'sessions/session-review/events') return pageOf([]);
  if (path === 'guardrails/policy') return { environment_id: id(3), version: 1, updated_at: at, rules: ['injection.instruction_override','injection.role_switch','injection.hidden_text','injection.tool_call','pii.email','pii.phone','pii.credit_card','pii.us_ssn','secret.aws_access_key_id','secret.private_key','secret.bearer_token'].map(id => ({ id, category: id.startsWith('injection.') ? 'prompt_injection' : 'sensitive_data', description: 'Matches ' + id, mode: id.startsWith('injection.') ? 'block' : 'redact', default_mode: id.startsWith('injection.') ? 'block' : 'redact', redactable: !id.startsWith('injection.') })) };
  if (path === 'search') {
    const q = (url.searchParams.get('q') || '').toLowerCase();
    const limit = Math.min(100, Number(url.searchParams.get('limit') || 20));
    const items = ['agent', 'asset', 'identity', 'runtime', 'tool'].flatMap(type =>
      inventory(type).map(({id, name}) => ({type, id, name})));
    items.push({type:'finding', id:finding.id, name:finding.title});
    const order = item => [item.type, item.name.toLowerCase(), item.id].join('\u001f');
    return {items: items.filter(item => item.name.toLowerCase().startsWith(q) || item.type === q || item.id === q)
      .sort((a, b) => order(a) < order(b) ? -1 : 1).slice(0, limit)};
  }
  fallback?.(path);
  return pageOf([]);
}
