import {waitForOwnedAPIStartup} from "./owned-api-startup-wait.mjs";
import { browserCommandFailureAnnotation, emitComplianceBrowserPhaseFailure, emitComplianceAPIChildFailure, emitComplianceMigrationFailure } from "./browser-command-failure.mjs";
import {installOwnedCurrent80,closedOwnedAmbientEnvironment,runOwnedProjectionLoop,OwnedProjectionCleanupIncomplete} from "./owned-current80-composition.mjs";
import {startRetainedOwnedRuntimeLifetime} from "./owned-runtime-lifetime.mjs";
import {withOwnedRuntimeStartupDiagnostics,recordOwnedRuntimeStartupFailure} from "./owned-runtime-startup-diagnostics.mjs";
import assert from "node:assert/strict";
import { complianceRuntimeBindings, complianceOwnedRuntimeInputs } from "./compliance-runtime-prerequisites.mjs";
import { execFileSync, spawn } from "node:child_process";
import { createHash, createHmac, generateKeyPairSync, randomBytes } from "node:crypto";
import { once } from "node:events";
import { chmod, mkdir, mkdtemp, readFile, readdir, realpath, rm, writeFile } from "node:fs/promises";
import http from "node:http";
import https from "node:https";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { installBoundedSignalCleanup } from "./bounded-signal-cleanup.mjs";
import { spawnOwnedCommand } from "./owned-command.mjs";
import { createOwnedBrowserPostgres } from "./owned-browser-postgres.mjs";
import { withBrowserPrerequisites } from "./browser-prerequisites.mjs";
import { readComplianceSourceDetail, reloadBrowserPage, revealComplianceExport } from "./browser-e2e-helpers.mjs";
import { storedComplianceJSON } from "./compliance-browser-bytes.mjs";
import { createRuntimePipelineDependencies } from "./runtime-pipeline-dependencies.mjs";
import { createGraphFixtureDependency } from "../proofs/neo4j-graphstore/run.mjs";
import { createRedTeamRuntimeProof } from "./red-team-runtime-proof.mjs";
import { runExistingTestMountedBrowser } from "./existing-test-mounted-browser.mjs";
import { prepareExportBrowserRelease, seedExportBrowserIdentity, runSecurityAgentExportMountedBrowser, exportBrowserScope, exportBrowserForeignScope, exportBrowserRelease, exportBrowserIdentity } from "./security-agent-export-mounted-browser.mjs";
import { runAttackLabMountedBrowser, seedAttackLabBrowserIdentity } from "./attack-lab-mounted-browser.mjs";
import { assertPrecisionBrowserCanonicalOrder, assertPrecisionBrowserIdentity, createPrecisionBrowserCheckpoint, runPrecisionBrowserProof, validatePrecisionBrowserMode } from "./runtime-precision-browser-proof.mjs";
import { assertAuditPublicWitnessProjection, auditBrowserAPISettings, auditBrowserEnvironment, auditBrowserPolicyEnvironment, createAuditMutationCollector, createAuditRequestTrace, forwardAuditPage, runAuditLogBrowserProof, validateAuditBrowserMode } from "./audit-log-browser-proof.mjs";
import { assertSecurityAgentSimulationProof, assertSecurityAgentSimulationDurability, validateSecurityAgentSimulationMode, validateSecurityAgentRunContextMode } from "./security-agent-simulation-browser-proof.mjs";
import { auditExportVolumeMetadata, assertAuditExportVolume, joinAuditExportProvider, auditExportProviderCommand, installAuditBrowserFatalCleanup, parseAuditExportProviderReady, validateAuditExportBrowserMode, validateAuditExportPrepareMode, truncateAuditExportCreateResponse } from "./audit-export-browser-proof.mjs";
import { currentDiscoveryExitCode, currentDiscoveryFailureCode, runCurrentDiscoveryMode } from "./discovery-current-composition.mjs";
import { createSignupBrowserProvider } from "./signup-browser-provider.mjs";
import { runMountedSignupJourneys } from "./signup-mounted-browser.mjs";
import { runMountedInventoryScaleJourney } from "./inventory-scale-mounted-browser.mjs";

// Exclusive before every legacy validator, prerequisite, migration and seed.
// Closed runtime refuses before browser/provider work. Legacy setup is untouched.
if (Object.hasOwn(process.env, "ZASP_COMBINED_E2E_CURRENT_DISCOVERY")) {
  try {
    const result = await runCurrentDiscoveryMode(process.env);
    console.error(`current discovery: ${result.code}; journey ${result.journey==="not-run"?"not run":result.journey}`);
    process.exit(currentDiscoveryExitCode(result));
  } catch (error) {
    console.error(`current discovery: ${currentDiscoveryFailureCode(error)}`);
  }
  process.exit(1);
}

const securityAgentSimulationMode = validateSecurityAgentSimulationMode(process.env);
const inventoryScaleMode = Object.hasOwn(process.env, "ZASP_COMBINED_E2E_INVENTORY_SCALE");
const signupModeKey = inventoryScaleMode ? "ZASP_COMBINED_E2E_INVENTORY_SCALE" : "ZASP_COMBINED_E2E_SIGNUP";
const signupBrowserMode = Object.hasOwn(process.env, signupModeKey);
if (signupBrowserMode) {
  assert.equal(process.env[signupModeKey], "true", `${signupModeKey} requires exact true or absent opt-in`);
  for (const key of Object.keys(process.env)) {
    if (key.startsWith("ZASP_COMBINED_E2E_") && ![signupModeKey, "ZASP_COMBINED_E2E_CHROME"].includes(key)) throw new Error(`signup mode cannot combine with ${key}`);
  }
}
const securityAgentRunContextMode = validateSecurityAgentRunContextMode(process.env);
const automaticDiscoveryMode = Object.hasOwn(process.env, "ZASP_COMBINED_E2E_AUTOMATIC_DISCOVERY");
if (automaticDiscoveryMode) {
  assert.equal(process.env.ZASP_COMBINED_E2E_AUTOMATIC_DISCOVERY, "true", "automatic discovery requires exact true or absent opt-in");
  for (const key of Object.keys(process.env)) {
    if (key.startsWith("ZASP_COMBINED_E2E_") && !["ZASP_COMBINED_E2E_AUTOMATIC_DISCOVERY", "ZASP_COMBINED_E2E_CHROME"].includes(key)) throw new Error(`automatic discovery cannot combine with ${key}`);
  }
  assert.equal(Object.hasOwn(process.env, "ZASP_RECONCILIATION_API_LOAD_DIAGNOSTIC"), false);
}
const securityAgentExportMode = Object.hasOwn(process.env, "ZASP_COMBINED_E2E_SECURITY_AGENT_EXPORT");
if (securityAgentExportMode) {
  assert.equal(process.env.ZASP_COMBINED_E2E_SECURITY_AGENT_EXPORT, "true", "export browser requires exact true or absent opt-in");
  for (const key of Object.keys(process.env)) {
    if (key.startsWith("ZASP_COMBINED_E2E_") && key !== "ZASP_COMBINED_E2E_SECURITY_AGENT_EXPORT" && key !== "ZASP_COMBINED_E2E_CHROME") throw new Error(`export browser cannot combine with ${key}`);
  }
  assert.equal(Object.hasOwn(process.env, "ZASP_RECONCILIATION_API_LOAD_DIAGNOSTIC"), false, "export browser cannot combine with load diagnostics");
}
const attackLabMountedMode = process.env.ZASP_COMBINED_E2E_ATTACK_LAB === "true";
const existingTestMountedMode = process.env.ZASP_COMBINED_E2E_EXISTING_TEST === "true" || attackLabMountedMode;
assert.ok(!attackLabMountedMode || process.env.ZASP_COMBINED_E2E_EXISTING_TEST !== "true", "Attack Lab browser mode is isolated");
const complianceBrowserMode = process.env.ZASP_COMBINED_E2E_COMPLIANCE === "true";
const complianceResponseTrace = [];
assert.ok(!complianceBrowserMode || !existingTestMountedMode && !securityAgentSimulationMode && !securityAgentRunContextMode, "compliance browser mode is isolated");
assert.ok(!existingTestMountedMode || !securityAgentSimulationMode && !securityAgentRunContextMode, "mounted existing-test mode is isolated");
const auditBrowserMode = validateAuditBrowserMode(process.env);
const auditExportBrowserMode = validateAuditExportBrowserMode(process.env);
const auditExportPrepareMode = validateAuditExportPrepareMode(process.env,auditExportBrowserMode);
const auditExportLargeMode = process.env.ZASP_COMBINED_E2E_AUDIT_EXPORT_LARGE === "true";
assert.ok(!auditExportLargeMode || auditExportBrowserMode,"large save requires selected owned export mode");
const auditExportCreateRequests=[];
let loseAuditExportCreateResponse=auditExportBrowserMode;
const auditExportReadTotals={responses:0,cursorResponses:0,bytes:0,maximumEnvelopeBytes:0,incomplete:0};
let auditExportProvider;
const auditMutationWitnesses = createAuditMutationCollector();
const auditRequestTrace = createAuditRequestTrace();
let auditFailNext = false, auditDelayNext = false, releaseAuditDelayed;
let auditExpectedEvents = [];
const precisionBrowserMode = validatePrecisionBrowserMode(process.env);

if (process.env.ZASP_COMBINED_E2E_RUNTIME_PRECISION === "true") {
  assert.ok(process.env.ZASP_COMBINED_E2E_RUNTIME_PIPELINE_ONLY === "true" && process.env.ZASP_COMBINED_E2E_RUNTIME_SANDBOX_SEARCH === "true", "precision proof requires runtime-only and sandbox-search modes");
}
if (process.env.ZASP_COMBINED_E2E_RUNTIME_SANDBOX_SEARCH === "true") {
  assert.equal(process.env.ZASP_COMBINED_E2E_RUNTIME_PIPELINE_ONLY, "true", "sandbox search cutover requires runtime-only mode");
}

const FIXED_NODE_VERSION = "v22.23.1";
const automaticDiscoveryRelease = Object.freeze({version:60,checksum:"37956023196757f30a7ecb415e9d7d7e6f76cfa32a3ffa2d45445c172f6313ab",fingerprint:"1ed52fb5f9a83384e1d3fecbc3bc116d3981a36479e9b3b1f6ec04b5cd4f3b36"});
const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const platform = path.join(root, "services", "platform");
const productHostname = "zasp.production-e2e.test";
const recoveryHostname = "zasp.production-e2e.localhost";
const findingTicketOperation = "/api/v1/findings/{id}/ticket";
const terminalRevocationIntegrationID = "pid_72000001-0000-4000-8000-000000000001";
const reloadRevocationIntegrationID = "pid_72000002-0000-4000-8000-000000000002";
const task4DiscoveryIntegrationID = "pid_73000001-0000-4000-8000-000000000001";
const task5KubernetesAIntegrationID = "pid_74000001-0000-4000-8000-000000000001";
const task5KubernetesBIntegrationID = "pid_74000002-0000-4000-8000-000000000002";
const task5KubernetesPartialIntegrationID = "pid_74000003-0000-4000-8000-000000000003";
const task5KubernetesFailedIntegrationID = "pid_74000004-0000-4000-8000-000000000004";
const task5GitHubIntegrationID = "pid_75000001-0000-4000-8000-000000000001";
const task5OktaIntegrationID = "pid_76000001-0000-4000-8000-000000000001";
const attackLabSourceRunID = "pid_7f300001-0000-4000-8000-000000000001";
const attackLabDefinitionID = "pid_7f300002-0000-4000-8000-000000000002";
const attackLabTargetID = "pid_7f300003-0000-4000-8000-000000000003";
const attackLabBindingID = "pid_7f300004-0000-4000-8000-000000000004";
const identityGroupReference = "scim-group-test-018f85a0-2c17-7ba3-91d1-7f0382dd7c88";
const stytchWebhookSecret = "whsec_MTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTE=";

if (process.version !== FIXED_NODE_VERSION) throw new Error(`production combined E2E requires Node ${FIXED_NODE_VERSION}`);

const { chrome, postgresBin, temporaryRoot } = await withBrowserPrerequisites({ root, nativeSignup: signupBrowserMode }, async prerequisites => ({
  ...prerequisites,
  temporaryRoot: await realpath(await mkdtemp(path.join(os.tmpdir(), "zasp-production-e2e-"))),
}));
const children = [];
const ownedCommands = new WeakMap();
const runtimePipelineDependencies = createRuntimePipelineDependencies(command);
let runtimeGraphDependency;
let precisionBrowserCheckpoint, runtimePipelineChild;
const redTeamRuntimeProof = createRedTeamRuntimeProof(command);
const mountedRuntimeProofs = [];
let redTeamRuntimeConfiguration;
let proxy;
let identity;
let policyHistory;
let failNextRuntimeSessionSearch = false;
let api;
let postgres;
let ownedResourceCleanupStarted = false;
let currentCompliancePostgres, currentComplianceServices, currentComplianceStateRoot;
let currentComplianceRuntimeStartup;
let currentCompliancePreparation;
let currentComplianceClosing=false, currentComplianceFailure;
let currentComplianceProjectionLoop, currentComplianceProjectionController;
let web;
let browser;
let secondBrowserTab;
const exportBrowserProfiles = [];
const exportBrowserAPILifetimes = [];
const exportBrowserAPIShutdowns = new WeakMap();
const exportBrowserTrace = [];
let exportBrowserEvidenceDirectory;
let automaticDiscoveryEvidenceDirectory;
let automaticDiscoverySourceHashes;
const task4Workers = [];
let observedSessionCookie = false;
const lostPolicyResponseKeys = [];
const integrationDeleteRequests = [];
const workflowPageRequests = { policies: [], integrations: [] };
const riskPageRequests = { findings: [], attackPaths: [] };
const riskRecoverySequence = [];
const delayedRiskDetailResponses = [];
const lostFindingResponseKeys = [];
const findingTicketRequests = [];
const integrationWebhookTestRequests = [];
const redTeamRunRequests = [];
let loseNextRedTeamRunResponse = false;
const connectorAuthorizationRequests = [];
const productAPIRequests = [];
const policyHistoryRequests = [];
const browserConsoleErrors = [];
const browserConsoleMessages = [];
const administrationRequests = [];
const lostTokenResponses = { create: false, rotate: false, reveal: false, acknowledge: false };
const tokenMutationKeys = { create: [], rotate: [] };
let identityOAuthStarts = 0;
let nextIdentityLogin = "admin";
let pendingIdentityLogin = "admin";
const stytchProviderRequests = [];
const stytchSSOConnections = [{
  organization_id: "organization-test-local",
  connection_id: "saml-connection-live-e2e",
  status: "active",
  display_name: "Corporate SAML",
  identity_provider: "okta",
}];
let stytchSCIMConnection;
let browserStage = "startup";
const scopeOverlapProof = {
  delayNextFirstTabBootstrap: false,
  delayedFirstTabBootstrap: undefined,
  events: [],
  firstTabScopeStaleResponses: 0,
  secondTabBootstrapWhileFirstDelayed: false,
};
let injectLaterReceiptOnNextAcknowledgement = false;
let expireNextReceiptBeforeAcknowledgement = false;
let malformNextIntegrationDeleteResponse = true;
let loseNextFindingResponse = true;
let loseNextFindingTicketResponse = true;
let loseNextConnectorAuthorizationResponse = true;
let failNextRiskRecoveryRefetch = false;
let delayRiskDetailResponses = false;
let proxyFailure;
const recoveryAPIResponses = [];
const recoveryBackupRequestKeys = [];
const securityAgentApprovalResponses = [];
let loseNextRecoveryBackupResponse = true;
const cleanupController = installBoundedSignalCleanup(cleanupOwnedResources);
if (auditExportBrowserMode) installAuditBrowserFatalCleanup(()=>cleanupController.run());

let compliancePhase = "services";
let harnessFailure;
try {
  if (signupBrowserMode) {
    await exerciseSignupMountedBrowser();
  } else {
  if (complianceBrowserMode) complianceOwnedRuntimeInputs(process.env);
  if (automaticDiscoveryMode) automaticDiscoverySourceHashes = await hashAutomaticDiscoveryInputs();
  const ports = await Promise.all(Array.from({ length: 8 }, reservePort));
  const [postgresPort, identityPort, policyHistoryPort, apiPort, healthPort, webPort, proxyPort, chromePort] = ports;
  const githubAppPrivateKey = path.join(temporaryRoot, "github-app-private-key.pem");
  await generateHarnessGitHubAppPrivateKey(githubAppPrivateKey);
  const actionSigningPair = generateKeyPairSync("ed25519");
  const actionPrivateJWK = actionSigningPair.privateKey.export({ format: "jwk" });
  const actionPrivateKey = Buffer.concat([Buffer.from(actionPrivateJWK.d, "base64url"), Buffer.from(actionPrivateJWK.x, "base64url")]).toString("base64url");
  const dsn = `postgres://zasp_e2e@127.0.0.1:${postgresPort}/postgres?sslmode=disable`;
  const apiDSN = `postgres://zasp_e2e_api@127.0.0.1:${postgresPort}/postgres?sslmode=disable`;
  if (complianceBrowserMode) compliancePhase = "postgres-startup";
  postgres = await startPostgres(postgresPort);
  if (process.env.ZASP_RECONCILIATION_API_LOAD_DIAGNOSTIC === "1") {
    if (complianceBrowserMode) compliancePhase = "postgres-instrumentation";
    const instrumentation = await command(path.join(postgresBin, "psql"), [dsn, "-X", "-At", "-c", "SELECT current_setting('track_functions')"]);
    assert.equal(instrumentation.stdout.trim(), "pl", "concurrent-load diagnostic requires actual claim-function call accounting in its owned database");
  }
  if (complianceBrowserMode) compliancePhase = "postgres-principal-provisioning";
  await provisionPostgresPrincipals(dsn);
  console.log("combined E2E: disposable PostgreSQL ready");

  const migrate = path.join(temporaryRoot, "agentsec-migrate");
  const apiBinary = path.join(temporaryRoot, "agentsec-api");
  const workerBinary = path.join(temporaryRoot, "agentsec-worker");
  const workerE2EBinary = path.join(temporaryRoot, "agentsec-worker-e2e");
	const gatewayE2EBinary = path.join(temporaryRoot, "runtime-gateway-e2e");
	const agentsecctl = path.join(temporaryRoot, "agentsecctl");
  if (complianceBrowserMode) compliancePhase = "command-builds";
  await command("go", ["build", "-o", migrate, "./agentsec-migrate"], { cwd: platform });
  await command("go", [auditExportBrowserMode || complianceBrowserMode || attackLabMountedMode || securityAgentExportMode ? "test" : "build", ...(auditExportBrowserMode || complianceBrowserMode || attackLabMountedMode || securityAgentExportMode ? ["-c"] : []), "-o", apiBinary, "./agentsec-api"], { cwd: platform, timeout: 120_000 });
  if (!auditExportBrowserMode) {
  if (!existingTestMountedMode && !complianceBrowserMode && !securityAgentExportMode) await command("go", ["build", "-o", workerBinary, "./agentsec-worker"], { cwd: platform });
  await command("go", ["test", "-c", "-o", workerE2EBinary, "./agentsec-worker"], { cwd: platform, timeout: 120_000 });
	if (!existingTestMountedMode && !complianceBrowserMode && !securityAgentExportMode) await command("go", ["test", "-c", "-o", gatewayE2EBinary, "."], { cwd: path.join(root, "services", "runtime-gateway"), timeout: 120_000 });
	if (!existingTestMountedMode && !complianceBrowserMode && !securityAgentExportMode) await command("go", ["build", "-o", agentsecctl, "."], { cwd: path.join(root, "cmd", "agentsecctl") });
  }
  const migrationEnvironment = {
    ...auditBrowserEnvironment(process.env),
    ZASP_POSTGRES_DSN: existingTestMountedMode ? `${dsn}&options=-clog_error_verbosity%3Dverbose` : dsn,
    ZASP_MIGRATION_TIMEOUT: "20s",
    ZASP_MIGRATION_DB_PRINCIPAL: "zasp_e2e",
    ZASP_DISCOVERY_API_DB_PRINCIPAL: "zasp_e2e_api",
    ZASP_DISCOVERY_WORKER_DB_PRINCIPAL: "zasp_e2e_discovery",
    ZASP_RUNTIME_INGEST_DB_PRINCIPAL: "zasp_e2e_ingest",
    ZASP_RUNTIME_WORKER_DB_PRINCIPAL: "zasp_e2e_runtime",
    ZASP_OUTBOX_WORKER_DB_PRINCIPAL: "zasp_e2e_outbox",
    ZASP_RUNTIME_GATEWAY_DB_PRINCIPAL: "zasp_e2e_gateway",
    ZASP_DISCOVERY_SCHEDULER_DB_PRINCIPAL: "zasp_e2e_scheduler",
    ZASP_PROJECTION_RISK_DB_PRINCIPAL: "zasp_e2e_projection_risk",
    ZASP_PROJECTION_GRAPH_DB_PRINCIPAL: "zasp_e2e_projection_graph",
    ZASP_PROJECTION_SEARCH_DB_PRINCIPAL: "zasp_e2e_projection_search",
    ZASP_RUNTIME_COORDINATOR_DB_PRINCIPAL: "zasp_e2e_coordinator",
    ZASP_RUNTIME_ARCHIVE_DB_PRINCIPAL: "zasp_e2e_archive",
    ZASP_RUNTIME_INDEX_DB_PRINCIPAL: "zasp_e2e_index",
    ZASP_RUNTIME_CORRELATION_DB_PRINCIPAL: "zasp_e2e_correlation",
    ZASP_RUNTIME_PROJECTION_DB_PRINCIPAL: "zasp_e2e_runtime_projection",
    ZASP_GATEWAY_CONTROL_DB_PRINCIPAL: "zasp_e2e_gateway_control",
    ZASP_SECURITY_AGENT_API_DB_PRINCIPAL: "zasp_e2e_security_agent_api",
    ZASP_SECURITY_AGENT_WORKER_DB_PRINCIPAL: "zasp_e2e_security_agent_worker",
    ZASP_SECURITY_AGENT_ACTION_DB_PRINCIPAL: "zasp_e2e_security_agent_action",
		ZASP_POLICY_DEPLOYMENT_DB_PRINCIPAL: "zasp_e2e_policy_deployment",
		ZASP_RED_TEAM_WORKER_DB_PRINCIPAL: "zasp_e2e_red_team_worker",
		ZASP_RED_TEAM_OUTBOX_DB_PRINCIPAL: "zasp_e2e_red_team_outbox",
		ZASP_RED_TEAM_ADAPTER_DB_PRINCIPAL: "zasp_e2e_red_team_adapter",
		ZASP_ATTACK_LAB_CONTROLLER_DB_PRINCIPAL: "zasp_e2e_attack_lab_controller",
		ZASP_ATTACK_LAB_OUTBOX_DB_PRINCIPAL: "zasp_e2e_attack_lab_outbox",
		ZASP_ATTACK_LAB_PROXY_DB_PRINCIPAL: "zasp_e2e_attack_lab_proxy",
		ZASP_RECOVERY_WORKER_DB_PRINCIPAL: "zasp_e2e_recovery",
		ZASP_RECOVERY_OUTBOX_DB_PRINCIPAL: "zasp_e2e_recovery_outbox",
  };
  if (complianceBrowserMode) compliancePhase = "schema-bootstrap";
  const migrationResult = await command(migrate, ["up-to-48"], { reject: false, env: migrationEnvironment });
	if (migrationResult.status !== 0) {
    if (complianceBrowserMode) emitComplianceMigrationFailure(message=>console.error(message));
		if(existingTestMountedMode && postgres.containerID) {
			const diagnostic=await command("docker",["logs","--tail","250",postgres.containerID],{reject:false,timeout:5000});
			console.error("owned migration diagnostic:",((diagnostic.stderr??"")+"\n"+(diagnostic.stdout??"")).split("\n").filter(line=>/ERROR:|DETAIL:|CONTEXT:|FATAL:/.test(line)).slice(-20).join("\n"));
			const readiness=await command(path.join(postgresBin,"psql"),[dsn,"-X","-At","-c",`SELECT version(),(SELECT datcollate FROM pg_database WHERE datname=current_database()),zasp_connector_security_ready(),zasp_reference_authorization_security_ready(),zasp_reference_authorization_readiness(v.checksum,m.value),m.value FROM zasp_schema_versions v,zasp_schema_metadata m WHERE v.version=12 AND m.key='reference_authorization_fingerprint'; SELECT p.proname,p.proowner::regrole,p.prosecdef,p.proconfig,p.proacl FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='public' AND p.proname LIKE '%reference_authorization%' ORDER BY p.proname;`],{reject:false,timeout:5000});
			console.error("owned reference readiness:",readiness.stdout,readiness.stderr);
			const body=await command(path.join(postgresBin,"psql"),[dsn,"-X","-At","-c","SELECT prosrc FROM pg_proc WHERE oid='public.zasp_reference_authorization_readiness(text,text)'::regprocedure"],{reject:false,timeout:5000});
			if(body.status===0 && body.stdout.includes(" SELECT EXISTS(SELECT 1 FROM zasp_schema_versions")) {
				const fingerprintSQL=body.stdout.split(" SELECT EXISTS(SELECT 1 FROM zasp_schema_versions")[0]+" SELECT value FROM live";
				const live=await command(path.join(postgresBin,"psql"),[dsn,"-X","-At","-c",fingerprintSQL],{reject:false,timeout:5000});
				console.error("owned reference live fingerprint:",live.stdout,live.stderr);
			}
			const observed=await command("go",["test","./agentsec-migrate","-run","^TestMountedReadinessDiagnostic$","-count=1","-v"],{cwd:platform,env:migrationEnvironment,reject:false,timeout:60000});
			console.error("owned runner diagnostic:",observed.stdout,observed.stderr);
		}
		const installed = await command(path.join(postgresBin, "psql"), [dsn, "-At", "-c", "SELECT version || '|' || name FROM zasp_schema_versions ORDER BY version;"], { reject: false });
		throw new Error(`agentsec-migrate failed at installed releases ${installed.stdout.trim()}: ${migrationResult.stderr || migrationResult.stdout}`);
	}
  const schemaRelease = await command(path.join(postgresBin, "psql"), [dsn, "-At", "-c", "SELECT version || '|' || name FROM zasp_schema_versions WHERE version IN (14,15,16,17,18,19,20,21,22,23,24,27,28,29,30,31,32,33,34,35,36,37,38,39,40,41,42,43,44,45,46,47,48) ORDER BY version;"]);
  assert.equal(schemaRelease.stdout.trim(), "14|typed_inventory_cutover\n15|runtime_data_plane\n16|runtime_gateway_reconciliation\n17|runtime_ingest_reconciliation\n18|security_agent_execution\n19|identity_administration\n20|security_agent_controls\n21|security_agent_autonomous_response\n22|security_agent_temporary_policy\n23|security_agent_connector_revocation\n24|security_agent_session_isolation\n27|production_recovery\n28|production_policy_deployment\n29|production_home_attention\n30|production_approval_notification\n31|production_workflow_compatibility\n32|production_security_agent_planner\n33|production_security_agent_attack_path\n34|production_integration_setup\n35|production_integration_webhook\n36|production_runtime_queue_replay\n37|production_red_team_safety\n38|production_red_team_invocation\n39|production_red_team_artifacts\n40|production_runtime_sessions\n41|production_runtime_session_reads\n42|production_runtime_session_search\n43|production_runtime_session_query\n44|production_runtime_session_evidence\n45|production_runtime_enrollment_pairing\n46|production_reconciliation_lane_plan\n47|production_runtime_candidate_authority\n48|production_runtime_acceptance", "combined E2E did not migrate through the typed inventory, runtime data-plane, Security Agent, identity administration, execution-control, autonomous-response, temporary-policy, connector-revocation, session-isolation, recovery, central policy deployment, Home attention, approval notification, workflow compatibility, production planner, attack-path trigger, and integration setup releases");
  console.log("combined E2E: schema 14 typed_inventory_cutover verified");
  console.log("combined E2E: schema 15 runtime_data_plane verified");
  console.log("combined E2E: schema 17 runtime_ingest_reconciliation verified");
  console.log("combined E2E: schema 18 security_agent_execution verified");
  console.log("combined E2E: schema 19 identity_administration verified");
  console.log("combined E2E: schema 20 security_agent_controls verified");
  console.log("combined E2E: schema 21 security_agent_autonomous_response verified");
  console.log("combined E2E: schema 24 security_agent_session_isolation verified");
	console.log("combined E2E: schema 27 production_recovery verified");
	console.log("combined E2E: schema 28 production_policy_deployment verified");
	console.log("combined E2E: schema 29 production_home_attention verified");
	console.log("combined E2E: schema 30 production_approval_notification verified");
	console.log("combined E2E: schema 31 production_workflow_compatibility verified");
	console.log("combined E2E: schema 32 production_security_agent_planner verified");
	console.log("combined E2E: schema 33 production_security_agent_attack_path verified");
	console.log("combined E2E: schema 34 production_integration_setup verified");
	console.log("combined E2E: schema 35 production_integration_webhook verified");
  console.log("combined E2E: schema 37 production_red_team_safety verified");
  console.log("combined E2E: schema 39 production_red_team_artifacts verified");
  console.log("combined E2E: schema 40 production_runtime_sessions verified");
	console.log("combined E2E: schema 41 production_runtime_session_reads verified");
	console.log("combined E2E: schema 42 production_runtime_session_search verified");
  console.log("combined E2E: schema 43 production_runtime_session_query verified");
  console.log("combined E2E: schema 44 production_runtime_session_evidence verified");
  console.log("combined E2E: schema 45 production_runtime_enrollment_pairing verified");
  console.log("combined E2E: schema 46 production_reconciliation_lane_plan verified");
  console.log("combined E2E: schema 47 production_runtime_candidate_authority verified");
  console.log("combined E2E: schema 48 production_runtime_acceptance verified");
  if (auditBrowserMode) {
    await command(migrate, ["up-to-53"], { env: migrationEnvironment });
    const selectedRelease = await command(path.join(postgresBin, "psql"), [dsn, "-X", "-At", "-c", "SELECT version || '|' || name FROM zasp_schema_versions WHERE version>=49 ORDER BY version"]);
    assert.equal(selectedRelease.stdout.trim(), "49|production_runtime_correlation_routing\n50|production_runtime_sandbox_binding\n51|production_runtime_precision\n52|production_audit_exports\n53|production_security_agent_budgets", "selected audit browse did not reach exact compiled53");
    await command(migrate, ["register-audit-export-api"], { env: migrationEnvironment });
    await command(migrate, ["configure-audit-exports"], { env: { ...migrationEnvironment, ...auditBrowserPolicyEnvironment() } });
    console.log("combined E2E: selected compiled53 audit reader registered/configured through release CLI; live STS/S3 NOT RUN");
  }
  if (securityAgentRunContextMode) {
    await command(migrate, ["up-to-54"], { env: migrationEnvironment });
    const selected = await command(path.join(postgresBin, "psql"), [dsn, "-X", "-At", "-c", "SELECT max(version) FROM zasp_schema_versions"]);
    assert.equal(selected.stdout.trim(), "54", "run-context browser requires registered54");
  }
  if (existingTestMountedMode) {
    await command(migrate,[attackLabMountedMode ? "up-to-57" : "up-to-55"],{env:migrationEnvironment});
    const selected=await command(path.join(postgresBin,"psql"),[dsn,"-X","-At","-c","SELECT max(version) FROM zasp_schema_versions"]);
    assert.equal(selected.stdout.trim(),attackLabMountedMode ? "57" : "55","mounted linked browser requires exact compiled release");
    if (attackLabMountedMode) {
      await command(path.join(postgresBin,"psql"),[dsn,"-X","-v","ON_ERROR_STOP=1","-c","CREATE ROLE e2e_attack_lab_reconciler LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS"]);
      await command(migrate,["register-security-agent-attack-lab-reconciler"],{env:{...migrationEnvironment,ZASP_SECURITY_AGENT_ATTACK_LAB_RECONCILER_DB_PRINCIPAL:"e2e_attack_lab_reconciler"}});
    }
    const pin=await command(path.join(postgresBin,"psql"),[dsn,"-X","-At","-c",attackLabMountedMode ? "SELECT zasp_sa_attack_lab_live_fingerprint()" : "SELECT zasp_production_security_agent_existing_tests_live_fingerprint()"]);
    assert.equal(pin.stdout.trim(),attackLabMountedMode ? "f44bc966ef77ab523a80ace71b59defbe709c1fdbefd69ccfc40cacaf16d7ba8" : "2c324e78917f97feee14f915b397efbb92a183d47afd7473139dd0691cf0bb04","mounted protocol pin changed");
  }
  if (complianceBrowserMode) await command(migrate, ["up-to-56"], { env: migrationEnvironment });
  if (automaticDiscoveryMode) await command(migrate, ["up-to-60"], { env: migrationEnvironment });
  if (securityAgentExportMode) {
    const sql = async statement => (await command(path.join(postgresBin,"psql"),[dsn,"-X","-v","ON_ERROR_STOP=1","-At","-c",statement])).stdout.trim();
    await prepareExportBrowserRelease({migrate,migrationEnvironment,command,sql});
    await seedExportBrowserIdentity(sql);
  }
  else if (attackLabMountedMode) await seedAttackLabBrowserIdentity(async statement => (await command(path.join(postgresBin,"psql"),[dsn,"-X","-v","ON_ERROR_STOP=1","-At","-c",statement])).stdout.trim());
  else await seedPostgres(dsn);
  console.log("combined E2E: migrations and durable seed ready");

  if (automaticDiscoveryMode) {
    await exerciseAutomaticDiscoveryBrowser({dsn,apiDSN,apiBinary,workerBinary,workerE2EBinary,postgresPort,identityPort,policyHistoryPort,apiPort,healthPort,webPort,proxyPort,chromePort});
  } else if (securityAgentExportMode) {
    await exerciseSecurityAgentExportMountedBrowser({dsn,apiDSN,apiBinary,workerE2EBinary,postgresPort,identityPort,policyHistoryPort,apiPort,healthPort,webPort,proxyPort,chromePort});
  } else if (attackLabMountedMode) {
    await exerciseAttackLabMountedBrowser({ dsn, apiDSN, apiBinary, workerE2EBinary, migrate, migrationEnvironment, postgresPort, identityPort, policyHistoryPort, apiPort, healthPort, webPort, proxyPort, chromePort });
  } else if (complianceBrowserMode) {
    await exerciseComplianceBrowser({ dsn, apiDSN, apiBinary, workerE2EBinary, migrate, migrationEnvironment, postgresPort, identityPort, policyHistoryPort, apiPort, healthPort, webPort, proxyPort, chromePort });
  } else if (existingTestMountedMode) {
    await exerciseExistingTestMountedBrowser({ dsn, apiDSN, apiBinary, workerE2EBinary, postgresPort, identityPort, policyHistoryPort, apiPort, healthPort, webPort, proxyPort, chromePort });
  } else if (securityAgentSimulationMode) {
    await exerciseSecurityAgentSimulationBrowser({ dsn, apiDSN, apiBinary, postgresPort, identityPort, policyHistoryPort, apiPort, healthPort, webPort, proxyPort, chromePort });
  } else if (auditExportBrowserMode) {
    await exerciseAuditExportNativeBrowser({ dsn, apiDSN, apiBinary, migrate, migrationEnvironment, postgresPort, identityPort, policyHistoryPort, apiPort, healthPort, webPort, proxyPort, chromePort });
  } else {
  // Construct only when needed, inside the cleanup boundary. Early PostgreSQL
  // shutdown needs no container environment; rejected graph configuration must
  // still release every resource allocated before this point.
  runtimeGraphDependency = createGraphFixtureDependency();
  await runtimePipelineDependencies.prepare();
  const [runtimeAWSEndpoint, runtimeSearchEndpoint, runtimeGraph] = await Promise.all([
    runtimePipelineDependencies.start("aws"), runtimePipelineDependencies.start("search"), runtimeGraphDependency.start(),
  ]);
  console.log("combined E2E: owned runtime dependencies ready");
  if (process.env.ZASP_COMBINED_E2E_RED_TEAM_RUNTIME === "true") {
    const architecture = await redTeamRuntimeProof.prepare();
    const binary = path.join(temporaryRoot, "red-team-worker.test");
    await command("go", ["test", "-c", "-o", binary, "./agentsec-worker"], { cwd: platform, timeout: 120_000, env: { ...auditBrowserEnvironment(process.env), CGO_ENABLED: "0", GOOS: "linux", GOARCH: architecture } });
    redTeamRuntimeConfiguration = { binary, runner: path.join(root, "workers/redteam-node/runner.mjs"), dsn, awsEndpoint: runtimeAWSEndpoint };
  }
  const preciseRuntimeProof = process.env.ZASP_COMBINED_E2E_RUNTIME_PRECISION === "true";
  if (precisionBrowserMode) precisionBrowserCheckpoint = await createPrecisionBrowserCheckpoint();
  const runRuntimePipeline = () => command(workerE2EBinary, ["-test.run", "^TestProductionCombinedE2ERuntimeQueueIndex$", "-test.v", "-test.timeout", preciseRuntimeProof ? "450s" : "240s"], {
    timeout: preciseRuntimeProof ? 460_000 : 250_000,
    onStarted: child => { runtimePipelineChild = child; },
    env: { ...auditBrowserEnvironment(process.env), ZASP_COMBINED_E2E_RUNTIME_PRECISION_BROWSER_ENDPOINT: precisionBrowserCheckpoint?.endpoint ?? "", ZASP_COMBINED_E2E_RUNTIME_PRECISION_BROWSER_TOKEN: precisionBrowserCheckpoint?.token ?? "", ZASP_COMBINED_E2E_RUNTIME_PIPELINE_DSN: dsn, ZASP_COMBINED_E2E_RUNTIME_AWS_ENDPOINT: runtimeAWSEndpoint, ZASP_COMBINED_E2E_RUNTIME_SEARCH_ENDPOINT: runtimeSearchEndpoint, ZASP_COMBINED_E2E_RUNTIME_GRAPH_URI: runtimeGraph.uri, ZASP_COMBINED_E2E_RUNTIME_GRAPH_PASSWORD: runtimeGraph.password, ZASP_COMBINED_E2E_RUNTIME_GRAPH_CA_PEM: runtimeGraph.certificate, GODEBUG: "x509usefallbackroots=1" },
  });
  const verifyRuntimePipelineResult = runtimePipelineResult => {
  assert.match(runtimePipelineResult.stdout, /runtime pipeline proof passed:/);
  assert.match(runtimePipelineResult.stdout, /semantic observation pipeline proven:/);
  assert.match(runtimePipelineResult.stdout, /runtime observed lineage preservation proven:/);
  assert.match(runtimePipelineResult.stdout, /runtime candidate recovery proven:/);
  assert.match(runtimePipelineResult.stdout, /runtime mixed session input proven:/);
  assert.match(runtimePipelineResult.stdout, /runtime v2 reader v1 backlog proven:/);
  assert.match(runtimePipelineResult.stdout, /runtime correlation routing proven:/);
  if (preciseRuntimeProof) {
    assert.match(runtimePipelineResult.stdout, /runtime precise provider pipeline proven:/);
    console.log(runtimePipelineResult.stdout.match(/runtime precise provider pipeline proven:[^\n]*/)[0]);
  }
  if (process.env.ZASP_COMBINED_E2E_RUNTIME_SANDBOX_SEARCH === "true") {
    assert.match(runtimePipelineResult.stdout, /runtime sandbox search backfill cutover proven:/);
    console.log(runtimePipelineResult.stdout.match(/runtime sandbox search backfill cutover proven:[^\n]*/)[0]);
  }
  assert.match(runtimePipelineResult.stdout, /runtime session persistence proven: worker-written event, unknown attribution retained, predecessor receipt digest, byte-stable replay/);
  assert.match(runtimePipelineResult.stdout, /runtime session summaries proven: completion-triggered unknown collection, byte-stable replay/);
  assert.match(runtimePipelineResult.stdout, /runtime session search index proven: committed PG receipt, exact S3 archive, real OpenSearch, immutable replay, structured process filter, pagination and scope denial/);
  assert.match(runtimePipelineResult.stdout, /real OpenSearch selector matrix passed: all ten structured filter kinds, same-event conjunction, millisecond bounds, cross-batch deduplication, two-page completeness and foreign-tenant positive\/negative controls; synthetic component fixtures only/);
  assert.match(runtimePipelineResult.stdout, /production session indexing outbox proven: completion transaction, registered index worker, exact receipt\/archive read, live lease renewal, indexed checkpoint and idle replay without duplicate claims/);
  assert.match(runtimePipelineResult.stdout, /--- PASS: TestProductionCombinedE2ERuntimeQueueIndex/);
  assert.doesNotMatch(runtimePipelineResult.stdout, /--- SKIP:/);
  console.log(runtimePipelineResult.stdout.match(/runtime candidate recovery proven:[^\n]*/)[0]);
  console.log(runtimePipelineResult.stdout.match(/runtime mixed session input proven:[^\n]*/)[0]);
  console.log(runtimePipelineResult.stdout.match(/runtime v2 reader v1 backlog proven:[^\n]*/)[0]);
  console.log(runtimePipelineResult.stdout.match(/runtime correlation routing proven:[^\n]*/)[0]);
  console.log("combined E2E: local runtime SQS/S3/OpenSearch/TLS-Neo4j pipeline passed");
  };
  if (precisionBrowserMode) {
    await runPrecisionBrowserProof({
      checkpoint: precisionBrowserCheckpoint,
      startProvider: runRuntimePipeline,
      stopProvider: async () => { if (runtimePipelineChild) await stopChild(runtimePipelineChild); },
      observePending: metadata => beginPrecisionBrowserAcceptance(metadata, { dsn, apiDSN, apiBinary, postgresPort, identityPort, policyHistoryPort, apiPort, healthPort, webPort, proxyPort, chromePort, runtimeSearchEndpoint }),
      verifyProvider: verifyRuntimePipelineResult,
      observeCurrent: async (_metadata, acceptance) => acceptance.observeCurrent(),
    });
    console.log("runtime precise browser proven: actual worker evidence, pending/current, Strong sandbox and unknown identity, canonical order and tenant denial");
  } else {
    verifyRuntimePipelineResult(await runRuntimePipeline());
  }

  if (process.env.ZASP_COMBINED_E2E_RUNTIME_PIPELINE_ONLY !== "true") {
  await prepareAutomaticLifecycleRelease({ migrate, migrationEnvironment, dsn });
  const publicOrigin = `https://${productHostname}:${proxyPort}`;
  identity = await startIdentityServer(identityPort, publicOrigin);
  policyHistory = await startPolicyHistoryServer(policyHistoryPort, runtimeSearchEndpoint);
  const apiEnvironment = combinedAPIEnvironment({ apiDSN, postgresPort, identityPort, policyHistoryPort, apiPort, healthPort, publicOrigin });
  api = startChild(apiBinary, [], { env: apiEnvironment });
	try {
		await waitForHTTP(`http://127.0.0.1:${healthPort}/readyz`, 200);
	} catch (error) {
		if (api.exitCode === null && api.signalCode === null) {
			api.kill("SIGQUIT");
			await Promise.race([once(api, "exit"), delay(1_000)]);
		}
		throw new Error(`${error instanceof Error ? error.message : "API readiness failed"}; exit=${api.exitCode}; signal=${api.signalCode}: ${api.output()}`);
	}
  console.log("combined E2E: Go product and internal listeners ready");
  await waitForMaintenanceMetric(healthPort, /^zasp_reconciliation_maintenance_sample_valid 1$/m);
  await command(path.join(postgresBin, "psql"), [dsn, "-v", "ON_ERROR_STOP=1", "-c", "ALTER TABLE public.zasp_connector_effect_lane_scopes SET(autovacuum_enabled=false)"]);
  try {
    await waitForMaintenanceMetric(healthPort, /^zasp_reconciliation_maintenance_autovacuum_enabled\{table="zasp_connector_effect_lane_scopes"\} 0$/m);
  } finally {
    await command(path.join(postgresBin, "psql"), [dsn, "-v", "ON_ERROR_STOP=1", "-c", "ALTER TABLE public.zasp_connector_effect_lane_scopes RESET(autovacuum_enabled)"]);
  }
  await waitForMaintenanceMetric(healthPort, /^zasp_reconciliation_maintenance_autovacuum_enabled\{table="zasp_connector_effect_lane_scopes"\} 1$/m);
  console.log("combined E2E: actual API lifecycle sampled maintenance disable and recovery through private metrics");

  web = startChild(path.join(root, "node_modules", ".bin", "vinext"), ["start", "--port", String(webPort), "--hostname", "127.0.0.1"], { cwd: root });
  await waitForHTTP(`http://127.0.0.1:${webPort}/sign-in`, 200);
  console.log("combined E2E: built web server ready");

  const key = path.join(temporaryRoot, "tls.key");
  const certificate = path.join(temporaryRoot, "tls.crt");
	await command("openssl", ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", `/CN=${productHostname}`, "-addext", `subjectAltName=DNS:${productHostname},DNS:${recoveryHostname}`, "-keyout", key, "-out", certificate]);
	const recoveryCredentialFile = path.join(temporaryRoot, "recovery-api-token");
	await writeFile(recoveryCredentialFile, "production-e2e-product-token-with-at-least-32-bytes", { mode: 0o600 });
	await chmod(recoveryCredentialFile, 0o600);
  proxy = await startProxy(proxyPort, apiPort, webPort, key, certificate, dsn);
  await waitForHTTP(`${publicOrigin}/sign-in`, 200, true);

  const connectorAuthorizeOperation = "/api/v1/integrations/{id}/authorize";
  const connectorAuthorizePath = connectorAuthorizeOperation.replace("{id}", "pid_71000001-0000-4000-8000-000000000001");
  const connectorCallbackPath = "/api/v1/integrations/oauth/callback";
  const providerCallsBeforeRejections = identityOAuthStarts;
  const connectorCountsBeforeRejections = await connectorDurableCounts(dsn);
  const unauthorizedAuthorize = await requestHTTPSJSON(`${publicOrigin}${connectorAuthorizePath}`, {
    method: "POST",
    headers: { "content-type": "application/json", "idempotency-key": "connector-e2e-unauthorized-authorize" },
  }, "{}");
  assertRejectedConnectorResponse(unauthorizedAuthorize, 401, "authentication_required", "unauthorized connector authorization");
  const unauthorizedCallback = await requestHTTPSJSON(`${publicOrigin}${connectorCallbackPath}?code=connector-code-probe&state=connector-state-probe`, { method: "GET" });
  assertRejectedConnectorResponse(unauthorizedCallback, 401, "authentication_required", "unauthorized connector callback");
  const rejectedConnectorCounts = await connectorDurableCounts(dsn);
  assert.equal(rejectedConnectorCounts, connectorCountsBeforeRejections, "unauthorized connector requests wrote durable state");
  assert.equal(identityOAuthStarts, providerCallsBeforeRejections, "rejected connector requests unexpectedly started an identity/provider flow");
  console.log("combined E2E: unauthorized connector boundaries, no-store/no-referrer, and zero provider/AWS calls proven");

  const patHeaders = { authorization: "Bearer production-e2e-product-token-with-at-least-32-bytes", "content-type": "application/json", "idempotency-key": "production-e2e-pat-0001" };
  const patBody = JSON.stringify({ id: "policy-pat-e2e", name: "PAT E2E boundary", scope: "environment", trigger: "tool", conditions: [{ field: "action", operator: "equals", value: "read" }], action: "monitor", rollout: "draft", failure_mode: "open" });
  const patCreated = await requestHTTPSJSON(`${publicOrigin}/api/v1/policies`, { method: "POST", headers: patHeaders }, patBody);
  const patReplayed = await requestHTTPSJSON(`${publicOrigin}/api/v1/policies`, { method: "POST", headers: patHeaders }, patBody);
  assert.equal(patCreated.status, 201, `PAT create failed: ${JSON.stringify(patCreated)}; api=${api.output()}`);
  assert.equal(patReplayed.status, 201, `PAT replay failed: ${JSON.stringify(patReplayed)}`);
  assert.equal(patCreated.headers["x-mutation-receipt-id"], undefined);
  assert.equal(patReplayed.headers["x-mutation-receipt-id"], undefined);
  assert.deepEqual(patReplayed.body, patCreated.body);
  const patCounts = await command(path.join(postgresBin, "psql"), [dsn, "-At", "-c", `SELECT
    (SELECT count(*) FROM zasp_workflow_idempotency WHERE operation='createPolicy' AND idempotency_key='production-e2e-pat-0001'),
    (SELECT count(*) FROM zasp_workflow_audit WHERE operation='createPolicy' AND resource_id='policy-pat-e2e'),
    (SELECT count(*) FROM zasp_workflow_receipts WHERE operation='createPolicy' AND idempotency_key='production-e2e-pat-0001');`]);
  assert.equal(patCounts.stdout.trim(), "1|1|0", "PAT create/replay inserted a browser mutation receipt");
  console.log("combined E2E: PAT success, replay, and zero browser receipts proven");

  const patFindingID = "pid_30000002-0000-4000-8000-000000000002";
  const patFinding = await requestHTTPSJSON(`${publicOrigin}/api/v1/findings/${patFindingID}`, { method: "GET", headers: { authorization: patHeaders.authorization } });
  assert.equal(patFinding.status, 200);
  assert.match(String(patFinding.headers.etag), /^"[1-9][0-9]*"$/);
  const patRiskHeaders = { ...patHeaders, "idempotency-key": "production-e2e-risk-pat-0001", "if-match": String(patFinding.headers.etag) };
  const patRiskBody = JSON.stringify({ status: "under_review" });
  const patRiskUpdated = await requestHTTPSJSON(`${publicOrigin}/api/v1/findings/${patFindingID}`, { method: "PATCH", headers: patRiskHeaders }, patRiskBody);
  const patRiskReplayed = await requestHTTPSJSON(`${publicOrigin}/api/v1/findings/${patFindingID}`, { method: "PATCH", headers: patRiskHeaders }, patRiskBody);
  assert.equal(patRiskUpdated.status, 200, `PAT risk mutation failed: ${JSON.stringify(patRiskUpdated)}`);
  assert.deepEqual(patRiskReplayed.body, patRiskUpdated.body);
  assert.equal(patRiskUpdated.headers["x-mutation-receipt-id"], undefined);
  assert.equal(patRiskReplayed.headers["x-mutation-receipt-id"], undefined);
  const patRiskCounts = await command(path.join(postgresBin, "psql"), [dsn, "-At", "-c", `SELECT
    (SELECT count(*) FROM zasp_workflow_idempotency WHERE operation='updateFinding' AND idempotency_key='production-e2e-risk-pat-0001'),
    (SELECT count(*) FROM zasp_workflow_audit WHERE operation='updateFinding' AND resource_id='${patFindingID}'),
    (SELECT count(*) FROM zasp_workflow_receipts WHERE operation='updateFinding' AND idempotency_key='production-e2e-risk-pat-0001');`]);
  assert.equal(patRiskCounts.stdout.trim(), "1|1|0", "PAT risk mutation inserted a browser receipt");
  console.log("combined E2E: PAT risk mutation and zero browser receipts proven");

  const task4Public = await exercisePublicDiscoveryLifecycle(publicOrigin, dsn, patHeaders.authorization);
  assert.equal(task4Public.integrationID, task4DiscoveryIntegrationID);
  await exerciseTask4ProductionWorkerBoundaries(workerBinary, postgresPort, dsn);
  await exerciseTypedInventoryDiscoveryLifecycle(publicOrigin, dsn, postgresPort, workerE2EBinary, patHeaders.authorization, task4Public);

  const profile = path.join(temporaryRoot, "chrome-profile");
  browser = await startBrowser(profile, chromePort, `${publicOrigin}/api/v1/session/start?return_to=%2Fdiscovery%2Fassets`);
  let signedIn;
  try {
    signedIn = await waitForBrowserText(browser.cdp, /Support agent/);
  } catch (error) {
    throw new Error(`${error instanceof Error ? error.message : "browser sign-in failed"}: ${api.output()}`);
  }
  assert.equal(observedSessionCookie, true, "__Host-zasp_session was not issued through the combined origin");
  assert.match(signedIn, /Agents/);
  assert.match(signedIn, /Support agent/);
  assert.doesNotMatch(signedIn, /Product API unavailable|Sign-in failed/);
  assert.doesNotMatch(signedIn, /Recover committed operations|PAT E2E boundary/);
  console.log("combined E2E: browser callback, cookie, bootstrap, and durable data proven");
  const securityAgentCookie = await getBrowserSessionCookie(browser.cdp, publicOrigin);
  const securityAgentHeaders = { cookie: `__Host-zasp_session=${securityAgentCookie.value}`, "x-zasp-expected-scope": "pid_10000001-0000-4000-8000-000000000001/pid_10000002-0000-4000-8000-000000000002/pid_10000003-0000-4000-8000-000000000003" };
  const securityAgentPage = await requestHTTPSJSON(`${publicOrigin}/api/v1/security-agents?limit=50`, { method: "GET", headers: securityAgentHeaders });
  assert.equal(securityAgentPage.status, 200, `security agent public page failed: ${JSON.stringify(securityAgentPage)}`);
  assert.deepEqual(securityAgentPage.body, { items: [], page_info: { has_more: false, next_cursor: null } }, "security agent public page was not the exact empty scoped state");
  for (const target of ["/api/v1/security-agent-templates", "/api/v1/security-actions", "/api/v1/security-agent-runs?limit=100", "/api/v1/security-agent-approvals?limit=100"]) {
    const catalog = await requestHTTPSJSON(`${publicOrigin}${target}`, { method: "GET", headers: securityAgentHeaders });
    assert.equal(catalog.status, 200, `security agent catalog failed at ${target}: ${JSON.stringify(catalog)}`);
  }
  await assertTask4BrowserPublicState(browser.cdp, publicOrigin, task4Public.syncID);
  await assertTypedInventoryBrowserState(browser.cdp, publicOrigin);
  await assertTask6SensorBrowserState(browser.cdp, publicOrigin, dsn);
  const sharedSessionCookie = await getBrowserSessionCookie(browser.cdp, publicOrigin);
  const providerCallsBeforeScopedRejections = identityOAuthStarts;
  const scopedRejectionCountsBefore = (await connectorDurableCounts(dsn)).split("|").map(Number);
  const crossScopeState = "connector-cross-scope-state-0001";
  await seedCrossScopeConnectorAttempt(dsn, crossScopeState);
  const crossScopeCallback = await requestHTTPSJSON(`${publicOrigin}${connectorCallbackPath}?code=connector-cross-scope-code-0001&state=${crossScopeState}`, {
    method: "GET",
    headers: { cookie: `${sharedSessionCookie.name}=${sharedSessionCookie.value}` },
  });
  assertRejectedConnectorResponse(crossScopeCallback, 404, "not_found", "cross-scope connector callback");
  const crossScopeAuthorize = await browserConnectorAuthorizeRejection(
    browser.cdp,
    connectorAuthorizePath,
    "pid_10000001-0000-4000-8000-000000000001/pid_10000022-0000-4000-8000-000000000022/pid_10000023-0000-4000-8000-000000000023",
  );
  assertRejectedConnectorResponse(crossScopeAuthorize, 409, "scope_stale", "cross-scope connector authorization");
  const scopedRejectionCounts = await connectorDurableCounts(dsn);
  assert.equal(scopedRejectionCounts, [scopedRejectionCountsBefore[0] + 1, ...scopedRejectionCountsBefore.slice(1)].join("|"), "scope-bound connector rejections mutated their pending witness or created effects");
  assert.equal(identityOAuthStarts, providerCallsBeforeScopedRejections, "scope-bound connector rejections unexpectedly started a provider flow");
  console.log("combined E2E: callback and authorization scope boundaries rejected with zero provider/AWS calls");

  await setBrowserTabHeader(browser.cdp, "first");
  secondBrowserTab = await startBrowserTab(chromePort, `${publicOrigin}/`, sharedSessionCookie);
  await waitForBrowserText(secondBrowserTab, /Security overview/);
  await setBrowserTabHeader(secondBrowserTab, "second");
  await waitForBrowserSelectedOption(browser.cdp, "Authorized scope", "Production");
  await waitForBrowserSelectedOption(secondBrowserTab, "Authorized scope", "Production");
  scopeOverlapProof.delayNextFirstTabBootstrap = true;
  await selectBrowserOption(secondBrowserTab, "Authorized scope", "Staging");
  await waitForBrowserSelectedOption(secondBrowserTab, "Authorized scope", "Staging");
  await clickBrowserAria(browser.cdp, "Overview");
  await waitForBrowserText(browser.cdp, /Logging in/);
  await waitForScopeOverlap(() => scopeOverlapProof.delayedFirstTabBootstrap?.ready === true, "first-tab B bootstrap was not delayed");
  await selectBrowserOption(secondBrowserTab, "Authorized scope", "Production");
  try {
    await waitForBrowserSelectedOption(secondBrowserTab, "Authorized scope", "Production");
  } catch (error) {
    throw new Error(`${error instanceof Error ? error.message : "second-tab recovery failed"}; body=${JSON.stringify(await browserBodyText(secondBrowserTab))}; events=${JSON.stringify(scopeOverlapProof.events)}`);
  }
  assert.equal(scopeOverlapProof.secondTabBootstrapWhileFirstDelayed, true, "second-tab A bootstrap did not overlap the delayed first-tab B bootstrap");
  releaseDelayedFirstTabBootstrap();
  await waitForBrowserSelectedOption(browser.cdp, "Authorized scope", "Production");
  await waitForScopeOverlap(() => scopeOverlapProof.firstTabScopeStaleResponses >= 2, "first tab did not receive two scope_stale responses");
  const authoritativeScope = await browserBodyText(browser.cdp);
  assert.doesNotMatch(authoritativeScope, /Logging in|Product API unavailable/);
  await secondBrowserTab.dispose();
  secondBrowserTab = undefined;
  workflowPageRequests.policies.length = 0;
  workflowPageRequests.integrations.length = 0;
  console.log("combined E2E: actual two-tab delayed out-of-order ABA stale-scope recovery proven");

  riskPageRequests.findings.length = 0;
  riskPageRequests.attackPaths.length = 0;
  await navigateBrowser(browser.cdp, `${publicOrigin}/violations`);
  await waitForBrowserText(browser.cdp, /Production credential exposure 0102/);
  assert.equal(await browserCountAriaPrefix(browser.cdp, "Open Production credential exposure"), 102, "finding UI did not traverse exactly 102 stable IDs");
  assert.equal(riskPageRequests.findings.length, 2, "finding UI did not perform exactly two signed-keyset page requests");
  await assertResponsiveRiskLayout(browser.cdp, "Findings");
  await clickBrowserText(browser.cdp, "Production credential exposure 0001");
  await clickBrowserText(browser.cdp, "Evidence");
  const findingDetail = await waitForBrowserText(browser.cdp, /Public production input/);
  assert.match(findingDetail, /Public production input/);
  assert.match(findingDetail, /pid_70000001-0000-4000-8000-000000000001/);
  await clickBrowserText(browser.cdp, "Create ticket");
  await waitForBrowserText(browser.cdp, /Injected finding ticket response loss/);
  await clickBrowserText(browser.cdp, "Retry retained ticket creation");
  await waitForBrowserText(browser.cdp, /Ticket SEC-E2E-0001 created/);
  assert.equal(findingTicketRequests.length, 2, "finding ticket response-loss retry did not make exactly two bodyless requests");
  assert.match(findingTicketRequests[0].idempotencyKey, /^[A-Za-z0-9][A-Za-z0-9._:-]{15,127}$/);
  assert.equal(new Set(findingTicketRequests.map((request) => request.idempotencyKey)).size, 1, "finding ticket retry changed its idempotency key");
  assert.equal(new Set(findingTicketRequests.map((request) => request.ifMatch)).size, 1, "finding ticket retry changed If-Match");
  assert.equal(findingTicketRequests[0].ifMatch, '"1"');
  assert.equal(findingTicketRequests.every((request) => request.body === "" && request.contentType === ""), true, "finding ticket request was not bodyless");
  assert.equal(findingTicketRequests.every((request) => request.csrf.length >= 16 && request.expectedScope === "pid_10000001-0000-4000-8000-000000000001/pid_10000002-0000-4000-8000-000000000002/pid_10000003-0000-4000-8000-000000000003"), true, "finding ticket request lost browser CSRF or exact scope authority");
  assert.equal(findingTicketRequests.every((request) => request.origin === publicOrigin), true, "finding ticket request escaped the browser origin");
  await reloadBrowser(browser.cdp);
  await waitForBrowserText(browser.cdp, /Production credential exposure 0102/);
  await clickBrowserText(browser.cdp, "Production credential exposure 0001");
  await waitForBrowserText(browser.cdp, /Ticket SEC-E2E-0001 created/);
  assert.equal(findingTicketRequests.length, 2, "finding ticket reload emitted a duplicate delivery");
  console.log("combined E2E: finding ticket retained one idempotency key across retry and reload");
  await clickBrowserText(browser.cdp, "Mark under review");
  await waitForBrowserText(browser.cdp, /network error/);
  assert.equal(lostFindingResponseKeys.length, 1, "committed finding response was not interrupted exactly once");
  await command(path.join(postgresBin, "psql"), [dsn, "-v", "ON_ERROR_STOP=1", "-c", `UPDATE zasp_authorized_scopes SET permissions='["view","manage_workflows"]'::jsonb WHERE principal_id='pid_10000004-0000-4000-8000-000000000004' AND organization_id='pid_10000001-0000-4000-8000-000000000001' AND workspace_id='pid_10000002-0000-4000-8000-000000000002' AND environment_id='pid_10000003-0000-4000-8000-000000000003'; UPDATE zasp_product_sessions SET permissions='["view","manage_workflows"]'::jsonb WHERE principal_id='pid_10000004-0000-4000-8000-000000000004' AND revoked_at IS NULL;`]);
  await reloadBrowser(browser.cdp);
  const recoveredFinding = await waitForBrowserText(browser.cdp, /Recover committed operations/);
  assert.match(recoveredFinding, /Update Finding/);
  assert.match(recoveredFinding, /Production credential exposure 0001/);
  assert.equal(await browserHasInteractiveText(browser.cdp, /^(?:Mark under review|Accept risk…?|Retry retained finding update|Retry retained risk acceptance)$/i), false, "findings.write downgrade retained an interactive mutation or retry");
  const downgradedPatchCount = productAPIRequests.filter((request) => request.method === "PATCH" && request.path === "/api/v1/findings/pid_30000001-0000-4000-8000-000000000001").length;
  await delay(100);
  assert.equal(productAPIRequests.filter((request) => request.method === "PATCH" && request.path === "/api/v1/findings/pid_30000001-0000-4000-8000-000000000001").length, downgradedPatchCount, "capability downgrade emitted a hidden finding retry");
  riskRecoverySequence.length = 0;
  failNextRiskRecoveryRefetch = true;
  await clickBrowserText(browser.cdp, "Acknowledge recovered result");
  await waitForBrowserText(browser.cdp, /Injected authoritative refetch failure/);
  assert.match(await browserBodyText(browser.cdp), /Recover committed operations/);
  assert.equal(riskRecoverySequence.some((event) => event.startsWith("POST:")), false, "failed authoritative refetch still issued receipt ACK");
  await clickBrowserText(browser.cdp, "Acknowledge recovered result");
  await waitForBrowserMissing(browser.cdp, '[aria-label="Mutation recovery"]');
  const refetchIndex = riskRecoverySequence.findIndex((event) => event === "GET:200");
  const acknowledgementIndex = riskRecoverySequence.findIndex((event) => event === "POST:204");
  assert.ok(refetchIndex >= 0 && acknowledgementIndex > refetchIndex, `receipt ACK did not follow authoritative refetch: ${riskRecoverySequence.join(",")}`);
  await command(path.join(postgresBin, "psql"), [dsn, "-v", "ON_ERROR_STOP=1", "-c", `UPDATE zasp_authorized_scopes SET permissions='["view","manage_workflows","manage_findings"]'::jsonb WHERE principal_id='pid_10000004-0000-4000-8000-000000000004' AND organization_id='pid_10000001-0000-4000-8000-000000000001' AND workspace_id='pid_10000002-0000-4000-8000-000000000002' AND environment_id='pid_10000003-0000-4000-8000-000000000003'; UPDATE zasp_product_sessions SET permissions='["view","manage_workflows","manage_findings"]'::jsonb WHERE principal_id='pid_10000004-0000-4000-8000-000000000004' AND revoked_at IS NULL;`]);
  await reloadBrowser(browser.cdp);
  await waitForBrowserText(browser.cdp, /Production credential exposure 0102/);
  await clickBrowserText(browser.cdp, "Production credential exposure 0001");
  const recoveredDetail = await waitForBrowserText(browser.cdp, /version 2/i);
  assert.match(recoveredDetail, /under review/i);
  await clickBrowserText(browser.cdp, "Accept risk…");
  await fillBrowserLabel(browser.cdp, "Risk acceptance reason", "Accepted production exception");
  await clickBrowserText(browser.cdp, "Accept risk");
  const acceptedFinding = await waitForBrowserText(browser.cdp, /Accepted production exception/);
  assert.match(acceptedFinding, /accepted/i);
  const durableFinding = await command(path.join(postgresBin, "psql"), [dsn, "-At", "-c", `SELECT status || '|' || acceptance_reason || '|' || version || '|' ||
    (SELECT count(*) FROM zasp_workflow_receipts WHERE operation IN ('updateFinding','acceptFindingRisk') AND resource_id='pid_30000001-0000-4000-8000-000000000001' AND acknowledged_at IS NOT NULL)
    FROM zasp_risk_findings WHERE id='pid_30000001-0000-4000-8000-000000000001' AND organization_id='pid_10000001-0000-4000-8000-000000000001';`]);
  assert.equal(durableFinding.stdout.trim(), "accepted|Accepted production exception|3|2", "Finding status updated through committed-response recovery was not durable");
  await clickBrowserAria(browser.cdp, "Close");
  await waitForBrowserActive(browser.cdp, "Open Production credential exposure 0001");

  await navigateBrowser(browser.cdp, `${publicOrigin}/exposure/attack-paths`);
  await waitForBrowserText(browser.cdp, /pid_50000102-0000-4000-8000-000000000102/);
  assert.equal(await browserCountAriaPrefix(browser.cdp, "Open attack path"), 102, "attack-path UI did not traverse exactly 102 stable IDs");
  assert.equal(riskPageRequests.attackPaths.length, 2, "attack-path UI did not perform exactly two signed-keyset page requests");
  await assertResponsiveRiskLayout(browser.cdp, "Attack Paths");
  delayedRiskDetailResponses.length = 0;
  delayRiskDetailResponses = true;
  await clickBrowserAria(browser.cdp, "Open attack path pid_40000001-0000-4000-8000-000000000001");
  await waitForScopeOverlap(() => delayedRiskDetailResponses.length === 2 && delayedRiskDetailResponses.every((entry) => entry.ready), "attack-path detail responses were not captured");
  await waitForBrowserText(browser.cdp, /Loading path detail/);
  await clickBrowserText(browser.cdp, "Break options");
  await waitForBrowserText(browser.cdp, /Loading break options/);
  releaseRiskDetailResponse("path");
  await waitForBrowserAction(browser.cdp, `document.querySelector(".drawer__meta")?.textContent.includes("verified") === true`);
  const partialPathDetail = await browserBodyText(browser.cdp);
  assert.match(partialPathDetail, /Loading break options/);
  releaseRiskDetailResponse("options", { status: 503, body: JSON.stringify({ code: "dependency_unavailable", message: "Injected break-option failure", retryable: true, correlation_id: "pid_eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee" }) });
  const pathDetail = await waitForBrowserText(browser.cdp, /Injected break-option failure/);
  assert.doesNotMatch(pathDetail, /ticket|rerun|simulate/i);
  await clickBrowserText(browser.cdp, "Evidence");
  assert.match(await waitForBrowserText(browser.cdp, /Evidence ID/), /pid_70000001-0000-4000-8000-000000000001/, "Path evidence was not rendered");
  await clickBrowserAria(browser.cdp, "Close");

  delayedRiskDetailResponses.length = 0;
  delayRiskDetailResponses = true;
  await clickBrowserAria(browser.cdp, "Open attack path pid_40000001-0000-4000-8000-000000000001");
  await waitForScopeOverlap(() => delayedRiskDetailResponses.length === 2 && delayedRiskDetailResponses.every((entry) => entry.ready), "cancellable attack-path responses were not captured");
  await waitForBrowserText(browser.cdp, /Loading path detail/);
  await navigateBrowser(browser.cdp, `${publicOrigin}/violations`);
  await waitForBrowserText(browser.cdp, /Production credential exposure 0102/);
  await waitForScopeOverlap(() => delayedRiskDetailResponses.every((entry) => entry.closed), "route unmount did not abort both attack-path detail responses");
  assert.equal((await browserBodyText(browser.cdp)).includes("Attack path detail"), false, "late attack-path response remained visible after route unmount");
  delayRiskDetailResponses = false;
  delayedRiskDetailResponses.length = 0;
  await navigateBrowser(browser.cdp, `${publicOrigin}/exposure/attack-paths`);
  await waitForBrowserText(browser.cdp, /pid_50000102-0000-4000-8000-000000000102/);
  await selectBrowserOption(browser.cdp, "Authorized scope", "Staging");
  await waitForBrowserSelectedOption(browser.cdp, "Authorized scope", "Staging");
  await waitForBrowserText(browser.cdp, /pid_80000002-0000-4000-8000-000000000002/);
  assert.equal(await browserCountAriaPrefix(browser.cdp, "Open attack path"), 1, "scope switch retained production attack paths");
  await selectBrowserOption(browser.cdp, "Authorized scope", "Production");
  await waitForBrowserSelectedOption(browser.cdp, "Authorized scope", "Production");

	await navigateBrowser(browser.cdp, `${publicOrigin}/red-team/results`);
	const redTeamState = await waitForBrowserText(browser.cdp, /No Red Team tests in this scope/);
	assert.match(redTeamState, /No Red Team runs in this scope/);
	console.log("combined E2E: tenant-scoped Red Team route loaded through isolated Security Agent API authority");
	await exerciseRuntimeSessionReads(browser.cdp, dsn);
	await exerciseRuntimeConfidenceDisplay(browser.cdp, dsn);
	await exerciseWorkerMixedEvidence(browser.cdp, dsn, chromePort, publicOrigin);
	await exerciseRedTeamRecommendations(browser.cdp, dsn);

	const hiddenRequestStart = productAPIRequests.length;
	for (const hiddenPath of ["/reports", "/guardrails/dashboard", "/prompt-hardening"]) {
    await navigateBrowser(browser.cdp, `${publicOrigin}${hiddenPath}`);
    await waitForBrowserText(browser.cdp, /Security overview/);
    assert.equal(new URL(await browserCurrentURL(browser.cdp)).pathname, "/", `hidden route was not canonicalized: ${hiddenPath}`);
  }
  const hiddenRequests = productAPIRequests.slice(hiddenRequestStart).map((request) => request.path);
  assert.equal(hiddenRequests.some((requestPath) => /red-team|attack-lab|reports|guardrails|prompt-hardening|ai|tickets/i.test(requestPath)), false);
  console.log("combined E2E: hidden risk-adjacent routes canonicalized without hidden API calls");

  const browserPersistence = await browserStorageHistoryAndCaches(browser.cdp);
  assert.deepEqual(browserPersistence.local, {});
  assert.deepEqual(browserPersistence.session, {});
  assert.deepEqual(browserPersistence.cacheKeys, []);
  assert.deepEqual(browserPersistence.indexedDatabases, []);
  assert.doesNotMatch(JSON.stringify(browserPersistence), /Accepted production exception|zasp_pat_|pid_30000001/);
  assert.equal(productAPIRequests.every((request) => request.path.startsWith("/api/v1/") && request.host === new URL(publicOrigin).host), true, "a product API request escaped the TLS same-origin /api/v1 boundary");
  console.log("combined E2E: risk pagination, detail, recovery, acceptance, and persistence proven");

  await navigateBrowser(browser.cdp, `${publicOrigin}/policies`);
  await waitForBrowserText(browser.cdp, /1001 total/);
  await filterBrowserPolicies(browser.cdp, "Paged policy 1000");
  await waitForBrowserText(browser.cdp, /1 of 1001 match/);
  assert.equal(await browserCountAriaPrefix(browser.cdp, "Open "), 1, "policy filter did not find the exact record from the final page");
  assert.equal(workflowPageRequests.policies.length, 11, "policy UI pagination requested an extra or missing page");
  await clickBrowserText(browser.cdp, "Create policy");
  await clickBrowserText(browser.cdp, "Save draft");
  await waitForBrowserText(browser.cdp, /exact operation and idempotency key are retained/);
  await reloadBrowser(browser.cdp);
  const recoveredMutation = await waitForBrowserText(browser.cdp, /Recover committed operations/);
  assert.match(recoveredMutation, /Create Policy/);
  assert.match(recoveredMutation, /Committed resource\s+policy-production/);
  assert.equal(await browserTextControlDisabled(browser.cdp, "Create policy"), true, "reloaded create was enabled before receipt reconciliation");
  await clickBrowserText(browser.cdp, "Acknowledge recovered result");
  await filterBrowserPolicies(browser.cdp, "policy-production");
  await waitForBrowserText(browser.cdp, /Production runtime policy/);
  assert.equal(lostPolicyResponseKeys.length, 2);
  assert.equal(new Set(lostPolicyResponseKeys).size, 1, "two lost browser responses changed idempotency key");
  const durableCounts = await command(path.join(postgresBin, "psql"), [dsn, "-At", "-c", `SELECT
    (SELECT count(*) FROM zasp_workflow_records WHERE kind='policy' AND id='policy-production'),
    (SELECT count(*) FROM zasp_workflow_idempotency WHERE operation='createPolicy'),
    (SELECT count(*) FROM zasp_workflow_audit WHERE operation='createPolicy'),
    (SELECT count(*) FROM zasp_workflow_receipts WHERE operation='createPolicy');`]);
  assert.equal(durableCounts.stdout.trim(), "1|2|2|1", "full reload recovery duplicated durable workflow state");
  await clickBrowserAria(browser.cdp, "Open Production runtime policy");
  await waitForBrowserText(browser.cdp, /Close policy details/);
	await clickBrowserText(browser.cdp, "Runtime decisions");
	await waitForBrowserText(browser.cdp, /pid_78000004-0000-4000-8000-000000000004/);
	await clickBrowserText(browser.cdp, "Test");
	await clickBrowserText(browser.cdp, "Simulate against runtime history");
	await waitForBrowserText(browser.cdp, /1 matched historical actions · 0 would block/);
  assert.equal(policyHistoryRequests.filter((request) => request.method === "POST" && request.path === "/zasp-runtime-events-v1/_search").length, 1, "policy simulation did not perform exactly one bounded history query");
  injectLaterReceiptOnNextAcknowledgement = true;
  await clickBrowserText(browser.cdp, "Rollout");
  await clickBrowserText(browser.cdp, "Roll to monitor");
  await waitForBrowserText(browser.cdp, /Policy is monitor\. Audit pid_/);
  const laterRecovery = await waitForBrowserText(browser.cdp, /Second-tab committed policy/);
  assert.match(laterRecovery, /Recover committed operations/);
  assert.equal(await browserTextControlDisabled(browser.cdp, "Enforce policy"), true, "later receipt did not keep mutations locked");
  await clickBrowserText(browser.cdp, "Acknowledge recovered result");
  await waitForBrowserMissing(browser.cdp, '[aria-label="Mutation recovery"]');

  await seedExpiringReceipt(dsn);
  await reloadBrowser(browser.cdp);
  const expiringRecovery = await waitForBrowserText(browser.cdp, /Expiry-race committed policy/);
  assert.match(expiringRecovery, /Recover committed operations/);
  expireNextReceiptBeforeAcknowledgement = true;
  await clickBrowserText(browser.cdp, "Acknowledge recovered result");
  await waitForBrowserMissing(browser.cdp, '[aria-label="Mutation recovery"]');
  assert.equal(await waitForBrowserControlDisabled(browser.cdp, "Create policy", false), false, "expired receipt left workflow mutations locked");
  await filterBrowserPolicies(browser.cdp, "policy-production");
  await clickBrowserAria(browser.cdp, "Open Production runtime policy");
  await clickBrowserText(browser.cdp, "Rollout");
  await clickBrowserText(browser.cdp, "Enforce policy");
  await waitForBrowserText(browser.cdp, /Policy is enforced\. Audit pid_/);

  const connectorUIRequestStart = productAPIRequests.length;
  const connectorPageStart = workflowPageRequests.integrations.length;
  await navigateBrowser(browser.cdp, `${publicOrigin}/connectors`);
  await waitForBrowserText(browser.cdp, /Durable connector configuration, provider authorization, and automatic inventory discovery/);
  await waitForBrowserText(browser.cdp, /Paged integration 1001/);
  assert.equal(await browserCountAriaPrefix(browser.cdp, "Open "), 1003, "integration UI did not show exactly 1001 paged and two revocation Nango integrations");
  assert.equal(workflowPageRequests.integrations.length - connectorPageStart, 11, "integration UI pagination requested an extra or missing page");
  await waitForBrowserText(browser.cdp, /No Nango integrations are available/);
  for (const label of ["Configure Amazon Web Services", "Configure Kubernetes", "Configure Generic Webhook", "Open Harness AWS discovery"]) {
    assert.equal(await browserHasAriaLabel(browser.cdp, label), false, `Native source appeared in the Nango-only directory: ${label}`);
  }
  console.log("combined E2E: browser Nango-only source directory and unconfigured catalog proven");
  await clickBrowserAria(browser.cdp, "Open Harness terminal revocation");
  await waitForBrowserText(browser.cdp, /Provider authorization controls are unavailable for this connector/);
  assert.equal(await browserHasInteractiveText(browser.cdp, /^Authorize Slack$/), false, "unavailable managed provider exposed an authorization side effect");
  assert.equal(connectorAuthorizationRequests.length, 0, "fail-closed provider unexpectedly reached the authorization boundary");
  assert.equal(productAPIRequests.slice(connectorUIRequestStart).some((request) => request.path === `/api/v1/integrations/${terminalRevocationIntegrationID}/authorize`), false, "fail-closed provider invoked connector authorization");
  assert.doesNotMatch(await browserBodyText(browser.cdp), /authorization_(?:url|attempt_id)|code_verifier|opaque-e2e-state/i);
  await waitForBrowserActive(browser.cdp, "Close");
  assert.equal(await browserDialogIsolation(browser.cdp), true, "active production modal did not isolate its background");
  await dispatchBrowserKey(browser.cdp, "Tab", { shift: true });
  await waitForBrowserActive(browser.cdp, "Delete integration");
  await dispatchBrowserKey(browser.cdp, "Tab");
  await waitForBrowserActive(browser.cdp, "Close");
  await dispatchBrowserKey(browser.cdp, "Escape");
  await waitForBrowserActive(browser.cdp, "Open Harness terminal revocation");
  console.log("combined E2E: keyboard focus trap and restoration proven");
  console.log("combined E2E: unavailable managed OAuth authority remained fail-closed with zero provider calls");

  const expectedProductionScope = "pid_10000001-0000-4000-8000-000000000001/pid_10000002-0000-4000-8000-000000000002/pid_10000003-0000-4000-8000-000000000003";
  const terminalDeleteStart = integrationDeleteRequests.length;
  await clickBrowserAria(browser.cdp, "Open Harness terminal revocation");
  await waitForBrowserText(browser.cdp, /Harness terminal revocation/);
  await clickBrowserText(browser.cdp, "Delete integration");
  const terminalPending = await waitForBrowserText(browser.cdp, /Provider revocation is pending/);
  await waitForScopeOverlap(() => integrationDeleteRequests.length >= terminalDeleteStart + 2, "malformed public 202 response replay was not observed");
  const terminalPendingRequests = integrationDeleteRequests.slice(terminalDeleteStart);
  assert.deepEqual(terminalPendingRequests.map((request) => request.status), [202, 202], "malformed public 202 response replay did not reach the real asynchronous response");
  assert.match(terminalPendingRequests[0].idempotencyKey, /^wf_[0-9a-f-]+$/);
  assert.equal(terminalPendingRequests[0].ifMatch, '"1"');
  assert.equal(new Set(terminalPendingRequests.map((request) => request.idempotencyKey)).size, 1, "same idempotency key + If-Match was not retained across malformed 202 response");
  assert.equal(new Set(terminalPendingRequests.map((request) => request.ifMatch)).size, 1, "same idempotency key + If-Match was not retained across malformed 202 response");
  assert.equal(await connectorRevocationWitness(dsn, terminalRevocationIntegrationID), "revoking|degraded|revoke:unknown|revoking|revoking|verified", "real DELETE 202 durable revoking receipt/effect state was incomplete");
  assert.match(terminalPending, /Harness terminal revocation[\s\S]*revoking/);
  assert.doesNotMatch(terminalPending, /Integration deleted/);
  assert.equal(await browserHasAriaLabel(browser.cdp, "Open Harness terminal revocation"), true, "202 removed the integration before terminal provider completion");
  assert.equal(await browserTextControlDisabled(browser.cdp, "Close"), true, "202 did not lock modal dismissal");
  assert.equal(await browserTextControlDisabled(browser.cdp, "Save changes"), true, "202 did not lock integration edits");
  assert.equal(await browserTextControlDisabled(browser.cdp, "Delete integration"), true, "202 did not lock a competing delete");
  assert.equal(await browserTextControlDisabled(browser.cdp, "Retry pending integration deletion"), true, "202 did not defer the retained exact retry until Retry-After elapsed");
  await delay(250);
  assert.equal(integrationDeleteRequests.length, terminalDeleteStart + 2, "202 Retry-After window emitted an early integration DELETE");
  await waitForBrowserControlDisabled(browser.cdp, "Retry pending integration deletion", false);
  console.log("combined E2E: real DELETE 202 durable revoking receipt and no premature deleted toast/removal proven");

  await completeHarnessConnectorRevocation(dsn, terminalRevocationIntegrationID);
  await clickBrowserText(browser.cdp, "Retry pending integration deletion");
  await waitForScopeOverlap(() => integrationDeleteRequests.length >= terminalDeleteStart + 3, "retained terminal DELETE was not sent");
  const terminalRequests = integrationDeleteRequests.slice(terminalDeleteStart);
  console.log(`combined E2E: retained terminal DELETE responses ${JSON.stringify(terminalRequests)}`);
  assert.deepEqual(terminalRequests.map((request) => request.status), [202, 202, 204]);
  assert.equal(new Set(terminalRequests.map((request) => request.idempotencyKey)).size, 1, "same idempotency key + If-Match changed before terminal 204");
  assert.equal(new Set(terminalRequests.map((request) => request.ifMatch)).size, 1, "same idempotency key + If-Match changed before terminal 204");
  await waitForBrowserText(browser.cdp, /Integration deleted\. Audit pid_/);
  await waitForBrowserAction(browser.cdp, `document.querySelector(${JSON.stringify('[aria-label="Open Harness terminal revocation"]')}) === null`);

  const reloadDeleteStart = integrationDeleteRequests.length;
  await clickBrowserAria(browser.cdp, "Open Harness reload revocation");
  await waitForBrowserText(browser.cdp, /Harness reload revocation/);
  await clickBrowserText(browser.cdp, "Delete integration");
  await waitForBrowserText(browser.cdp, /Provider revocation is pending/);
  await waitForScopeOverlap(() => integrationDeleteRequests.length >= reloadDeleteStart + 1, "reload integration DELETE did not reach the product API");
  const reloadPendingRequest = integrationDeleteRequests[reloadDeleteStart];
  assert.equal(reloadPendingRequest.status, 202);
  assert.match(reloadPendingRequest.idempotencyKey, /^wf_[0-9a-f-]+$/);
  assert.equal(reloadPendingRequest.ifMatch, '"1"');
  assert.equal(await connectorRevocationWitness(dsn, reloadRevocationIntegrationID), "revoking|degraded|revoke:unknown|revoking|revoking|verified", "reload DELETE did not durably stage revocation");
  await reloadBrowser(browser.cdp);
  const reloadRecovery = await waitForBrowserText(browser.cdp, /Recover committed operations/);
  assert.match(reloadRecovery, /Delete Integration[\s\S]*revoking/);
  assert.doesNotMatch(reloadRecovery, /Integration deleted/);
  await waitForBrowserAction(browser.cdp, `document.querySelector(${JSON.stringify('[aria-label="Open Harness reload revocation"]')})?.disabled === true`);
  assert.equal(await browserHasAriaLabel(browser.cdp, "Open Harness reload revocation"), true, "reload hid a still-revoking integration");
  await waitForBrowserAction(browser.cdp, `document.querySelector('[aria-label="Open Paged integration 1001"]')?.disabled === true`);
  console.log("combined E2E: reload revocation receipt remained locked and pending without a deleted claim");

  await completeHarnessConnectorRevocation(dsn, reloadRevocationIntegrationID);
  const reloadTerminal = await browserHarnessDirectIntegrationDeleteReplay(browser.cdp, reloadRevocationIntegrationID, reloadPendingRequest.idempotencyKey, reloadPendingRequest.ifMatch, expectedProductionScope);
  assert.equal(reloadTerminal.status, 204, `harness direct-public-API replay did not reach terminal 204: ${JSON.stringify(reloadTerminal)}`);
  assert.equal(reloadTerminal.body, "");
  await waitForScopeOverlap(() => integrationDeleteRequests.length >= reloadDeleteStart + 2, "harness direct-public-API replay was not observed at the public API");
  const reloadRequests = integrationDeleteRequests.slice(reloadDeleteStart);
  assert.deepEqual(reloadRequests.map((request) => request.status), [202, 204]);
  assert.equal(new Set(reloadRequests.map((request) => request.idempotencyKey)).size, 1, "same idempotency key + If-Match changed across reload");
  assert.equal(new Set(reloadRequests.map((request) => request.ifMatch)).size, 1, "same idempotency key + If-Match changed across reload");
  const integrationRefetchStart = workflowPageRequests.integrations.length;
  await clickBrowserText(browser.cdp, "Acknowledge recovered result");
  await waitForBrowserMissing(browser.cdp, '[aria-label="Mutation recovery"]');
  await waitForScopeOverlap(() => workflowPageRequests.integrations.length > integrationRefetchStart, "terminal recovery did not refetch integrations");
  await waitForBrowserAction(browser.cdp, `document.querySelector(${JSON.stringify('[aria-label="Open Harness reload revocation"]')}) === null`);
  assert.doesNotMatch(await browserBodyText(browser.cdp), /Integration deleted/);
  console.log("combined E2E: public 202-to-204 integration deletion and harness direct-public-API replay after reload proven; this is not frontend persistence");

  // Existing native webhooks remain readable and testable through the public API.
  // Its signed delivery protocol is independent of the Nango-only source picker.
  const webhookCookie = (await getBrowserSessionCookie(browser.cdp, publicOrigin)).value;
  const webhookRequest = await automaticLifecycleRequest(publicOrigin, webhookCookie, expectedProductionScope);
  const webhookCreated = await webhookRequest("/api/v1/integrations", "POST", {
    connector_key: "generic-webhook", name: "Generic Webhook",
    configuration: { destination_url: "https://hooks.customer.invalid/zasp", signing_secret_reference: "secret_ref_combined_e2e" },
  });
  assert.equal(webhookCreated.status, 201);
  const webhookPath = `/api/v1/integrations/${webhookCreated.body.id}`;
  const createdReadback = await webhookRequest(webhookPath);
  assert.deepEqual(createdReadback.body, webhookCreated.body);
  await webhookRequest(`/api/v1/workflow-mutation-receipts/${webhookCreated.headers["x-mutation-receipt-id"]}/acknowledge`, "POST", {});
  assert.equal((await webhookRequest(`${webhookPath}/delivery-status`)).status, 404);
  const webhookBootstrap = await webhookRequest("/api/v1/session/bootstrap");
  const deliveryHeaders = { cookie: `__Host-zasp_session=${webhookCookie}`, origin: publicOrigin, "content-type": "application/json",
    "Idempotency-Key": `webhook-${randomBytes(16).toString("hex")}`, "If-Match": createdReadback.headers.etag,
    "X-Zasp-Expected-Scope": expectedProductionScope, "X-CSRF-Token": webhookBootstrap.body.csrf_token, "X-Zasp-Fresh-Auth": "confirmed" };
  const testDelivery = () => requestHTTPSJSON(`${publicOrigin}${webhookPath}/test-delivery`, { method: "POST", headers: deliveryHeaders }, "{}");
  assert.equal((await testDelivery()).status, 503, "proxy did not drop the first delivery result");
  const replayedDelivery = await testDelivery();
  assert.equal(replayedDelivery.status, 200);
  assert.equal(replayedDelivery.body.signature_status, "unconfirmed");
  assert.equal(replayedDelivery.body.delivery_status, "failed");
  assert.equal(integrationWebhookTestRequests.length, 2, "webhook lost-response replay was not exercised");
  assert.equal(new Set(integrationWebhookTestRequests.map((item) => item.idempotencyKey)).size, 1, "webhook retry changed its idempotency key");
  assert.equal(new Set(integrationWebhookTestRequests.map((item) => item.auditID)).size, 1, "webhook retry changed its audit record");
  assert.equal(integrationWebhookTestRequests.every((item) => item.body === "{}" && item.ifMatch === '"1"' && item.csrf.length >= 16 && item.status === 200), true, "webhook test lost saved-configuration authority");
  const webhookDurability = await command(path.join(postgresBin, "psql"), [dsn, "-At", "-c", "SELECT count(*) || '|' || min(state) FROM zasp_integration_webhook_tests;"]);
  assert.equal(webhookDurability.stdout.trim(), "1|failed", "webhook failure was not durably retained once");
  await reloadBrowserPage(browser.cdp);
  await waitForBrowserText(browser.cdp, /Paged integration 1001/);
  assert.equal(await browserHasAriaLabel(browser.cdp, "Open Generic Webhook"), false);
  assert.deepEqual((await browserFetchJSON(browser.cdp, `${webhookPath}/delivery-status`, { "X-Zasp-Expected-Scope": expectedProductionScope })).body, replayedDelivery.body);
  assert.equal(integrationWebhookTestRequests.length, 2, "webhook status reload emitted another delivery");
  console.log("combined E2E: webhook delivery failure remained truthful and durable across lost response and reload");

  await navigateBrowser(browser.cdp, `${publicOrigin}/protect/security-agents`);
  await waitForBrowserText(browser.cdp, /Tenant-scoped response definitions/);
	await exerciseSecurityAgentAutomaticLifecycle(browser.cdp, workerE2EBinary, gatewayE2EBinary, apiBinary, apiEnvironment, healthPort, postgresPort, dsn, publicOrigin, actionPrivateKey);
	console.log("combined E2E: full-document receipt recovery, local integration, and automatic Security Agent authority proven");
	await exerciseTypedInventoryRetention(publicOrigin, dsn, postgresPort, workerE2EBinary, patHeaders.authorization);
	await navigateBrowser(browser.cdp, `${publicOrigin}/discovery/assets`);
	await waitForBrowserText(browser.cdp, /No records in this scope/);
	await exerciseProductionAttackLabLifecycle(browser.cdp, workerE2EBinary, postgresPort, dsn, publicOrigin);
	await runProductionRecoveryLifecycle(browser.cdp, agentsecctl, workerE2EBinary, postgresPort, dsn, publicOrigin, certificate, recoveryCredentialFile, expectedProductionScope);
	await exerciseMeasuredAPILoad(agentsecctl, publicOrigin, certificate, recoveryCredentialFile);
  if (process.env.ZASP_RECONCILIATION_API_LOAD_DIAGNOSTIC === "1") {
    await exerciseConcurrentRetirementLoad(dsn, healthPort, agentsecctl, publicOrigin, certificate, recoveryCredentialFile);
  }

  await navigateBrowser(browser.cdp, `${publicOrigin}/administration/identity-access`);
  const identityAccess = await waitForBrowserText(browser.cdp, /member-target-local/);
  await waitForBrowserAction(browser.cdp, `(() => {
    const label = [...document.querySelectorAll("label")].find(node => node.textContent.trim() === "Organization display name");
    return label?.querySelector("input")?.value === "E2E Organization";
  })()`);
  assert.match(identityAccess, /Enterprise identity[\s\S]*Configured/);
  assert.match(identityAccess, /Corporate SAML[\s\S]*active/);
  assert.match(identityAccess, /No SCIM connections/);
  await clickBrowserText(browser.cdp, "Test Corporate SAML");
  await waitForBrowserText(browser.cdp, /Corporate SAML connection is healthy/);
  await fillBrowserLabel(browser.cdp, "SSO display name", "E2E SSO");
  await clickBrowserText(browser.cdp, "Add SSO connection");
  assert.match(await waitForBrowserText(browser.cdp, /SSO connection created/), /E2E SSO/);
  await fillBrowserLabel(browser.cdp, "SCIM display name", "E2E SCIM");
  await clickBrowserText(browser.cdp, "Add SCIM connection");
  const scimCreated = await waitForBrowserText(browser.cdp, /Copy the SCIM bearer token now/);
  assert.match(scimCreated, /scim_bearer_token_e2e_only_copy_once/);
  await clickBrowserText(browser.cdp, "Hide token");
  await waitForBrowserTextMissing(browser.cdp, "scim_bearer_token_e2e_only_copy_once");
  const providerConnectionProof = await command(path.join(postgresBin, "psql"), [dsn, "-At", "-c", `SELECT concat_ws('|',
    (SELECT count(*) FROM zasp_identity_provider_connections WHERE organization_id='pid_10000001-0000-4000-8000-000000000001' AND connection_reference IN('saml-connection-e2e-created','scim-connection-e2e-created')),
    (SELECT count(*) FROM zasp_identity_provider_mutations WHERE organization_id='pid_10000001-0000-4000-8000-000000000001' AND state='completed' AND operation IN('createSSOConnection','createSCIMConnection','testSSOConnection')),
    (SELECT count(*) FROM zasp_identity_secret_reveal_grants WHERE organization_id='pid_10000001-0000-4000-8000-000000000001' AND acknowledged_at IS NULL AND ciphertext IS NOT NULL AND position(convert_to('scim_bearer_token_e2e_only_copy_once','UTF8') IN ciphertext)=0),
    (SELECT count(*) FROM zasp_identity_provider_mutations WHERE response::text LIKE '%scim_bearer_token_e2e_only_copy_once%')
  );`]);
  assert.equal(providerConnectionProof.stdout.trim(), "2|3|1|0", "SSO/SCIM mutations were not durably bound or retained a raw bearer credential");
  assert.deepEqual(stytchProviderRequests.map((request) => `${request.method} ${request.path}`).sort(), [
    "GET /v1/b2b/scim/organization-test-local/connection",
    "GET /v1/b2b/scim/organization-test-local/connection",
    "GET /v1/b2b/sso/organization-test-local",
    "GET /v1/b2b/sso/organization-test-local",
    "GET /v1/b2b/sso/organization-test-local",
    "GET /v1/b2b/sso/organization-test-local",
    "POST /v1/b2b/scim/organization-test-local/connection",
    "POST /v1/b2b/sso/saml/organization-test-local",
  ]);
	console.log("combined E2E: production SSO and SCIM browser workflow proven");
	assert.doesNotMatch(identityAccess, /Unpermitted environment/, "scope selector exposed an environment without an authorized-scope row");
	const identityAccessReauthenticationStarts = identityOAuthStarts;
	await command(path.join(postgresBin, "psql"), [dsn, "-v", "ON_ERROR_STOP=1", "-c", `UPDATE zasp_product_sessions SET authenticated_at=transaction_timestamp()-interval '10 minutes' WHERE principal_id='pid_10000004-0000-4000-8000-000000000004' AND revoked_at IS NULL;`]);
  await reloadBrowser(browser.cdp);
  const expiredFreshAuth = await waitForBrowserText(browser.cdp, /Fresh authentication expired/);
  assert.match(expiredFreshAuth, /Reauthenticate/);
  await clickBrowserAria(browser.cdp, "Manage member-target-local");
  assert.equal(await browserLabeledControlDisabled(browser.cdp, "Organization role"), true, "expired sign-in permitted a role change");
  assert.equal(await browserTextControlDisabled(browser.cdp, "Update role"), true, "fresh-auth-expired role mutation remained enabled");
  await clickBrowserAria(browser.cdp, "Close");
  await clickBrowserText(browser.cdp, "Reauthenticate");
  await waitForBrowserText(browser.cdp, /Continue through the configured identity provider/);
  await clickBrowserText(browser.cdp, "Continue to sign in");
  const reauthenticatedIdentity = await waitForBrowserText(browser.cdp, /member-target-local/);
  assert.doesNotMatch(reauthenticatedIdentity, /Fresh authentication expired/);
	assert.equal(identityOAuthStarts, identityAccessReauthenticationStarts + 1, "fresh reauthentication did not use the provider-faithful start/callback path exactly once");
  assert.match(await browserCurrentURL(browser.cdp), /\/administration\/identity-access$/);
  await clickBrowserAria(browser.cdp, "Manage member-target-local");
  await selectBrowserOption(browser.cdp, "Organization role", "Read only viewer");
  await waitForBrowserControlDisabled(browser.cdp, "Update role", false);
  await clickBrowserText(browser.cdp, "Update role");
  await waitForBrowserText(browser.cdp, /Member role updated; active sessions revoked/);
  const roleResult = await command(path.join(postgresBin, "psql"), [dsn, "-At", "-c", `SELECT role || '|' || (SELECT count(*) FROM zasp_product_sessions WHERE session_id='session-role-change-e2e' AND revoked_at IS NOT NULL) FROM zasp_identity_memberships WHERE principal_id='pid_10000005-0000-4000-8000-000000000005';`]);
  assert.equal(roleResult.stdout.trim(), "read_only_viewer|1", "member role and session revocation were not atomic");
  await exerciseStytchDeprovision(publicOrigin, dsn);
  await fillBrowserLabel(browser.cdp, "New workspace name", "E2E Workspace");
  await clickBrowserText(browser.cdp, "Create workspace");
  await waitForBrowserSelectedOption(browser.cdp, "Authorized workspace", "E2E Workspace");
  await waitForBrowserSelectedOption(browser.cdp, "Authorized environment", "Development");
  const onboardedScope = await command(path.join(postgresBin, "psql"), [dsn, "-At", "-c", `SELECT count(*) || '|' || count(environment.id) || '|' || count(scope.environment_id) || '|' || count(controls.environment_id) || '|' || count(payload.environment_id) FROM zasp_workspaces workspace JOIN zasp_environments environment ON environment.organization_id=workspace.organization_id AND environment.workspace_id=workspace.id JOIN zasp_authorized_scopes scope ON scope.organization_id=environment.organization_id AND scope.workspace_id=environment.workspace_id AND scope.environment_id=environment.id AND scope.principal_id='pid_10000004-0000-4000-8000-000000000004' JOIN zasp_data_controls controls ON controls.organization_id=environment.organization_id AND controls.workspace_id=environment.workspace_id AND controls.environment_id=environment.id JOIN zasp_core_payloads payload ON payload.organization_id=environment.organization_id AND payload.workspace_id=environment.workspace_id AND payload.environment_id=environment.id AND payload.operation='session_bootstrap:pid_10000004-0000-4000-8000-000000000004' WHERE workspace.name='E2E Workspace';`]);
  assert.equal(onboardedScope.stdout.trim(), "1|1|1|1|1", "workspace onboarding did not atomically create its first authorized environment and reload boundary");
  await fillBrowserLabel(browser.cdp, "New environment name", "E2E Development");
  await clickBrowserText(browser.cdp, "Create environment");
  await waitForBrowserSelectedOption(browser.cdp, "Authorized scope", "E2E Development");
  await waitForBrowserSelectedOption(browser.cdp, "Authorized environment", "E2E Development");
  const onboardedDevelopmentScope = await browserSelectedOptionValue(browser.cdp, "Authorized scope");
  assert.notEqual(onboardedDevelopmentScope, "pid_10000002-0000-4000-8000-000000000002/pid_10000003-0000-4000-8000-000000000003", "environment onboarding did not select its new scope");
  await waitForBrowserScope(browser.cdp, `pid_10000001-0000-4000-8000-000000000001/${onboardedDevelopmentScope}`);
  await selectBrowserOption(browser.cdp, "Authorized scope", "Production");
  await waitForBrowserSelectedOption(browser.cdp, "Authorized scope", "Production");
  await waitForBrowserSelectedOption(browser.cdp, "Authorized workspace", "Production Workspace");
  await waitForBrowserSelectedOption(browser.cdp, "Authorized environment", "Production");
  await waitForBrowserScope(browser.cdp, "pid_10000001-0000-4000-8000-000000000001/pid_10000002-0000-4000-8000-000000000002/pid_10000003-0000-4000-8000-000000000003");

  await navigateBrowser(browser.cdp, `${publicOrigin}/administration/api-access`);
  await waitForBrowserText(browser.cdp, /Create scoped automation credentials/);
  const seededTokenCount = await command(path.join(postgresBin, "psql"), [dsn, "-At", "-c", `SELECT count(*) || '|' || count(*) FILTER (WHERE revoked_at IS NULL) || '|' || count(*) FILTER (WHERE revoked_at IS NOT NULL) FROM zasp_product_api_tokens WHERE organization_id='pid_10000001-0000-4000-8000-000000000001';`]);
  assert.equal(seededTokenCount.stdout.trim(), "2|1|1", "identity deprovision did not preserve one revoked token while retaining the active administrator token");
  const browserTokenInventory = await browserFetchJSON(browser.cdp, "/api/v1/admin/api-tokens", {
    "X-Zasp-Expected-Scope": "pid_10000001-0000-4000-8000-000000000001/pid_10000002-0000-4000-8000-000000000002/pid_10000003-0000-4000-8000-000000000003",
  });
  assert.equal(browserTokenInventory.status, 200, JSON.stringify(browserTokenInventory.body));
  assert.equal(browserTokenInventory.body.items.length, 2);
  assert.equal(browserTokenInventory.body.items.filter((item) => item.revoked_at === null).length, 1, "API token inventory omitted or duplicated the active administrator token");
  assert.equal(browserTokenInventory.body.items.filter((item) => item.revoked_at !== null).length, 1, "API token inventory omitted the deprovisioned member's revoked audit state");
  await waitForBrowserText(browser.cdp, /New credentials use the authenticated active scope/);
  assert.equal(await browserLabeledControlDisabled(browser.cdp, "Workspace ID"), null, "token create exposed an editable workspace ID");
  assert.equal(await browserLabeledControlDisabled(browser.cdp, "Environment ID"), null, "token create exposed an editable environment ID");

  await fillBrowserLabel(browser.cdp, "Token name", "Accessibility token");
  await clickBrowserText(browser.cdp, "Create API token");
  const accessibleTokenOutcome = await waitForBrowserText(browser.cdp, /Save API token|Create response was interrupted/);
  assert.match(accessibleTokenOutcome, /Save API token/, `accessible token create failed: ${JSON.stringify(administrationRequests.slice(-8))}`);
  await waitForBrowserActive(browser.cdp, "Close");
  assert.equal(await browserDialogIsolation(browser.cdp), true, "one-time token dialog did not isolate its background");
  await dispatchBrowserKey(browser.cdp, "Tab");
  await waitForBrowserActive(browser.cdp, "Copy token");
	await clickBrowserText(browser.cdp, "Copy token");
	assert.match(await waitForBrowserText(browser.cdp, /Token copied to clipboard|Copy failed/), /Token copied to clipboard|Copy failed/);
	const tokenDialogReauthenticationStarts = identityOAuthStarts;
	await command(path.join(postgresBin, "psql"), [dsn, "-v", "ON_ERROR_STOP=1", "-c", `UPDATE zasp_product_sessions SET authenticated_at=transaction_timestamp()-interval '10 minutes' WHERE principal_id='pid_10000004-0000-4000-8000-000000000004' AND revoked_at IS NULL;`]);
  await clickBrowserText(browser.cdp, "I saved it — destroy recovery copy");
  await waitForBrowserText(browser.cdp, /revealed token was cleared/);
  assert.doesNotMatch(await browserBodyText(browser.cdp), /zasp_pat_[A-Za-z0-9_-]{43}/, "fresh-auth expiry left a raw token in the document");
  assert.equal(await browserHasInteractiveText(browser.cdp, /^Copy token$/), false, "fresh-auth expiry left token copy enabled");
  await clickBrowserText(browser.cdp, "Reauthenticate");
  await waitForBrowserText(browser.cdp, /Continue through the configured identity provider/);
  await clickBrowserText(browser.cdp, "Continue to sign in");
  await waitForBrowserText(browser.cdp, /Created token/);
	assert.equal(identityOAuthStarts, tokenDialogReauthenticationStarts + 1, "token-dialog reauthentication did not use the provider-faithful flow exactly once");
  await clickBrowserText(browser.cdp, "Reveal token");
  await waitForBrowserText(browser.cdp, /Save API token/);
  await clickBrowserText(browser.cdp, "I saved it — destroy recovery copy");
  await waitForBrowserMissing(browser.cdp, '[aria-label="Save API token"]');
  await waitForBrowserControlDisabled(browser.cdp, "Create API token", false);

  await fillBrowserLabel(browser.cdp, "Token name", "E2E API token");
  lostTokenResponses.create = true;
  await clickBrowserText(browser.cdp, "Create API token");
  const tokenCreateOutcome = await waitForBrowserText(browser.cdp, /Create response was interrupted/);
  assert.match(tokenCreateOutcome, /Created token/, `lost create did not expose its durable grant: ${JSON.stringify(administrationRequests.slice(-12))}`);
  assert.equal(await browserLabeledControlDisabled(browser.cdp, "Token name"), true, "ambiguous create did not lock token inputs");
  assert.equal(await browserTextControlDisabled(browser.cdp, "Retry retained API token create"), true, "pending durable grant did not lock create retry");
  const createdTokenCounts = await command(path.join(postgresBin, "psql"), [dsn, "-At", "-c", `SELECT
    (SELECT count(*) FROM zasp_product_api_tokens WHERE organization_id='pid_10000001-0000-4000-8000-000000000001' AND name='E2E API token'),
    (SELECT count(*) FROM zasp_api_token_reveal_grants reveal_grant JOIN zasp_product_api_tokens token ON token.id=reveal_grant.token_id WHERE token.name='E2E API token' AND reveal_grant.operation='createAPIToken' AND reveal_grant.acknowledged_at IS NULL),
    (SELECT count(*) FROM zasp_admin_idempotency WHERE operation='createAPIToken' AND response->'token'->>'name'='E2E API token'),
    (SELECT count(*) FROM zasp_admin_audit audit JOIN zasp_product_api_tokens token ON token.id=audit.target_id WHERE token.name='E2E API token' AND audit.action='api_token.create');`]);
  assert.equal(createdTokenCounts.stdout.trim(), "1|1|1|1", "lost create response did not reconcile one token, grant, idempotency claim, and audit");
  const createGrant = (await command(path.join(postgresBin, "psql"), [dsn, "-At", "-c", `SELECT reveal_grant.grant_id FROM zasp_api_token_reveal_grants reveal_grant JOIN zasp_product_api_tokens token ON token.id=reveal_grant.token_id WHERE token.name='E2E API token' AND reveal_grant.operation='createAPIToken';`])).stdout.trim();
  lostTokenResponses.reveal = true;
  await clickBrowserText(browser.cdp, "Reveal token");
  await waitForBrowserText(browser.cdp, /API token reveal grant is unavailable or expired/);
  await clickBrowserText(browser.cdp, "Reveal token");
  await waitForBrowserText(browser.cdp, /Save API token/);
  await waitForBrowserActive(browser.cdp, "Close");
  const originalAPIToken = await waitForBrowserTextMatch(browser.cdp, /zasp_pat_[A-Za-z0-9_-]{43}/);
  assert.equal((await browserBodyText(browser.cdp)).match(/zasp_pat_[A-Za-z0-9_-]{43}/g)?.length, 1, "one-time token appeared outside its dialog");
  assert.doesNotMatch(await browserStorageAndHistoryText(browser.cdp), /zasp_pat_/, "one-time token entered browser storage or history");
  const originalTokenAccess = await requestHTTPSJSON(`${publicOrigin}/api/v1/agents`, { method: "GET", headers: { authorization: `Bearer ${originalAPIToken}` } });
  assert.equal(originalTokenAccess.status, 200);
  lostTokenResponses.acknowledge = true;
  await clickBrowserText(browser.cdp, "I saved it — destroy recovery copy");
  await waitForBrowserText(browser.cdp, /Acknowledgement failed/);
  assert.match(await browserBodyText(browser.cdp), /Save API token/);
  await clickBrowserText(browser.cdp, "I saved it — destroy recovery copy");
  await waitForBrowserMissing(browser.cdp, '[aria-label="Save API token"]');
  const destroyedCreateGrant = await command(path.join(postgresBin, "psql"), [dsn, "-At", "-c", `SELECT (acknowledged_at IS NOT NULL)::text || '|' || (ciphertext IS NULL)::text || '|' || (nonce IS NULL)::text || '|' || (authentication_tag IS NULL)::text || '|' || (SELECT count(*) FROM zasp_admin_audit WHERE action='api_token.reveal.acknowledge' AND metadata->>'grant_id'='${createGrant}') FROM zasp_api_token_reveal_grants WHERE grant_id='${createGrant}';`]);
  assert.equal(destroyedCreateGrant.stdout.trim(), "true|true|true|true|1", "ack retry did not atomically destroy the encrypted recovery copy exactly once");
  const revealAfterAck = await browserScopedMutationJSON(browser.cdp, `/api/v1/admin/api-token-reveal-grants/${createGrant}/reveal`, "POST", "pid_10000001-0000-4000-8000-000000000001/pid_10000002-0000-4000-8000-000000000002/pid_10000003-0000-4000-8000-000000000003");
  assert.equal(revealAfterAck.status, 404, "acknowledged API token could be replayed");

  lostTokenResponses.rotate = true;
  await clickBrowserAria(browser.cdp, "Rotate E2E API token");
  const tokenRotateOutcome = await waitForBrowserText(browser.cdp, /Rotate response was interrupted/);
  assert.match(tokenRotateOutcome, /Rotated token/);
  const rotateGrant = (await command(path.join(postgresBin, "psql"), [dsn, "-At", "-c", `SELECT reveal_grant.grant_id FROM zasp_api_token_reveal_grants reveal_grant JOIN zasp_product_api_tokens token ON token.id=reveal_grant.token_id WHERE token.name='E2E API token' AND reveal_grant.operation='rotateAPIToken';`])).stdout.trim();
  const restartReloadURL = await browserCurrentURL(browser.cdp);
  await stopChild(api);
  api = startChild(apiBinary, [], { env: apiEnvironment });
  await waitForHTTP(`http://127.0.0.1:${healthPort}/readyz`, 200);
  await navigateBrowser(browser.cdp, restartReloadURL);
  await waitForBrowserScope(browser.cdp, "pid_10000001-0000-4000-8000-000000000001/pid_10000002-0000-4000-8000-000000000002/pid_10000003-0000-4000-8000-000000000003");
  const restartPendingGrant = await waitForBrowserText(browser.cdp, /Rotated token/);
  assert.doesNotMatch(restartPendingGrant, /zasp_pat_/, "restart-pending reveal grant exposed a token before reveal");
  assert.equal(await browserTextControlDisabled(browser.cdp, "Create API token"), true, "restart-pending reveal grant did not lock token mutations");
  await clickBrowserText(browser.cdp, "Reveal token");
  await waitForBrowserTextMissing(browser.cdp, originalAPIToken);
  const rotatedAPIToken = await waitForBrowserTextMatch(browser.cdp, /zasp_pat_[A-Za-z0-9_-]{43}/);
  assert.notEqual(rotatedAPIToken, originalAPIToken);
  const oldTokenAccess = await requestHTTPSJSON(`${publicOrigin}/api/v1/agents`, { method: "GET", headers: { authorization: `Bearer ${originalAPIToken}` } });
  assert.equal(oldTokenAccess.status, 401, "old API token remained valid after rotation");
  const rotatedTokenAccess = await requestHTTPSJSON(`${publicOrigin}/api/v1/agents`, { method: "GET", headers: { authorization: `Bearer ${rotatedAPIToken}` } });
  assert.equal(rotatedTokenAccess.status, 200);
  await clickBrowserText(browser.cdp, "I saved it — destroy recovery copy");
  await waitForBrowserMissing(browser.cdp, '[aria-label="Save API token"]');
  const rotatedTokenCounts = await command(path.join(postgresBin, "psql"), [dsn, "-At", "-c", `SELECT
    (SELECT count(*) FROM zasp_product_api_tokens WHERE name='E2E API token'),
    (SELECT count(*) FROM zasp_admin_idempotency WHERE operation='rotateAPIToken' AND grant_id='${rotateGrant}'),
    (SELECT count(*) FROM zasp_admin_audit WHERE action='api_token.rotate' AND metadata->>'replacement_id' IS NOT NULL),
    (SELECT count(*) FROM zasp_api_token_reveal_grants WHERE grant_id='${rotateGrant}' AND acknowledged_at IS NOT NULL AND ciphertext IS NULL AND nonce IS NULL AND authentication_tag IS NULL);`]);
  assert.equal(rotatedTokenCounts.stdout.trim(), "2|1|1|1", "lost rotate/restart recovery duplicated or retained token/grant state");
  assert.equal(tokenMutationKeys.create.length, 2, "unexpected API token create request count");
  assert.equal(new Set(tokenMutationKeys.create).size, 2, "distinct token creates reused an idempotency key");
  assert.equal(tokenMutationKeys.rotate.length, 1, "lost rotate recovery sent a second mutation instead of reconciling its grant");
  const reloadedAPIInventory = await waitForBrowserText(browser.cdp, /E2E API token/);
  assert.doesNotMatch(reloadedAPIInventory, /zasp_pat_/, "one-time API token survived a browser reload");
  await waitForBrowserScope(browser.cdp, "pid_10000001-0000-4000-8000-000000000001/pid_10000002-0000-4000-8000-000000000002/pid_10000003-0000-4000-8000-000000000003");

  await seedInvestigationSession(dsn);
  await navigateBrowser(browser.cdp, `${publicOrigin}/investigate/sessions`);
  await waitForBrowserScope(browser.cdp, "pid_10000001-0000-4000-8000-000000000001/pid_10000002-0000-4000-8000-000000000002/pid_10000003-0000-4000-8000-000000000003");
  await clickBrowserText(browser.cdp, "Console logins");
  const investigation = await waitForBrowserText(browser.cdp, /Shell requested by E2E/);
  assert.match(investigation, /evidence-session-e2e/);
  await clickBrowserAria(browser.cdp, "Revoke session session-investigation-e2e");
  const sessionRevokeOutcome = await waitForBrowserText(browser.cdp, /Session revoked|Session could not be revoked/);
  assert.match(sessionRevokeOutcome, /Session revoked/, `administration requests: ${JSON.stringify(administrationRequests)}`);
  const revokedSession = await command(path.join(postgresBin, "psql"), [dsn, "-At", "-c", `SELECT (revoked_at IS NOT NULL)::text || '|' || version FROM zasp_product_sessions WHERE session_id='session-investigation-e2e';`]);
  assert.equal(revokedSession.stdout.trim(), "true|2");
	await waitForBrowserScope(browser.cdp, "pid_10000001-0000-4000-8000-000000000001/pid_10000002-0000-4000-8000-000000000002/pid_10000003-0000-4000-8000-000000000003");

	const auditInventory = await browserFetchJSON(browser.cdp, "/api/v1/audit-events?limit=100", {
		"X-Zasp-Expected-Scope": "pid_10000001-0000-4000-8000-000000000001/pid_10000002-0000-4000-8000-000000000002/pid_10000003-0000-4000-8000-000000000003",
	});
	assert.equal(auditInventory.status, 200, JSON.stringify(auditInventory.body));
	assert.equal(auditInventory.body.items.every((item) => Object.values(item.metadata).every((value) => typeof value === "string")), true, "public audit metadata escaped its string-only contract");
	const auditActions = new Set(auditInventory.body.items.map((item) => item.action));
	for (const action of ["session.revoke", "member.role.update", "api_token.create", "api_token.rotate", "identity.member.deprovision"]) assert.equal(auditActions.has(action), true, `public audit inventory omitted ${action}`);
	await navigateBrowser(browser.cdp, `${publicOrigin}/administration/audit-log`);
	await waitForBrowserScope(browser.cdp, "pid_10000001-0000-4000-8000-000000000001/pid_10000002-0000-4000-8000-000000000002/pid_10000003-0000-4000-8000-000000000003");
	await waitForBrowserAction(browser.cdp, `document.querySelector('select[aria-label="Authorized scope"]')?.value === "pid_10000002-0000-4000-8000-000000000002/pid_10000003-0000-4000-8000-000000000003"`);
	const auditSelectedScope = await browserSelectedOptionValue(browser.cdp, "Authorized scope");
	assert.equal(auditSelectedScope, "pid_10000002-0000-4000-8000-000000000002/pid_10000003-0000-4000-8000-000000000003", "audit target retained stale scope after server reconciliation");
  const auditLog = await waitForBrowserText(browser.cdp, /Revoke session/);
  assert.match(auditLog, /Update member role/);
  assert.match(auditLog, /Create API token/);
  assert.match(auditLog, /Rotate API token/);
  assert.match(auditLog, /Audit exports unavailable/);
  assert.equal(await browserHasInteractiveText(browser.cdp, /^Export$/i), false);
  await navigateBrowser(browser.cdp, `${publicOrigin}/compliance/evidence`);
  const compliance = await waitForBrowserText(browser.cdp, /Legacy evidence \(current freshness unavailable\)/);
  assert.match(compliance, /SOC 2/);
  console.log("combined E2E: release48 legacy disabled-service compatibility only; release56 acceptance runs in compliance mode");
  await navigateBrowser(browser.cdp, `${publicOrigin}/administration/data-retention`);
  const dataControls = await waitForBrowserText(browser.cdp, /production controls/);
  assert.match(dataControls, /metadata only/);
  assert.match(dataControls, /Data deletion unavailable/);
  if (auditBrowserMode) {
    const before = await browserFetchJSON(browser.cdp, "/api/v1/settings/data-controls", { "X-Zasp-Expected-Scope": "pid_10000001-0000-4000-8000-000000000001/pid_10000002-0000-4000-8000-000000000002/pid_10000003-0000-4000-8000-000000000003" });
    assert.equal(before.status, 200);
    const changedDays = before.body.retention_days === 31 ? 32 : 31;
    await fillBrowserLabel(browser.cdp, "Retention days", String(changedDays));
    await clickBrowserText(browser.cdp, "Save data controls");
    await waitForBrowserText(browser.cdp, /Data controls updated/);
    const after = await browserFetchJSON(browser.cdp, "/api/v1/settings/data-controls", { "X-Zasp-Expected-Scope": "pid_10000001-0000-4000-8000-000000000001/pid_10000002-0000-4000-8000-000000000002/pid_10000003-0000-4000-8000-000000000003" });
    assert.equal(after.status, 200);
    assert.equal(after.body.retention_days, changedDays); assert.equal(after.body.version, before.body.version + 1);
    assert.equal(after.body.collection_mode, before.body.collection_mode); assert.equal(after.body.deletion_enabled, before.body.deletion_enabled);
    await exerciseAuditBrowserAcceptance(browser.cdp, dsn, publicOrigin);
  }
  await navigateBrowser(browser.cdp, `${publicOrigin}/administration/external-data-flows`);
  const externalFlows = await waitForBrowserText(browser.cdp, /identity-provider/);
  assert.match(externalFlows, /degraded/);
  assert.doesNotMatch(externalFlows, /analytics|warehouse|support/i);
  await navigateBrowser(browser.cdp, `${publicOrigin}/administration/system-health`);
  const systemHealth = await waitForBrowserText(browser.cdp, /postgresql/);
  assert.match(systemHealth, /identity-provider/);
  assert.match(systemHealth, /Security plane degraded/);
  assert.match(systemHealth, /identity-provider\s+degraded/);
  assert.doesNotMatch(systemHealth, /Security plane healthy/, "configured provider remained falsely healthy without a live verifier");
  const tokenResponses = administrationRequests.filter((request) => request.path.includes("api-token"));
  assert.ok(tokenResponses.length >= 10, `missing token lifecycle requests: ${JSON.stringify(tokenResponses)}`);
  assert.equal(tokenResponses.every((request) => request.cacheControl === "no-store"), true, "API token response omitted cache-control no-store");
  console.log("combined E2E: production administration lifecycle and hidden provider/export mutations proven");

  await selectBrowserOption(browser.cdp, "Authorized scope", "Production");
  await waitForBrowserSelectedOption(browser.cdp, "Authorized scope", "Production");
  await waitForBrowserScope(browser.cdp, "pid_10000001-0000-4000-8000-000000000001/pid_10000002-0000-4000-8000-000000000002/pid_10000003-0000-4000-8000-000000000003");
  await waitForBrowserTextMissing(browser.cdp, "Switching scope…");
  await stopChild(api);
  api = startChild(apiBinary, [], { env: apiEnvironment });
  await waitForHTTP(`http://127.0.0.1:${healthPort}/readyz`, 200);
  await waitForBrowserScope(browser.cdp, "pid_10000001-0000-4000-8000-000000000001/pid_10000002-0000-4000-8000-000000000002/pid_10000003-0000-4000-8000-000000000003");
  await navigateBrowser(browser.cdp, `${publicOrigin}/violations`);
  await waitForBrowserScope(browser.cdp, "pid_10000001-0000-4000-8000-000000000001/pid_10000002-0000-4000-8000-000000000002/pid_10000003-0000-4000-8000-000000000003");
  await waitForBrowserSelectedOption(browser.cdp, "Authorized scope", "Production");
  await waitForBrowserText(browser.cdp, /Production credential exposure 0001/);
  await clickBrowserText(browser.cdp, "Production credential exposure 0001");
  assert.match(await waitForBrowserText(browser.cdp, /Accepted production exception/), /accepted/i);
  await clickBrowserAria(browser.cdp, "Close");
  await navigateBrowser(browser.cdp, `${publicOrigin}/exposure/attack-paths`);
  await clickBrowserAria(browser.cdp, "Open attack path pid_40000001-0000-4000-8000-000000000001");
  await clickBrowserText(browser.cdp, "Break options");
  await waitForBrowserText(browser.cdp, /Remove node/);
  await clickBrowserText(browser.cdp, "Evidence");
  await waitForBrowserText(browser.cdp, /pid_70000001-0000-4000-8000-000000000001/);
  await clickBrowserAria(browser.cdp, "Close");
  await navigateBrowser(browser.cdp, `${publicOrigin}/policies`);
  await filterBrowserPolicies(browser.cdp, "policy-production");
  const reloaded = await waitForBrowserText(browser.cdp, /Production runtime policy/);
  assert.match(reloaded, /Production runtime policy/);
  assert.doesNotMatch(reloaded, /Sign in to Zasp|Product API unavailable/);
  await clickBrowserAria(browser.cdp, "Open Production runtime policy");
  assert.match(await waitForBrowserText(browser.cdp, /Close policy details/), /enforced/);
  await navigateBrowser(browser.cdp, `${publicOrigin}/connectors`);
  await waitForBrowserText(browser.cdp, /Paged integration 1001/);
  assert.equal(await browserHasAriaLabel(browser.cdp, "Open Generic Webhook"), false);
	const reloadedSecurityAgentID = (await command(path.join(postgresBin, "psql"), [dsn, "-At", "-c", `SELECT definition_id FROM zasp_security_agent_definitions WHERE body->>'name'='Bounded response definition' AND deleted_at IS NULL;`])).stdout.trim();
	assert.match(reloadedSecurityAgentID, /^pid_[0-9a-f-]{36}$/);
	const reloadedSecurityAgentCookie = await getBrowserSessionCookie(browser.cdp, publicOrigin);
	const reloadedSecurityAgentHeaders = { cookie: `__Host-zasp_session=${reloadedSecurityAgentCookie.value}`, "x-zasp-expected-scope": "pid_10000001-0000-4000-8000-000000000001/pid_10000002-0000-4000-8000-000000000002/pid_10000003-0000-4000-8000-000000000003" };
	const reloadedSecurityAgentDefinition = await requestHTTPSJSON(`${publicOrigin}/api/v1/security-agents/${reloadedSecurityAgentID}`, { method: "GET", headers: reloadedSecurityAgentHeaders });
	const reloadedSecurityAgentActivation = await requestHTTPSJSON(`${publicOrigin}/api/v1/security-agents/${reloadedSecurityAgentID}/activation`, { method: "GET", headers: reloadedSecurityAgentHeaders });
	assert.equal(reloadedSecurityAgentDefinition.status, 200, `reloaded Security Agent definition failed: ${JSON.stringify(reloadedSecurityAgentDefinition)}`);
	assert.equal(reloadedSecurityAgentActivation.status, 200, `reloaded Security Agent activation failed: ${JSON.stringify(reloadedSecurityAgentActivation)}`);
	assert.equal(reloadedSecurityAgentDefinition.headers.etag, `"${reloadedSecurityAgentActivation.body.version}"`, "reloaded Security Agent definition and activation versions diverged");
  await navigateBrowser(browser.cdp, `${publicOrigin}/protect/security-agents`);
  await waitForBrowserText(browser.cdp, /Bounded response definition/);
  await clickBrowserAria(browser.cdp, "Open Bounded response definition");
  const persistedSecurityAgent = await waitForBrowserText(browser.cdp, /Resource version/);
  assert.match(persistedSecurityAgent, /Trigger\s+finding\s+Environments\s+pid_10000003-0000-4000-8000-000000000003\s+Autonomy\s+supervised/);
  await clickBrowserText(browser.cdp, "Simulate and run");
  assert.equal(await browserHasInteractiveText(browser.cdp, /^(?:Simulate plan|Start supervised run)$/i), true);
  assert.equal(await browserHasInteractiveText(browser.cdp, /^(?:Approve|Reject|Cancel run)$/i), false);
  await navigateBrowser(browser.cdp, `${publicOrigin}/administration/audit-log`);
  assert.match(await waitForBrowserText(browser.cdp, /Revoke session/), /Rotate API token/);
  await navigateBrowser(browser.cdp, `${publicOrigin}/compliance/evidence`);
  await waitForBrowserText(browser.cdp, /Legacy evidence \(current freshness unavailable\)/);
  console.log("combined E2E: API restart, browser reload, and durable local workflows proven");

  const denied = await browserFetchJSON(browser.cdp, "/api/v1/agents/pid_90000001-0000-4000-8000-000000000001", {
    "X-Zasp-Expected-Scope": "pid_10000001-0000-4000-8000-000000000001/pid_10000002-0000-4000-8000-000000000002/pid_10000003-0000-4000-8000-000000000003",
  });
  assert.equal(denied.status, 404);
  assert.equal(denied.body.code, "not_found");
  assert.doesNotMatch(JSON.stringify(denied.body), /Foreign tenant agent/);
  const deniedFinding = await browserFetchJSON(browser.cdp, "/api/v1/findings/pid_90000007-0000-4000-8000-000000000007", {
    "X-Zasp-Expected-Scope": "pid_10000001-0000-4000-8000-000000000001/pid_10000002-0000-4000-8000-000000000002/pid_10000003-0000-4000-8000-000000000003",
  });
  assert.equal(deniedFinding.status, 404);
  assert.equal(deniedFinding.body.code, "not_found");
  assert.doesNotMatch(JSON.stringify(deniedFinding.body), /Foreign tenant finding/);

  await navigateBrowser(browser.cdp, `${publicOrigin}/administration/identity-access`);
  const identityForGroupMapping = await waitForBrowserText(browser.cdp, /member-group-e2e/);
  if (/Fresh authentication expired/.test(identityForGroupMapping)) {
    await clickBrowserText(browser.cdp, "Reauthenticate");
    await waitForBrowserText(browser.cdp, /Continue through the configured identity provider/);
    await clickBrowserText(browser.cdp, "Continue to sign in");
    await waitForBrowserText(browser.cdp, /member-group-e2e/);
  }
  await fillBrowserLabel(browser.cdp, "Stytch SCIM group ID", identityGroupReference);
  await selectBrowserOption(browser.cdp, "Mapped role", "read only viewer");
  await fillBrowserLabel(browser.cdp, "Workspace ID", "pid_10000002-0000-4000-8000-000000000002");
  await fillBrowserLabel(browser.cdp, "Environment ID", "pid_10000003-0000-4000-8000-000000000003");
  await clickBrowserText(browser.cdp, "Save group mapping");
  await waitForBrowserText(browser.cdp, /Group mapping saved; affected sessions revoked/);

  nextIdentityLogin = "group";
  await navigateBrowser(browser.cdp, `${publicOrigin}/sign-in?return_to=%2F`);
  await waitForBrowserText(browser.cdp, /Sign in to Zasp[\s\S]*Continue through the configured identity provider/);
  await clickBrowserText(browser.cdp, "Continue to sign in");
  const groupOnlyHome = await waitForBrowserText(browser.cdp, /Security overview/);
  nextIdentityLogin = "admin";
	assert.doesNotMatch(groupOnlyHome, /Scope unavailable|Session unavailable|No product capabilities/);
	await waitForBrowserScope(browser.cdp, "pid_10000001-0000-4000-8000-000000000001/pid_10000002-0000-4000-8000-000000000002/pid_10000003-0000-4000-8000-000000000003");
	assert.doesNotMatch(await browserBodyText(browser.cdp), /Staging|Unpermitted environment/, "group-only session exposed an unmapped tenant scope");
  const staleForeignScope = await browserFetchJSON(browser.cdp, "/api/v1/agents", {
    "X-Zasp-Expected-Scope": "pid_90000001-0000-4000-8000-000000000001/pid_90000002-0000-4000-8000-000000000002/pid_90000003-0000-4000-8000-000000000003",
  });
  assert.equal(staleForeignScope.status, 409);
  assert.equal(staleForeignScope.body.code, "scope_stale");
  const foreignAgentFromGroupSession = await browserFetchJSON(browser.cdp, "/api/v1/agents/pid_90000001-0000-4000-8000-000000000001", {
    "X-Zasp-Expected-Scope": "pid_10000001-0000-4000-8000-000000000001/pid_10000002-0000-4000-8000-000000000002/pid_10000003-0000-4000-8000-000000000003",
  });
  assert.equal(foreignAgentFromGroupSession.status, 404);
  assert.equal(foreignAgentFromGroupSession.body.code, "not_found");
  const groupAuthorityProof = await command(path.join(postgresBin, "psql"), [dsn, "-At", "-c", `SELECT concat_ws('|',
    (SELECT count(*) FROM zasp_group_mappings WHERE organization_id='pid_10000001-0000-4000-8000-000000000001' AND group_reference='${identityGroupReference}' AND role='read_only_viewer' AND workspace_id='pid_10000002-0000-4000-8000-000000000002' AND environment_id='pid_10000003-0000-4000-8000-000000000003'),
    (SELECT count(*) FROM zasp_identity_member_groups WHERE organization_id='pid_10000001-0000-4000-8000-000000000001' AND principal_id='pid_10000007-0000-4000-8000-000000000007' AND group_reference='${identityGroupReference}'),
    (SELECT count(*) FROM zasp_authorized_scopes WHERE organization_id='pid_10000001-0000-4000-8000-000000000001' AND principal_id='pid_10000007-0000-4000-8000-000000000007'),
    (SELECT count(*) FROM zasp_product_sessions WHERE organization_id='pid_10000001-0000-4000-8000-000000000001' AND principal_id='pid_10000007-0000-4000-8000-000000000007' AND workspace_id='pid_10000002-0000-4000-8000-000000000002' AND environment_id='pid_10000003-0000-4000-8000-000000000003' AND permissions @> '["view"]'::jsonb AND revoked_at IS NULL)
  );`]);
  assert.equal(groupAuthorityProof.stdout.trim(), "1|1|0|1", "group-only login did not derive its exact tenant scope from the verified provider group");
  console.log("combined E2E: production SSO, SCIM, and group-mapping browser workflow proven");
  console.log("combined E2E: group-derived browser login scope and cross-tenant denial proven");

  const connectorForensics = await browserConnectorForensics(browser.cdp);
  assert.deepEqual(connectorForensics.local, {});
  assert.deepEqual(connectorForensics.session, {});
  assert.deepEqual(connectorForensics.cacheKeys, []);
  assert.deepEqual(connectorForensics.indexedDatabases, []);
  const connectorBrowserSurface = JSON.stringify({ connectorForensics, browserConsoleMessages });
  assert.doesNotMatch(connectorBrowserSurface, /zasp_pat_|scim_bearer_token|access_token|refresh_token|code_verifier|client_secret|authorization_url|authorization_attempt_id|connector-(?:code|state|cross-scope)|secret-test-local|ref:(?:github\/(?:client-secret|app-private-key)|okta\/client-secret)|MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY/i);
  assert.equal(connectorForensics.navigationHistory.some((entry) => /[?&](?:code|state)=/i.test(`${entry.url} ${entry.userTypedURL}`)), false, "connector code/state remained in browser navigation history");
  console.log("combined E2E: connector tokens, state, verifier, and secrets absent from DOM, URL/history, storage, caches, IndexedDB, and console");
  assert.deepEqual(browserConsoleErrors, [], `browser console/exception errors: ${JSON.stringify(browserConsoleErrors)}`);
  console.log("combined E2E: browser console and exception stream remained clean");
  assert.equal(proxyFailure, undefined, `proxy fixture failed: ${proxyFailure}`);
  console.log("combined E2E: live provider revocation NOT RUN; harness exercised only explicit external-provider completion simulation");
  console.log("combined E2E: live AWS/GitHub/Okta connector success remains typed external evidence");
  console.log("combined E2E: live AWS/Kubernetes/GitHub/Okta collection and managed SQS/S3/OpenSearch/Neo4j remain NOT RUN");

  console.log("production combined E2E passed: callback/cookie/bootstrap, risk pagination/recovery, administration, PAT/receipt recovery, responsive keyboard focus, durable restart/reload, tenant denial");
  }
  }
  }
} catch (error) {
  harnessFailure = error;
  if (complianceBrowserMode) emitComplianceBrowserPhaseFailure(compliancePhase,message=>console.error(message));
  throw error;
} finally {
  await finishBrowserHarness(cleanupController, harnessFailure);
}

async function finishBrowserHarness(cleanup, failure) {
  try {
    await cleanup.run();
  } catch (cleanupError) {
    if (failure) {
      throw new AggregateError([failure, cleanupError], "Browser harness and owned cleanup failed", { cause: failure });
    }
    throw cleanupError;
  } finally {
    cleanup.dispose();
  }
}

async function exerciseSignupMountedBrowser() {
  const [postgresPort, identityPort, authorizePort, policyHistoryPort, apiPort, healthPort, webPort, proxyPort, chromePort, fgaPort, fgaGrpcPort, temporalPort] =
    await Promise.all(Array.from({ length: 12 }, reservePort));
  const ambient = Object.fromEntries(Object.entries(process.env).filter(([key]) =>
    !/^(?:ZASP_|PG[A-Z]|OPENFGA_|TEMPORAL_|AWS_|DATABASE_PROVIDER$|SUPABASE_)/.test(key)));
  const dsn = user => `postgres://${user}@127.0.0.1:${postgresPort}/postgres?sslmode=disable`;
  const org = "pid_10000001-0000-4000-8000-000000000001";
  const foreign = "pid_90000001-0000-4000-8000-000000000001";
  const publicOrigin = `https://${productHostname}:${proxyPort}`;
  const original = { postgresPort, identityPort, policyHistoryPort, apiPort, healthPort, publicOrigin, ownedAmbient: ambient };
  const apiEnv = combinedAPIEnvironment({ ...original, apiDSN: dsn("zasp_svc_api") });
  apiEnv.ZASP_STYTCH_AUTHORIZE_URL = `https://127.0.0.1:${authorizePort}/v1/b2b/public/oauth/google/start`;
  apiEnv.ZASP_SECURITY_AGENT_POSTGRES_DSN = dsn("zasp_svc_security_agent_api");
  apiEnv.ZASP_APPROVAL_MAINTENANCE_POSTGRES_DSN = dsn("zasp_svc_approval_maintenance");

  const cluster = path.join(temporaryRoot, "signup-postgres");
  await command(path.join(postgresBin, "initdb"), ["-D", cluster, "--locale=C", "--encoding=UTF8", "--auth=trust", "--username=zasp_e2e"], { env: ambient });
  const pg = startChild(path.join(postgresBin, "postgres"), ["-D", cluster, "-h", "127.0.0.1", "-p", String(postgresPort), "-k", temporaryRoot], { env: ambient });
  await waitForOwnedSignupDependency(async () => (await command(path.join(postgresBin, "pg_isready"), ["-h", "127.0.0.1", "-p", String(postgresPort)], { env: ambient, reject: false })).status === 0, pg, "PostgreSQL");

  const fgaURL = `http://127.0.0.1:${fgaPort}`;
  const temporalAddress = `127.0.0.1:${temporalPort}`;
  const fgaToken = randomBytes(32).toString("hex");
  const fgaTokenFile = path.join(temporaryRoot, "signup-fga.token");
  const keyFiles = Object.fromEntries(["forward", "compensation", "approval"].map(key => [key, path.join(temporaryRoot, `signup-${key}.key`)]));
  await Promise.all([writeFile(fgaTokenFile, fgaToken, { flag: "wx", mode: 0o400 }), ...Object.values(keyFiles).map(file => writeFile(file, randomBytes(32), { flag: "wx", mode: 0o400 }))]);
  apiEnv.ZASP_APPROVAL_MAINTENANCE_KEY_FILE = keyFiles.approval;
  const fga = startChild("openfga", ["run"], { env: { ...ambient, OPENFGA_HTTP_ADDR: `127.0.0.1:${fgaPort}`, OPENFGA_GRPC_ADDR: `127.0.0.1:${fgaGrpcPort}`,
    OPENFGA_AUTHN_METHOD: "preshared", OPENFGA_AUTHN_PRESHARED_KEYS: fgaToken, OPENFGA_DATASTORE_ENGINE: "memory", OPENFGA_PLAYGROUND_ENABLED: "false", OPENFGA_METRICS_ENABLED: "false", OPENFGA_LOG_LEVEL: "warn" } });
  const temporal = startChild("temporal", ["server", "start-dev", "--ip", "127.0.0.1", "--port", String(temporalPort), "--headless", "--namespace", "signup-browser", "--log-level", "warn"], { env: ambient });
  await Promise.all([
    waitForOwnedSignupDependency(async () => (await fetch(`${fgaURL}/healthz`, { signal: AbortSignal.timeout(1000) })).ok, fga, "OpenFGA"),
    waitForOwnedSignupDependency(async () => (await command("temporal", ["operator", "namespace", "describe", "--address", temporalAddress, "--namespace", "signup-browser"], { env: ambient, reject: false, timeout: 5000 })).status === 0, temporal, "Temporal"),
  ]);
  const postFGA = async (target, body) => {
    const response = await fetch(fgaURL + target, { method: "POST", headers: { authorization: `Bearer ${fgaToken}`, "content-type": "application/json" }, body, signal: AbortSignal.timeout(5000) });
    assert.ok(response.ok, "local OpenFGA rejected signup test model setup");
    return response.json();
  };
  const { id: storeID } = await postFGA("/stores", JSON.stringify({ name: "signup-browser" }));
  const { authorization_model_id: modelID } = await postFGA(`/stores/${storeID}/authorization-models`, await readFile(path.join(platform, "authorization/model.json"), "utf8"));
  const runtimeEnvironment = {
    ZASP_RUNTIME_SERVICES_ENABLED: "true", ZASP_ENVIRONMENT: "test", ZASP_RUNTIME_SERVICES_TIMEOUT: "5s",
    ZASP_TEMPORAL_ADDRESS: temporalAddress, ZASP_TEMPORAL_NAMESPACE: "signup-browser", ZASP_TEMPORAL_TASK_QUEUE: "signup-browser-security-agent", ZASP_TEMPORAL_DISCOVERY_TASK_QUEUE: "signup-browser-discovery",
    ZASP_OPENFGA_URL: fgaURL, ZASP_OPENFGA_STORE_ID: storeID, ZASP_OPENFGA_MODEL_ID: modelID, ZASP_OPENFGA_TOKEN_FILE: fgaTokenFile,
  };
  const tools = [["agentsec-migrate", "./agentsec-migrate"], ["agentsec-api", "./agentsec-api"], ["zasp-authorization-reconcile", "./cmd/zasp-authorization-reconcile"]];
  for (const [name, source] of tools) {
    await command("go", ["build", "-p", "2", "-o", path.join(temporaryRoot, name), source], { cwd: platform, env: ambient, timeout: 300_000 });
  }
  const reconcile = path.join(temporaryRoot, "zasp-authorization-reconcile");
  const sql = async (statement, timeout) => (await command(path.join(postgresBin, "psql"), [dsn("zasp_operator"), "-X", "-qAt", "-v", "ON_ERROR_STOP=1", "-c", statement], { env: ambient, timeout })).stdout.trim();
  const projection = await installOwnedCurrent80({
    command, migrate: path.join(temporaryRoot, "agentsec-migrate"), reconcile, psql: path.join(postgresBin, "psql"), port: postgresPort,
    organization: org, foreignOrganization: foreign, identityEnvironment: apiEnv, runtimeEnvironment, keyFiles,
    seedCurrent: operatorDSN => seedCurrentComplianceIdentity(operatorDSN, { signup: true }),
  });
  await sql(`INSERT INTO public.zasp_integrations(organization_id,workspace_id,environment_id,id,kind,connector_version,display_name,state)
    SELECT '${org}','pid_10000002-0000-4000-8000-000000000002','pid_10000003-0000-4000-8000-000000000003',
           'pid_9400000'||n||'-0000-4000-8000-000000000001','github','1.0.0','Fixture source '||n,CASE WHEN n=5 THEN 'pending' ELSE 'active' END
    FROM generate_series(1,5) AS n;`);
  await projection.refresh(undefined, org);

  const fixture = createSignupBrowserProvider(publicOrigin);
  const handler = async (request, response) => {
    try {
      const handled = await fixture.handle(request, response, new URL(request.url, "http://127.0.0.1"), readBody);
      if (handled === false) { response.writeHead(404); response.end(); }
    } catch { response.writeHead(500); response.end(); }
  };
  const key = path.join(temporaryRoot, "signup-tls.key"), certificate = path.join(temporaryRoot, "signup-tls.crt");
  await command("openssl", ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", `/CN=${productHostname}`, "-addext", `subjectAltName=DNS:${productHostname},IP:127.0.0.1`, "-keyout", key, "-out", certificate], { env: ambient });
  identity = http.createServer(handler);
  identity.listen(identityPort, "127.0.0.1");
  await once(identity, "listening");
  const authorize = https.createServer({ key: await readFile(key), cert: await readFile(certificate) }, handler);
  mountedRuntimeProofs.push({ close: () => closeServer(authorize) });
  authorize.listen(authorizePort, "127.0.0.1");
  await once(authorize, "listening");
  policyHistory = await startPolicyHistoryServer(policyHistoryPort);
  proxy = await startProxy(proxyPort, apiPort, webPort, key, certificate, dsn("zasp_operator"));

  const discoveryKey = randomBytes(64).toString("base64url");
  const startProduct = async (signup, discovery = true) => {
    if (api) await stopChild(api);
    if (web) await stopChild(web);
    const flags = { ZASP_DEPLOYMENT_MODE: "saas", ZASP_DISCOVERY_SIGNIN_ENABLED: String(discovery), ZASP_PUBLIC_SIGNUP_ENABLED: String(signup) };
    api = startChild(path.join(temporaryRoot, "agentsec-api"), [], { env: {
      ...apiEnv, ...projection.environment, ...flags, DATABASE_PROVIDER: "postgres", ZASP_DISCOVERY_SESSION_KEY: discoveryKey,
    } });
    try { await waitForOwnedAPIStartup({ target: `http://127.0.0.1:${healthPort}/readyz`, child: api }); }
    catch (error) { emitComplianceAPIChildFailure(api.output(), message => console.error(message), error); throw error; }
    web = startChild(path.join(root, "node_modules/.bin/vinext"), ["start", "--port", String(webPort), "--hostname", "127.0.0.1"], { env: { ...ambient, ...flags } });
    await waitForHTTP(`http://127.0.0.1:${webPort}/sign-in`, 200);
  };

  const project = async organizationID => {
    assert.match(organizationID, /^pid_[a-f0-9-]{36}$/);
    await command(reconcile, ["-mode", "reconcile", "-organization", organizationID, "-limit", "1", "-timeout", "2m"],
      { env: { ...ambient, ...projection.environment, ZASP_POSTGRES_DSN: dsn("zasp_svc_outbox"), DATABASE_PROVIDER: "postgres" }, timeout: 130_000 });
  };
  await startProduct(true);
  browser = await startBrowser(path.join(temporaryRoot, "signup-profile"), chromePort, `${publicOrigin}/sign-in`);
  if (inventoryScaleMode) {
    await runMountedInventoryScaleJourney({ cdp: browser.cdp, publicOrigin, sql, project, browserConsoleErrors });
  } else {
    await runMountedSignupJourneys({ cdp: browser.cdp, publicOrigin, fixture, sql, project, startProduct, browserConsoleErrors, requestHTTPSJSON });
  }
}

async function waitForOwnedSignupDependency(check, child, name) {
  for (const deadline = Date.now() + 45_000; Date.now() < deadline && child.exitCode === null;) {
    try { if (await check()) return; } catch { /* The dependency may still be starting. */ }
    await delay(200);
  }
  throw new Error(`signup browser ${name} unavailable`);
}

async function exerciseSecurityAgentSimulationBrowser(configuration) {
  const { dsn, apiDSN, apiBinary, postgresPort, identityPort, policyHistoryPort, apiPort, healthPort, webPort, proxyPort, chromePort } = configuration;
  const publicOrigin = `https://${productHostname}:${proxyPort}`;
  const scope = "pid_10000001-0000-4000-8000-000000000001/pid_10000002-0000-4000-8000-000000000002/pid_10000003-0000-4000-8000-000000000003";
  const [organizationID, workspaceID, environmentID] = scope.split("/");
  const evidenceID = "pid_30000102-0000-4000-8000-000000000102";
  const predicate = `organization_id='${organizationID}' AND workspace_id='${workspaceID}' AND environment_id='${environmentID}'`;
  const sql = async statement => (await command(path.join(postgresBin, "psql"), [dsn, "-X", "-v", "ON_ERROR_STOP=1", "-At", "-c", statement])).stdout.trim();
  const digest = query => `(SELECT json_build_object('count',count(*),'digest',encode(digest(COALESCE(jsonb_agg(to_jsonb(row) ORDER BY to_jsonb(row)::text),'[]'::jsonb)::text,'sha256'),'hex')) FROM (${query}) row)`;
  const snapshot = async () => JSON.parse(await sql(`SELECT json_build_object(
    'raw_steps',(SELECT COALESCE(jsonb_agg(jsonb_build_object('run_id',step.run_id,'step_id',step.step_id,'digest',encode(digest(to_jsonb(step)::text,'sha256'),'hex')) ORDER BY step.run_id,step.step_id),'[]'::jsonb) FROM zasp_security_agent_steps step WHERE ${predicate}),
    'execution_runs',${digest(`SELECT * FROM zasp_security_agent_runs WHERE ${predicate} AND state<>'simulated'`)},
    'execution_steps',${digest(`SELECT step.* FROM zasp_security_agent_steps step WHERE ${predicate} AND NOT EXISTS(SELECT 1 FROM zasp_security_agent_runs run WHERE (run.organization_id,run.workspace_id,run.environment_id,run.run_id)=(step.organization_id,step.workspace_id,step.environment_id,step.run_id) AND run.state='simulated')`)},
    'approvals',${digest(`SELECT * FROM zasp_security_agent_approvals WHERE ${predicate}`)},
    'effects',${digest(`SELECT * FROM zasp_security_agent_effects WHERE ${predicate}`)},
    'target',${digest(`SELECT status,version FROM zasp_risk_findings WHERE ${predicate} AND id='${evidenceID}'`)})`));
  const executionCounts = value => ({ steps: value.execution_steps.count, approvals: value.approvals.count, effects: value.effects.count });
  identity = await startIdentityServer(identityPort, publicOrigin);
  policyHistory = await startPolicyHistoryServer(policyHistoryPort);
  api = startChild(apiBinary, [], { env: combinedAPIEnvironment({ apiDSN, postgresPort, identityPort, policyHistoryPort, apiPort, healthPort, publicOrigin }) });
  try { await waitForHTTP(`http://127.0.0.1:${healthPort}/readyz`, 200); }
  catch (error) { throw new Error(`simulation API startup failed: ${error.message}; ${api.output()}`, { cause: error }); }
  web = startChild(path.join(root, "node_modules", ".bin", "vinext"), ["start", "--port", String(webPort), "--hostname", "127.0.0.1"], { cwd: root });
  await waitForHTTP(`http://127.0.0.1:${webPort}/sign-in`, 200);
  const key = path.join(temporaryRoot, "simulation-tls.key"), certificate = path.join(temporaryRoot, "simulation-tls.crt");
  await command("openssl", ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", `/CN=${productHostname}`, "-addext", `subjectAltName=DNS:${productHostname},DNS:${recoveryHostname}`, "-keyout", key, "-out", certificate]);
  proxy = await startProxy(proxyPort, apiPort, webPort, key, certificate, dsn);
  await waitForHTTP(`${publicOrigin}/sign-in`, 200, true);
  browser = await startBrowser(path.join(temporaryRoot, "simulation-chrome-profile"), chromePort, "about:blank");
  const cdp = browser.cdp;
  await navigateBrowser(cdp, `${publicOrigin}/api/v1/session/start?return_to=%2Fprotect%2Fsecurity-agents`);
  await waitForBrowserScope(cdp, scope);
  await waitForBrowserText(cdp, /Tenant-scoped response definitions/);
  assert.equal(observedSessionCookie, true, "simulation browser did not receive callback cookie");
  await clickBrowserText(cdp, "Create Security Agent");
  await clickBrowserText(cdp, "Save Security Agent definition");
  await waitForBrowserText(cdp, /Bounded response definition/);
  await clickBrowserAria(cdp, "Open Bounded response definition");
  await clickBrowserText(cdp, "Validate definition");
  await waitForBrowserText(cdp, /Resource version 2/);
  const definitionID = await sql(`SELECT definition_id FROM zasp_security_agent_definitions WHERE ${predicate} AND body->>'name'='Bounded response definition' AND activation='validated' AND deleted_at IS NULL`);
  assert.match(definitionID, /^pid_[0-9a-f-]{36}$/);
  await clickBrowserText(cdp, "Simulate and run");
  await fillBrowserLabel(cdp, "Evidence ID", evidenceID);
  const simulationPath = `/api/v1/security-agents/${definitionID}/simulate`;
  let response, responseFailure;
  const responseIDs = new Map();
  await cdp.send("Network.enable");
  cdp.on("Network.responseReceived", event => {
    if (new URL(event.response.url).pathname === simulationPath) responseIDs.set(event.requestId, event.response.status);
  });
  cdp.on("Network.loadingFinished", event => {
    if (!responseIDs.has(event.requestId)) return;
    void cdp.send("Network.getResponseBody", { requestId: event.requestId }).then(value => {
      assert.equal(response, undefined, "multiple simulation responses received");
      const text = value.base64Encoded ? Buffer.from(value.body, "base64").toString("utf8") : value.body;
      assert.ok(Buffer.byteLength(text) <= 65536, "simulation response exceeded bound");
      response = { status: responseIDs.get(event.requestId), body: JSON.parse(text) };
    }).catch(error => { responseFailure = error; });
  });
  const before = await snapshot();
  const requestStart = productAPIRequests.length;
  await clickBrowserText(cdp, "Simulate plan");
  await waitForScopeOverlap(() => response !== undefined || responseFailure !== undefined, "actual simulation response missing");
  if (responseFailure) throw responseFailure;
  assert.equal(response.status, 200, `simulation API failed: ${JSON.stringify(response)}`);
  await waitForBrowserText(cdp, /Simulation only\. This does not execute the proposed steps\./);
  const projection = await cdp.send("Runtime.evaluate", { expression: `(() => {
    const result = document.querySelector('section[aria-label="Simulation result"]');
    if (!result) return null;
    const paragraphs = [...result.children].filter(node => node.tagName === 'P');
    return { evidence: [...result.querySelectorAll('ul[aria-label="Matched evidence"] > li')].map(node => node.textContent),
      steps: [...result.querySelectorAll('ol[aria-label="Proposed steps"] > li')].map(node => ({ action: node.children[0]?.textContent, authorization: node.children[1]?.textContent, approval: node.children[2]?.textContent, order: node.value })),
      notice: paragraphs[0]?.textContent, summary: paragraphs[1]?.textContent, metadata: paragraphs[2]?.textContent,
      controls: result.querySelectorAll('button, input, select, textarea, a, [role="button"]').length };
  })()`, returnByValue: true });
  const displayed = projection.result?.value;
  const after = await snapshot();
  const requests = productAPIRequests.slice(requestStart).map(({ method, path }) => ({ method, path }));
  console.log(`Security Agent simulation browser evidence: ${JSON.stringify({ scope, response, displayed, before, after, requests })}`);
  assertSecurityAgentSimulationProof({ response, displayed, before: executionCounts(before), after: executionCounts(after), requests, simulationPath });
  assert.deepEqual(response.body.matched_evidence_ids, [evidenceID], "simulation evidence authority changed");
  assert.equal(response.body.definition_id, definitionID);
  assert.match(response.body.run_id, /^pid_[0-9a-f-]{36}$/);
  const simulationSnapshot = async () => JSON.parse(await sql(`SELECT json_build_object(
    'run',(SELECT json_build_object('run_id',run_id,'definition_id',definition_id,'definition_version',definition_version,'state',state,'attempt',attempt,'has_lease',lease_owner IS NOT NULL OR lease_token IS NOT NULL OR lease_expires_at IS NOT NULL,'completed',completed_at IS NOT NULL) FROM zasp_security_agent_runs WHERE ${predicate} AND run_id='${response.body.run_id}'),
    'steps',(SELECT COALESCE(jsonb_agg(jsonb_build_object('run_id',run_id,'step_id',step_id,'index',step_index,'action',action_key,'authorization',authorization_result) ORDER BY step_index),'[]'::jsonb) FROM zasp_security_agent_steps WHERE ${predicate} AND run_id='${response.body.run_id}'))`));
  const simulation = await simulationSnapshot();
  const workerDSN = `postgres://zasp_e2e_security_agent_worker@127.0.0.1:${postgresPort}/postgres?sslmode=disable`;
  const claim = JSON.parse((await command(path.join(postgresBin, "psql"), [workerDSN, "-X", "-v", "ON_ERROR_STOP=1", "-At", "-c", "SELECT json_build_object('principal',current_user,'ready',zasp_security_agent_principal_ready('zasp_security_agent_worker'),'result',zasp_security_agent_claim_runs_v23('simulation-browser-proof','simulation-browser-proof-lease',30,1))"])).stdout.trim());
  const afterClaim = await snapshot();
  const afterClaimSimulation = await simulationSnapshot();
  console.log(`Security Agent simulation no-execution evidence: ${JSON.stringify({ raw_step_counts: { before: before.raw_steps.length, after: after.raw_steps.length, after_claim: afterClaim.raw_steps.length }, simulation, claim, afterClaim, afterClaimSimulation })}`);
  assertSecurityAgentSimulationDurability({ before, after, afterClaim, simulation, afterClaimSimulation, body: response.body, claim });
  if (securityAgentRunContextMode) {
    await exerciseSecurityAgentRunContextBrowser({ cdp, sql, scope, runID: response.body.run_id, evidenceID, snapshot, chromePort, publicOrigin });
  }
  assert.equal(policyHistoryRequests.some(request => request.path.startsWith("/zasp-runtime-sessions-")), false, "simulation mode attempted runtime search forwarding");
  assert.deepEqual(browserConsoleErrors, [], "simulation browser console errors");
  assert.equal(proxyFailure, undefined, `simulation proxy failed: ${proxyFailure}`);
  console.log("Security Agent simulation selected browser/API passed; live providers and production readiness NOT RUN");
}

async function exerciseSecurityAgentRunContextBrowser({ cdp, sql, scope, runID: simulationRunID, evidenceID, snapshot, chromePort, publicOrigin }) {
  // Real UI/API simulation supplies the plan/steps. Simulations are deliberately
  // excluded from execution reads, so seed a separate stopped display fixture.
  // Run, trigger, bound action arguments and receipt are owner-seeded, not a
  // paid planner execution. Simulation plans do not contain executable IDs/args.
  const [organizationID, workspaceID, environmentID] = scope.split("/");
  const artifacts = await mkdtemp(path.join(os.tmpdir(), "zasp-run-context-browser-"));
  await cdp.send("Emulation.setDeviceMetricsOverride", { width: 1440, height: 1000, deviceScaleFactor: 1, mobile: false });
  const runID = "pid_78000088-0000-4000-8000-000000000088";
  const source = `organization_id='${organizationID}' AND workspace_id='${workspaceID}' AND environment_id='${environmentID}' AND run_id='${simulationRunID}'`;
  await sql(`INSERT INTO zasp_security_agent_runs SELECT (jsonb_populate_record(NULL::zasp_security_agent_runs,to_jsonb(r)||jsonb_build_object('run_id','${runID}','trigger_id','${evidenceID}','state','needs_human','attempt',1))).* FROM zasp_security_agent_runs r WHERE ${source};
WITH fixture AS (
 SELECT p.*,p.plan||jsonb_build_object('goal','Owned run-context display acceptance fixture','steps',(
  SELECT jsonb_agg(raw||jsonb_build_object('step_id',s.step_id,'target_id','${evidenceID}','expected_version',1,'target_status','under_review','password','owned-action-argument-secret') ORDER BY s.step_index)
  FROM jsonb_array_elements(p.plan->'steps') raw JOIN zasp_security_agent_steps s
  ON (s.organization_id,s.workspace_id,s.environment_id,s.run_id,s.step_index)=(p.organization_id,p.workspace_id,p.environment_id,p.run_id,(raw->>'index')::integer)
 )) display_plan FROM zasp_security_agent_plans p WHERE ${source}
)
INSERT INTO zasp_security_agent_plans(organization_id,workspace_id,environment_id,run_id,definition_id,definition_version,trigger_digest,catalog_version,plan,plan_hash,expires_at)
SELECT organization_id,workspace_id,environment_id,'${runID}',definition_id,definition_version,trigger_digest,catalog_version,
display_plan,digest(convert_to(display_plan::text,'UTF8'),'sha256'),expires_at FROM fixture;
INSERT INTO zasp_security_agent_steps SELECT (jsonb_populate_record(NULL::zasp_security_agent_steps,to_jsonb(s)||jsonb_build_object('run_id','${runID}'))).* FROM zasp_security_agent_steps s WHERE ${source};
UPDATE zasp_security_agent_runs r SET plan_hash=p.plan_hash FROM zasp_security_agent_plans p WHERE (r.organization_id,r.workspace_id,r.environment_id,r.run_id)=(p.organization_id,p.workspace_id,p.environment_id,p.run_id) AND r.organization_id='${organizationID}' AND r.workspace_id='${workspaceID}' AND r.environment_id='${environmentID}' AND r.run_id='${runID}'`);
  const predicate = `organization_id='${organizationID}' AND workspace_id='${workspaceID}' AND environment_id='${environmentID}' AND run_id='${runID}'`;
  await sql(`INSERT INTO zasp_security_agent_trigger_receipts(organization_id,workspace_id,environment_id,definition_id,trigger_id,trigger_kind,trigger_version,trigger_digest,run_id)
SELECT organization_id,workspace_id,environment_id,definition_id,trigger_id,'finding',1,decode(repeat('c',64),'hex'),run_id FROM zasp_security_agent_runs WHERE ${predicate};
INSERT INTO zasp_security_agent_planner_receipts(organization_id,workspace_id,environment_id,run_id,attempt,input_digest,output_digest,outcome,model,policy_version,response)
SELECT organization_id,workspace_id,environment_id,run_id,1,decode(repeat('c',64),'hex'),decode(repeat('d',64),'hex'),'accepted','fixture-model','fixture-policy',jsonb_build_object('run_id',run_id,'plan_hash','sha256:'||encode(plan_hash,'hex'),'planner_summary','Review password=owned-fixture-secret before acting.') FROM zasp_security_agent_runs WHERE ${predicate}`);
  const detailPath = `/api/v1/security-agent-runs/${runID}`;
  let response, failure;
  const ids = new Map();
  cdp.on("Network.responseReceived", event => {
    if (new URL(event.response.url).pathname === detailPath) ids.set(event.requestId, event.response.status);
  });
  cdp.on("Network.loadingFinished", event => {
    if (!ids.has(event.requestId)) return;
    void cdp.send("Network.getResponseBody", { requestId: event.requestId }).then(value => {
      const text = value.base64Encoded ? Buffer.from(value.body, "base64").toString("utf8") : value.body;
      assert.ok(Buffer.byteLength(text) <= 65536, "run detail exceeded acceptance bound");
      assert.equal(text.includes("owned-fixture-secret"), false, "raw rationale credential leaked over HTTP");
      response = { status: ids.get(event.requestId), body: JSON.parse(text) };
    }).catch(error => { failure = error; });
  });
  const before = await snapshot();
  const start = productAPIRequests.length;
  for (const state of ["available", "withheld", "missing"]) {
    if (state === "withheld") await sql(`UPDATE zasp_security_agent_planner_receipts SET response=jsonb_set(response,'{planner_summary}',to_jsonb(repeat('x',501))) WHERE ${predicate}`);
    if (state === "missing") await sql(`DELETE FROM zasp_security_agent_planner_receipts WHERE ${predicate}`);
    response = undefined; failure = undefined;
    await reloadBrowserPage(cdp);
    await waitForBrowserScope(cdp, scope);
    await waitForBrowserText(cdp, new RegExp(runID));
    const navigation = await cdp.send("Runtime.evaluate", { expression: `(() => {
      const nav = document.querySelector('nav[aria-label="Main navigation"]');
      return [...nav.querySelectorAll('a')].map(link => {
        const box = link.getBoundingClientRect(), style = getComputedStyle(link);
        return { path: link.getAttribute('href'), current: link.getAttribute('aria-current'), top: box.top, bottom: box.bottom, height: box.height, background: style.backgroundColor };
      });
    })()`, returnByValue: true });
    const links = navigation.result?.value;
    assert.ok(Array.isArray(links) && links.length > 1, "production navigation is missing");
    for (let index = 0; index < links.length; index++) {
      assert.ok(links[index].height >= 36, "production navigation links lack full-height click targets");
      if (index) assert.ok(links[index].top >= links[index - 1].bottom, "production navigation links overlap or run together");
    }
    const current = links.filter(link => link.current === "page");
    assert.equal(current.length, 1);
    assert.equal(current[0].path, "/protect/security-agents");
    assert.notEqual(current[0].background, links.find(link => !link.current).background, "current production route has no visual selection");
    await clickBrowserAria(cdp, `Open run ${runID}`);
    await waitForScopeOverlap(() => response !== undefined || failure !== undefined, "run-context detail response missing");
    if (failure) throw failure;
    assert.equal(response.status, 200);
    assert.equal(response.body.action_details?.length, 1);
    assert.deepEqual(response.body.action_details[0].arguments, { target_id: evidenceID, expected_version: 1, target_status: "under_review" });
    assert.equal(response.body.action_details[0].result, null);
    assert.deepEqual(response.body.action_details[0].verification, { state: "unavailable", source: "none" });
    assert.equal(JSON.stringify(response.body).includes("owned-action-argument-secret"), false);
    const context = response.body.run_context;
    assert.equal(context?.trigger?.kind, "finding");
    assert.equal(context.trigger.version, 1);
    assert.ok(response.body.evidence_ids.includes(evidenceID));
    const summary = state === "available" ? "Review password=[REDACTED] before acting." : state === "withheld" ? "AI rationale was withheld by the redaction policy." : "No AI rationale is available for this run.";
    if (state === "missing") assert.equal(context.rationale, null);
    else {
      assert.equal(context.rationale.state, state);
      if (state === "available") assert.equal(context.rationale.summary, summary);
    }
    await clickBrowserText(cdp, "Execution");
    await clickBrowserText(cdp, "Evidence");
    await waitForBrowserText(cdp, new RegExp(summary.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")));
    await waitForBrowserAction(cdp, `(() => {
      const dialog = document.querySelector('[role="dialog"]');
      return !!dialog && getComputedStyle(dialog).opacity === '1'
        && dialog.getAnimations().every(animation => animation.playState === 'finished');
    })()`);
    const projection = await cdp.send("Runtime.evaluate", { expression: `(() => {
      const section = document.querySelector('section[aria-label="AI rationale"]');
      if (!section) return null;
      const root = section.closest('[role="dialog"]'), style = getComputedStyle(section);
      const heading = text => [...root.querySelectorAll('h3')].find(x => x.textContent === text);
      return { headings: [...root.querySelectorAll('h3')].map(x => x.textContent), rationale: section.querySelector('p:last-child')?.textContent,
        trigger: heading('Trigger')?.nextElementSibling?.textContent,
        evidence: [...(heading('Evidence records')?.nextElementSibling?.querySelectorAll('li') ?? [])].map(x => x.textContent),
        disclaimer: section.querySelector('.security-agent-rationale__disclaimer')?.textContent,
        steps: [...root.querySelectorAll('ol > li')].map(x => x.textContent),
        background: style.backgroundColor, border: style.borderLeftWidth, text: root.textContent };
    })()`, returnByValue: true });
    const displayed = projection.result?.value;
    assert.deepEqual(displayed?.headings, ["Trigger", "Plan", "Authorization and execution", "Evidence records", "AI rationale"]);
    assert.equal(displayed.rationale, summary);
    assert.equal(displayed.trigger, `${context.trigger.kind} · ${context.trigger.id} · version ${context.trigger.version}`);
    assert.deepEqual(displayed.evidence, response.body.evidence_ids);
    assert.equal(displayed.disclaimer, "AI-generated explanation. This does not authorize any action.");
    assert.deepEqual(displayed.steps, response.body.plan.steps.map(step => `${step.action} · ${step.authorization} · ${step.state}`));
    assert.equal(displayed.text.includes("owned-fixture-secret"), false);
    assert.equal(displayed.text.includes("owned-action-argument-secret"), false);
    assert.ok(displayed.text.includes(`Target: ${evidenceID}`));
    assert.ok(displayed.text.includes("Expected version: 1"));
    assert.ok(displayed.text.includes("Application verification unavailable"));
    assert.ok(displayed.background !== "rgba(0, 0, 0, 0)" || parseFloat(displayed.border) > 0, "rationale has no visual separation");
    const capture = await cdp.send("Page.captureScreenshot", { format: "png" });
    const screenshot = path.join(artifacts, `run-context-${state}.png`);
    await writeFile(screenshot, Buffer.from(capture.data, "base64"));
    console.log(`Run-context mounted browser: ${JSON.stringify({ state, runID, context, headings: displayed.headings, steps: displayed.steps, screenshot })}`);
    if (state === "available") {
      // Catch missing mounted links, wrong exact IDs/scope, and writes caused by
      // read-only navigation. Both directions use the actual API and database.
      const activityStart = productAPIRequests.length;
      await clickBrowserText(cdp, "Related records");
      for (const [label, route, entity] of [
        [`Open finding ${evidenceID}`, "/violations", evidenceID],
        [`Open run ${runID}`, "/protect/security-agents", runID],
        [`Open finding ${evidenceID}`, "/violations", evidenceID],
      ]) {
        await clickBrowserAria(cdp, label);
        await waitForBrowserAction(cdp, `location.pathname === ${JSON.stringify(route)} && new URLSearchParams(location.search).get('entity_id') === ${JSON.stringify(entity)}`);
        const location = await cdp.send("Runtime.evaluate", { expression: `({path:location.pathname,query:Object.fromEntries(new URLSearchParams(location.search))})`, returnByValue: true });
        assert.deepEqual(location.result?.value, { path: route, query: { entity_id: entity, organization_id: organizationID, workspace_id: workspaceID, environment_id: environmentID } });
        await waitForBrowserScope(cdp, scope);
        if (route === "/violations") await clickBrowserText(cdp, "Activity");
        if (route === "/protect/security-agents") await clickBrowserText(cdp, "Related records");
      }
      await waitForBrowserAction(cdp, `[...document.querySelectorAll('button')].some(button => button.getAttribute('aria-label') === ${JSON.stringify(`Open run ${runID}`)} && !button.disabled)`);
      const activityRequests = productAPIRequests.slice(activityStart);
      for (const required of [
        `/api/v1/findings/${evidenceID}`,
        `/api/v1/security-agent-activity/finding/${evidenceID}/runs`,
        `/api/v1/security-agent-runs/${runID}`,
        `/api/v1/security-agent-runs/${runID}/activity/finding`,
      ]) assert.ok(activityRequests.some(request => request.method === "GET" && request.path === required), `missing mounted activity read ${required}`);
      assert.ok(activityRequests.every(request => ["GET", "HEAD", "OPTIONS"].includes(request.method)), "activity links emitted a mutation");
      assert.deepEqual(await snapshot(), before, "activity links changed execution authority");
      const activityCapture = await cdp.send("Page.captureScreenshot", { format: "png" });
      const activityScreenshot = path.join(artifacts, "activity-finding-roundtrip.png");
      await writeFile(activityScreenshot, Buffer.from(activityCapture.data, "base64"));
      console.log(`Activity finding mounted roundtrip: ${JSON.stringify({ runID, evidenceID, scope, requests: activityRequests, screenshot: activityScreenshot, seededPrerequisites: true, providerExecution: false })}`);
      // Keep this CDP target: detail-response listeners belong to it and are
      // needed by the remaining rationale/approval checks in this same batch.
      await clickBrowserText(cdp, "Security agents");
      await waitForBrowserAction(cdp, `location.pathname === '/protect/security-agents' && location.search === ''`);
      await waitForBrowserScope(cdp, scope);
    }
  }
  assert.deepEqual(await snapshot(), before, "run-context reads changed execution authority");
  assert.ok(productAPIRequests.slice(start).every(request => ["GET", "HEAD", "OPTIONS"].includes(request.method)), "run-context display emitted a mutation");

  // Owner-seeded recorded outcomes and partial cleanup, not provider execution.
  // Complete the other two typed relation surfaces with explicit stopped-run
  // fixtures. No worker/provider execution or guessed generic evidence links.
  const linkedPath = (await sql(`SELECT path_id FROM zasp_risk_findings WHERE organization_id='${organizationID}' AND workspace_id='${workspaceID}' AND environment_id='${environmentID}' AND id='${evidenceID}'`)).trim();
  assert.match(linkedPath, /^pid_[0-9a-f-]{36}$/);
  const linkedSession = "pid_78000288-0000-4000-8000-000000000288";
  await sql(`INSERT INTO zasp_runtime_session_events(organization_id,workspace_id,environment_id,event_id,session_id,agent_id,confidence,source,event_class,action,title,evidence_id,event_time)
VALUES('${organizationID}','${workspaceID}','${environmentID}','pid_78000289-0000-4000-8000-000000000289','${linkedSession}','pid_78000290-0000-4000-8000-000000000290','exact','otlp','tool','invoke','Owned activity session fixture','pid_78000291-0000-4000-8000-000000000291',clock_timestamp())`);
  for (const [kind, triggerKind, entity, label, route, detailPath, linkedRun] of [
    ["attack_path", "attack_path", linkedPath, "attack path", "/exposure/attack-paths", `/api/v1/attack-paths/${linkedPath}`, "pid_78000292-0000-4000-8000-000000000292"],
    ["session", "runtime_decision", linkedSession, "session", "/investigate/sessions", `/api/v1/sessions/${linkedSession}`, "pid_78000293-0000-4000-8000-000000000293"],
  ]) {
    await sql(`INSERT INTO zasp_security_agent_runs SELECT (jsonb_populate_record(NULL::zasp_security_agent_runs,to_jsonb(r)||jsonb_build_object('run_id','${linkedRun}','trigger_id','${entity}','state','needs_human','plan_hash',NULL,'attempt',0))).* FROM zasp_security_agent_runs r WHERE ${source};
INSERT INTO zasp_security_agent_trigger_receipts(organization_id,workspace_id,environment_id,definition_id,trigger_id,trigger_kind,trigger_version,trigger_digest,run_id)
SELECT organization_id,workspace_id,environment_id,definition_id,trigger_id,'${triggerKind}',1,decode(repeat('a',64),'hex'),run_id FROM zasp_security_agent_runs WHERE organization_id='${organizationID}' AND workspace_id='${workspaceID}' AND environment_id='${environmentID}' AND run_id='${linkedRun}'`);
    const olderRuns = Array.from({ length: 20 }, (_, index) => `pid_780003${String(index).padStart(2, "0")}-0000-4000-8000-0000000003${String(index).padStart(2, "0")}`);
    if (kind === "session") {
      for (const [index, olderRun] of olderRuns.entries()) await sql(`INSERT INTO zasp_security_agent_runs SELECT (jsonb_populate_record(NULL::zasp_security_agent_runs,to_jsonb(r)||jsonb_build_object('run_id','${olderRun}','trigger_id','${entity}','state','needs_human','plan_hash',NULL,'attempt',0,'created_at','2000-01-01T00:00:00Z'))).* FROM zasp_security_agent_runs r WHERE ${source};
INSERT INTO zasp_security_agent_trigger_receipts(organization_id,workspace_id,environment_id,definition_id,trigger_id,trigger_kind,trigger_version,trigger_digest,run_id)
SELECT organization_id,workspace_id,environment_id,definition_id,trigger_id,'runtime_decision',${index + 2},decode(repeat('a',64),'hex'),run_id FROM zasp_security_agent_runs WHERE organization_id='${organizationID}' AND workspace_id='${workspaceID}' AND environment_id='${environmentID}' AND run_id='${olderRun}'`);
    }
    const relationSnapshot = async () => ({ execution: await snapshot(), runtime: JSON.parse(await sql(`SELECT jsonb_build_object('events',(SELECT jsonb_agg(to_jsonb(e) ORDER BY event_id) FROM zasp_runtime_session_events e WHERE organization_id='${organizationID}' AND workspace_id='${workspaceID}' AND environment_id='${environmentID}'),'summaries',(SELECT jsonb_agg(to_jsonb(s) ORDER BY id) FROM zasp_runtime_session_summaries s WHERE organization_id='${organizationID}' AND workspace_id='${workspaceID}' AND environment_id='${environmentID}'))`)) });
    const relationBefore = await relationSnapshot();
    const relationStart = productAPIRequests.length;
    await clickBrowserText(cdp, "Security agents");
    await reloadBrowserPage(cdp);
    await waitForBrowserScope(cdp, scope);
    await clickBrowserAria(cdp, `Open run ${linkedRun}`);
    await clickBrowserText(cdp, "Related records");
    for (const [button, expectedPath, expectedID] of [
      [`Open ${label} ${entity}`, route, entity],
      [`Open run ${linkedRun}`, "/protect/security-agents", linkedRun],
      [`Open ${label} ${entity}`, route, entity],
    ]) {
      await clickBrowserAria(cdp, button);
      await waitForBrowserAction(cdp, `location.pathname === ${JSON.stringify(expectedPath)} && new URLSearchParams(location.search).get('entity_id') === ${JSON.stringify(expectedID)}`);
      const location = await cdp.send("Runtime.evaluate", { expression: "Object.fromEntries(new URLSearchParams(location.search))", returnByValue: true });
      assert.deepEqual(location.result?.value, { entity_id: expectedID, organization_id: organizationID, workspace_id: workspaceID, environment_id: environmentID });
      await waitForBrowserScope(cdp, scope);
      if (expectedPath === "/exposure/attack-paths") await clickBrowserText(cdp, "Activity");
      if (expectedPath === "/protect/security-agents") await clickBrowserText(cdp, "Related records");
    }
    await waitForBrowserAction(cdp, `[...document.querySelectorAll('button')].some(button => button.getAttribute('aria-label') === ${JSON.stringify(`Open run ${linkedRun}`)} && !button.disabled)`);
    const requests = productAPIRequests.slice(relationStart);
    for (const required of [detailPath, `/api/v1/security-agent-runs/${linkedRun}`, ...(kind === "session" ? [`/api/v1/sessions/${entity}/events`] : []), `/api/v1/security-agent-activity/${kind}/${entity}/runs`, `/api/v1/security-agent-runs/${linkedRun}/activity/${kind}`]) {
      assert.ok(requests.some(request => request.method === "GET" && request.path === required), `missing mounted ${kind} read ${required}`);
    }
    assert.ok(requests.every(request => ["GET", "HEAD", "OPTIONS"].includes(request.method)), `${kind} navigation emitted a mutation`);
    assert.deepEqual(await relationSnapshot(), relationBefore, `${kind} navigation changed execution/runtime authority`);
    const capture = await cdp.send("Page.captureScreenshot", { format: "png" });
    const screenshot = path.join(artifacts, `activity-${kind}-roundtrip.png`);
    await writeFile(screenshot, Buffer.from(capture.data, "base64"));
    console.log(`Activity ${kind} mounted roundtrip: ${JSON.stringify({ runID: linkedRun, entity, scope, requests, screenshot, seededPrerequisites: true, providerExecution: false })}`);
    if (kind === "session") {
      const pageExpression = `[...document.querySelectorAll('.activity-records__list code')].map(code => code.textContent)`;
      const firstPage = [linkedRun, ...olderRuns.slice(1).reverse()];
      await waitForBrowserAction(cdp, `JSON.stringify(${pageExpression}) === ${JSON.stringify(JSON.stringify(firstPage))}`);
      await clickBrowserAria(cdp, "Next related page");
      await waitForBrowserAction(cdp, `JSON.stringify(${pageExpression}) === ${JSON.stringify(JSON.stringify([olderRuns[0]]))}`);
      await waitForBrowserAction(cdp, `document.querySelector('[aria-label="Next related page"]')?.disabled === true`);
      await clickBrowserAria(cdp, "Previous related page");
      await waitForBrowserAction(cdp, `JSON.stringify(${pageExpression}) === ${JSON.stringify(JSON.stringify(firstPage))}`);
      const validLocation = await browserCurrentURL(cdp);
      const wrongScopeStart = productAPIRequests.length;
      await cdp.send("Runtime.evaluate", { expression: `(() => { const url=new URL(location.href);url.searchParams.set('environment_id','pid_90000003-0000-4000-8000-000000000003');history.pushState({},'',url);dispatchEvent(new PopStateEvent('popstate')); })()` });
      await waitForBrowserText(cdp, /This activity link belongs to a different organization/);
      assert.equal((await browserBodyText(cdp)).includes(linkedRun), false, "wrong-scope location retained run data");
      assert.equal(productAPIRequests.slice(wrongScopeStart).some(request => request.path.startsWith('/api/v1/security-agent-activity/') || request.path.startsWith('/api/v1/sessions/')), false, "wrong-scope location issued an entity read");
      await cdp.send("Runtime.evaluate", { expression: "history.back()" });
      await waitForBrowserAction(cdp, `location.href === ${JSON.stringify(validLocation)}`);
      await waitForBrowserAction(cdp, `JSON.stringify(${pageExpression}) === ${JSON.stringify(JSON.stringify(firstPage))}`);
      const memberPredicate = `organization_id='${organizationID}' AND principal_id='pid_10000004-0000-4000-8000-000000000004'`;
      const membership = JSON.parse(await sql(`SELECT jsonb_build_object('role',role,'version',version) FROM zasp_identity_memberships WHERE ${memberPredicate}`));
      try {
        await sql(`UPDATE zasp_identity_memberships SET role='read_only_viewer',version=version+1 WHERE ${memberPredicate}`);
        const denied = await browserFetchJSON(cdp, `/api/v1/security-agent-activity/session/${entity}/runs?limit=20`, { "X-Zasp-Expected-Scope": scope });
        assert.equal(denied.status, 403, "revoked investigator retained relation access");
        assert.equal(JSON.stringify(denied.body).includes(linkedRun), false, "revoked relation disclosed a run");
        await reloadBrowserPage(cdp);
        await waitForBrowserScope(cdp, scope);
        await waitForBrowserAction(cdp, `(() => { const nav=document.querySelector('nav[aria-label="Main navigation"]');return !!nav && location.pathname==='/' && !!nav.querySelector('a[href="/"][aria-current="page"]') && !nav.querySelector('a[href="/investigate/sessions"]'); })()`);
        const revokedText = await browserBodyText(cdp);
        for (const id of [linkedRun, ...olderRuns]) assert.equal(revokedText.includes(id), false, "revoked UI retained a run link");
      } finally {
        await sql(`UPDATE zasp_identity_memberships SET role='${membership.role}',version=${membership.version} WHERE ${memberPredicate}`);
      }
      await reloadBrowserPage(cdp);
      await waitForBrowserScope(cdp, scope);
      assert.equal((await browserFetchJSON(cdp, `/api/v1/security-agent-activity/session/${entity}/runs?limit=20`, { "X-Zasp-Expected-Scope": scope })).status, 200, "restored relation access failed");
      assert.deepEqual(await relationSnapshot(), relationBefore, "paging/scope/revocation changed execution/runtime authority");
      console.log("Activity session boundary checks: exact20+1 paging and previous, wrong-scope URL refusal without entity reads, current membership403, refreshed UI link removal, restored200; fixture-only");
    }
  }
  await clickBrowserText(cdp, "Security agents");
  await waitForBrowserScope(cdp, scope);
  // Snapshot after each deliberate seed so only the subsequent read is checked.
  const outcomeID = "pid_78000089-0000-4000-8000-000000000089";
  const resultDigest = `sha256:${"e".repeat(64)}`;
  const actionSnapshot = async () => ({ ...await snapshot(), displayAuthority: JSON.parse(await sql(`SELECT jsonb_build_object(
    'plans',(SELECT COALESCE(jsonb_agg(to_jsonb(p) ORDER BY run_id),'[]'::jsonb) FROM zasp_security_agent_plans p WHERE ${predicate}),
    'controls',(SELECT COALESCE(jsonb_agg(to_jsonb(c) ORDER BY control_id),'[]'::jsonb) FROM zasp_security_agent_controls c WHERE ${predicate}))`)) });
  for (const effectState of ["known_failure", "unknown_outcome", "cleanup_pending"]) {
    if (effectState === "cleanup_pending") {
      await sql(`UPDATE zasp_security_agent_plans SET plan=jsonb_set(plan,'{steps,0}',(plan->'steps'->0)||jsonb_build_object('action','create_temporary_policy','target_id','${environmentID}','scope','${environmentID}','mode','block','ttl_seconds',120)) WHERE ${predicate};
UPDATE zasp_security_agent_plans SET plan_hash=digest(convert_to(plan::text,'UTF8'),'sha256') WHERE ${predicate};
UPDATE zasp_security_agent_runs SET plan_hash=(SELECT plan_hash FROM zasp_security_agent_plans WHERE ${predicate}) WHERE ${predicate};
UPDATE zasp_security_agent_steps SET action_key='create_temporary_policy',input_digest=(SELECT plan_hash FROM zasp_security_agent_plans WHERE ${predicate}) WHERE ${predicate};
INSERT INTO zasp_security_agent_controls(organization_id,workspace_id,environment_id,control_id,run_id,step_id,action_key,target_id,state,expires_at)
SELECT organization_id,workspace_id,environment_id,'pid_78000090-0000-4000-8000-000000000090',run_id,step_id,action_key,'${environmentID}','active','2030-01-02T03:04:05Z' FROM zasp_security_agent_steps WHERE ${predicate}`);
    }
    await sql(`DELETE FROM zasp_security_agent_effects WHERE ${predicate};
INSERT INTO zasp_security_agent_effects(organization_id,workspace_id,environment_id,run_id,step_id,action_key,input_digest,state,outcome_id,result_digest)
SELECT organization_id,workspace_id,environment_id,run_id,step_id,action_key,input_digest,'${effectState}',${effectState === "known_failure" ? `'${outcomeID}',decode(repeat('e',64),'hex')` : "NULL,NULL"} FROM zasp_security_agent_steps WHERE ${predicate}`);
    const seeded = await actionSnapshot();
    const readStart = productAPIRequests.length;
    response = undefined; failure = undefined;
    await reloadBrowserPage(cdp);
    await waitForBrowserScope(cdp, scope);
    await waitForBrowserText(cdp, new RegExp(runID));
    await clickBrowserAria(cdp, `Open run ${runID}`);
    await clickBrowserText(cdp, "Execution");
    await waitForScopeOverlap(() => response !== undefined || failure !== undefined, "recorded action response missing");
    if (failure) throw failure;
    assert.equal(response.status, 200);
    assert.equal(response.body.action_details?.length, 1);
    const action = response.body.action_details[0];
    assert.equal(action.result?.state, effectState);
    assert.equal(JSON.stringify(response.body).includes("owned-action-argument-secret"), false);
    const verification = effectState === "known_failure" ? "failed" : effectState === "unknown_outcome" ? "inconclusive" : "unavailable";
    assert.equal(action.verification.state, verification);
    if (effectState === "known_failure") {
      assert.equal(action.result.outcome_id, outcomeID);
      assert.equal(action.result.result_digest, resultDigest);
    } else {
      assert.equal(action.result.outcome_id, undefined);
      assert.equal(action.result.result_digest, undefined);
    }
    if (effectState === "cleanup_pending") {
      assert.equal(action.ttl_seconds, 120);
      assert.equal(action.control_expires_at, "2030-01-02T03:04:05Z");
      assert.equal(action.rollback.support, "automatic");
      assert.equal(action.rollback.state, "pending");
      assert.equal(action.rollback.verification.state, "unavailable");
    }
    await waitForBrowserText(cdp, new RegExp(`Effect state: ${effectState}`));
    const rendered = await cdp.send("Runtime.evaluate", { expression: `(async () => {
      const dialog = document.querySelector('[role="dialog"]');
      await Promise.allSettled(dialog.getAnimations({subtree:true}).map(animation => animation.finished));
      return dialog.querySelector('section[aria-label^="Action details "]')?.textContent;
    })()`, awaitPromise: true, returnByValue: true });
    const text = rendered.result?.value;
    assert.equal(typeof text, "string");
    assert.ok(text.includes(`Application verification ${verification}`));
    assert.ok(text.includes("Recorded evidence, not a new live provider check."));
    assert.equal(text.includes("owned-action-argument-secret"), false);
    if (effectState === "known_failure") {
      assert.ok(text.includes(`Recorded outcome: ${outcomeID}`));
      assert.ok(text.includes(`Result digest: ${resultDigest}`));
    } else assert.equal(text.includes("Recorded outcome:"), false);
    if (effectState === "cleanup_pending") {
      for (const label of ["TTL: 120 seconds", "Control expires: 2030-01-02T03:04:05Z", "Automatic cleanup", "Rollback: pending", "Cleanup verification unavailable"]) assert.ok(text.includes(label), `missing ${label}`);
    }
    const capture = await cdp.send("Page.captureScreenshot", { format: "png" });
    const screenshot = path.join(artifacts, `action-details-${effectState}.png`);
    await writeFile(screenshot, Buffer.from(capture.data, "base64"));
    assert.deepEqual(await actionSnapshot(), seeded, "action display changed seeded execution authority");
    assert.ok(productAPIRequests.slice(readStart).every(request => ["GET", "HEAD", "OPTIONS"].includes(request.method)), "action display emitted a mutation");
    console.log(`Recorded action display browser: ${JSON.stringify({ effectState, action, screenshot, fixture: true })}`);
  }
  // Owner-seeded approval history verifies real list/detail projection and UI,
  // not actual approval execution or a live provider effect.
  const approvalID = "pid_78000091-0000-4000-8000-000000000091";
  await sql(`UPDATE zasp_security_agent_steps SET authorization_result='approval_required' WHERE ${predicate};
INSERT INTO zasp_security_agent_approvals(organization_id,workspace_id,environment_id,approval_id,run_id,step_id,plan_hash,state,requester_id,expires_at)
SELECT s.organization_id,s.workspace_id,s.environment_id,'${approvalID}',s.run_id,s.step_id,p.plan_hash,'pending','${evidenceID}',p.expires_at
FROM zasp_security_agent_steps s JOIN zasp_security_agent_plans p USING(organization_id,workspace_id,environment_id,run_id) WHERE s.organization_id='${organizationID}' AND s.workspace_id='${workspaceID}' AND s.environment_id='${environmentID}' AND s.run_id='${runID}'`);
  const approvalPath = `/api/v1/security-agent-approvals/${approvalID}`;
  const approvalResponses = new Map();
  let approvalResponse, approvalFailure;
  cdp.on("Network.responseReceived", event => {
    if (new URL(event.response.url).pathname === approvalPath) approvalResponses.set(event.requestId, event.response.status);
  });
  cdp.on("Network.loadingFinished", event => {
    if (!approvalResponses.has(event.requestId)) return;
    void cdp.send("Network.getResponseBody", { requestId: event.requestId }).then(value => {
      const text = value.base64Encoded ? Buffer.from(value.body, "base64").toString("utf8") : value.body;
      assert.ok(Buffer.byteLength(text) <= 65536);
      assert.equal(text.includes("owned-approval-secret"), false);
      approvalResponse = { status: approvalResponses.get(event.requestId), body: JSON.parse(text) };
    }).catch(error => { approvalFailure = error; });
  });
  const approvalSnapshot = async () => ({ ...await actionSnapshot(), receipts: JSON.parse(await sql(`SELECT COALESCE(jsonb_agg(to_jsonb(r) ORDER BY attempt),'[]'::jsonb) FROM zasp_security_agent_planner_receipts r WHERE ${predicate}`)), audits: JSON.parse(await sql(`SELECT COALESCE(jsonb_agg(to_jsonb(a) ORDER BY audit_id),'[]'::jsonb) FROM zasp_security_agent_audit a WHERE ${predicate}`)) });
  for (const rationaleState of ["available", "withheld", "missing"]) {
    const requesterState = rationaleState === "available" ? "available" : "withheld";
    if (requesterState === "withheld") await sql(`UPDATE zasp_security_agent_approvals SET requester_id='password=owned-approval-secret',state='rejected' WHERE ${predicate} AND approval_id='${approvalID}'`);
    if (rationaleState === "available") await sql(`INSERT INTO zasp_security_agent_planner_receipts(organization_id,workspace_id,environment_id,run_id,attempt,input_digest,output_digest,outcome,model,policy_version,response)
SELECT organization_id,workspace_id,environment_id,run_id,1,decode(repeat('c',64),'hex'),decode(repeat('d',64),'hex'),'accepted','fixture-model','fixture-policy',jsonb_build_object('run_id',run_id,'plan_hash','sha256:'||encode(plan_hash,'hex'),'planner_summary','Review password=owned-approval-secret before acting.') FROM zasp_security_agent_runs WHERE ${predicate}`);
    if (rationaleState === "withheld") await sql(`UPDATE zasp_security_agent_planner_receipts SET response=jsonb_set(response,'{planner_summary}',to_jsonb(repeat('x',501))) WHERE ${predicate}`);
    if (rationaleState === "missing") await sql(`DELETE FROM zasp_security_agent_planner_receipts WHERE ${predicate}`);
    const seeded = await approvalSnapshot();
    const readStart = productAPIRequests.length;
    approvalResponse = undefined; approvalFailure = undefined;
    await reloadBrowserPage(cdp);
    await waitForBrowserScope(cdp, scope);
    await waitForBrowserText(cdp, /Requester:/);
    const row = await cdp.send("Runtime.evaluate", { expression: `(() => {
      const button=document.querySelector('button[aria-label="Open approval ${approvalID}"]');
      return { text:button?.textContent, description:document.getElementById(button?.getAttribute('aria-describedby'))?.textContent };
    })()`, returnByValue: true });
    assert.ok(row.result?.value?.text?.includes(`Target: ${environmentID}`));
    assert.ok(row.result.value.description.includes(`Requester: ${requesterState === "available" ? evidenceID : "withheld"}`));
    assert.equal(row.result.value.text.includes("owned-approval-secret"), false);
    await clickBrowserAria(cdp, `Open approval ${approvalID}`);
    await waitForScopeOverlap(() => approvalResponse !== undefined || approvalFailure !== undefined, "approval context response missing");
    if (approvalFailure) throw approvalFailure;
    assert.equal(approvalResponse.status, 200);
    assert.equal(approvalResponse.body.state, requesterState === "available" ? "pending" : "rejected");
    const context = approvalResponse.body.approval_context;
    assert.equal(context.action, "create_temporary_policy");
    assert.equal(context.target_id, environmentID);
    assert.equal(context.requester.state, requesterState);
    assert.equal(context.requester.id, requesterState === "available" ? evidenceID : null);
    if (rationaleState === "missing") assert.equal(context.rationale, null);
    else assert.deepEqual(context.rationale, { state: rationaleState, summary: rationaleState === "available" ? "Review password=[REDACTED] before acting." : "" });
    await waitForBrowserText(cdp, /Risk: containment \(action catalog\)/);
    const rendered = await cdp.send("Runtime.evaluate", { expression: `(async () => {
      const dialog=document.querySelector('[role="dialog"]');
      await Promise.allSettled(dialog.getAnimations({subtree:true}).map(animation=>animation.finished));
      return dialog.querySelector('section[aria-label="Persisted approval context"]')?.textContent;
    })()`, awaitPromise: true, returnByValue: true });
    assert.ok(rendered.result?.value?.includes("This persisted plan step requires operator approval."));
    assert.ok(rendered.result.value.includes(rationaleState === "available" ? "Review password=[REDACTED] before acting." : rationaleState === "withheld" ? "AI rationale was withheld by the redaction policy." : "No AI rationale is available for this approval."));
    assert.equal(rendered.result.value.includes("owned-approval-secret"), false);
    const capture = await cdp.send("Page.captureScreenshot", { format: "png" });
    const screenshot = path.join(artifacts, `approval-context-${rationaleState}.png`);
    await writeFile(screenshot, Buffer.from(capture.data, "base64"));
    assert.deepEqual(await approvalSnapshot(), seeded, "approval context reads changed execution authority");
    assert.ok(productAPIRequests.slice(readStart).every(request => ["GET", "HEAD", "OPTIONS"].includes(request.method)), "approval display emitted a mutation");
    console.log(`Approval context browser: ${JSON.stringify({ requesterState, rationaleState, screenshot, fixture: true })}`);
  }
  await cdp.send("Emulation.setDeviceMetricsOverride", { width: 375, height: 812, deviceScaleFactor: 1, mobile: true });
  const mobile = await cdp.send("Runtime.evaluate", { expression: `(async () => {
    await new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)));
    const dialog=document.querySelector('[role="dialog"]');
    const body=dialog.querySelector('.drawer__body');
    const header=dialog.querySelector('.drawer__header');
    const bounds=dialog.getBoundingClientRect();
    return { width:innerWidth, dialog:bounds.width, left:bounds.left, right:bounds.right, bodyClient:body.clientWidth, bodyScroll:body.scrollWidth, headerClient:header.clientWidth, headerScroll:header.scrollWidth };
  })()`, awaitPromise: true, returnByValue: true });
  const mobileCapture = await cdp.send("Page.captureScreenshot", { format: "png" });
  const mobileScreenshot = path.join(artifacts,"approval-context-mobile.png");
  await writeFile(mobileScreenshot,Buffer.from(mobileCapture.data,"base64"));
  console.log(`Approval mobile layout: ${JSON.stringify({ ...mobile.result.value, screenshot:mobileScreenshot })}`);
  assert.equal(mobile.result.value.width,375,"mobile viewport was not applied");
  assert.ok(mobile.result.value.left >= -1 && mobile.result.value.right <= 376,"approval drawer extends beyond mobile viewport");
  assert.ok(mobile.result.value.bodyScroll <= mobile.result.value.bodyClient + 1,"approval drawer body overflows mobile viewport");
  assert.ok(mobile.result.value.headerScroll <= mobile.result.value.headerClient + 1,"approval drawer header overflows mobile viewport");
  // Reset only this owned display fixture into a pending decision. The browser
  // must commit cancellation through the product API; no action worker runs.
  await cdp.send("Emulation.clearDeviceMetricsOverride");
  await sql(`DELETE FROM zasp_security_agent_effects WHERE ${predicate};
DELETE FROM zasp_security_agent_controls WHERE ${predicate};
UPDATE zasp_security_agent_runs SET state='waiting_approval',completed_at=NULL WHERE ${predicate};
UPDATE zasp_security_agent_steps SET state='waiting_approval' WHERE ${predicate};
UPDATE zasp_security_agent_approvals SET state='pending',requester_id='${evidenceID}' WHERE ${predicate} AND approval_id='${approvalID}'`);
  await reloadBrowserPage(cdp);
  await waitForBrowserScope(cdp, scope);
  await waitForBrowserText(cdp, /Requester:/);
  await clickBrowserAria(cdp, `Open approval ${approvalID}`);
  await waitForBrowserText(cdp, /Risk: containment \(action catalog\)/);
  const decisionStart = productAPIRequests.length;
  await clickBrowserText(cdp, "Cancel approval");
  await waitForBrowserText(cdp, /cancelled\s+Version 2/);
  const committedDecision = JSON.parse(await sql(`SELECT jsonb_build_object(
    'approval',(SELECT jsonb_build_object('state',state,'version',version) FROM zasp_security_agent_approvals WHERE ${predicate} AND approval_id='${approvalID}'),
    'run',(SELECT state FROM zasp_security_agent_runs WHERE ${predicate}),
    'steps',(SELECT jsonb_agg(state) FROM zasp_security_agent_steps WHERE ${predicate}),
    'audits',(SELECT count(*) FROM zasp_security_agent_audit WHERE ${predicate} AND approval_id='${approvalID}' AND event_kind='approval_decided'),
    'receipts',(SELECT count(*) FROM zasp_security_agent_request_receipts WHERE organization_id='${organizationID}' AND workspace_id='${workspaceID}' AND environment_id='${environmentID}' AND resource_id='${approvalID}' AND operation='decideSecurityAgentApproval'),
    'effects',(SELECT count(*) FROM zasp_security_agent_effects WHERE ${predicate}))`));
  assert.deepEqual(committedDecision, { approval:{state:"cancelled",version:2},run:"cancelled",steps:["cancelled"],audits:1,receipts:1,effects:0 });
  const mutations = productAPIRequests.slice(decisionStart).filter(request => !["GET","HEAD","OPTIONS"].includes(request.method));
  assert.equal(mutations.length,1,"cancellation emitted multiple mutations");
  assert.equal(mutations[0].method,"POST");
  assert.equal(mutations[0].path,`${approvalPath}/decision`);
  const committedSnapshot = await approvalSnapshot();
  const refreshStart = productAPIRequests.length;
  await clickBrowserText(cdp,"Refresh approval context");
  await waitForBrowserText(cdp,/Risk: containment \(action catalog\)/);
  assert.deepEqual(await approvalSnapshot(),committedSnapshot,"context refresh changed committed cancellation");
  assert.ok(productAPIRequests.slice(refreshStart).every(request => ["GET","HEAD","OPTIONS"].includes(request.method)),"context refresh retried a decision");
  const decisionCapture = await cdp.send("Page.captureScreenshot",{format:"png"});
  const decisionScreenshot = path.join(artifacts,"approval-cancelled-committed.png");
  await writeFile(decisionScreenshot,Buffer.from(decisionCapture.data,"base64"));
  console.log(`Approval browser committed cancellation: ${JSON.stringify({committedDecision,mutations,screenshot:decisionScreenshot,seededPrerequisites:true,providerExecution:false})}`);
  await cdp.send("Emulation.setDeviceMetricsOverride",{width:1440,height:1000,deviceScaleFactor:1,mobile:false});
  // This record was written by the preceding real product cancellation, not
  // inserted for the link check. Its approval/run prerequisites remain fixtures.
  const auditID = (await sql(`SELECT audit_id FROM zasp_security_agent_audit WHERE ${predicate} AND approval_id='${approvalID}' AND event_kind='approval_decided'`)).trim();
  assert.match(auditID, /^pid_[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
  const auditReadStart = productAPIRequests.length;
  await clickBrowserText(cdp, "Security agents");
  await waitForBrowserScope(cdp, scope);
  await clickBrowserAria(cdp, `Open run ${runID}`);
  await clickBrowserText(cdp, "Related records");
  for (const [label, route, entity] of [
    [`Open audit record ${auditID}`, "/administration/audit-log", auditID],
    [`Open run ${runID}`, "/protect/security-agents", runID],
    [`Open audit record ${auditID}`, "/administration/audit-log", auditID],
  ]) {
    await clickBrowserAria(cdp, label);
    await waitForBrowserAction(cdp, `location.pathname === ${JSON.stringify(route)} && new URLSearchParams(location.search).get('entity_id') === ${JSON.stringify(entity)}`);
    const location = await cdp.send("Runtime.evaluate", { expression: `({path:location.pathname,query:Object.fromEntries(new URLSearchParams(location.search))})`, returnByValue: true });
    assert.deepEqual(location.result?.value, { path: route, query: { entity_id: entity, organization_id: organizationID, workspace_id: workspaceID, environment_id: environmentID } });
    await waitForBrowserScope(cdp, scope);
    if (route === "/protect/security-agents") await clickBrowserText(cdp, "Related records");
  }
  // Settle the initial detail before establishing the reload response boundary.
  await waitForBrowserAction(cdp, `[...document.querySelectorAll('button')].some(button => button.getAttribute('aria-label') === ${JSON.stringify(`Open run ${runID}`)} && !button.disabled)`);
  let auditReloadResponse, auditReloadFailure;
  const auditReloadIDs = new Map();
  cdp.on("Network.responseReceived", event => {
    if (new URL(event.response.url).pathname === `/api/v1/security-agent-audit-events/${auditID}`) auditReloadIDs.set(event.requestId, event.response.status);
  });
  cdp.on("Network.loadingFinished", event => {
    if (!auditReloadIDs.has(event.requestId)) return;
    void cdp.send("Network.getResponseBody", { requestId: event.requestId }).then(value => {
      const text = value.base64Encoded ? Buffer.from(value.body, "base64").toString("utf8") : value.body;
      auditReloadResponse = { status: auditReloadIDs.get(event.requestId), body: JSON.parse(text) };
    }).catch(error => { auditReloadFailure = error; });
  });
  await clickBrowserText(cdp, "Reload audit record");
  await waitForScopeOverlap(() => auditReloadResponse !== undefined || auditReloadFailure !== undefined, "audit reload response missing");
  if (auditReloadFailure) throw auditReloadFailure;
  assert.equal(auditReloadResponse.status, 200);
  assert.equal(auditReloadResponse.body.id, auditID);
  assert.equal(auditReloadResponse.body.run_id, runID);
  await waitForBrowserText(cdp, /approval_decided/);
  await waitForBrowserAction(cdp, `[...document.querySelectorAll('button')].some(button => button.getAttribute('aria-label') === ${JSON.stringify(`Open run ${runID}`)} && !button.disabled)`);
  await cdp.send("Runtime.evaluate", { expression: "history.back()" });
  await waitForBrowserAction(cdp, `location.pathname === '/protect/security-agents' && new URLSearchParams(location.search).get('entity_id') === ${JSON.stringify(runID)}`);
  const backScope = await cdp.send("Runtime.evaluate", { expression: "Object.fromEntries(new URLSearchParams(location.search))", returnByValue: true });
  assert.deepEqual(backScope.result?.value, { entity_id: runID, organization_id: organizationID, workspace_id: workspaceID, environment_id: environmentID });
  await clickBrowserText(cdp, "Related records");
  await waitForBrowserAction(cdp, `[...document.querySelectorAll('button')].some(button => button.getAttribute('aria-label') === ${JSON.stringify(`Open audit record ${auditID}`)} && !button.disabled)`);
  await cdp.send("Runtime.evaluate", { expression: "history.forward()" });
  await waitForBrowserAction(cdp, `location.pathname === '/administration/audit-log' && new URLSearchParams(location.search).get('entity_id') === ${JSON.stringify(auditID)}`);
  const forwardScope = await cdp.send("Runtime.evaluate", { expression: "Object.fromEntries(new URLSearchParams(location.search))", returnByValue: true });
  assert.deepEqual(forwardScope.result?.value, { entity_id: auditID, organization_id: organizationID, workspace_id: workspaceID, environment_id: environmentID });
  await waitForBrowserText(cdp, /approval_decided/);
  await waitForBrowserAction(cdp, `[...document.querySelectorAll('button')].some(button => button.getAttribute('aria-label') === ${JSON.stringify(`Open run ${runID}`)} && !button.disabled)`);
  const auditRequests = productAPIRequests.slice(auditReadStart);
  for (const required of [
    `/api/v1/security-agent-audit-events/${auditID}`,
    `/api/v1/security-agent-activity/audit/${auditID}/runs`,
    `/api/v1/security-agent-runs/${runID}/activity/audit`,
  ]) assert.ok(auditRequests.some(request => request.method === "GET" && request.path === required), `missing mounted audit read ${required}`);
  assert.ok(auditRequests.every(request => ["GET", "HEAD", "OPTIONS"].includes(request.method)), "audit links emitted a mutation");
  assert.deepEqual(await approvalSnapshot(), committedSnapshot, "audit navigation changed committed approval authority");
  const auditCapture = await cdp.send("Page.captureScreenshot", { format: "png" });
  const auditScreenshot = path.join(artifacts, "activity-audit-roundtrip.png");
  await writeFile(auditScreenshot, Buffer.from(auditCapture.data, "base64"));
  console.log(`Activity audit mounted roundtrip: ${JSON.stringify({ runID, auditID, scope, requests: auditRequests, screenshot: auditScreenshot, historyAndReload: true, seededPrerequisites: true, providerExecution: false })}`);
  // Additional owner-seeded audit rows exercise forward cursor boundaries; the
  // original committed cancellation row stays untouched and remains included.
  const additionalAudits = Array.from({ length: 20 }, (_, index) => `pid_790003${String(index).padStart(2, "0")}-0000-4000-8000-0000000003${String(index).padStart(2, "0")}`);
  for (const id of additionalAudits) await sql(`INSERT INTO zasp_security_agent_audit SELECT (jsonb_populate_record(NULL::zasp_security_agent_audit,to_jsonb(a)||jsonb_build_object('audit_id','${id}','correlation_id','${id}'))).* FROM zasp_security_agent_audit a WHERE ${predicate} AND audit_id='${auditID}'`);
  const allAudits = [auditID, ...additionalAudits].sort();
  const beforeAuditPaging = await approvalSnapshot();
  const auditPagingStart = productAPIRequests.length;
  await clickBrowserAria(cdp, `Open run ${runID}`);
  await clickBrowserText(cdp, "Related records");
  const auditCardExpression = `document.querySelector('section[aria-label="Related audit records"]')`;
  const auditPageExpression = `(() => {const card=${auditCardExpression};return [...(card?.querySelectorAll('.activity-records__list code') ?? [])].map(code=>code.textContent);})()`;
  await waitForBrowserAction(cdp, `JSON.stringify(${auditPageExpression}) === ${JSON.stringify(JSON.stringify(allAudits.slice(0, 20)))}`);
  await waitForBrowserAction(cdp, `(() => {const button=${auditCardExpression}?.querySelector('[aria-label="Next related page"]');if(!button || button.disabled)return false;button.click();return true;})()`);
  await waitForBrowserAction(cdp, `JSON.stringify(${auditPageExpression}) === ${JSON.stringify(JSON.stringify(allAudits.slice(20)))}`);
  await waitForBrowserAction(cdp, `${auditCardExpression}?.querySelector('[aria-label="Next related page"]')?.disabled === true`);
  await waitForBrowserAction(cdp, `(() => {const button=${auditCardExpression}?.querySelector('[aria-label="Previous related page"]');if(!button || button.disabled)return false;button.click();return true;})()`);
  await waitForBrowserAction(cdp, `JSON.stringify(${auditPageExpression}) === ${JSON.stringify(JSON.stringify(allAudits.slice(0, 20)))}`);
  const relationReads = [
    ...["finding", "attack_path", "session", "audit"].map(kind => `/api/v1/security-agent-runs/${runID}/activity/${kind}?limit=20`),
    `/api/v1/security-agent-activity/finding/${evidenceID}/runs?limit=20`,
    `/api/v1/security-agent-activity/attack_path/${linkedPath}/runs?limit=20`,
    `/api/v1/security-agent-activity/session/${linkedSession}/runs?limit=20`,
    `/api/v1/security-agent-activity/audit/${auditID}/runs?limit=20`,
    `/api/v1/security-agent-audit-events/${auditID}`,
  ];
  for (const target of relationReads) {
    assert.equal((await browserFetchJSON(cdp, target, { "X-Zasp-Expected-Scope": scope })).status, 200, `positive relation control failed ${target}`);
    for (let dimension = 0; dimension < 3; dimension++) {
      const wrong = scope.split('/'); wrong[dimension] = 'pid_90000999-0000-4000-8000-000000000999';
      const denied = await browserFetchJSON(cdp, target, { "X-Zasp-Expected-Scope": wrong.join('/') });
      assert.equal(denied.status, 409, `scope dimension${dimension} was accepted ${target}`);
      assert.equal(denied.body.code, "scope_stale");
      for (const id of [runID, auditID, evidenceID, linkedPath, linkedSession]) assert.equal(JSON.stringify(denied.body).includes(id), false, "scope refusal leaked entity data");
    }
  }
  const relationMembership = `organization_id='${organizationID}' AND principal_id='pid_10000004-0000-4000-8000-000000000004'`;
  assert.equal(await sql(`SELECT active::text FROM zasp_identity_memberships WHERE ${relationMembership}`), "true");
  try {
    await sql(`UPDATE zasp_identity_memberships SET active=false WHERE ${relationMembership}`);
    for (const target of relationReads) {
      const denied = await browserFetchJSON(cdp, target, { "X-Zasp-Expected-Scope": scope });
      assert.equal(denied.status, 401, `inactive membership read relation ${target}`);
      assert.equal(denied.body.code, "authentication_required");
      for (const id of [runID, auditID, evidenceID, linkedPath, linkedSession]) assert.equal(JSON.stringify(denied.body).includes(id), false, "inactive membership refusal leaked entity data");
    }
  } finally {
    await sql(`UPDATE zasp_identity_memberships SET active=true WHERE ${relationMembership}`);
  }
  for (const target of relationReads) assert.equal((await browserFetchJSON(cdp, target, { "X-Zasp-Expected-Scope": scope })).status, 200, "restored relation positive control failed");
  assert.deepEqual(await approvalSnapshot(), beforeAuditPaging, "forward paging/relation denials changed approval or audit authority");
  assert.ok(productAPIRequests.slice(auditPagingStart).every(request => ["GET", "HEAD", "OPTIONS"].includes(request.method)), "forward paging/relation checks emitted a mutation");
  console.log("Activity forward/boundary checks: exact20+1 audit pages and Previous, all nine reads positive200, each expected-scope dimension409, inactive membership401 and restored200; owned fixtures, not provider proof");
  await clickBrowserText(cdp, "Approvals");
  await waitForBrowserScope(cdp, scope);
  for (const [index,decision] of ["approved","rejected"].entries()) {
    const decisionRun = `pid_7800010${index}-0000-4000-8000-00000000010${index}`;
    const decisionScope = `organization_id='${organizationID}' AND workspace_id='${workspaceID}' AND environment_id='${environmentID}'`;
    const decisionPredicate = `${decisionScope} AND run_id='${decisionRun}'`;
    // Separate seeded prerequisites per case. Never reset a committed decision.
    await sql(`INSERT INTO zasp_security_agent_runs SELECT (jsonb_populate_record(NULL::zasp_security_agent_runs,to_jsonb(r)||jsonb_build_object('run_id','${decisionRun}','state','waiting_approval','version',1,'completed_at',NULL))).* FROM zasp_security_agent_runs r WHERE ${predicate};
INSERT INTO zasp_security_agent_plans SELECT (jsonb_populate_record(NULL::zasp_security_agent_plans,to_jsonb(p)||jsonb_build_object('run_id','${decisionRun}','plan',body,'plan_hash',digest(convert_to(body::text,'UTF8'),'sha256')))).* FROM zasp_security_agent_plans p CROSS JOIN LATERAL (SELECT p.plan||jsonb_build_object('goal','Owned ${decision} browser fixture') body) fixture WHERE ${predicate};
INSERT INTO zasp_security_agent_steps SELECT (jsonb_populate_record(NULL::zasp_security_agent_steps,to_jsonb(s)||jsonb_build_object('run_id','${decisionRun}','state','waiting_approval','version',1))).* FROM zasp_security_agent_steps s WHERE ${predicate};
INSERT INTO zasp_security_agent_approvals SELECT (jsonb_populate_record(NULL::zasp_security_agent_approvals,to_jsonb(a)||jsonb_build_object('run_id','${decisionRun}','approval_id','${decisionRun}','state','pending','version',1,'approver_id',NULL,'fresh_auth_at',NULL,'decided_at',NULL))).* FROM zasp_security_agent_approvals a WHERE ${predicate} AND approval_id='${approvalID}';
INSERT INTO zasp_security_agent_trigger_receipts SELECT (jsonb_populate_record(NULL::zasp_security_agent_trigger_receipts,to_jsonb(t)||jsonb_build_object('run_id','${decisionRun}','trigger_version',${101+index}))).* FROM zasp_security_agent_trigger_receipts t WHERE ${predicate};
UPDATE zasp_security_agent_runs SET plan_hash=(SELECT plan_hash FROM zasp_security_agent_plans WHERE ${decisionPredicate}) WHERE ${decisionPredicate};
UPDATE zasp_security_agent_steps SET input_digest=(SELECT plan_hash FROM zasp_security_agent_plans WHERE ${decisionPredicate}) WHERE ${decisionPredicate};
UPDATE zasp_security_agent_approvals SET plan_hash=(SELECT plan_hash FROM zasp_security_agent_plans WHERE ${decisionPredicate}) WHERE ${decisionPredicate}`);
    if (decision === "approved") await sql(`UPDATE zasp_product_sessions SET authenticated_at=transaction_timestamp()-interval '10 minutes' WHERE organization_id='${organizationID}' AND principal_id='pid_10000004-0000-4000-8000-000000000004' AND revoked_at IS NULL`);
    await reloadBrowserPage(cdp);
    await waitForBrowserScope(cdp,scope);
    await waitForBrowserText(cdp,new RegExp(decisionRun));
    await clickBrowserAria(cdp,`Open approval ${decisionRun}`);
    await waitForBrowserText(cdp,/Risk: containment \(action catalog\)/);
    if (decision === "approved") {
      await waitForBrowserText(cdp,/Reauthenticate to decide/);
      for (const label of [/^Approve$/i,/^Reject$/i,/^Cancel approval$/i]) assert.equal(await browserHasInteractiveText(cdp,label),false,"stale session exposed a decision control");
      const pendingAuthority = async () => JSON.parse(await sql(`SELECT jsonb_build_object('approval',(SELECT to_jsonb(a) FROM zasp_security_agent_approvals a WHERE ${decisionPredicate}),'run',(SELECT to_jsonb(r) FROM zasp_security_agent_runs r WHERE ${decisionPredicate}),'steps',(SELECT jsonb_agg(to_jsonb(s) ORDER BY step_index) FROM zasp_security_agent_steps s WHERE ${decisionPredicate}),'audit_count',(SELECT count(*) FROM zasp_security_agent_audit WHERE ${decisionPredicate}),'receipt_count',(SELECT count(*) FROM zasp_security_agent_request_receipts WHERE ${decisionScope} AND resource_id='${decisionRun}'))`));
      const pending = await pendingAuthority();
      const denied = await cdp.send("Runtime.evaluate",{expression:`(async()=>{
        const bootstrap=await fetch('/api/v1/session/bootstrap',{cache:'no-store'}).then(r=>r.json());
        const response=await fetch('/api/v1/security-agent-approvals/${decisionRun}/decision',{method:'POST',headers:{'content-type':'application/json','Idempotency-Key':'approval-stale-auth-browser-0001','If-Match':'"1"','X-Zasp-Fresh-Auth':'confirmed','X-CSRF-Token':bootstrap.csrf_token,'X-Zasp-Expected-Scope':${JSON.stringify(scope)}},body:JSON.stringify({decision:'approved'})});
        return {status:response.status,body:await response.json()};
      })()`,awaitPromise:true,returnByValue:true});
      assert.equal(denied.result?.value?.status,403);
      assert.equal(denied.result.value.body.code,"fresh_auth_required");
      assert.deepEqual(await pendingAuthority(),pending,"stale-auth request changed approval authority");
      const starts=identityOAuthStarts;
      const returnURL=await browserCurrentURL(cdp);
      await clickBrowserText(cdp,"Reauthenticate to decide");
      await waitForBrowserText(cdp,/Continue through the configured identity provider/);
      const marker=`approval-reauth-${decisionRun}`;
      await cdp.send("Runtime.evaluate",{expression:`globalThis.__approvalReauthMarker=${JSON.stringify(marker)}`});
      await clickBrowserText(cdp,"Continue to sign in");
      await waitForBrowserAction(cdp,`globalThis.__approvalReauthMarker!==${JSON.stringify(marker)} && location.href===${JSON.stringify(returnURL)} && document.readyState!=='loading'`);
      await waitForBrowserScope(cdp,scope);
      await waitForBrowserText(cdp,new RegExp(decisionRun));
      assert.equal(identityOAuthStarts,starts+1,"approval did not use exactly one reauthentication flow");
      assert.deepEqual(await pendingAuthority(),pending,"reauthentication itself decided the approval");
      await clickBrowserAria(cdp,`Open approval ${decisionRun}`);
      await waitForBrowserText(cdp,/Risk: containment \(action catalog\)/);
      assert.equal(await browserHasInteractiveText(cdp,/^Approve$/i),true);
      console.log("Approval fresh-auth browser: stale controls absent, direct POST refused403 fresh_auth_required, unchanged authority, one owned identity callback, fresh decision enabled");
    }
    const startDecision = productAPIRequests.length;
    await clickBrowserText(cdp,decision === "approved" ? "Approve" : "Reject");
    await waitForBrowserText(cdp,new RegExp(`${decision}\\s+Version 2`));
    const durable = JSON.parse(await sql(`SELECT jsonb_build_object(
      'approval',(SELECT jsonb_build_object('state',state,'version',version) FROM zasp_security_agent_approvals WHERE ${decisionPredicate}),
      'run',(SELECT state FROM zasp_security_agent_runs WHERE ${decisionPredicate}),
      'steps',(SELECT jsonb_agg(state) FROM zasp_security_agent_steps WHERE ${decisionPredicate}),
      'audits',(SELECT count(*) FROM zasp_security_agent_audit WHERE ${decisionPredicate} AND approval_id='${decisionRun}' AND event_kind='approval_decided'),
      'receipts',(SELECT count(*) FROM zasp_security_agent_request_receipts WHERE ${decisionScope} AND resource_id='${decisionRun}' AND operation='decideSecurityAgentApproval'),
      'effects',(SELECT count(*) FROM zasp_security_agent_effects WHERE ${decisionPredicate}))`));
    assert.deepEqual(durable,{approval:{state:decision,version:2},run:decision === "approved" ? "queued" : "needs_human",steps:[decision === "approved" ? "authorized" : "cancelled"],audits:1,receipts:1,effects:0});
    const writes = productAPIRequests.slice(startDecision).filter(request=>!["GET","HEAD","OPTIONS"].includes(request.method));
    assert.deepEqual(writes.map(({method,path})=>({method,path})),[{method:"POST",path:`/api/v1/security-agent-approvals/${decisionRun}/decision`}]);
    await cdp.send("Runtime.evaluate",{expression:`(async()=>{const dialog=document.querySelector('[role="dialog"]');await Promise.allSettled(dialog.getAnimations({subtree:true}).map(animation=>animation.finished));dialog.querySelector('.drawer__body').scrollTop=0;})()`,awaitPromise:true});
    const capture=await cdp.send("Page.captureScreenshot",{format:"png"});
    const screenshot=path.join(artifacts,`approval-${decision}-committed.png`);
    await writeFile(screenshot,Buffer.from(capture.data,"base64"));
    console.log(`Approval browser committed decision: ${JSON.stringify({decision,durable,screenshot,seededPrerequisites:true,providerExecution:false})}`);
  }
  const approvalReads = ["/api/v1/security-agent-approvals",approvalPath];
  const headers = {"X-Zasp-Expected-Scope":scope,"X-Zasp-Approval-Context":"v1"};
  const assertDeniedApproval = (response,status,code,requestedID=approvalID) => {
    assert.equal(response.status,status);
    assert.equal(response.body?.code,code);
    assert.deepEqual(Object.keys(response.body).sort(),["code","correlation_id","message","retryable"]);
    assert.equal(JSON.stringify(response.body).includes(requestedID),false,"denial leaked approval identity");
    assert.equal(JSON.stringify(response.body).includes("approval_context"),false,"denial leaked approval context");
  };
  for (const target of approvalReads) {
    assert.equal((await browserFetchJSON(cdp,target,headers)).status,200,"positive approval read control failed");
    assertDeniedApproval(await browserFetchJSON(cdp,target,{...headers,"X-Zasp-Expected-Scope":"pid_90000001-0000-4000-8000-000000000001/pid_90000002-0000-4000-8000-000000000002/pid_90000003-0000-4000-8000-000000000003"}),409,"scope_stale");
  }
  // Every supported active role includes view. Disable this owned membership
  // instead of changing legacy scope permissions, which are not the authority.
  const membershipPredicate=`organization_id='${organizationID}' AND principal_id='pid_10000004-0000-4000-8000-000000000004'`;
  assert.equal(await sql(`SELECT active::text FROM zasp_identity_memberships WHERE ${membershipPredicate}`),"true","owned active membership fixture missing");
  const beforeDenied = await approvalSnapshot();
  try {
    await sql(`UPDATE zasp_identity_memberships SET active=false WHERE ${membershipPredicate}`);
    for (const target of approvalReads) assertDeniedApproval(await browserFetchJSON(cdp,target,headers),401,"authentication_required");
    assert.deepEqual(await approvalSnapshot(),beforeDenied,"denied reads changed approval authority");
  } finally {
    await sql(`UPDATE zasp_identity_memberships SET active=true WHERE ${membershipPredicate}`);
  }
  for (const target of approvalReads) assert.equal((await browserFetchJSON(cdp,target,headers)).status,200,"restored approval permission failed");
  await clickBrowserAria(cdp,"Close");
  await clickBrowserText(cdp,"Sign out");
  await waitForBrowserText(cdp,/Sign in to Zasp/);
  for (const target of approvalReads) assertDeniedApproval(await browserFetchJSON(cdp,target,headers),401,"authentication_required");
  const signedOutText=await browserBodyText(cdp);
  for (const id of [approvalID,"pid_78000100-0000-4000-8000-000000000100","pid_78000101-0000-4000-8000-000000000101"]) assert.equal(signedOutText.includes(id),false,"signed-out UI retained approval data");
  assert.deepEqual(await approvalSnapshot(),beforeDenied,"sign-out/read denial changed approval authority");
  console.log("Approval authorization browser: positive200, foreign expected scope409, inactive membership401, restored200, signed-out401; strict non-disclosing errors and unchanged approval authority");
  // Independently authenticated foreign scope, not a mismatched header on the
  // original session. Only the identity/session setup is owner-seeded here.
  const foreignOrg="pid_90000001-0000-4000-8000-000000000001",foreignWorkspace="pid_90000002-0000-4000-8000-000000000002",foreignEnvironment="pid_90000003-0000-4000-8000-000000000003";
  const foreignPrincipal="pid_79000901-0000-4000-8000-000000000901";
  const foreignScope=`${foreignOrg}/${foreignWorkspace}/${foreignEnvironment}`;
  const foreignSession="session-approval-cross-tenant-browser-fixture";
  const foreignToken=randomBytes(32).toString("hex"),foreignDigest=createHash("sha256").update(foreignToken).digest("hex"),foreignCSRF=randomBytes(32).toString("hex");
  assert.equal(await sql(`SELECT count(*) FROM zasp_identity_memberships WHERE principal_id='${foreignPrincipal}'`),"0","foreign approval principal is not owned");
  let foreignBrowser;
  try {
    await sql(`BEGIN;
INSERT INTO zasp_identity_memberships(principal_id,organization_id,organization_reference,member_reference,role) VALUES('${foreignPrincipal}','${foreignOrg}','organization-approval-foreign-fixture','member-approval-foreign-fixture','read_only_viewer');
INSERT INTO zasp_authorized_scopes(principal_id,organization_id,workspace_id,environment_id,label,permissions,is_default) VALUES('${foreignPrincipal}','${foreignOrg}','${foreignWorkspace}','${foreignEnvironment}','Foreign approval fixture','["view"]',true);
INSERT INTO zasp_product_sessions(token_digest,csrf_token,session_id,principal_id,organization_id,workspace_id,environment_id,permissions,expires_at) VALUES(decode('${foreignDigest}','hex'),'${foreignCSRF}','${foreignSession}','${foreignPrincipal}','${foreignOrg}','${foreignWorkspace}','${foreignEnvironment}','["view"]',transaction_timestamp()+interval '1 hour');
COMMIT;`);
    foreignBrowser=await startBrowserTab(chromePort,`${publicOrigin}/protect/approvals`,{name:"__Host-zasp_session",value:foreignToken,sameSite:"Lax"});
    await waitForBrowserScope(foreignBrowser,foreignScope);
    const foreignHeaders={"X-Zasp-Expected-Scope":foreignScope,"X-Zasp-Approval-Context":"v1"};
    const ownList=await browserFetchJSON(foreignBrowser,"/api/v1/security-agent-approvals",foreignHeaders);
    assert.equal(ownList.status,200,"foreign session is not independently authorized");
    assert.deepEqual(ownList.body.items,[],"foreign list exposed primary approvals");
    await waitForBrowserText(foreignBrowser,/No pending approvals/);
    for (const id of [approvalID,"pid_78000100-0000-4000-8000-000000000100","pid_78000101-0000-4000-8000-000000000101"]) {
      assertDeniedApproval(await browserFetchJSON(foreignBrowser,`/api/v1/security-agent-approvals/${id}`,foreignHeaders),404,"not_found",id);
      assert.equal((await browserBodyText(foreignBrowser)).includes(id),false,"foreign UI exposed primary approval");
    }
    assert.deepEqual(await approvalSnapshot(),beforeDenied,"foreign approval reads changed authority");
    console.log("Approval foreign-tenant browser: isolated authenticated session, own scoped list200 empty, three primary approval details404 with safe errors, no primary IDs rendered; identity setup is fixture-only");
    // Give this independent owned tenant all relation-read permissions, so
    // denial cannot be explained merely by the read-only viewer role above.
    await sql(`UPDATE zasp_identity_memberships SET role='security_admin',version=version+1 WHERE principal_id='${foreignPrincipal}' AND organization_id='${foreignOrg}'`);
    await reloadBrowserPage(foreignBrowser);
    await waitForBrowserScope(foreignBrowser, foreignScope);
    const relationHeaders = { "X-Zasp-Expected-Scope": foreignScope };
    const foreignRelationStart = productAPIRequests.length;
    assert.equal((await browserFetchJSON(foreignBrowser, "/api/v1/audit-events?limit=20", relationHeaders)).status, 200, "foreign audit reader is not independently authorized");
    for (const [kind, entity] of [["finding", evidenceID], ["attack_path", linkedPath], ["session", linkedSession], ["audit", auditID]]) {
      const empty = await browserFetchJSON(foreignBrowser, `/api/v1/security-agent-activity/${kind}/${entity}/runs?limit=20`, relationHeaders);
      if (kind === "audit") {
        // Audit reverse lookup first authorizes the exact audit row. A missing
        // foreign row is404, never a fabricated successful empty audit lookup.
        assert.equal(empty.status, 404);
        assert.equal(empty.body.code, "not_found");
        for (const id of [runID, auditID, evidenceID, linkedPath, linkedSession]) assert.equal(JSON.stringify(empty.body).includes(id), false, "foreign audit relation error disclosed primary data");
      } else {
        assert.equal(empty.status, 200, `foreign ${kind} relation reader is not independently authorized`);
        assert.deepEqual(empty.body, { items: [], coverage: "complete" }, `foreign ${kind} reverse read exposed a primary relation`);
      }
      const denied = await browserFetchJSON(foreignBrowser, `/api/v1/security-agent-runs/${runID}/activity/${kind}?limit=20`, relationHeaders);
      assert.equal(denied.status, 404, `foreign ${kind} forward read exposed a primary run`);
      assert.equal(denied.body.code, "not_found");
      for (const id of [runID, auditID, evidenceID, linkedPath, linkedSession]) assert.equal(JSON.stringify(denied.body).includes(id), false, "foreign relation error disclosed primary data");
    }
    const foreignAudit = await browserFetchJSON(foreignBrowser, `/api/v1/security-agent-audit-events/${auditID}`, relationHeaders);
    assert.equal(foreignAudit.status, 404);
    assert.equal(foreignAudit.body.code, "not_found");
    for (const id of [runID, auditID, evidenceID, linkedPath, linkedSession]) assert.equal(JSON.stringify(foreignAudit.body).includes(id), false, "foreign audit error disclosed primary data");
    const foreignAuditLocation = `/administration/audit-log?${new URLSearchParams({ entity_id: auditID, organization_id: foreignOrg, workspace_id: foreignWorkspace, environment_id: foreignEnvironment })}`;
    await foreignBrowser.send("Runtime.evaluate", { expression: `history.pushState({},'',${JSON.stringify(foreignAuditLocation)});dispatchEvent(new PopStateEvent('popstate'));` });
    await waitForBrowserText(foreignBrowser, /Audit record not found in this scope/);
    const foreignText = await browserBodyText(foreignBrowser);
    for (const id of [runID, auditID, evidenceID, linkedPath, linkedSession]) assert.equal(foreignText.includes(id), false, "foreign audit UI rendered primary data");
    assert.deepEqual(await approvalSnapshot(), beforeDenied, "foreign relation reads changed primary authority");
    assert.ok(productAPIRequests.slice(foreignRelationStart).every(request => ["GET", "HEAD", "OPTIONS"].includes(request.method)), "foreign relation reads emitted a mutation");
    const foreignCapture = await foreignBrowser.send("Page.captureScreenshot", { format: "png" });
    const foreignScreenshot = path.join(artifacts, "activity-foreign-audit-denied.png");
    await writeFile(foreignScreenshot, Buffer.from(foreignCapture.data, "base64"));
    console.log(`Activity independent foreign tenant: authorized non-audit reverse reads200 empty, own audit list200, primary audit reverse404, primary run forward reads404 and exact audit404, mounted audit refusal with no primary data; ${JSON.stringify({ screenshot: foreignScreenshot, seededIdentity: true, providerExecution: false })}`);
  } finally {
    try { await foreignBrowser?.dispose(); } finally {
      await sql(`BEGIN;
DELETE FROM zasp_product_sessions WHERE principal_id='${foreignPrincipal}' AND organization_id='${foreignOrg}' AND session_id='${foreignSession}';
DELETE FROM zasp_authorized_scopes WHERE principal_id='${foreignPrincipal}' AND organization_id='${foreignOrg}' AND workspace_id='${foreignWorkspace}' AND environment_id='${foreignEnvironment}';
DELETE FROM zasp_identity_memberships WHERE principal_id='${foreignPrincipal}' AND organization_id='${foreignOrg}';
COMMIT;`);
    }
  }
}

async function prepareOwnedCurrentComplianceRuntime(configuration,complianceFixtureSQL){
  if (ownedResourceCleanupStarted || currentComplianceClosing) throw new Error("owned current runtime startup after cleanup refused");
  let finishPreparation;
  currentCompliancePreparation=new Promise(resolve=>{finishPreparation=resolve;});
  try {
  const {migrate,proxyPort}=configuration;
  const archiveRoot=process.env.ZASP_BROWSER_RUNTIME_ARCHIVE_ROOT,rawRoot=process.env.ZASP_BROWSER_RUNTIME_RAW_ROOT;
  assert.ok(typeof archiveRoot==='string'&&typeof rawRoot==='string','owned pinned runtime archive/raw inputs required');
  if (complianceBrowserMode) compliancePhase = 'compliance-runtime-services';
  currentComplianceStateRoot=await withOwnedRuntimeStartupDiagnostics(async()=>{try{return await mkdtemp('/tmp/zasp-browser-current-runtime-');}catch(error){throw recordOwnedRuntimeStartupFailure(error,'state-allocation');}},complianceBrowserMode);
  if (ownedResourceCleanupStarted || currentComplianceClosing) {
    await rm(currentComplianceStateRoot,{recursive:true,force:true});
    throw new Error("owned current runtime startup after cleanup refused");
  }
  currentComplianceRuntimeStartup=withOwnedRuntimeStartupDiagnostics(()=>startRetainedOwnedRuntimeLifetime({stateRoot:currentComplianceStateRoot,archiveRoot,rawRoot,run:randomBytes(8).toString('hex')}),complianceBrowserMode);
  currentComplianceServices=await currentComplianceRuntimeStartup;
  if (ownedResourceCleanupStarted || currentComplianceClosing) throw new Error("owned current runtime startup after cleanup refused");
  complianceRuntimeBindings(currentComplianceServices.environment);
  void currentComplianceServices.completed.then(()=>{if(!currentComplianceClosing){currentComplianceFailure=new Error('owned runtime service exited');void cleanupController.run().catch(()=>{process.exitCode=1;});}},()=>{if(!currentComplianceClosing){currentComplianceFailure=new Error('owned runtime resource refused');void cleanupController.run().catch(()=>{process.exitCode=1;});}});
  if (complianceBrowserMode) compliancePhase = 'compliance-current-postgres';
  const port=await reservePort();
  if (ownedResourceCleanupStarted || currentComplianceClosing) throw new Error("owned current runtime startup after cleanup refused");
  currentCompliancePostgres=createOwnedBrowserPostgres({port});await currentCompliancePostgres.start();
  const publicOrigin=`https://${productHostname}:${proxyPort}`;
  const apiDSN=`postgres://zasp_svc_api@127.0.0.1:${port}/postgres?sslmode=disable`;
  const currentConfiguration={...configuration,postgresPort:port,apiDSN};
  const identityEnvironment=combinedAPIEnvironment({...currentConfiguration,publicOrigin,ownedAmbient:closedOwnedAmbientEnvironment(process.env)});
  let fixtureDSN;
  const seedCurrent=async operatorDSN=>{
    fixtureDSN=operatorDSN;
    if (complianceBrowserMode) compliancePhase='compliance-current-seed';
    await seedCurrentComplianceIdentity(operatorDSN);
    if (complianceBrowserMode) compliancePhase='compliance-current-fixture-sql';
    await command(path.join(postgresBin,'psql'),[operatorDSN,'-X','-v','ON_ERROR_STOP=1','-c',complianceFixtureSQL]);
    if (complianceBrowserMode) compliancePhase='compliance-current-profile';
  };
  if (complianceBrowserMode) compliancePhase = 'compliance-current-keys';
  const keyFiles = {
    forward: path.join(currentComplianceStateRoot, 'forward.seed'),
    compensation: path.join(currentComplianceStateRoot, 'compensation.seed'),
    approval: path.join(currentComplianceStateRoot, 'approval.seed'),
  };
  for (const file of Object.values(keyFiles)) {
    await writeFile(file, randomBytes(32), {flag: 'wx', mode: 0o400});
  }
  if (complianceBrowserMode) compliancePhase = 'compliance-reconcile-build';
  const reconcile=path.join(temporaryRoot,'zasp-authorization-reconcile');await command('go',['build','-o',reconcile,'./cmd/zasp-authorization-reconcile'],{cwd:platform,timeout:120000});
  if (complianceBrowserMode) compliancePhase = 'compliance-current-profile';
  const projection=await installOwnedCurrent80({command,migrate,reconcile,psql:path.join(postgresBin,'psql'),port,organization:'pid_10000001-0000-4000-8000-000000000001',foreignOrganization:'pid_90000001-0000-4000-8000-000000000001',identityEnvironment,runtimeEnvironment:currentComplianceServices.environment,keyFiles,seedCurrent});
  if (ownedResourceCleanupStarted || currentComplianceClosing) throw new Error("owned current runtime startup after cleanup refused");
  complianceRuntimeBindings(projection.environment);
  currentComplianceProjectionController=new AbortController();
  currentComplianceProjectionLoop=runOwnedProjectionLoop(projection,currentComplianceProjectionController.signal,()=>{currentComplianceFailure=new Error('owned authorization projection refused');void cleanupController.run().catch(()=>{process.exitCode=1;});});void currentComplianceProjectionLoop.catch(()=>{});
  if (complianceBrowserMode) compliancePhase = 'compliance-fixture-provisioning';
  return {configuration:{...currentConfiguration,dsn:fixtureDSN,apiDSN:projection.apiDSN,currentRuntimeEnvironment:projection.environment},projection};
  } finally { finishPreparation(); }
}

async function exerciseComplianceBrowser(configuration) {
  let {dsn,apiBinary,workerE2EBinary,postgresPort,identityPort,policyHistoryPort,apiPort,healthPort,webPort,proxyPort,chromePort}=configuration;
  if (complianceBrowserMode) compliancePhase = "compliance-fixture-provisioning";
  let currentProjection;
  const sql=async statement=>{const result=(await command(path.join(postgresBin,"psql"),[dsn,"-X","-v","ON_ERROR_STOP=1","-At","-c",statement])).stdout.trim();if(currentProjection)await currentProjection.refresh();return result;};
  const org="pid_10000001-0000-4000-8000-000000000001",workspace="pid_10000022-0000-4000-8000-000000000022",environment="pid_10000023-0000-4000-8000-000000000023",actor="pid_10000004-0000-4000-8000-000000000004";
  const selectedScope=`${org}/${workspace}/${environment}`;
  const pagingPrefix="policy-"+"a".repeat(118);
  const pagingLast=pagingPrefix+"101";
  assert.equal(await sql("SELECT max(version) FROM zasp_schema_versions"),"56");
  const complianceFixtureSQL=`UPDATE zasp_authorized_scopes SET permissions=permissions || '["view_audit","view_compliance"]'::jsonb WHERE principal_id='${actor}';
INSERT INTO zasp_workflow_records(organization_id,workspace_id,environment_id,kind,id,version,body,updated_at) VALUES('${org}','pid_10000002-0000-4000-8000-000000000002','pid_10000003-0000-4000-8000-000000000003','policy','policy-compliance-read-only',3,'{}','2020-01-01T00:00:00Z');
INSERT INTO zasp_workflow_records(organization_id,workspace_id,environment_id,kind,id,version,body,updated_at) VALUES('${org}','${workspace}','${environment}','policy','policy-compliance-browser',7,'{"raw_prompt":"NEVER_EXPORT_BROWSER"}','2020-01-01T00:00:00Z');
INSERT INTO zasp_workflow_records(organization_id,workspace_id,environment_id,kind,id,version,body,updated_at) SELECT '${org}','${workspace}','${environment}','policy','${pagingPrefix}'||lpad(n::text,3,'0'),7,'{}','2020-01-01T00:00:00Z' FROM generate_series(1,101) n;`;
  const historicalRegistrationsSQL=`CREATE ROLE compliance_executor LOGIN INHERIT; CREATE ROLE compliance_cleanup LOGIN INHERIT;
SELECT zasp_compliance_register_workers('compliance_executor','compliance_cleanup',(SELECT checksum FROM zasp_schema_versions WHERE version=56),(SELECT value FROM zasp_schema_metadata WHERE key='production_compliance_fingerprint'));`;
  await sql(historicalRegistrationsSQL+complianceFixtureSQL);
  const historical=await command("go",["test","-json","-count=1","-timeout=90s","-run","^TestHistoricalRelease56ComplianceHTTP$","./apiserver"],{
    cwd:platform,timeout:120_000,
    env:{...closedOwnedAmbientEnvironment(process.env),ZASP_LEGACY_COMPLIANCE_PG_PORT:String(postgresPort)},
  });
  const historicalOutcomes=historical.stdout.trim().split(/\r?\n/).filter(Boolean)
    .map(line=>JSON.parse(line))
    .filter(event=>event.Package==="github.com/zasp-ai/zasp-sec/services/platform/apiserver" &&
      event.Test==="TestHistoricalRelease56ComplianceHTTP" && ["skip","fail","pass"].includes(event.Action));
  assert.deepEqual(historicalOutcomes.map(event=>event.Action),["pass"],"historical release56 HTTP test must pass");
  const current=await prepareOwnedCurrentComplianceRuntime(configuration,complianceFixtureSQL);
  configuration={...configuration,...current.configuration};dsn=configuration.dsn;postgresPort=configuration.postgresPort;currentProjection=current.projection;

  const storage=await mkdtemp("/tmp/zasp-compliance-browser-");
  const object=path.join(storage,"object.json"),downloads=path.join(storage,"downloads");
  // Retained local evidence: downloaded files and exact controlled-provider bytes.
  console.log(`compliance browser evidence: ${storage}`);
  const publicOrigin=`https://${productHostname}:${proxyPort}`;
  if (complianceBrowserMode) compliancePhase = "controlled-identity-startup";
  identity=await startIdentityServer(identityPort,publicOrigin);
  if (complianceBrowserMode) compliancePhase = "policy-history-startup";
  policyHistory=await startPolicyHistoryServer(policyHistoryPort);
  if (complianceBrowserMode) compliancePhase = "api-startup";
  const apiEnvironment={
    ...combinedAPIEnvironment({...configuration,publicOrigin,ownedAmbient:closedOwnedAmbientEnvironment(process.env)}),
    ...configuration.currentRuntimeEnvironment,
    // The current API keeps checking the complete installation after startup.
    // Exercise the same probe cadence as the deployed product during evidence reads.
    ZASP_READINESS_INTERVAL:"5s", ZASP_READINESS_MAX_INTERVAL:"1m",
    ZASP_COMPLIANCE_BROWSER_API:"true", ZASP_COMPLIANCE_BROWSER_PG_PORT:String(postgresPort), ZASP_COMPLIANCE_BROWSER_OBJECT:object,ZASP_COMPLIANCE_BROWSER_DEADLINE:new Date(Date.now()+20*60_000).toISOString(),
    ZASP_COMPLIANCE_EXPORT_BUCKET:"zasp-compliance-exports", ZASP_COMPLIANCE_EXPORT_BUCKET_OWNER:"123456789012",ZASP_COMPLIANCE_EXPORT_KMS_KEY_ARN:"arn:aws:kms:us-east-1:123456789012:key/11111111-1111-4111-8111-111111111111",ZASP_COMPLIANCE_EXPORT_READER_ROLE_ARN:"arn:aws:iam::123456789012:role/compliance-api-reader",ZASP_COMPLIANCE_EXPORT_WEB_IDENTITY_TOKEN_FILE:"/var/run/secrets/eks.amazonaws.com/serviceaccount/token"};
  const startAPI=async(enabled=true)=>{const previousCompliancePhase=compliancePhase;const environment={...apiEnvironment};if(!enabled){for(const key of Object.keys(environment))if(key.startsWith("ZASP_COMPLIANCE_EXPORT_"))delete environment[key];environment.ZASP_COMPLIANCE_BROWSER_LEGACY="true";}if(complianceBrowserMode)compliancePhase="api-startup";api=startChild(apiBinary,["-test.run=^TestComplianceBrowserAPIProcess$","-test.v","-test.timeout=21m"],{env:environment});if(complianceBrowserMode)compliancePhase="api-ready";try{await waitForOwnedAPIStartup({target:`http://127.0.0.1:${healthPort}/readyz`,child:api});}catch(e){if(complianceBrowserMode)emitComplianceAPIChildFailure(api.output(),message=>console.error(message),e);throw new Error(`${e.message}; ${api.output()}`);}if(complianceBrowserMode)compliancePhase=previousCompliancePhase;};
  await startAPI(false);
  if (complianceBrowserMode) compliancePhase = "web-startup";
  web=startChild(path.join(root,"node_modules/.bin/vinext"),["start","--port",String(webPort),"--hostname","127.0.0.1"],{cwd:root});
  if (complianceBrowserMode) compliancePhase = "web-ready";
  await waitForHTTP(`http://127.0.0.1:${webPort}/sign-in`,200);
  const key=path.join(temporaryRoot,"compliance-tls.key"),certificate=path.join(temporaryRoot,"compliance-tls.crt");
  if (complianceBrowserMode) compliancePhase = "tls-provisioning";
  await command("openssl",["req","-x509","-newkey","rsa:2048","-nodes","-days","1","-subj",`/CN=${productHostname}`,"-addext",`subjectAltName=DNS:${productHostname}`,"-keyout",key,"-out",certificate]);
  if (complianceBrowserMode) compliancePhase = "proxy-startup";
  proxy=await startProxy(proxyPort,apiPort,webPort,key,certificate,dsn);
  if (complianceBrowserMode) compliancePhase = "browser-startup";
  const initialTraceStart=complianceResponseTrace.length;
  browser=await startBrowser(path.join(temporaryRoot,"compliance-profile"),chromePort,`${publicOrigin}/api/v1/session/start?return_to=%2Fcompliance%2Fevidence`);
  const cdp=browser.cdp;
  if (complianceBrowserMode) compliancePhase = "browser-assertions";
  const continuityCheckpoints=[];
  let previousTraceCount=0;
  const continuity = async (label, scope, mounted = false) => {
    const evaluated = await cdp.send("Runtime.evaluate", {
      expression: `(async()=>{const r=await fetch('/api/v1/session/bootstrap',{cache:'no-store'});const b=await r.json();return {status:r.status,code:typeof b.code==='string'?b.code:null,principal:b.principal?.id??null,scope:b.organization_id?[b.organization_id,b.workspace_id,b.environment_id].join('/'):null,finalURL:location.origin+location.pathname,signIn:document.body.innerText.includes('Sign in to Zasp'),controls:!!(${findLabeledSelect})(document, "Framework"),exportAction:[...document.querySelectorAll('button')].some(e=>e.textContent==='Create evidence export')};})()`,
      awaitPromise:true,returnByValue:true,
    });
    const state=evaluated.result.value;
    const checkpoint={label,...state,consoleKinds:browserConsoleErrors.map(value=>value.kind)};
    continuityCheckpoints.push(checkpoint);
    await writeFile(path.join(storage,"continuity.json"),JSON.stringify({checkpoints:continuityCheckpoints,responses:complianceResponseTrace},null,2));
    console.log("compliance continuity: "+JSON.stringify({...checkpoint,responses:complianceResponseTrace.slice(previousTraceCount)}));
    previousTraceCount=complianceResponseTrace.length;
    assert.equal(state.status,200,label+" bootstrap");
    assert.equal(state.principal,actor,label+" principal");
    assert.equal(state.scope,scope,label+" scope");
    assert.equal(state.signIn,false,label+" unexpectedly signed out");
    if (mounted) {
      assert.equal(state.controls,true,label+" controls not mounted");
      assert.equal(state.exportAction,true,label+" export action not mounted");
    }
  };
  const initialScope=`${org}/pid_10000002-0000-4000-8000-000000000002/pid_10000003-0000-4000-8000-000000000003`;
  await waitForInitialComplianceEvidence(cdp,initialScope,initialTraceStart);
  const readOnlyEvidence=await browserFetchJSON(cdp,"/api/v1/compliance/evidence?framework=soc2_security&limit=100",{"X-Zasp-Expected-Scope":initialScope});
  assert.equal(readOnlyEvidence.status,200);
  assert.ok(readOnlyEvidence.body.items.some(control=>control.evidence.some(item=>item.target?.source_id==='policy-compliance-read-only'&&item.target?.source_version===3)));
  const bootstrap=await browserFetchJSON(cdp,"/api/v1/session/bootstrap",{});
  assert.equal(bootstrap.status,200);
  const unavailable=await browserFetchJSON(cdp,"/api/v1/compliance/exports",{
    "Content-Type":"application/json","X-Zasp-Expected-Scope":initialScope,"X-CSRF-Token":bootstrap.body.csrf_token,
    "X-Zasp-Fresh-Auth":"confirmed","Idempotency-Key":"compliance-readonly-browser",
  },{method:"POST",body:JSON.stringify({framework:"soc2_security"})});
  assert.equal(unavailable.status,404);
  assert.equal(unavailable.body.code,"not_found");
  assert.equal(await sql("SELECT count(*) FROM zasp_compliance_export_jobs"),"0");
  const initialCapture=await cdp.send("Page.captureScreenshot",{format:"png"});await writeFile(path.join(storage,"compliance-read-only.png"),Buffer.from(initialCapture.data,"base64"));
  await continuity("current storage-free evidence readable",initialScope);
  await stopChild(api);await startAPI();
  await reloadBrowser(cdp);
  await waitForBrowserText(cdp,/Create evidence export/);
  const pagingStart=complianceResponseTrace.length;
  await selectBrowserOption(cdp,"Authorized scope","Staging");
  await waitForBrowserScope(cdp,selectedScope);
  // Both mounted chains must traverse an actual >512-character SQL/HTTP cursor.
  // These owned paging records are removed before export, whose 100-record cap
  // and original single-record byte assertions stay unchanged.
  const policyLink = `Open policy ${pagingLast} version 7`;
  // One framework's policies appear on the first controls page. Wait for the
  // scoped evidence reads before using the filters to check both frameworks.
  await waitForCompliancePagingLinks(cdp, policyLink, selectedScope, pagingStart, {expectedLinks: null});
  for (const [framework, name] of [["soc2_security", "SOC 2 Security"], ["hipaa", "HIPAA"]]) {
    await selectBrowserOption(cdp, "Framework", name);
    await selectBrowserOption(cdp, "Control", "Policy definitions");
    await waitForBrowserSelectedOption(cdp, "Framework", name);
    await waitForBrowserSelectedOption(cdp, "Control", "Policy definitions");
    await waitForCompliancePagingLinks(cdp, policyLink, selectedScope, pagingStart, {expectedLinks: 1});
    assert.ok(complianceResponseTrace.slice(pagingStart).some(entry =>
      entry.path === "/api/v1/compliance/evidence" && entry.scope === selectedScope &&
      entry.framework === framework && entry.cursorLength > 512 && entry.status === 200
    ), name + " mounted long-cursor continuation missing");
  }
  await clickBrowserAria(cdp,`Open policy ${pagingLast} version 7`);
  const assertStaleSourceDetail = async id => {
    await waitForBrowserText(cdp, /Evidence source/);
    const probe = await cdp.send("Runtime.evaluate", {expression: `(${readComplianceSourceDetail})(document)`, returnByValue: true});
    const detail = probe.result.value;
    assert.equal(detail?.id, id);
    assert.equal(detail.version, "7");
    assert.equal(Date.parse(detail.recorded), Date.UTC(2020, 0, 1), "source detail must preserve the exact recorded instant");
    assert.equal(detail.freshness, "stale");
  };
  await assertStaleSourceDetail(pagingLast);
  const hipaaURL=new URL(await browserCurrentURL(cdp));
  assert.equal(hipaaURL.searchParams.get("source_id"),pagingLast);assert.equal(hipaaURL.searchParams.get("source_version"),"7");
  const hipaaCapture=await cdp.send("Page.captureScreenshot",{format:"png"});await writeFile(path.join(storage,"compliance-hipaa-detail.png"),Buffer.from(hipaaCapture.data,"base64"));
  await sql(`DELETE FROM zasp_workflow_records WHERE (organization_id,workspace_id,environment_id,kind)=('${org}','${workspace}','${environment}','policy') AND id IN(SELECT '${pagingPrefix}'||lpad(n::text,3,'0') FROM generate_series(1,101) n)`);
  await navigateBrowser(cdp,`${publicOrigin}/compliance/evidence`);
  await selectBrowserOption(cdp,"Framework","SOC 2 Security");
  const sourceLocation=`/compliance/evidence?source_kind=policy&source_id=policy-compliance-browser&source_version=7&organization_id=${org}&workspace_id=${workspace}&environment_id=${environment}`;
  await clickBrowserAria(cdp,"Open policy policy-compliance-browser version 7");
  await assertStaleSourceDetail("policy-compliance-browser");
  assert.equal(new URL(await browserCurrentURL(cdp)).pathname+new URL(await browserCurrentURL(cdp)).search,sourceLocation);
  await navigateBrowser(cdp,`${publicOrigin}/compliance/evidence`);
  await selectBrowserOption(cdp,"Framework","SOC 2 Security");
  await selectBrowserOption(cdp,"Control","Policy definitions");
  await clickBrowserText(cdp,"Create evidence export");
  await waitForBrowserText(cdp,/Export queued/);
  const jobID=await sql("SELECT export_id FROM zasp_compliance_export_jobs ORDER BY created_at DESC LIMIT 1");assert.match(jobID,/^pid_[a-f0-9-]{36}$/);
  const exportURL = await browserCurrentURL(cdp);
  const exportQuery = new URLSearchParams({
    export_id: jobID, principal_id: actor, organization_id: org, workspace_id: workspace, environment_id: environment,
  });
  assert.equal(exportURL, `${publicOrigin}/compliance/evidence?${exportQuery}`);
  const worker=async phase=>{
    const login=phase==="reconcile"||phase.startsWith("cleanup")?"zasp_svc_compliance_cleanup":"zasp_svc_compliance_worker";
    const workerDSN=`postgres://${login}@127.0.0.1:${postgresPort}/postgres?sslmode=disable`;
    const result=await command(workerE2EBinary,["-test.run=^TestComplianceRuntimeProcess$","-test.v","-test.timeout=20s"],{
      timeout:25_000,env:{...auditBrowserEnvironment(process.env),ZASP_COMPLIANCE_BROWSER_PG_PORT:String(postgresPort),
        ZASP_COMPLIANCE_RUNTIME_DSN:workerDSN,ZASP_COMPLIANCE_RUNTIME_PHASE:phase,ZASP_COMPLIANCE_RUNTIME_OBJECT:object},
    });
    console.log(result.stdout);
  };
  await worker("interrupt");
  assert.equal(await sql(`SELECT state||'|'||storage_state FROM zasp_compliance_export_jobs WHERE export_id='${jobID}'`),"pending|unknown");
  const pinned=await sql(`SELECT encode(digest(package,'sha256'),'hex') FROM zasp_compliance_export_jobs WHERE export_id='${jobID}'`);
  await sql(`UPDATE zasp_workflow_records SET version=8,updated_at=clock_timestamp() WHERE id='policy-compliance-browser'; UPDATE zasp_compliance_export_jobs SET next_attempt_at=clock_timestamp() WHERE export_id='${jobID}'`);
  await worker("resume");
  assert.equal(await sql(`SELECT state||'|'||storage_state||'|'||encode(digest(package,'sha256'),'hex') FROM zasp_compliance_export_jobs WHERE export_id='${jobID}'`),`completed|verified|${pinned}`);
  await clickBrowserText(cdp,"Refresh export status"); await waitForBrowserText(cdp,/Export completed/);
  // Navigation replaces the inspected target; configure the current download session.
  await cdp.send("Browser.setDownloadBehavior",{behavior:"allow",downloadPath:downloads,eventsEnabled:true});
  const downloadEvents=[];
  cdp.on("Browser.downloadWillBegin",event=>downloadEvents.push({filename:event.suggestedFilename}));
  cdp.on("Browser.downloadProgress",event=>downloadEvents.push({state:event.state,bytes:event.receivedBytes}));
  await clickBrowserText(cdp,"Download JSON");
  await waitForBrowserText(cdp,/Download handed to your browser/);
  let saved;
  for(let attempt=0;attempt<100;attempt++){try{saved=await readFile(path.join(downloads,`compliance-${jobID}.json`));break;}catch{await delay(100);}}
  assert.ok(saved,`native browser download missing: ${JSON.stringify(downloadEvents)}`);
  const stored=JSON.parse(await readFile(object,"utf8")),envelope=JSON.parse(Buffer.from(stored.Body,"base64").toString());
  assert.deepEqual(saved,storedComplianceJSON(Buffer.from(stored.Body,"base64")),"download differs from exact persisted JSON bytes");
  assert.equal(envelope.json.length,1);
  assert.deepEqual(envelope.json[0].evidence.map(record=>record.target),[{source_kind:"policy",source_id:"policy-compliance-browser",source_version:7}]);
  for(const text of [saved.toString(),envelope.csv,envelope.human]) assert.doesNotMatch(text,/certified|certification achieved|compliance (?:passed|certified)|HIPAA compliant|SOC 2 compliant/i);
  assert.match(envelope.human,/does not attest compliance/);
  assert.match(saved.toString(),/policy-compliance-browser/);assert.match(saved.toString(),/"source_version":7/);assert.doesNotMatch(saved.toString(),/NEVER_EXPORT_BROWSER/);
  await cdp.send("Page.navigate",{url:`${publicOrigin}${sourceLocation}`}); await waitForBrowserText(cdp,/Source changed/);
  // Reopen the user's scoped export link after the API and document restart.
  await stopChild(api); await startAPI();
  await cdp.send("Page.navigate",{url:exportURL});
  await waitForBrowserText(cdp,/Export completed/);
  const beforeReload=await cdp.send("Runtime.evaluate",{expression:"performance.timeOrigin",returnByValue:true});
  await reloadBrowser(cdp);
  await waitForBrowserAction(cdp,`performance.timeOrigin !== ${beforeReload.result.value} && document.readyState === 'complete'`);
  await waitForBrowserText(cdp,/Export completed/);
  await cdp.send("Browser.setDownloadBehavior",{behavior:"allow",downloadPath:downloads,eventsEnabled:true});
  await clickBrowserText(cdp,"Download readable");await waitForBrowserText(cdp,/Download handed to your browser/);
  let readable;
  for(let attempt=0;attempt<100;attempt++){try{readable=await readFile(path.join(downloads,`compliance-${jobID}.txt`),"utf8");break;}catch{await delay(100);}}
  assert.equal(readable,envelope.human,"restart changed persisted readable format");
  await clickBrowserText(cdp,"Download CSV");await waitForBrowserText(cdp,/Download handed to your browser/);
  let csv;
  for(let attempt=0;attempt<100;attempt++){try{csv=await readFile(path.join(downloads,`compliance-${jobID}.csv`),"utf8");break;}catch{await delay(100);}}
  assert.equal(csv,envelope.csv,"native CSV differs from persisted format");
  await verifyComplianceDownloadReplay(cdp, jobID, selectedScope, envelope.csv);
  const foreignLocation=sourceLocation.replace(workspace,"pid_10000002-0000-4000-8000-000000000002");
  await navigateBrowser(cdp,`${publicOrigin}${foreignLocation}`);await waitForBrowserText(cdp,/different organization, workspace or environment/);await waitForBrowserScope(cdp,selectedScope);
  await navigateBrowser(cdp,`${publicOrigin}/compliance/evidence`);
  await selectBrowserOption(cdp,"Authorized scope","Production");
  const siblingScope=`${org}/pid_10000002-0000-4000-8000-000000000002/pid_10000003-0000-4000-8000-000000000003`;
  await waitForBrowserScope(cdp,siblingScope);
  await continuity("sibling selected",siblingScope);
  // Current authorization resolves compliance objects only within the authenticated
  // scope. Both a foreign object and a nonexistent object are refused identically.
  const assertHiddenComplianceResource = response => {
    assert.equal(response.status, 403);
    assert.equal(response.body?.code, "request_forbidden");
    assert.equal(response.body?.message, "Request forbidden");
    assert.equal(response.body?.retryable, false);
    assert.deepEqual(Object.keys(response.body).sort(), ["code", "correlation_id", "message", "retryable"]);
    const responseText = JSON.stringify(response.body);
    assert.ok(!responseText.includes(jobID));
    assert.doesNotMatch(responseText, /policy-compliance-browser|NEVER_EXPORT_BROWSER|compliance-process-v1/);
  };
  for (const route of [`/api/v1/compliance/exports/${jobID}`, "/api/v1/compliance/evidence/policy/policy-compliance-browser?source_version=8"]) {
    const result = await browserFetchJSON(cdp, route, {"X-Zasp-Expected-Scope": siblingScope});
    assertHiddenComplianceResource(result);
    await continuity("after sibling denial " + route.split("?")[0], siblingScope);
  }
  // Independent authenticated foreign-tenant session, created only in this owned fixture.
  await sql(`INSERT INTO zasp_product_sessions(token_digest,csrf_token,session_id,principal_id,organization_id,workspace_id,environment_id,permissions,expires_at,authenticated_at) VALUES(digest('compliance-foreign-browser','sha256'),repeat('c',32),'session-compliance-foreign-browser','pid_90000004-0000-4000-8000-000000000004','pid_90000001-0000-4000-8000-000000000001','pid_90000002-0000-4000-8000-000000000002','pid_90000003-0000-4000-8000-000000000003','["view","view_audit","view_compliance"]',clock_timestamp()+interval '1 hour',clock_timestamp());UPDATE zasp_authorized_scopes SET permissions=permissions||'["view_audit","view_compliance"]'::jsonb WHERE principal_id='pid_90000004-0000-4000-8000-000000000004';`);
  await currentProjection.refresh(undefined, 'pid_90000001-0000-4000-8000-000000000001');
  const foreignScope = "pid_90000001-0000-4000-8000-000000000001/pid_90000002-0000-4000-8000-000000000002/pid_90000003-0000-4000-8000-000000000003";
  const foreignRequest = {method: "GET", headers: {cookie: "__Host-zasp_session=compliance-foreign-browser", "X-Zasp-Expected-Scope": foreignScope}};
  const foreignBootstrap = await requestHTTPSJSON(`${publicOrigin}/api/v1/session/bootstrap`, foreignRequest);
  assert.equal(foreignBootstrap.status, 200, "foreign session bootstrap");
  assert.equal(foreignBootstrap.body.principal.id, "pid_90000004-0000-4000-8000-000000000004");
  assert.equal([foreignBootstrap.body.organization_id, foreignBootstrap.body.workspace_id, foreignBootstrap.body.environment_id].join("/"), foreignScope);
  const denied = await requestHTTPSJSON(`${publicOrigin}/api/v1/compliance/exports/${jobID}`, foreignRequest);
  assertHiddenComplianceResource(denied);
  await continuity("after foreign denial",siblingScope);
  const authorized=await browserFetchJSON(cdp,"/api/v1/compliance/evidence?limit=1",{"X-Zasp-Expected-Scope":siblingScope});
  assert.equal(authorized.status,200,"authorized sibling evidence after denials");
  await waitForBrowserText(cdp,/Create evidence export/);
  await continuity("authorized sibling evidence readable",siblingScope,true);
  await selectBrowserOption(cdp,"Authorized scope","Staging");
  await waitForBrowserScope(cdp,selectedScope);
  await waitForBrowserText(cdp,/Create evidence export/);
  const currentEvidence=await browserFetchJSON(cdp,"/api/v1/compliance/evidence/policy/policy-compliance-browser?source_version=8",{"X-Zasp-Expected-Scope":selectedScope});
  assert.equal(currentEvidence.status,200,"authorized primary evidence after denials");
  await selectBrowserOption(cdp,"Framework","SOC 2 Security");
  await selectBrowserOption(cdp,"Control","Policy definitions");
  await cdp.send("Emulation.setDeviceMetricsOverride",{width:1200,height:900,deviceScaleFactor:1,mobile:false});
  await continuity("final mounted primary",selectedScope,true);
  const visibleExport=await cdp.send("Runtime.evaluate",{expression:`(${revealComplianceExport})(document, innerHeight)`,returnByValue:true});
  assert.equal(visibleExport.result.value,true,"final screenshot must include the export action");
  assert.doesNotMatch(await browserStorageAndHistoryText(cdp),/compliance-process-v1|NEVER_EXPORT_BROWSER|"token"|arn:aws/);
  const capture=await cdp.send("Page.captureScreenshot",{format:"png"});await writeFile(path.join(storage,"compliance-final.png"),Buffer.from(capture.data,"base64"));
  await writeFile(path.join(storage,"summary.json"),JSON.stringify({jobID,packageSHA256:pinned,nativeJSONBytes:saved.length,restartReadableBytes:Buffer.byteLength(readable),currentStorageFreeReads:true,currentStorageFreeExportsUnavailable:true,disabledToEnabledReload:true,hipaaSourceDetail:true,maximumIDPaging:true,pagingRecordsRemovedBeforeExport:101,grantReplayRefused:true,siblingDenied:true,foreignDenied:true,sourceChanged:true,provider:"controlled local SDK transport, NOT AWS"},null,2));
  assert.equal(proxyFailure,undefined);
  console.log("compliance release56 HTTP and current browser acceptance: real session/API/worker/versioned artifact; source change, exact JSON/CSV/readable, worker/API restart, scope denial and grant replay passed; live AWS NOT RUN");
}

function assertAutomaticDiscoveryInventory(before,after,name,existingID) {
  const targets=after.filter(item=>item.name===name);
  assert.equal(targets.length,1,"collected target absent or duplicated");
  const target=targets[0];
  if(existingID)assert.equal(target.id,existingID,"scheduled collection changed identity");
  else assert.equal(before.some(item=>item.id===target.id||item.name===name),false,"target predates public collection");
  const unchanged=items=>items.filter(item=>item.id!==target.id).sort((a,b)=>a.id.localeCompare(b.id));
  assert.deepEqual(unchanged(after),unchanged(before),"unrelated authorized inventory changed");
  return target.id;
}

async function hashAutomaticDiscoveryInputs(binaries = {}) {
  const files = ["package.json", "package-lock.json"];
  const visit = async directory => {
    for (const entry of (await readdir(path.join(root,directory),{withFileTypes:true})).sort((a,b)=>a.name.localeCompare(b.name))) {
      const file=path.join(directory,entry.name);
      if (entry.isDirectory() && !["node_modules",".git"].includes(entry.name)) await visit(file);
      else if (entry.isFile() && (/\.(?:go|sql|mjs|js|css|json|html|wasm)$/.test(entry.name) || ["go.mod","go.sum"].includes(entry.name))) files.push(file);
    }
  };
  for (const directory of ["services/platform","services/runtime-gateway","cmd/agentsecctl","scripts","dist"]) await visit(directory);
  const hashes={};
  for (const file of files) hashes[file]=createHash("sha256").update(await readFile(path.join(root,file))).digest("hex");
  for (const [name,file] of Object.entries(binaries)) hashes[name]=createHash("sha256").update(await readFile(file)).digest("hex");
  return hashes;
}

async function exerciseAutomaticDiscoveryBrowser(configuration) {
  const {dsn,apiBinary,workerBinary,workerE2EBinary,postgresPort,identityPort,policyHistoryPort,apiPort,healthPort,webPort,proxyPort,chromePort}=configuration;
  const evidence=await mkdtemp(path.join(os.tmpdir(),"zasp-automatic-discovery-evidence-"));
  automaticDiscoveryEvidenceDirectory=evidence;
  console.log(`automatic discovery evidence directory: ${evidence}`);
  const publicOrigin=`https://${productHostname}:${proxyPort}`;
  const authorization="Bearer production-e2e-product-token-with-at-least-32-bytes";
  const scope="pid_10000001-0000-4000-8000-000000000001/pid_10000002-0000-4000-8000-000000000002/pid_10000003-0000-4000-8000-000000000003";
  const requests=[], lifetimes=[], checkpoints=[];
  const collectorBinary=path.join(temporaryRoot,"automatic-discovery-collector.test");
  const collectorContainerPath="/zasp-automatic-discovery-collector.test";
  const binaryPaths={apiBinary,workerBinary,workerE2EBinary,collectorBinary,migrationBinary:path.join(temporaryRoot,"agentsec-migrate"),relayBinary:path.join(temporaryRoot,"postgres-relay"),gatewayE2EBinary:path.join(temporaryRoot,"runtime-gateway-e2e"),agentsecctlBinary:path.join(temporaryRoot,"agentsecctl")};
  const sql=async statement=>{
    assert.match(statement,/^SELECT /,"automatic proof owner SQL is read-only after initial fixture seed");
    return (await command(path.join(postgresBin,"psql"),[dsn,"-X","-v","ON_ERROR_STOP=1","-At","-c",statement])).stdout.trim();
  };
  const id=value=>{assert.match(value,/^pid_[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/);return value;};
  const primaryPredicate="organization_id='pid_10000001-0000-4000-8000-000000000001' AND workspace_id='pid_10000002-0000-4000-8000-000000000002' AND environment_id='pid_10000003-0000-4000-8000-000000000003'";
  const read=async(route,token=authorization)=>{
    const response=await requestHTTPSJSON(publicOrigin+route,{method:"GET",headers:{authorization:token}});
    requests.push({method:"GET",route,status:response.status,at:new Date().toISOString()});return response;
  };
  const mutate=async(method,route,version,body,key)=>{
    const response=await requestHTTPSJSON(publicOrigin+route,{method,headers:{authorization,"content-type":"application/json","idempotency-key":key,"if-match":`"${version}"`}},body===undefined?undefined:JSON.stringify(body));
    requests.push({method,route,status:response.status,at:new Date().toISOString(),version,receipt:response.headers["x-mutation-receipt-id"]??null});
    assert.equal(response.headers["x-mutation-receipt-id"],undefined,"PAT created browser receipt");return response;
  };
  const owned=(binary,args,env,label)=>{
    const processOwner=spawnOwnedCommand(binary,args,{cwd:platform,env});children.push(processOwner.child);ownedCommands.set(processOwner.child,processOwner);
    let output="";processOwner.child.stdout.on("data",chunk=>{output+=chunk;});processOwner.child.stderr.on("data",chunk=>{output+=chunk;});
    const record={label,pid:processOwner.child.pid,started:new Date().toISOString(),completed:false};lifetimes.push(record);
    const joined=processOwner.completed.then(result=>{Object.assign(record,{completed:true,status:result.status,signal:result.signal,ended:new Date().toISOString(),outputSHA256:createHash("sha256").update(result.stdout+result.stderr).digest("hex")});return result;});
    void joined.catch(()=>{});
    return {...processOwner,completed:joined,output:()=>output};
  };
  const join=async processOwner=>{await processOwner.stop();const result=await processOwner.completed;assert.equal(result.status,0,`owned process failed: ${result.stdout} ${result.stderr}`);assert.equal(result.signal,null);};
  const waitUntil=async(deadline,condition,label)=>{
    while(Date.now()<deadline){if(await condition())return;await delay(250);}throw new Error(`automatic discovery timed out: ${label}`);
  };
  const collect=async(syncID,scenario)=>{
    id(syncID);
    const jobID=id(await sql(`SELECT id FROM zasp_discovery_jobs WHERE ${primaryPredicate} AND authority_id='${syncID}' AND kind='discovery'`));
    const owner=owned("docker",["exec","-e","ZASP_AUTOMATIC_DISCOVERY_DSN=postgres://zasp_e2e_discovery@127.0.0.1:5432/postgres?sslmode=disable","-e",`ZASP_AUTOMATIC_DISCOVERY_JOB=${jobID}`,"-e",`ZASP_AUTOMATIC_DISCOVERY_SCENARIO=${scenario}`,postgres.containerID,collectorContainerPath,"-test.run=^TestAutomaticDiscoveryCollectionProcess$","-test.v","-test.timeout=60s"],auditBrowserEnvironment(process.env),`collection-${scenario}`);
    const result=await owner.completed;
    await writeFile(path.join(evidence,`provider-${scenario}.log`),result.stdout+result.stderr);
    assert.equal(result.status,0,result.stdout+result.stderr);assert.equal(result.signal,null);assert.match(result.stdout,/AUTOMATIC_COLLECTION_COMPLETED/);
    const outcome=await read(`/api/v1/integrations/${task5KubernetesAIntegrationID}/syncs/${syncID}`);assert.equal(outcome.status,200);
    await writeFile(path.join(evidence,`sync-${scenario}.json`),JSON.stringify(outcome.body,null,2));
    assert.equal(outcome.body.status,scenario==="failed"?"failed":scenario==="partial"?"queued":"succeeded",`public sync outcome: ${JSON.stringify(outcome.body)}`);
    return jobID;
  };
  const capture=async name=>{const shot=await browser.cdp.send("Page.captureScreenshot",{format:"png",captureBeyondViewport:false});await writeFile(path.join(evidence,`${name}.png`),Buffer.from(shot.data,"base64"));};
  let passed=false, stage="startup", first, second, apiOwner, failure, hashes;
  try {
    hashes=await hashAutomaticDiscoveryInputs(binaryPaths);
    if (automaticDiscoverySourceHashes) for (const [file,hash] of Object.entries(automaticDiscoverySourceHashes)) assert.equal(hashes[file],hash,`automatic discovery build input changed: ${file}`);
    const release=JSON.parse(await sql(`SELECT jsonb_build_object('version',v.version,'checksum',v.checksum,'fingerprint',m.value,'liveFingerprint',zasp_discovery_schedule_replay_live_fingerprint(),'ready',zasp_discovery_schedule_replay_readiness('${automaticDiscoveryRelease.checksum}','${automaticDiscoveryRelease.fingerprint}'),'maxVersion',(SELECT max(version) FROM zasp_schema_versions)) FROM zasp_schema_versions v,zasp_schema_metadata m WHERE v.version=60 AND m.key='production_discovery_schedule_replay_fingerprint'`));
    assert.deepEqual(release,{...automaticDiscoveryRelease,liveFingerprint:automaticDiscoveryRelease.fingerprint,ready:true,maxVersion:60},"automatic discovery requires exact release60 readiness before API or scheduler startup");
    checkpoints.push({stage:"release60",at:new Date().toISOString(),release});
    assert.match(postgres.containerID,/^[0-9a-f]{64}$/,"collector requires the exact owned PostgreSQL container");
    await command("docker",["exec",postgres.containerID,"test","-x",collectorContainerPath]);
    const collectorMode=await command("docker",["exec",postgres.containerID,"stat","-c","%a %u %g",collectorContainerPath]);
    checkpoints.push({stage:"collector-executable-readonly-mount",mode:collectorMode.stdout.trim()});
    identity=await startIdentityServer(identityPort,publicOrigin);policyHistory=await startPolicyHistoryServer(policyHistoryPort);
    apiOwner=owned(apiBinary,[],{...combinedAPIEnvironment({...configuration,publicOrigin}),ZASP_EXPECTED_SCHEMA_VERSION:"60"},"api");api=apiOwner.child;
    await waitForHTTP(`http://127.0.0.1:${healthPort}/readyz`,200);
    web=startChild(path.join(root,"node_modules/.bin/vinext"),["start","--port",String(webPort),"--hostname","127.0.0.1"],{cwd:root});await waitForHTTP(`http://127.0.0.1:${webPort}/sign-in`,200);
    const key=path.join(temporaryRoot,"automatic-tls.key"),certificate=path.join(temporaryRoot,"automatic-tls.crt");
    await command("openssl",["req","-x509","-newkey","rsa:2048","-nodes","-days","1","-subj",`/CN=${productHostname}`,"-addext",`subjectAltName=DNS:${productHostname}`,"-keyout",key,"-out",certificate]);
    proxy=await startProxy(proxyPort,apiPort,webPort,key,certificate,dsn);
    stage="baseline";
    const before=await read("/api/v1/agents?limit=100");assert.equal(before.status,200);
    await writeFile(path.join(evidence,"inventory-before.json"),JSON.stringify(before.body,null,2));
    const baseline=await requestManualDiscoverySync(publicOrigin,authorization,task5KubernetesAIntegrationID,"automatic-baseline-sync-0001");
    await collect(baseline.id,"complete");
    const initial=await read("/api/v1/agents?limit=100");assert.equal(initial.status,200);
    const agentID=id(assertAutomaticDiscoveryInventory(before.body.items,initial.body.items,"zasp/scheduled-agent"));
    browser=await startBrowser(path.join(temporaryRoot,"automatic-browser"),chromePort,`${publicOrigin}/api/v1/session/start?return_to=%2Fdiscovery%2Fassets`);
    await waitForBrowserText(browser.cdp,/zasp\/scheduled-agent/);await capture("initial-inventory");assert.equal(observedSessionCookie,true);
    stage="public-schedules";
    const schedulePath=`/api/v1/integrations/${task5KubernetesAIntegrationID}/schedule`;
    const deletePath=`/api/v1/integrations/${task5KubernetesBIntegrationID}/schedule`;
    const scheduledAt=Date.now();
    const saved=await mutate("PUT",schedulePath,0,{cadence_seconds:300,state:"enabled"},"automatic-schedule-create-0001");assert.equal(saved.status,200);
    assert.ok(Date.parse(saved.body.next_run_at)-scheduledAt>=299_000,"public schedule did not preserve real cadence");
    const replay=await mutate("PUT",schedulePath,0,{cadence_seconds:300,state:"enabled"},"automatic-schedule-create-0001");assert.equal(replay.status,200);assert.deepEqual(replay.body,saved.body);
    const deletion=await mutate("PUT",deletePath,0,{cadence_seconds:300,state:"enabled"},"automatic-delete-schedule-create");assert.equal(deletion.status,200);
    const deleted=await mutate("DELETE",deletePath,1,undefined,"automatic-delete-schedule-0001");assert.equal(deleted.status,204);
    const deletedReplay=await mutate("DELETE",deletePath,1,undefined,"automatic-delete-schedule-0001");assert.equal(deletedReplay.status,204);
    const deletedRead=await read(deletePath);assert.equal(deletedRead.status,404);
    const foreign="Bearer production-e2e-foreign-recovery-token-with-at-least-32-bytes";
    const foreignSchedule=await read(schedulePath,foreign);assert.equal(foreignSchedule.status,404);
    const foreignAgent=await read(`/api/v1/agents/${agentID}`,foreign);assert.equal(foreignAgent.status,404);
    const foreignAgents=await read("/api/v1/agents?limit=100",foreign);assert.equal(foreignAgents.status,200);assert.deepEqual(foreignAgents.body.items,[]);
    first=owned(workerE2EBinary,["-test.run=^TestAutomaticDiscoverySchedulerProcess$","-test.v","-test.timeout=13m"],{...auditBrowserEnvironment(process.env),ZASP_AUTOMATIC_SCHEDULER_DSN:`postgres://zasp_e2e_scheduler@127.0.0.1:${postgresPort}/postgres?sslmode=disable`},"scheduler-before-restart");
    await waitUntil(Date.now()+20_000,async()=>{assert.equal(first.child.exitCode,null,first.output());return first.output().includes("AUTOMATIC_SCHEDULER_READY");},"scheduler readiness");
    stage="real-cadence";console.log(`automatic discovery: waiting for real due time ${saved.body.next_run_at}`);
    await waitUntil(Date.parse(saved.body.next_run_at)+30_000,async()=>{assert.equal(first.child.exitCode,null,first.output());return first.output().includes("AUTOMATIC_ADMISSION_COMMITTED");},"committed scheduled admission");
    assert.ok(Date.now()-scheduledAt>=300_000,"scheduler admitted before actual five-minute cadence");
    const syncs=await read(`/api/v1/integrations/${task5KubernetesAIntegrationID}/syncs?limit=100`);assert.equal(syncs.status,200);
    const scheduled=syncs.body.items.filter(value=>value.trigger_kind==="schedule");assert.equal(scheduled.length,1);const syncID=id(scheduled[0].id);
    checkpoints.push({stage:"admission-committed-before-advance",at:new Date().toISOString(),syncID,scheduledAt:new Date(scheduledAt).toISOString(),due:saved.body.next_run_at});
    await join(first);
    stage="restart";
    second=owned(workerBinary,[],{...auditBrowserEnvironment(process.env),ZASP_WORKER_MODE:"scheduler",ZASP_POSTGRES_DSN:`postgres://zasp_e2e_scheduler@127.0.0.1:${postgresPort}/postgres?sslmode=disable`,ZASP_DATABASE_AUTHORITY:"zasp_discovery_scheduler",ZASP_WORKER_ID:"automatic-discovery-scheduler-restarted",ZASP_POLL_INTERVAL:"100ms",ZASP_LEASE_DURATION:"5s",ZASP_BATCH_SIZE:"1",ZASP_SHUTDOWN_TIMEOUT:"1s",ZASP_DISCOVERY_PARSER_VERSION:"inventory-parser-2026.08.20",ZASP_DISCOVERY_TOOL_VERSION:"collector-tool-2026.08.20"},"scheduler-after-restart");
    let advanced;
    await waitUntil(Date.now()+30_000,async()=>{assert.equal(second.child.exitCode,null,second.output());advanced=await read(schedulePath);return advanced.status===200&&Date.parse(advanced.body.next_run_at)>Date.parse(saved.body.next_run_at);},"scheduler lease expiry, retry and advance");
    const durable=JSON.parse(await sql(`SELECT jsonb_build_object('syncs',(SELECT count(*) FROM zasp_discovery_syncs WHERE ${primaryPredicate} AND integration_id='${task5KubernetesAIntegrationID}' AND trigger_kind='schedule'),'jobs',(SELECT count(*) FROM zasp_discovery_jobs WHERE ${primaryPredicate} AND authority_id='${syncID}' AND kind='discovery'),'outbox',(SELECT count(*) FROM zasp_discovery_outbox WHERE ${primaryPredicate} AND deterministic_key='sync:${syncID}'),'deleted_syncs',(SELECT count(*) FROM zasp_discovery_syncs WHERE ${primaryPredicate} AND integration_id='${task5KubernetesBIntegrationID}' AND trigger_kind='schedule'))`));
    assert.deepEqual(durable,{syncs:1,jobs:1,outbox:1,deleted_syncs:0});
    assert.equal(saved.body.integration_id,task5KubernetesAIntegrationID);assert.equal(advanced.body.integration_id,task5KubernetesAIntegrationID);
    const occurrences=JSON.parse(await sql(`SELECT COALESCE(jsonb_agg(to_jsonb(r)||jsonb_build_object('integration_id',s.integration_id,'completion_digest',encode(r.completion_digest,'hex'),'outbox_id',o.id)),'[]') FROM zasp_discovery_schedule_runs r JOIN zasp_discovery_schedules s ON (s.organization_id,s.workspace_id,s.environment_id,s.id)=(r.organization_id,r.workspace_id,r.environment_id,r.schedule_id) JOIN zasp_discovery_outbox o ON (o.organization_id,o.workspace_id,o.environment_id,o.deterministic_key)=(r.organization_id,r.workspace_id,r.environment_id,'sync:'||r.sync_id) WHERE r.organization_id='pid_10000001-0000-4000-8000-000000000001' AND r.workspace_id='pid_10000002-0000-4000-8000-000000000002' AND r.environment_id='pid_10000003-0000-4000-8000-000000000003' AND s.integration_id='${task5KubernetesAIntegrationID}' AND r.scheduled_for='${saved.body.next_run_at}'::timestamptz`));
    assert.equal(occurrences.length,1,"scheduled occurrence absent or duplicated");
    const occurrence=occurrences[0];
    assert.equal(occurrence.integration_id,task5KubernetesAIntegrationID);assert.equal(occurrence.sync_id,syncID);
    assert.ok(occurrence.job_id&&occurrence.outbox_id,"occurrence missing job or outbox");
    assert.equal(Date.parse(occurrence.scheduled_for),Date.parse(saved.body.next_run_at));
    assert.ok(Number.isSafeInteger(occurrence.rebind_generation)&&occurrence.rebind_generation>0,"replacement did not rebind occurrence");
    assert.equal(occurrence.lease_owner,"automatic-discovery-scheduler-restarted");
    assert.ok(Number.isFinite(Date.parse(occurrence.completed_at)),"occurrence completion missing");
    assert.match(occurrence.completion_digest,/^[0-9a-f]{64}$/);
    assert.equal(occurrence.completion_result.id,occurrence.schedule_id);assert.equal(occurrence.completion_result.state,"enabled");
    assert.equal(occurrence.completion_result.version,advanced.body.version);
    assert.equal(Date.parse(occurrence.completion_result.next_run_at),Date.parse(advanced.body.next_run_at));
    checkpoints.push({stage:"scheduler-replayed-and-advanced",at:new Date().toISOString(),nextDue:advanced.body.next_run_at,durable,occurrence});
    const disable=await mutate("PUT",schedulePath,advanced.body.version,{cadence_seconds:300,state:"disabled"},"automatic-disable-schedule-0001");assert.equal(disable.status,200);assert.equal(disable.body.state,"disabled");
    stage="scheduled-collection";await collect(syncID,"changed");
    const after=await read("/api/v1/agents?limit=100");assert.equal(after.status,200);assertAutomaticDiscoveryInventory(initial.body.items,after.body.items,"zasp/scheduled-agent-updated",agentID);
    await reloadBrowserPage(browser.cdp);await waitForBrowserText(browser.cdp,/zasp\/scheduled-agent-updated/);await capture("scheduled-inventory-reloaded");
    const lastGood=await read(`/api/v1/integrations/${task5KubernetesAIntegrationID}/freshness`);assert.equal(lastGood.status,200);assert.ok(lastGood.body.last_good);
    stage="retention";
    for(const scenario of ["failed","partial"]){
      const sync=await requestManualDiscoverySync(publicOrigin,authorization,task5KubernetesAIntegrationID,`automatic-retention-${scenario}-0001`);await collect(sync.id,scenario);
      const detail=await read(`/api/v1/integrations/${task5KubernetesAIntegrationID}/syncs/${sync.id}`);assert.equal(detail.status,200);assert.equal(detail.body.status,scenario==="failed"?"failed":"queued");
      const fresh=await read(`/api/v1/integrations/${task5KubernetesAIntegrationID}/freshness`);assert.equal(fresh.status,200);assert.deepEqual(fresh.body.last_good,lastGood.body.last_good);
      const retained=await read("/api/v1/agents?limit=100");assert.equal(retained.status,200);assert.deepEqual(retained.body.items,after.body.items);
      checkpoints.push({stage:`retained-after-${scenario}`,syncID:sync.id,lastGood:fresh.body.last_good});
    }
    await reloadBrowserPage(browser.cdp);await waitForBrowserText(browser.cdp,/zasp\/scheduled-agent-updated/);await capture("retained-inventory-reloaded");
    stage="disabled-real-due-window";
    assert.equal(disable.body.next_run_at,null);
    const withdrawalSchedule=JSON.parse(await sql(`SELECT jsonb_build_object('integration_id',integration_id,'state',state,'version',version,'next_run_at',to_char(next_run_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"')) FROM zasp_discovery_schedules WHERE ${primaryPredicate} AND integration_id='${task5KubernetesAIntegrationID}' AND version=${disable.body.version} AND state='disabled'`));
    assert.ok(withdrawalSchedule,"disabled schedule row missing");assert.equal(withdrawalSchedule.integration_id,task5KubernetesAIntegrationID);assert.equal(withdrawalSchedule.state,disable.body.state);assert.equal(withdrawalSchedule.version,disable.body.version);
    assert.equal(typeof withdrawalSchedule.next_run_at,"string");assert.ok(Number.isFinite(Date.parse(withdrawalSchedule.next_run_at)),"disabled stored due missing");
    console.log(`automatic discovery: observing disabled schedule through ${withdrawalSchedule.next_run_at}`);
    await waitUntil(Date.parse(withdrawalSchedule.next_run_at)+10_000,async()=>{assert.equal(second.child.exitCode,null,second.output());return Date.now()>=Date.parse(withdrawalSchedule.next_run_at)+1_000;},"disabled schedule due window");
    const finalCounts=await sql(`SELECT count(*) FROM zasp_discovery_syncs WHERE ${primaryPredicate} AND integration_id IN ('${task5KubernetesAIntegrationID}','${task5KubernetesBIntegrationID}') AND trigger_kind='schedule'`);assert.equal(finalCounts,"1");
    checkpoints.push({stage:"disabled-and-deleted-no-admission",at:new Date().toISOString(),observedBeyond:withdrawalSchedule.next_run_at,withdrawalSchedule,scheduledSyncs:1});
    await join(second);await join(apiOwner);
    assert.deepEqual(browserConsoleErrors,[]);assert.equal(proxyFailure,undefined);passed=true;
  } catch(error) {
    failure=error;
  } finally {
    const joinErrors=[];
    for(const processOwner of [first,second,apiOwner])if(processOwner)try{await join(processOwner);}catch(error){joinErrors.push(error);}
    const finalHashes=await hashAutomaticDiscoveryInputs(binaryPaths);
    const inputsUnchanged=JSON.stringify(hashes)===JSON.stringify(finalHashes);
    await writeFile(path.join(evidence,"manifest.json"),JSON.stringify({completed:passed&&joinErrors.length===0&&inputsUnchanged,stage,scope,release:automaticDiscoveryRelease,failure:failure?{stage,name:failure.name,message:failure.message}:null,limits:["Controlled IdP, Kubernetes HTTPS/DNS, queue delivery, credentials and in-memory artifact storage; live AWS and customer cluster NOT RUN","Collection runs under the registered discovery login in the owned Linux PostgreSQL container; native host port443 is privileged","Initial identity and authorized connector configuration seeded; schedules, syncs, jobs and typed inventory never seeded or backdated","Manual baseline and failure/partial probes are separate from the sole automatic changed-inventory sync"],hashes,finalHashes,inputsUnchanged,binaryPaths,container:{id:postgres.containerID,name:postgres.name},lifetimes,requests,checkpoints,cleanup:"cleanup.json",joinErrors:joinErrors.map(error=>({name:error.name,message:error.message}))},null,2));
    if(!inputsUnchanged)joinErrors.push(new Error("automatic discovery source or binary inputs changed during the run"));
    if(joinErrors.length)failure=new AggregateError([...(failure?[failure]:[]),...joinErrors],"automatic discovery process joins failed");
  }
  if(failure)throw failure;
  console.log("automatic discovery: real cadence, scheduler restart replay, Kubernetes collection, mounted reload, retention and public withdrawal passed; live providers NOT RUN");
}

async function stopExportBrowserAPI(owned) {
  let shutdown = exportBrowserAPIShutdowns.get(owned);
  if (!shutdown) {
    shutdown = (async () => {
      const started = Date.now();
      let joined;
      try {
        await owned.stop();
        joined = await owned.completed;
        return joined;
      } finally {
        const digest = value => ({ bytes: Buffer.byteLength(value), sha256: createHash("sha256").update(value).digest("hex") });
        const stdout = joined?.stdout ?? "", stderr = joined?.stderr ?? "";
        const lifecycleStopped = stdout.split("\n").some(line => {
          try { const event = JSON.parse(line); return event?.event === "runtime_stopped" && event?.service === "agentsec-api"; } catch { return false; }
        });
        const evidence = { completed: !!joined, status: joined?.status ?? null, signal: joined?.signal ?? null,
          shutdownElapsedMs: Date.now() - started, lifecycleStopped, stdout: digest(stdout), stderr: digest(stderr) };
        await writeFile(path.join(exportBrowserEvidenceDirectory, `api-lifetime-${exportBrowserAPILifetimes.indexOf(owned) + 1}.json`), JSON.stringify(evidence, null, 2));
      }
    })();
    exportBrowserAPIShutdowns.set(owned, shutdown);
  }
  const joined = await shutdown;
  assert.equal(joined.status, 0, "export API did not exit successfully");
  assert.equal(joined.signal, null, "export API terminated by signal");
}

async function exerciseSecurityAgentExportMountedBrowser(configuration) {
  const {dsn,apiBinary,workerE2EBinary,postgresPort,identityPort,policyHistoryPort,apiPort,healthPort,webPort,proxyPort,chromePort}=configuration;
  const sql=async statement=>(await command(path.join(postgresBin,"psql"),[dsn,"-X","-v","ON_ERROR_STOP=1","-At","-c",statement])).stdout.trim();
  const workerPort=await reservePort(), publicOrigin=`https://${productHostname}:${proxyPort}`, deadline=new Date(Date.now()+25*60_000).toISOString();
  const storeDirectory=path.join(temporaryRoot,"export-store");
  const evidence=await mkdtemp(path.join(os.tmpdir(),"zasp-security-agent-export-evidence-")),downloads=path.join(evidence,"downloads");
  exportBrowserEvidenceDirectory=evidence;
  await mkdir(downloads,{mode:0o700});
  console.log(`export browser evidence directory: ${evidence}`);
  const shared={ZASP_SA_EXPORT_BROWSER_PG_PORT:String(postgresPort),ZASP_SA_EXPORT_BROWSER_WORKER_PORT:String(workerPort),ZASP_SA_EXPORT_BROWSER_OBJECT:storeDirectory,ZASP_SA_EXPORT_BROWSER_DEADLINE:deadline};
  const startOwned=(binary,args,env)=>{const owned=spawnOwnedCommand(binary,args,{cwd:root,env});children.push(owned.child);ownedCommands.set(owned.child,owned);return owned;};
  let worker, apiOwned;
  const startWorker=async()=>{
    worker=startOwned(workerE2EBinary,["-test.run=^TestSecurityAgentExportBrowserWorkerProcess$","-test.v","-test.timeout=27m"],{...auditBrowserEnvironment(process.env),...shared,ZASP_SA_EXPORT_BROWSER_WORKER:"true",ZASP_SA_EXPORT_BROWSER_DSN:`postgres://zasp_e2e_security_agent_worker@127.0.0.1:${postgresPort}/postgres?sslmode=disable`});
    try{await waitForHTTP(`http://127.0.0.1:${workerPort}/readyz`,200);}catch(error){await worker.stop();throw new Error(`${error.message}; ${JSON.stringify(await worker.completed)}`);}
  };
  const startAPI=async()=>{
    const owned=startOwned(apiBinary,["-test.run=^TestSecurityAgentExportBrowserAPIProcess$","-test.v","-test.timeout=27m"],{...combinedAPIEnvironment({...configuration,publicOrigin}),...shared,
      ZASP_EXPECTED_SCHEMA_VERSION:"58",ZASP_SA_EXPORT_BROWSER_API:"true",ZASP_SECURITY_AGENT_EVIDENCE_EXPORT_WORKFLOW:"enabled",ZASP_SHUTDOWN_TIMEOUT:"1s",
      ZASP_COMPLIANCE_EXPORT_BUCKET:"zasp-compliance-exports",ZASP_COMPLIANCE_EXPORT_BUCKET_OWNER:"123456789012",ZASP_COMPLIANCE_EXPORT_KMS_KEY_ARN:"arn:aws:kms:us-east-1:123456789012:key/11111111-1111-4111-8111-111111111111",ZASP_COMPLIANCE_EXPORT_READER_ROLE_ARN:"arn:aws:iam::123456789012:role/compliance-api-reader",ZASP_COMPLIANCE_EXPORT_WEB_IDENTITY_TOKEN_FILE:"/var/run/secrets/eks.amazonaws.com/serviceaccount/token"});
    api=owned.child;
    apiOwned=owned;exportBrowserAPILifetimes.push(owned);
    try{await waitForHTTP(`http://127.0.0.1:${healthPort}/readyz`,200);}catch(error){await owned.stop();throw new Error(`${error.message}; ${JSON.stringify(await owned.completed)}`);}
  };
  mountedRuntimeProofs.push({close:async()=>{if(worker){await worker.stop();const joined=await worker.completed;assert.equal(joined.status,0,"export worker did not join cleanly");}}});
  await startWorker();
  identity=await startIdentityServer(identityPort,publicOrigin);policyHistory=await startPolicyHistoryServer(policyHistoryPort);
  await startAPI();
  web=startChild(path.join(root,"node_modules/.bin/vinext"),["start","--port",String(webPort),"--hostname","127.0.0.1"],{cwd:root});await waitForHTTP(`http://127.0.0.1:${webPort}/sign-in`,200);
  const key=path.join(temporaryRoot,"export-tls.key"),certificate=path.join(temporaryRoot,"export-tls.crt");
  await command("openssl",["req","-x509","-newkey","rsa:2048","-nodes","-days","1","-subj",`/CN=${productHostname}`,"-addext",`subjectAltName=DNS:${productHostname}`,"-keyout",key,"-out",certificate]);
  proxy=await startProxy(proxyPort,apiPort,webPort,key,certificate,dsn);
  browser=await startBrowser(path.join(temporaryRoot,"export-author-profile"),chromePort,"about:blank");
  const identities=[];
  const login=async(name,existing,target)=>{
    const expected=exportBrowserIdentity(name);
    const profile=existing??await startBrowser(path.join(temporaryRoot,`export-${name}-profile`),await reservePort(),"about:blank");
    if(!existing)exportBrowserProfiles.push(profile);
    nextIdentityLogin=name;
    const starts=identityOAuthStarts;
    await navigateBrowser(profile.cdp,`${publicOrigin}/api/v1/session/start?return_to=${encodeURIComponent(target)}`);
    await waitForBrowserScope(profile.cdp,name==="foreign"?exportBrowserForeignScope:exportBrowserScope);
    const bootstrap=await browserFetchJSON(profile.cdp,"/api/v1/session/bootstrap",{});
    assert.equal(bootstrap.status,200);assert.equal(bootstrap.body.principal.id,expected.principal);
    assert.equal(identityOAuthStarts,starts+1,"identity did not traverse OAuth callback");
    identities.push({name,principal:expected.principal,scope:name==="foreign"?exportBrowserForeignScope:exportBrowserScope,profile:profile.identity.profile,pid:profile.identity.pid,callback:true});
    return profile;
  };
  const record=async(name,cdp,value)=>{
    assert.match(name,/^[a-z-]+$/);
    const capture=await cdp.send("Page.captureScreenshot",{format:"png",captureBeyondViewport:false});
    await writeFile(path.join(evidence,`${name}.png`),Buffer.from(capture.data,"base64"));
    await writeFile(path.join(evidence,`${name}.json`),JSON.stringify(value,null,2));
  };
  const step=async name=>{
    assert.ok(["plan","dispatch","capture","settle"].includes(name));
    const response=await fetch(`http://127.0.0.1:${workerPort}/${name}`,{method:"POST",signal:AbortSignal.timeout(15_000)});
    const result=await response.json();assert.equal(response.status,200,JSON.stringify(result));assert.equal(result.ok,true);return result;
  };
  const restart=async()=>{
    await stopExportBrowserAPI(apiOwned);await worker.stop();assert.equal((await worker.completed).status,0,"worker failed to join");await startWorker();await startAPI();
  };
  let result, failure, acceptancePassed=false, acceptanceStage="browser-flow";
  try {
    result=await runSecurityAgentExportMountedBrowser({sql,author:browser,login,publicOrigin,step,restart,storeDirectory,downloads,record,ui:{navigateBrowser,waitForBrowserText,waitForBrowserScope,selectBrowserOption,clickBrowserText,clickBrowserAria,fillBrowserLabel,browserFetchJSON,waitForBrowserAction}});
    acceptanceStage="session-cookie";assert.equal(observedSessionCookie,true);
    acceptanceStage="browser-console";assert.deepEqual(browserConsoleErrors,[]);
    acceptanceStage="proxy";assert.equal(proxyFailure,undefined);
    const mutations=exportBrowserTrace.filter(value=>["POST","PUT","PATCH"].includes(value.method)&&!value.path.includes("/export/")&&value.status>=200&&value.status<300);
    acceptanceStage="lifecycle-mutations";
    assert.equal(mutations.length,8,"public lifecycle mutation/receipt evidence incomplete");
    acceptanceStage="lifecycle-receipts";
    for(const value of mutations){assert.equal(value.expectedScope,exportBrowserScope);assert.equal(value.origin,publicOrigin);assert.equal(value.csrfPresent,true);assert.match(value.idempotencyHash,/^[a-f0-9]{64}$/);assert.match(value.receiptID,/^pid_[a-f0-9-]{36}$/);assert.match(value.auditID,/^pid_[a-f0-9-]{36}$/);}
    acceptancePassed=true;
  } catch(error) {
    // Record the failing stage without copying assertion values, provider
    // responses or other potentially sensitive data into retained evidence.
    failure={stage:acceptanceStage};
    throw error;
  } finally {
    const hashes={};
    for(const file of ["scripts/production-combined-e2e.mjs","scripts/security-agent-export-mounted-browser.mjs","services/platform/agentsec-api/security_agent_export_browser_process_test.go","services/platform/agentsec-worker/security_agent_export_browser_process_test.go","services/platform/internal/exportfixture/store.go","services/platform/migrations/security_agent_exports_release.go","app/features/securityagents/SecurityAgentsView.tsx","dist/server/index.js"]){hashes[file]=createHash("sha256").update(await readFile(path.join(root,file))).digest("hex");}
    hashes.apiBinary=createHash("sha256").update(await readFile(apiBinary)).digest("hex");hashes.workerBinary=createHash("sha256").update(await readFile(workerE2EBinary)).digest("hex");
    await writeFile(path.join(evidence,"manifest.json"),JSON.stringify({completed:acceptancePassed,failure,cleanup:{status:"pending",evidence:"cleanup.json"},release:exportBrowserRelease,ports:{postgresPort,identityPort,policyHistoryPort,apiPort,healthPort,webPort,proxyPort,chromePort,workerPort},identities,hashes,requests:exportBrowserTrace,result},null,2));
  }
  console.log("Security Agent release58 controlled browser: public setup, callback-authenticated approval, composed export and native saved JSON/CSV/readable bytes passed; live providers NOT RUN");
}

async function exerciseAttackLabMountedBrowser(configuration) {
  const {dsn,apiBinary,workerE2EBinary,migrate,migrationEnvironment,postgresPort,identityPort,policyHistoryPort,apiPort,healthPort,webPort,proxyPort,chromePort}=configuration;
  const sql=async statement=>(await command(path.join(postgresBin,"psql"),[dsn,"-X","-v","ON_ERROR_STOP=1","-At","-c",statement])).stdout.trim();
  const workerPort=await reservePort(),deadline=new Date(Date.now()+25*60_000).toISOString();
  const publicOrigin=`https://${productHostname}:${proxyPort}`;
  const state=path.join(temporaryRoot,"attack-lab-provider.json");
  let worker;
  const startWorker=async()=>{
    const owned=spawnOwnedCommand(workerE2EBinary,["-test.run=^TestAttackLabBrowserWorkerProcess$","-test.v","-test.timeout=27m"],{cwd:root,env:{...auditBrowserEnvironment(process.env),ZASP_ATTACK_LAB_BROWSER_WORKER:"true",ZASP_ATTACK_LAB_BROWSER_DSN:`postgres://zasp_e2e_security_agent_worker@127.0.0.1:${postgresPort}/postgres?sslmode=disable`,ZASP_ATTACK_LAB_BROWSER_WORKER_PORT:String(workerPort),ZASP_ATTACK_LAB_BROWSER_STATE:state,ZASP_ATTACK_LAB_BROWSER_DEADLINE:deadline}});
    worker=owned;children.push(owned.child);ownedCommands.set(owned.child,owned);
    try{await waitForHTTP(`http://127.0.0.1:${workerPort}/readyz`,200);}catch(error){await owned.stop();throw new Error(`${error.message}; ${JSON.stringify(await owned.completed)}`);}
  };
  await startWorker();
  identity=await startIdentityServer(identityPort,publicOrigin);policyHistory=await startPolicyHistoryServer(policyHistoryPort);
  const startAPI=async(version="57")=>{
    const owned=spawnOwnedCommand(apiBinary,["-test.run=^TestAttackLabBrowserAPIProcess$","-test.v","-test.timeout=27m"],{cwd:root,env:{...combinedAPIEnvironment({...configuration,publicOrigin}),ZASP_EXPECTED_SCHEMA_VERSION:version,ZASP_SECURITY_AGENT_ATTACK_LAB_WORKFLOW:"enabled",ZASP_ATTACK_LAB_BROWSER_API:"true",ZASP_ATTACK_LAB_BROWSER_PG_PORT:String(postgresPort),ZASP_ATTACK_LAB_BROWSER_WORKER_PORT:String(workerPort),ZASP_ATTACK_LAB_BROWSER_DEADLINE:deadline}});
    api=owned.child;children.push(api);ownedCommands.set(api,owned);
    try{await waitForHTTP(`http://127.0.0.1:${healthPort}/readyz`,200);}catch(error){await owned.stop();throw new Error(`${error.message}; ${JSON.stringify(await owned.completed)}`);}
  };
  await startAPI();
  web=startChild(path.join(root,"node_modules/.bin/vinext"),["start","--port",String(webPort),"--hostname","127.0.0.1"],{cwd:root});
  await waitForHTTP(`http://127.0.0.1:${webPort}/sign-in`,200);
  const key=path.join(temporaryRoot,"attack-lab-tls.key"),certificate=path.join(temporaryRoot,"attack-lab-tls.crt");
  await command("openssl",["req","-x509","-newkey","rsa:2048","-nodes","-days","1","-subj",`/CN=${productHostname}`,"-addext",`subjectAltName=DNS:${productHostname},DNS:${recoveryHostname}`,"-keyout",key,"-out",certificate]);
  proxy=await startProxy(proxyPort,apiPort,webPort,key,certificate,dsn);
  browser=await startBrowser(path.join(temporaryRoot,"attack-lab-profile"),chromePort,"about:blank");
  const evidenceDirectory=await mkdtemp(path.join(os.tmpdir(),"zasp-attack-lab-browser-evidence-"));
  console.log(`mounted Attack Lab browser evidence directory: ${evidenceDirectory}`);
  const step=async(name,status=200)=>{
    assert.ok(["source","plan","outbox","execute","reconcile","arm-verified","arm-not-reproduced"].includes(name));
    const result=await fetch(`http://127.0.0.1:${workerPort}/${name}`,{method:"POST",signal:AbortSignal.timeout(12_000)});
    const body=await result.json();assert.equal(result.status,status,JSON.stringify(body));return body;
  };
  try { await runAttackLabMountedBrowser({sql,cdp:browser.cdp,publicOrigin,chromePort,step,
    onlyUnavailable:process.env.ZASP_COMBINED_E2E_ATTACK_LAB_NO_SOURCE_ONLY==="true",
    providerSnapshot:async()=>{const value=JSON.parse(await readFile(state,"utf8"));return {calls:value.Calls,posts:value.Posts,deletes:value.Deletes};},
    withCapability:async(mode,check)=>{
      if(mode==="absent") {
        await stopChild(api);await worker.stop();const joined=await worker.completed;assert.equal(joined.status,0,joined.stdout+joined.stderr);
        await command(migrate,["down-from-57"],{env:migrationEnvironment});assert.equal(await sql("SELECT max(version) FROM zasp_schema_versions"),"56");
        try {await startAPI("56");await check();} finally {
          await stopChild(api);await command(migrate,["up-to-57"],{env:migrationEnvironment});
          await command(migrate,["register-security-agent-attack-lab-reconciler"],{env:{...migrationEnvironment,ZASP_SECURITY_AGENT_ATTACK_LAB_RECONCILER_DB_PRINCIPAL:"e2e_attack_lab_reconciler"}});
          assert.equal(await sql("SELECT zasp_sa_attack_lab_live_fingerprint()"),"f44bc966ef77ab523a80ace71b59defbe709c1fdbefd69ccfc40cacaf16d7ba8");await startWorker();await startAPI();
        }
      } else if(mode==="unready") {
        await worker.stop();assert.equal((await worker.completed).status,0);try {await check();} finally {await startWorker();}
      } else if(mode==="corrupt") {
        const checksum=await sql("SELECT value FROM zasp_schema_metadata WHERE key='production_security_agent_attack_lab_checksum'");assert.match(checksum,/^[a-f0-9]{64}$/);
        await sql("UPDATE zasp_schema_metadata SET value=repeat('0',64) WHERE key='production_security_agent_attack_lab_checksum'");
        try {await check();} finally {await sql(`UPDATE zasp_schema_metadata SET value='${checksum}' WHERE key='production_security_agent_attack_lab_checksum'`);}
      } else throw new Error("unsupported owned capability fixture");
    },
    restartWorker:async()=>{await worker.stop();const joined=await worker.completed;assert.equal(joined.status,0,joined.stdout+joined.stderr);await startWorker();},
    restartAPI:async()=>{await stopChild(api);await startAPI();},
    ui:{navigateBrowser,waitForBrowserText,waitForBrowserScope,selectBrowserOption,clickBrowserText,clickBrowserAria,fillBrowserLabel,reloadBrowser,browserFetchJSON,browserBodyText,waitForBrowserAction,startBrowserTab},
    record:async(runID,cdp,evidence)=>{await cdp.send("Runtime.evaluate",{expression:`document.querySelector('section[aria-label="Recorded Attack Lab evidence"]')?.scrollIntoView({block:'start'})`});const capture=await cdp.send("Page.captureScreenshot",{format:"png",captureBeyondViewport:false});await writeFile(path.join(evidenceDirectory,`${runID}.png`),Buffer.from(capture.data,"base64"));await writeFile(path.join(evidenceDirectory,`${runID}.json`),JSON.stringify(evidence,null,2));},
  }); } catch(error) {
    console.log("mounted Attack Lab decision responses",JSON.stringify(securityAgentApprovalResponses));
    console.log("mounted Attack Lab durable approval states",await sql("SELECT coalesce(jsonb_agg(jsonb_build_object('state',state,'version',version)),'[]') FROM zasp_security_agent_approvals"));
    throw error;
  }
  assert.deepEqual(browserConsoleErrors,[],"Attack Lab browser console errors");assert.equal(proxyFailure,undefined);
}

async function exerciseExistingTestMountedBrowser(configuration) {
  const {dsn,apiBinary,workerE2EBinary,postgresPort,identityPort,policyHistoryPort,apiPort,healthPort,webPort,proxyPort,chromePort}=configuration;
  const sql=async statement=>(await command(path.join(postgresBin,"psql"),[dsn,"-X","-v","ON_ERROR_STOP=1","-At","-c",statement])).stdout.trim();
  const architecture=await redTeamRuntimeProof.prepare();
  await command("docker",["image","inspect","localstack/localstack:4.7.0@sha256:12253acd9676770e9bd31cbfcf17c5ca6fd7fb5c0c62f3c46dd701f20304260c"]);
  const awsEndpoint=await runtimePipelineDependencies.start("aws");
  await waitForHTTP(`${awsEndpoint}/_localstack/health`,200);
  const binary=path.join(temporaryRoot,"mounted-worker.test"),adapterBinary=path.join(temporaryRoot,"mounted-adapter.test");
  for(const [output,source]of [[binary,"./agentsec-worker"],[adapterBinary,"./redteamadapter"]]) await command("go",["test","-c","-o",output,source],{cwd:platform,timeout:120_000,env:{...auditBrowserEnvironment(process.env),CGO_ENABLED:"0",GOOS:"linux",GOARCH:architecture}});
  const publicOrigin=`https://${productHostname}:${proxyPort}`;
  identity=await startIdentityServer(identityPort,publicOrigin);policyHistory=await startPolicyHistoryServer(policyHistoryPort);
  api=startChild(apiBinary,[],{env:combinedAPIEnvironment({...configuration,publicOrigin})});
  try { await waitForHTTP(`http://127.0.0.1:${healthPort}/readyz`,200); } catch(error){throw new Error(`${error.message}; ${api.output()}`);}
  web=startChild(path.join(root,"node_modules/.bin/vinext"),["start","--port",String(webPort),"--hostname","127.0.0.1"],{cwd:root});
  await waitForHTTP(`http://127.0.0.1:${webPort}/sign-in`,200);
  const key=path.join(temporaryRoot,"mounted-tls.key"),certificate=path.join(temporaryRoot,"mounted-tls.crt");
  await command("openssl",["req","-x509","-newkey","rsa:2048","-nodes","-days","1","-subj",`/CN=${productHostname}`,"-addext",`subjectAltName=DNS:${productHostname},DNS:${recoveryHostname}`,"-keyout",key,"-out",certificate]);
  proxy=await startProxy(proxyPort,apiPort,webPort,key,certificate,dsn);
  browser=await startBrowser(path.join(temporaryRoot,"mounted-profile"),chromePort,"about:blank");
  const evidenceDirectory=await mkdtemp(path.join(os.tmpdir(),"zasp-existing-test-browser-evidence-"));
  console.log(`mounted browser evidence directory: ${evidenceDirectory}`);
  await runExistingTestMountedBrowser({sql,cdp:browser.cdp,publicOrigin,chromePort,
    ui:{navigateBrowser,waitForBrowserText,waitForBrowserScope,selectBrowserOption,clickBrowserText,clickBrowserAria,fillBrowserLabel,reloadBrowser,browserFetchJSON,browserBodyText,waitForBrowserAction,startBrowserTab},
    plan:async()=>{const result=await command(workerE2EBinary,["-test.run=^TestMountedExistingTestPlannerWorker$","-test.v","-test.timeout=25s"],{timeout:30_000,env:{...auditBrowserEnvironment(process.env),ZASP_EXISTING_TEST_MOUNTED:"true",ZASP_COMBINED_E2E_SECURITY_AGENT_DSN:`postgres://zasp_e2e_security_agent_worker@127.0.0.1:${postgresPort}/postgres?sslmode=disable`}});console.log(result.stdout);},
    execute:async(runID,response)=>{const proof=createRedTeamRuntimeProof(command);mountedRuntimeProofs.push(proof);try{const result=await proof.run({binary,runner:path.join(root,"workers/redteam-node/runner.mjs"),dsn,awsEndpoint,runID,linked:{adapterBinary,response}});console.log(result.stdout);assert.match(result.stdout,/mounted linked runtime passed/);}finally{await proof.close();}},
    record:async(runID,cdp,evidence)=>{assert.match(runID,/^pid_[0-9a-f-]{36}$/);await cdp.send("Runtime.evaluate",{expression:`document.querySelector('section[aria-label="Recorded test evidence"]')?.scrollIntoView({block:'start'})`});const capture=await cdp.send("Page.captureScreenshot",{format:"png",captureBeyondViewport:false});await writeFile(path.join(evidenceDirectory,`${runID}.png`),Buffer.from(capture.data,"base64"));await writeFile(path.join(evidenceDirectory,`${runID}.json`),JSON.stringify(evidence,null,2));},
  });
  assert.deepEqual(browserConsoleErrors,[],"mounted browser console errors");
  assert.equal(proxyFailure,undefined);
}

async function exerciseAuditExportNativeBrowser(configuration) {
  const {dsn, apiBinary, migrate, migrationEnvironment, postgresPort, identityPort, policyHistoryPort, apiPort, healthPort, webPort, proxyPort, chromePort}=configuration;
  const sql=async statement=>(await command(path.join(postgresBin,"psql"),[dsn,"-X","-v","ON_ERROR_STOP=1","-At","-c",statement])).stdout.trim();
  // Owned discovery prerequisites only. Definition, queued run and audit rows
  // below must be produced by the real authenticated browser mutations.
  const organizationID="pid_10000001-0000-4000-8000-000000000001", workspaceID="pid_10000022-0000-4000-8000-000000000022", environmentID="pid_10000023-0000-4000-8000-000000000023", actorID="pid_10000004-0000-4000-8000-000000000004";
  const integrationID="pid_7f300010-0000-4000-8000-000000000010",syncID="pid_7f300011-0000-4000-8000-000000000011",snapshotID="pid_7f300012-0000-4000-8000-000000000012",evidenceID="pid_7f300013-0000-4000-8000-000000000013";
  await sql(`UPDATE zasp_authorized_scopes SET permissions=permissions || '["run_tests"]'::jsonb WHERE principal_id='${actorID}' AND organization_id='${organizationID}' AND workspace_id='${workspaceID}' AND environment_id='${environmentID}';
INSERT INTO zasp_inventory_entities(organization_id,workspace_id,environment_id,id,kind,display_name,state,first_seen_at,last_seen_at,product_kind,observed_at,fresh_until,winning_attributes)
VALUES('${organizationID}','${workspaceID}','${environmentID}','${attackLabTargetID}','agent_endpoint','Native audit fixture agent','active',transaction_timestamp(),transaction_timestamp(),'agent',transaction_timestamp(),transaction_timestamp()+interval '1 hour','{"red_team":{"enabled":true,"endpoint":"https://adapter.customer.example/v1/evaluate","credential_reference":"ref:red-team/target_e2e_0001","target_kinds":["agent_endpoint"]}}'::jsonb);
INSERT INTO zasp_integrations(organization_id,workspace_id,environment_id,id,kind,connector_version,display_name,configuration,state)
VALUES('${organizationID}','${workspaceID}','${environmentID}','${integrationID}','kubernetes','1.0.0','Native audit fixture','{}','active');
INSERT INTO zasp_discovery_syncs(organization_id,workspace_id,environment_id,id,integration_id,idempotency_key,request_digest,trigger_kind,principal_id,parser_version,tool_version)
VALUES('${organizationID}','${workspaceID}','${environmentID}','${syncID}','${integrationID}','native-audit-fixture',decode(repeat('ab',32),'hex'),'manual','${actorID}','parser_v1','tool_v1');
INSERT INTO zasp_discovery_snapshots(organization_id,workspace_id,environment_id,id,integration_id,sync_id,generation,source,manifest_reference,manifest_checksum,state,candidate_digest,apply_result,complete,is_last_good,collected_at,committed_at)
VALUES('${organizationID}','${workspaceID}','${environmentID}','${snapshotID}','${integrationID}','${syncID}',1,'kubernetes','s3://zasp-production-e2e-evidence/red-team/manifest.json',decode(repeat('ab',32),'hex'),'complete',decode(repeat('ab',32),'hex'),'{}',true,true,transaction_timestamp(),transaction_timestamp());
UPDATE zasp_inventory_entities SET confidence_basis_points=9500,winning_evidence_id='${evidenceID}',winning_snapshot_id='${snapshotID}',winning_generation=1,projection_version=1,winning_integration_id='${integrationID}',winning_provider='kubernetes',winning_source='kubernetes',winning_source_native_id='native-audit-agent',winning_identity_rule=1,winning_source_projection=1 WHERE (organization_id,workspace_id,environment_id,id)=('${organizationID}','${workspaceID}','${environmentID}','${attackLabTargetID}');
INSERT INTO zasp_inventory_evidence(organization_id,workspace_id,environment_id,id,integration_id,snapshot_id,entity_id,object_reference,checksum,media_type,schema_version,parser_version,collected_at,source,generation,artifact_reference,artifact_key,artifact_version_id,size_bytes,tool_version)
VALUES('${organizationID}','${workspaceID}','${environmentID}','${evidenceID}','${integrationID}','${snapshotID}','${attackLabTargetID}','s3://zasp-production-e2e-evidence/red-team/page.json',decode(repeat('ab',32),'hex'),'application/json','raw_v1','parser_v1',transaction_timestamp(),'kubernetes',1,'pid_7f300014-0000-4000-8000-000000000014','red-team/page.json','version-1',128,'tool_v1');
INSERT INTO zasp_inventory_source_observations(organization_id,workspace_id,environment_id,integration_id,source,entity_id,source_native_id,snapshot_id,source_state,attributes,first_seen_at,last_seen_at,provider,source_kind,display_name,stable_fields,identity_namespace,product_kind,generation,content_digest,evidence_id,confidence_basis_points,observed_at,fresh_until,identity_rule_version,identity_priority,source_projection_version)
VALUES('${organizationID}','${workspaceID}','${environmentID}','${integrationID}','kubernetes','${attackLabTargetID}','native-audit-agent','${snapshotID}','present','{}',transaction_timestamp(),transaction_timestamp(),'kubernetes','kubernetes_agent','Native audit fixture agent','{}','kubernetes_agent','agent',1,decode(repeat('ab',32),'hex'),'${evidenceID}',9500,transaction_timestamp(),transaction_timestamp()+interval '1 hour',1,80,1);`);
  await sql(`SELECT zasp_attack_lab_register_credential_binding('${organizationID}','${workspaceID}','${environmentID}','${attackLabBindingID}','${attackLabTargetID}','ref:red-team/target_e2e_0001','read_only',1,digest(convert_to('owned-native-audit-credential','UTF8'),'sha256'),transaction_timestamp()+interval '1 hour')`);
  assert.equal(await sql(`SELECT zasp_red_team_safety_authorized('${organizationID}','${workspaceID}','${environmentID}','${attackLabTargetID}','agent_endpoint','{"environment":"staging","credential_class":"read_only","expected_side_effects":["bounded evaluation"]}'::jsonb)`),"t","owned test fixture did not meet production safety prerequisites");
  await sql("CREATE ROLE audit_export_worker_fixture LOGIN; CREATE ROLE audit_export_outbox_fixture LOGIN;");
  await command(migrate,["register-audit-export-workers"],{env:{...migrationEnvironment,ZASP_AUDIT_EXPORT_WORKER_DB_PRINCIPAL:"audit_export_worker_fixture",ZASP_AUDIT_EXPORT_OUTBOX_DB_PRINCIPAL:"audit_export_outbox_fixture"}});
  const providerBinary=path.join(temporaryRoot,"audit-browser-provider.test"), workerBinary=path.join(temporaryRoot,"audit-browser-worker.test");
  await command("go",["test","-c","-o",providerBinary,"./apiserver"],{cwd:platform,timeout:120_000});
  await command("go",["test","-c","-o",workerBinary,"./agentsec-worker"],{cwd:platform,timeout:120_000});
  const providerRoot=await mkdtemp(path.join(os.tmpdir(),"zasp-ab-provider-"));
  const destinationRoot=await mkdtemp(path.join(os.tmpdir(),"zasp-ab-saved-"));
  const deadline=new Date(Date.now()+30*60_000).toISOString();
  const providerEnvironment={...auditBrowserEnvironment(process.env),ZASP_AUDIT_BROWSER_PROVIDER:"true",ZASP_AUDIT_BROWSER_PROVIDER_ROOT:providerRoot,ZASP_AUDIT_BROWSER_DESTINATION_ROOT:destinationRoot,ZASP_AUDIT_BROWSER_PROVIDER_DSN:dsn,ZASP_AUDIT_BROWSER_PG_PORT:String(postgresPort),ZASP_AUDIT_BROWSER_DEADLINE:deadline};
  auditExportProvider=spawnOwnedCommand(providerBinary,["-test.run=^TestAuditBrowserProviderProcess$","-test.v","-test.timeout=32m"],{cwd:root,env:providerEnvironment});
  children.push(auditExportProvider.child);ownedCommands.set(auditExportProvider.child,auditExportProvider);
  let ready;
  for(let attempt=0;attempt<200;attempt++) {
    if(auditExportProvider.child.exitCode!==null) throw new Error(`provider exited: ${JSON.stringify(await auditExportProvider.completed)}`);
    try {ready=parseAuditExportProviderReady(await readFile(path.join(providerRoot,"ready.json"),"utf8"),auditExportProvider.child.pid,providerRoot);break;} catch(error) {if(error.code!=="ENOENT")throw error;}
    await delay(50);
  }
  assert.ok(ready,"owned provider readiness absent");
  console.log(`audit native provider ready: ${JSON.stringify({pid:ready.pid,address:ready.address,providerRoot,destinationRoot})}`);
  const publicOrigin=`https://${productHostname}:${proxyPort}`;
  identity=await startIdentityServer(identityPort,publicOrigin);policyHistory=await startPolicyHistoryServer(policyHistoryPort);
  const apiOwned=spawnOwnedCommand(apiBinary,["-test.run=^TestAuditBrowserAPIProcess$","-test.v","-test.timeout=32m"],{cwd:root,env:{...combinedAPIEnvironment({...configuration,publicOrigin}),ZASP_AUDIT_BROWSER_API:"true",ZASP_AUDIT_BROWSER_PG_PORT:String(postgresPort),ZASP_AUDIT_BROWSER_DEADLINE:deadline,ZASP_AUDIT_BROWSER_PROVIDER_ADDRESS:ready.address,ZASP_AUDIT_BROWSER_PROVIDER_CA:ready.ca,ZASP_AUDIT_BROWSER_PROVIDER_TOKEN:ready.token}});
  api=apiOwned.child;children.push(api);ownedCommands.set(api,apiOwned);
  try {await waitForHTTP(`http://127.0.0.1:${healthPort}/readyz`,200);} catch(error){await apiOwned.stop();throw new Error(`${error.message}; ${JSON.stringify(await apiOwned.completed)}`);}
  web=startChild(path.join(root,"node_modules/.bin/vinext"),["start","--port",String(webPort),"--hostname","127.0.0.1"],{cwd:root});
  await waitForHTTP(`http://127.0.0.1:${webPort}/sign-in`,200);
  const key=path.join(temporaryRoot,"audit-tls.key"), certificate=path.join(temporaryRoot,"audit-tls.crt");
  await command("openssl",["req","-x509","-newkey","rsa:2048","-nodes","-days","1","-subj",`/CN=${productHostname}`,"-addext",`subjectAltName=DNS:${productHostname},DNS:${recoveryHostname}`,"-keyout",key,"-out",certificate]);
  proxy=await startProxy(proxyPort,apiPort,webPort,key,certificate,dsn);
  browser=await startBrowser(path.join(temporaryRoot,"audit-native-profile"),chromePort,"about:blank",true);
  const cdp=browser.cdp, scope="pid_10000001-0000-4000-8000-000000000001/pid_10000002-0000-4000-8000-000000000002/pid_10000003-0000-4000-8000-000000000003";
  await navigateBrowser(cdp,`${publicOrigin}/api/v1/session/start?return_to=%2Fpolicies`);await waitForBrowserScope(cdp,scope);
  assert.equal(observedSessionCookie,true);
  await waitForBrowserText(cdp,/Manage rules that monitor or block runtime actions/);
  console.log(`audit policy create readiness: ${JSON.stringify({disabled:await browserTextControlDisabled(cdp,"Create policy")})}`);
  await clickBrowserText(cdp,"Create policy");
  await clickBrowserText(cdp,"Save draft");
  try { await waitForBrowserText(cdp,/Production runtime policy/); }
  catch(error) {
    try { console.log(`audit policy create failure state: ${JSON.stringify({disabled:await browserTextControlDisabled(cdp,"Create policy"),mutationWitnesses:auditMutationWitnesses.read().filter(witness=>witness.family==="policy").length})}`); }
    catch { console.error("audit policy create failure diagnostics unavailable"); }
    throw error;
  }
  assert.equal(await sql("SELECT count(*) FROM zasp_workflow_receipts WHERE operation='createPolicy' AND resource_id='policy-production'"),"1");
  await navigateBrowser(cdp,`${publicOrigin}/administration/identity-access`);await waitForBrowserText(cdp,/Corporate SAML/);
  await fillBrowserLabel(cdp,"SSO display name","E2E SSO");await clickBrowserText(cdp,"Add SSO connection");await waitForBrowserText(cdp,/SSO connection created/);
  await navigateBrowser(cdp,`${publicOrigin}/administration/data-retention`);await waitForBrowserText(cdp,/production controls/);
  await fillBrowserLabel(cdp,"Retention days","31");await clickBrowserText(cdp,"Save data controls");await waitForBrowserText(cdp,/Data controls updated/);
  await navigateBrowser(cdp,`${publicOrigin}/red-team/results`);await waitForBrowserText(cdp,/No Red Team tests in this scope/);
  await selectBrowserOption(cdp,"Authorized scope","Staging");await waitForBrowserScope(cdp,`${organizationID}/${workspaceID}/${environmentID}`);await waitForBrowserText(cdp,/No Red Team tests in this scope/);
  await clickBrowserText(cdp,"Create test");await fillBrowserLabel(cdp,"Test name","Native audit proof");await selectBrowserOption(cdp,"Fresh discovered target","Native audit fixture agent");await clickBrowserText(cdp,"Save test");
  await waitForBrowserAction(cdp,`document.querySelector('[aria-label="Run Native audit proof"]')?.disabled === false`);
  await clickBrowserAria(cdp,"Run Native audit proof");
  await waitForBrowserAction(cdp,`document.querySelector('[aria-label="Run Native audit proof"]')?.disabled === false`);
  const runID=await sql("SELECT run_id FROM zasp_red_team_runs WHERE definition_id=(SELECT definition_id FROM zasp_red_team_definitions WHERE name='Native audit proof') ORDER BY queued_at DESC LIMIT 1");assert.match(runID,/^pid_[0-9a-f-]{36}$/);
  await clickBrowserAria(cdp,`Open run ${runID}`);await clickBrowserText(cdp,"Cancel run");await waitForBrowserText(cdp,/cancelled/);
  await selectBrowserOption(cdp,"Authorized scope","Production");await waitForBrowserScope(cdp,scope);
  console.log(`audit native four product mutations: ${JSON.stringify(auditMutationWitnesses.read())}`);
  assert.equal(proxyFailure,undefined);
  const witnesses=auditMutationWitnesses.read();
  assert.deepEqual([...new Set(witnesses.map(w=>w.family))].sort(),["configuration","policy","sso","test"]);
  for(const witness of witnesses) {
    assert.match(witness.id,/^pid_[0-9a-f-]{36}$/);
    const table=witness.family==="policy"?"zasp_workflow_audit":witness.family==="test"?"zasp_red_team_audit":"zasp_admin_audit";
    const column=table==="zasp_admin_audit"?"id":"audit_id",actor=table==="zasp_workflow_audit"?"principal_id":"actor_id";
    const raw=JSON.parse(await sql(`SELECT json_build_object('id',${column},'scope',organization_id||'/'||workspace_id||'/'||environment_id,'actor',${actor},'target',${table==="zasp_admin_audit"?"target_id":"resource_id"}) FROM ${table} WHERE organization_id='${organizationID}' AND ${column}='${witness.id}'`));
    assert.equal(raw.id,witness.id);assert.equal(raw.scope,witness.scope);assert.equal(raw.actor,actorID);assert.equal(raw.target,witness.target_id);
    console.log(`audit native raw producer witness: ${JSON.stringify({family:witness.family,...raw})}`);
  }
  if (auditExportLargeMode) {
    await sql(`INSERT INTO zasp_admin_audit(organization_id,workspace_id,environment_id,id,actor_id,action,target_id,outcome,metadata,occurred_at)
      SELECT '${organizationID}','${workspaceID}','${environmentID}','pid_53000000-0000-4000-8000-'||lpad(n::text,12,'0'),'${actorID}','integration.webhook','large-owned-browser-fixture','succeeded','${JSON.stringify(auditExportVolumeMetadata())}'::jsonb||jsonb_build_object('counter',n),'2026-09-15T00:00:00Z'::timestamptz FROM generate_series(1,100001)n`);
  }
  await navigateBrowser(cdp,`${publicOrigin}/administration/audit-log`);await waitForBrowserText(cdp,/Export organization audit log/);
  await waitForBrowserAction(cdp, `(${JSON.stringify(witnesses)}).every(witness => {
    const row = document.getElementById('audit-event-' + witness.id);
    const details = row?.querySelector('details');
    if (!details) return false;
    const wasOpen = details.open;
    details.open = true;
    try {
      const text = row.innerText;
      return text.includes(witness.action) && text.includes(witness.target_id) && text.includes(${JSON.stringify(actorID)});
    } finally {
      details.open = wasOpen;
    }
  })`);
  await openAuditFilters(cdp);
  await fillBrowserLabel(cdp,"Action (exact)","policy.create");await clickBrowserText(cdp,"Apply filters");await waitForBrowserText(cdp,/Applied filters: action=policy.create/);
  await clickBrowserText(cdp,"Create export");
  await waitForBrowserAction(cdp,`[...document.querySelectorAll('button')].some(b=>b.textContent.trim()==='Retry create export'&&!b.disabled)`);
  assert.equal(auditExportCreateRequests.length,1);assert.equal(auditExportCreateRequests[0].status,201);
  assert.equal(await sql("SELECT count(*) FROM zasp_audit_export_jobs"),"1","lost create never committed exactly one job");
  await reloadBrowser(cdp);await waitForBrowserText(cdp,/Retry create export/);await clickBrowserText(cdp,"Retry create export");await waitForBrowserText(cdp,/Queued/);
  assert.equal(auditExportCreateRequests.length,2);assert.equal(auditExportCreateRequests[0].keyHash,auditExportCreateRequests[1].keyHash);assert.ok(auditExportCreateRequests.every(r=>r.body==="{}"&&r.status===201));
  assert.equal(await sql("SELECT count(*) FROM zasp_audit_export_jobs"),"1","actual reload/replay duplicated job");
  console.log(`audit native lost-create actual reload/replay: ${JSON.stringify(auditExportCreateRequests)}`);
  const exportID=await sql("SELECT id FROM zasp_audit_export_jobs WHERE organization_id='pid_10000001-0000-4000-8000-000000000001' AND workspace_id='pid_10000002-0000-4000-8000-000000000002' AND environment_id='pid_10000003-0000-4000-8000-000000000003' ORDER BY requested_at DESC LIMIT 1");assert.match(exportID,/^pid_[0-9a-f-]{36}$/);
  await auditExportProviderCommand(ready,{action:"bind",export_id:exportID});
  for(const mode of ["audit-export-outbox","audit-export"]) {
    const workerDeadline=new Date(Date.now()+11*60_000).toISOString();
    const login=mode==="audit-export"?"audit_export_worker_fixture":"audit_export_outbox_fixture";
    const result=await command(workerBinary,["-test.run=^TestAuditExportProcessWorkerPostgres$","-test.v","-test.timeout=12m"],{timeout:12*60_000,env:{...auditBrowserEnvironment(process.env),ZASP_AUDIT_EXPORT_PROCESS_DSN:`postgres://${login}@127.0.0.1:${postgresPort}/postgres?sslmode=disable`,ZASP_AUDIT_EXPORT_PROCESS_MODE:mode,ZASP_AUDIT_EXPORT_PROCESS_ADDRESS:ready.address,ZASP_AUDIT_EXPORT_PROCESS_CA:ready.ca,ZASP_AUDIT_EXPORT_PROCESS_TOKEN:ready.token,ZASP_AUDIT_EXPORT_PROCESS_SELECTION:"audit-browser",ZASP_AUDIT_EXPORT_PROCESS_POLICY:auditBrowserAPISettings().ZASP_AUDIT_EXPORT_POLICIES_JSON,ZASP_AUDIT_EXPORT_PROCESS_DEADLINE:workerDeadline}});
    assert.match(result.stdout,/registered parent-provider process completed/);console.log(result.stdout);
  }
  await clickBrowserText(cdp,"Check status");await waitForBrowserText(cdp,/Save complete export/);
  const destination=destinationRoot;
  await cdp.send("Runtime.evaluate",{expression:`[...document.querySelectorAll('button')].find(b=>b.textContent.trim()==='Save complete export')?.scrollIntoView({block:'center',behavior:'instant'})`});
  const button=await cdp.send("Runtime.evaluate",{expression:`(()=>{const b=[...document.querySelectorAll('button')].find(b=>b.textContent.trim()==='Save complete export');if(!b||b.disabled||!isSecureContext||typeof showDirectoryPicker!=='function')return null;const r=b.getBoundingClientRect(),x=r.x+r.width/2,y=r.y+r.height/2;if(x<0||y<0||x>=innerWidth||y>=innerHeight||!b.contains(document.elementFromPoint(x,y)))return null;return {x,y};})()`,returnByValue:true});assert.ok(button.result?.value);
  await cdp.send("Performance.enable");
  const memory={samples:0,firstHeapBytes:0,peakHeapBytes:0,firstRendererRSSBytes:0,peakRendererRSSBytes:0,peakProviderRSSBytes:0};
  const sampleMemory=async()=>{
    const metrics=await cdp.send("Performance.getMetrics"),heap=metrics.metrics.find(m=>m.name==="JSHeapUsedSize")?.value;assert.ok(heap>0);
    const processes=await browser.processInfo(),renderers=processes.processInfo.filter(p=>p.type==="renderer").map(p=>p.id);assert.ok(renderers.length>0&&renderers.every(p=>Number.isSafeInteger(p)&&p>1));
    const rows=execFileSync("ps",["-o","pid=,rss=","-p",[...renderers,ready.pid].join(",")],{encoding:"utf8",timeout:2000,maxBuffer:8192}).trim().split("\n").map(line=>line.trim().split(/\s+/).map(Number));
    const rendererRSS=rows.filter(([pid])=>renderers.includes(pid)).reduce((sum,[,rss])=>sum+rss*1024,0),providerRSS=rows.find(([pid])=>pid===ready.pid)?.[1]*1024;assert.ok(rendererRSS>0&&providerRSS>0);
    if(memory.samples++===0){memory.firstHeapBytes=heap;memory.firstRendererRSSBytes=rendererRSS;}
    memory.peakHeapBytes=Math.max(memory.peakHeapBytes,heap);memory.peakRendererRSSBytes=Math.max(memory.peakRendererRSSBytes,rendererRSS);memory.peakProviderRSSBytes=Math.max(memory.peakProviderRSSBytes,providerRSS);
  };
  await sampleMemory();
  if (auditExportPrepareMode) {
    // This reads authenticated API pages without invoking the native writer. It is not saved-file acceptance.
    let cursor=null,pages=0,events=0,declaredBytes=0,declaredEvents=0;
    do {
      const result=await cdp.send("Runtime.evaluate",{expression:`(async()=>{
        const response=await fetch('/api/v1/audit-exports/'+${JSON.stringify(exportID)}+(${JSON.stringify(cursor)}?'?cursor='+encodeURIComponent(${JSON.stringify(cursor)}):''),{credentials:'same-origin',headers:{'X-Zasp-Expected-Scope':${JSON.stringify(scope)}},signal:AbortSignal.timeout(15000)});
        if(response.status!==200)throw new Error('Preparation read status '+response.status);
        const reader=response.body.getReader(),parts=[];let size=0;
        try{for(;;){const {done,value}=await reader.read();if(done)break;size+=value.byteLength;if(size>1064960)throw new Error('Preparation envelope exceeded bound');parts.push(value);}}finally{await reader.cancel();reader.releaseLock();}
        const bytes=new Uint8Array(size);let offset=0;for(const part of parts){bytes.set(part,offset);offset+=part.length;}
        const page=JSON.parse(new TextDecoder().decode(bytes)),contents=page.contents;
        if(page.export.id!==${JSON.stringify(exportID)}||page.export.status!=='ready'||!contents||contents.chunk.ordinal!==${pages+1}||contents.chunk.first_event!==${events+1}||contents.chunk.event_count!==contents.chunk.events.length)throw new Error('Preparation page binding/order failed');
        const next=contents.page_info.next_cursor;if(contents.page_info.has_more!==Boolean(next)||next!==null&&(!/^[A-Za-z0-9_-]{1,1024}$/.test(next)||next===${JSON.stringify(cursor)}))throw new Error('Preparation cursor failed');
        return {next,events:contents.chunk.event_count,chunkBytes:contents.manifest.chunk_bytes,eventCount:contents.manifest.event_count};
      })()`,awaitPromise:true,returnByValue:true});
      assert.equal(result.exceptionDetails,undefined,JSON.stringify(result.exceptionDetails));
      const page=result.result.value;cursor=page.next;events+=page.events;declaredBytes=page.chunkBytes;declaredEvents=page.eventCount;pages++;assert.ok(pages<=2048);await sampleMemory();
    } while(cursor!==null);
    assert.equal(events,declaredEvents);assert.equal((await readdir(destinationRoot)).length,0);
    console.log(`AUDIT_EXPORT_PREPARATION_ONLY ${JSON.stringify({nativePickerInvoked:false,nativeSavedBytesVerified:false,pages,events,declaredBytes,memory,reads:auditExportReadTotals,large:auditExportLargeMode,browser:{...browser.identity,targetID:cdp.targetID(),url:await browserCurrentURL(cdp)}})}`);
    if(auditExportLargeMode)assertAuditExportVolume({events,chunkBytes:declaredBytes,maximumEnvelopeBytes:auditExportReadTotals.maximumEnvelopeBytes});
    await auditExportProviderCommand(ready,{action:"stop"});console.log(await joinAuditExportProvider(auditExportProvider));return;
  }
  console.log(`NATIVE_PICKER_HANDOFF ${JSON.stringify({...browser.identity,targetID:cdp.targetID(),url:await browserCurrentURL(cdp),destination,enabledSave:true})}`);
  await cdp.send("Input.dispatchMouseEvent",{type:"mousePressed",...button.result.value,button:"left",clickCount:1});await cdp.send("Input.dispatchMouseEvent",{type:"mouseReleased",...button.result.value,button:"left",clickCount:1});
  let saved=false;
  for(let attempt=0;attempt<1200;attempt++){await sampleMemory();if(/Export bundle saved/.test(await browserBodyText(cdp))){saved=true;break;}await delay(500);}
  assert.ok(saved,"native directory selection/save did not complete within ten minutes");
  const directories=await readdir(destinationRoot);assert.equal(directories.length,1);assert.ok(directories[0].startsWith(`audit-export-${exportID}-`));
  const verified=await auditExportProviderCommand(ready,{action:"verify",directory:directories[0]});
  console.log(`audit native independent saved comparison: ${JSON.stringify({directory:path.join(destinationRoot,directories[0]),...verified,memory,reads:auditExportReadTotals,large:auditExportLargeMode})}`);
  if(auditExportLargeMode)assertAuditExportVolume({events:verified.Events,chunkBytes:verified.ChunkBytes,maximumEnvelopeBytes:auditExportReadTotals.maximumEnvelopeBytes});
  await auditExportProviderCommand(ready,{action:"stop"});console.log(await joinAuditExportProvider(auditExportProvider));
}

function combinedAPIEnvironment({ apiDSN, postgresPort, identityPort, policyHistoryPort, apiPort, healthPort, publicOrigin, ownedAmbient=process.env }) {
  return {
    ...auditBrowserEnvironment(ownedAmbient),
    ...(auditBrowserMode ? auditBrowserAPISettings() : {}),
    HOSTNAME: "agentsec-api-production-e2e",
    ZASP_ENVIRONMENT: "test",
    ZASP_DEPLOYMENT_MODE: "saas",
    ZASP_ORGANIZATION_ID: "",
    ZASP_PRODUCT_LISTEN_ADDRESS: `127.0.0.1:${apiPort}`,
    ZASP_INTERNAL_LISTEN_ADDRESS: `127.0.0.1:${healthPort}`,
    ZASP_PUBLIC_ORIGIN: publicOrigin,
    ZASP_TRUSTED_PROXY_CIDRS: "127.0.0.0/8",
    ZASP_REQUEST_RATE_PER_SECOND: "1000",
    ZASP_REQUEST_BURST: "2000",
    ZASP_COOKIE_SECURE: "true",
    ZASP_PROVIDER_TIMEOUT: "5s",
    ZASP_REQUEST_TIMEOUT: "10s",
    ZASP_SHUTDOWN_TIMEOUT: "5s",
    ZASP_READINESS_INTERVAL: "100ms",
    ZASP_READINESS_MAX_INTERVAL: "1s",
    ZASP_DISCOVERY_PARSER_VERSION: "inventory-parser-2026.08.20",
    ZASP_DISCOVERY_TOOL_VERSION: "collector-tool-2026.08.20",
    ZASP_POSTGRES_DSN: apiDSN,
    ZASP_SECURITY_AGENT_POSTGRES_DSN: `postgres://zasp_e2e_security_agent_api@127.0.0.1:${postgresPort}/postgres?sslmode=disable`,
    ZASP_STYTCH_BASE_URL: `http://127.0.0.1:${identityPort}`,
    ZASP_STYTCH_AUTHORIZE_URL: `http://127.0.0.1:${identityPort}/v1/b2b/public/oauth/google/start`,
    ZASP_STYTCH_PROJECT_ID: "project-test-local",
    ZASP_STYTCH_SECRET: "secret-test-local",
    ZASP_STYTCH_WEBHOOK_SECRET: stytchWebhookSecret,
    ZASP_STYTCH_PUBLIC_TOKEN: "public-token-test-local",
    ZASP_STYTCH_ORGANIZATION_ID: "organization-test-local",
    ZASP_WORKFLOW_SIGNING_KEY: "0123456789abcdef0123456789abcdef",
    ZASP_TOKEN_REVEAL_KEY: "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY",
    ZASP_CONNECTOR_AWS_REGION: "us-east-1",
    ZASP_CONNECTOR_ROLE_ARN: "arn:aws:iam::000000000000:role/zasp-production-e2e-api-connectors",
    ZASP_CONNECTOR_WEB_IDENTITY_TOKEN_FILE: "/var/run/secrets/eks.amazonaws.com/serviceaccount/token",
    ZASP_CONNECTOR_KMS_KEY_ARN: "arn:aws:kms:us-east-1:000000000000:key/11111111-1111-1111-1111-111111111111",
    ZASP_CONNECTOR_SECRET_PREFIX: "zasp-production-e2e/connectors/oauth",
    ZASP_POLICY_HISTORY_ENDPOINT: `http://127.0.0.1:${policyHistoryPort}`,
    ZASP_POLICY_HISTORY_INDEX: "zasp-runtime-events-v1",
    ZASP_AWS_CUSTOMER_ROLE_PREFIXES: '["arn:aws:iam::123456789012:role/zasp-reference/"]',
    ZASP_AWS_CUSTOMER_ROLE_ARNS: '["arn:aws:iam::123456789012:role/zasp-reference/production-e2e"]',
    ZASP_KUBERNETES_EGRESS_CIDRS: "203.0.113.0/24",
    ZASP_FINDING_TICKET_EGRESS_CIDRS: "192.0.2.64/28",
    ZASP_GITHUB_CLIENT_ID: "Iv1.1234567890abcdef",
    ZASP_GITHUB_CLIENT_SECRET_REFERENCE: "ref:github/client-secret",
    ZASP_GITHUB_APP_ID: "123456",
    ZASP_GITHUB_PRIVATE_KEY_REFERENCE: "ref:github/app-private-key",
    ZASP_OKTA_CLIENT_ID: "0oa1234567890abcdef",
    ZASP_OKTA_CLIENT_SECRET_REFERENCE: "ref:okta/client-secret",
  };
}

async function beginPrecisionBrowserAcceptance(metadata, configuration) {
  const { dsn, apiDSN, apiBinary, postgresPort, identityPort, policyHistoryPort, apiPort, healthPort, webPort, proxyPort, chromePort, runtimeSearchEndpoint } = configuration;
  const publicOrigin = `https://${productHostname}:${proxyPort}`;
  const scope = `${metadata.scope.organization_id}/${metadata.scope.workspace_id}/${metadata.scope.environment_id}`;
  const productionScope = "pid_10000001-0000-4000-8000-000000000001/pid_10000002-0000-4000-8000-000000000002/pid_10000003-0000-4000-8000-000000000003";
  assert.equal(scope, "pid_10000001-0000-4000-8000-000000000001/pid_10000022-0000-4000-8000-000000000022/pid_10000023-0000-4000-8000-000000000023", "precise browser fixture scope changed");
  const sql = async statement => (await command(path.join(postgresBin, "psql"), [dsn, "-X", "-v", "ON_ERROR_STOP=1", "-At", "-c", statement])).stdout.trim();
  const predicate = `organization_id='${metadata.scope.organization_id}' AND workspace_id='${metadata.scope.workspace_id}' AND environment_id='${metadata.scope.environment_id}'`;
  // Search checkpoint state changes only when the actual worker is released.
  // These immutable evidence tables must not change during browser inspection.
  const snapshot = () => sql(`SELECT jsonb_build_object('events',(SELECT jsonb_agg(to_jsonb(e) ORDER BY event_id) FROM zasp_runtime_session_events e WHERE ${predicate}),'summaries',(SELECT jsonb_agg(to_jsonb(s) ORDER BY id) FROM zasp_runtime_session_summaries s WHERE ${predicate}),'candidates',(SELECT jsonb_agg(to_jsonb(c) ORDER BY batch_id) FROM zasp_runtime_candidate_snapshots c WHERE ${predicate}),'receipts',(SELECT jsonb_agg(to_jsonb(r) ORDER BY batch_id) FROM zasp_runtime_session_projection_receipts r WHERE ${predicate}))::text`);
  const before = await snapshot();
  const releaseDeadline = Math.min(Date.now() + 90_000, metadata.deadline_unix_ms);
  const pendingStep = async operation => {
    assert.ok(Date.now() < releaseDeadline, "precise browser pending acceptance exceeded provider deadline");
    const result = await operation();
    assert.ok(Date.now() < releaseDeadline, "precise browser pending acceptance exceeded provider deadline");
    return result;
  };
  await pendingStep(async () => { identity = await startIdentityServer(identityPort, publicOrigin); });
  await pendingStep(async () => { policyHistory = await startPolicyHistoryServer(policyHistoryPort, runtimeSearchEndpoint); });
  api = startChild(apiBinary, [], { env: { ...combinedAPIEnvironment({ apiDSN, postgresPort, identityPort, policyHistoryPort, apiPort, healthPort, publicOrigin }), ZASP_RUNTIME_SESSION_INDEX: "zasp-runtime-sessions-v2" } });
  try {
    await pendingStep(() => waitForHTTP(`http://127.0.0.1:${healthPort}/readyz`, 200));
  } catch (error) {
    throw new Error(`precise API readiness failed: ${error.message}; ${api.output()}`);
  }
  web = startChild(path.join(root, "node_modules", ".bin", "vinext"), ["start", "--port", String(webPort), "--hostname", "127.0.0.1"], { cwd: root });
  await pendingStep(() => waitForHTTP(`http://127.0.0.1:${webPort}/sign-in`, 200));
  const key = path.join(temporaryRoot, "precision-tls.key"), certificate = path.join(temporaryRoot, "precision-tls.crt");
  await pendingStep(() => command("openssl", ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", `/CN=${productHostname}`, "-addext", `subjectAltName=DNS:${productHostname},DNS:${recoveryHostname}`, "-keyout", key, "-out", certificate]));
  await pendingStep(async () => { proxy = await startProxy(proxyPort, apiPort, webPort, key, certificate, dsn); });
  await pendingStep(() => waitForHTTP(`${publicOrigin}/sign-in`, 200, true));
  await pendingStep(async () => { browser = await startBrowser(path.join(temporaryRoot, "precision-chrome-profile"), chromePort, "about:blank"); });
  const cdp = browser.cdp;
  const authenticationStarted = new Date().toISOString();
  await pendingStep(() => navigateBrowser(cdp, `${publicOrigin}/api/v1/session/start?return_to=%2Fdiscovery%2Fassets`));
  await pendingStep(() => waitForBrowserScope(cdp, productionScope));
  assert.equal(observedSessionCookie, true, "precise browser did not receive callback cookie");
  assert.equal(await sql(`SELECT count(*) FROM zasp_product_sessions WHERE principal_id='pid_10000004-0000-4000-8000-000000000004' AND authenticated_at>='${authenticationStarted}'::timestamptz AND expires_at>transaction_timestamp()+interval '50 minutes' AND revoked_at IS NULL`), "1", "browser did not authenticate freshly after provider setup");
  await pendingStep(() => selectBrowserOption(cdp, "Authorized scope", "Staging"));
  await pendingStep(() => waitForBrowserScope(cdp, scope));
  const read = target => browserFetchJSON(cdp, target, { "X-Zasp-Expected-Scope": scope });
  const pending = await pendingStep(() => read("/api/v1/sessions?kind=runtime&limit=100"));
  assert.equal(pending.status, 200);
  assert.equal(pending.body.search.state, "catching_up");
  assert.equal(pending.body.search.pending_batches, 1);
  await pendingStep(() => clickBrowserAria(cdp, "Sessions"));
  await pendingStep(() => waitForBrowserText(cdp, /Indexing is catching up/));
  assert.equal(await snapshot(), before, "pending browser inspection changed runtime evidence");
  console.log("combined E2E: precise browser observed actual pending target2 checkpoint through fresh callback, API and UI");
  return { async observeCurrent() {
    const current = await read("/api/v1/sessions?kind=runtime&limit=100");
    assert.equal(current.status, 200);
    assert.equal(current.body.search.state, "current");
    assert.equal(current.body.search.pending_batches, 0);
    assert.equal(current.body.search.quarantined_batches, 0);
    await reloadBrowser(cdp);
    await waitForBrowserScope(cdp, scope);
    await waitForBrowserText(cdp, /Known indexing work is current/);
    await exercisePrecisionBrowserEvidence(cdp, metadata, read);
    await exercisePrecisionBrowserTenantDenial(metadata, sql, chromePort, publicOrigin);
    // Change investigation scope while a real evidence dialog is still open.
    await clickBrowserAria(cdp, `Open runtime timeline ${metadata.session_id}`);
    await clickBrowserAria(cdp, `Open evidence ${metadata.bound_event.evidence_id}`);
    await waitForBrowserText(cdp, /Canonical event time/);
    await selectBrowserOption(cdp, "Authorized scope", "Production");
    await waitForBrowserScope(cdp, productionScope);
    await waitForBrowserAction(cdp, `document.querySelector('[aria-label="Evidence metadata"]') === null && document.querySelector('[aria-label="Runtime timeline"]') === null`);
    assert.equal((await browserFetchJSON(cdp, `/api/v1/sessions/${metadata.session_id}/events/${metadata.bound_event.event_id}`, { "X-Zasp-Expected-Scope": productionScope })).status, 404, "scope change retained old investigation authority");
    assert.equal(await snapshot(), before, "precise browser acceptance changed worker-written runtime evidence");
    assert.deepEqual(browserConsoleErrors, [], `precise browser exceptions: ${JSON.stringify(browserConsoleErrors)}`);
    assert.equal(proxyFailure, undefined, `precise proxy failed: ${proxyFailure}`);
    console.log("combined E2E: precise browser console and exception stream remained clean; identity fixtures only, live deployment NOT RUN");
  } };
}

async function closePrecisionBrowserPanel(cdp, label) {
  const selector = `[aria-label="${label}"]`;
  await waitForBrowserAction(cdp, `(() => { const button=document.querySelector(${JSON.stringify(selector + ' button[aria-label="Close"]')}); if (!button) return false; button.click(); return true; })()`);
  await waitForBrowserAction(cdp, `document.querySelector(${JSON.stringify(selector)}) === null`);
}

async function exercisePrecisionBrowserEvidence(cdp, metadata, read) {
  const bound = await read(`/api/v1/sessions/${metadata.session_id}/events/${metadata.bound_event.event_id}`);
  const unknown = await read(`/api/v1/sessions/unattributed/events/${metadata.unknown_event.event_id}`);
  assert.equal(bound.status, 200);
  assert.equal(unknown.status, 200);
  assertPrecisionBrowserIdentity(metadata, bound.body, unknown.body);
  assert.equal((await read(`/api/v1/sessions/${metadata.session_id}/events/${metadata.unknown_event.event_id}`)).status, 404, "unknown event acquired a bound investigation");
  assert.equal((await read(`/api/v1/sessions/unattributed/events/${metadata.bound_event.event_id}`)).status, 404, "bound event escaped to unknown investigation");
  for (const [investigation, expected, target] of [[metadata.session_id, bound.body, metadata.bound_event], ["unattributed", unknown.body, metadata.unknown_event]]) {
    await clickBrowserAria(cdp, `Open runtime timeline ${investigation}`);
    const all = [];
    let cursor = null, found = 0;
    for (let pageNumber = 0; pageNumber < 100; pageNumber++) {
      const canonical = await read(`/api/v1/sessions/${investigation}/events?limit=25${cursor ? `&cursor=${encodeURIComponent(cursor)}` : ""}`);
      assert.equal(canonical.status, 200);
      assert.ok(canonical.body.items.length > 0, "browser timeline lost canonical page");
      const ids = canonical.body.items.map(event => event.id);
      await waitForBrowserAction(cdp, `JSON.stringify(Array.from(document.querySelectorAll('[aria-label="Runtime evidence timeline"] > li'), row => row.dataset.runtimeEventId)) === ${JSON.stringify(JSON.stringify(ids))}`);
      const visible = await cdp.send("Runtime.evaluate", { expression: `Array.from(document.querySelectorAll('[aria-label="Runtime evidence timeline"] > li'), row => ({ id: row.dataset.runtimeEventId, evidence: row.dataset.runtimeEvidenceId, at: row.querySelector('time').dataset.runtimeEventTime, confidence: row.querySelector('[data-runtime-confidence]').dataset.runtimeConfidence, label: row.querySelector('[data-runtime-confidence] .badge').textContent, text: row.innerText }))`, returnByValue: true });
      const rows = visible.result.value;
      for (const [index, row] of rows.entries()) {
        const event = canonical.body.items[index];
        assert.equal(row.id, event.id);
        assert.equal(row.evidence, event.evidence_id);
        assert.equal(row.at, event.at);
        assert.equal(row.confidence, event.confidence);
        assert.match(row.text, new RegExp(`Source: ${event.source}`));
        const previous = all.at(-1);
        if (previous) assertPrecisionBrowserCanonicalOrder(previous, row);
        all.push(row);
      }
      const selected = rows.find(row => row.id === target.event_id);
      if (selected) {
        found++;
        assert.equal(selected.label, investigation === "unattributed" ? "Unattributed" : "Strong");
        assert.ok(selected.text.includes(`Sandbox: ${expected.sandbox_id ?? "Unknown (not recorded)"}`));
        if (expected.sandbox_source_sensor_id) assert.ok(selected.text.includes(`Sandbox source sensor: ${expected.sandbox_source_sensor_id}`));
        else assert.equal(selected.text.includes("Sandbox source sensor:"), false);
        await clickBrowserAria(cdp, `Open evidence ${target.evidence_id}`);
        await waitForBrowserAction(cdp, `document.querySelector('[aria-label="Canonical evidence metadata"]') !== null`);
        const detail = await cdp.send("Runtime.evaluate", { expression: `Object.fromEntries(Array.from(document.querySelectorAll('[aria-label="Canonical evidence metadata"] dt'), term => [term.textContent, term.nextElementSibling.textContent]))`, returnByValue: true });
        assert.equal(detail.result.value["Canonical event"], target.event_id);
        assert.equal(detail.result.value["Evidence reference"], target.evidence_id);
        assert.equal(detail.result.value["Canonical event time"], expected.at);
        assert.equal(detail.result.value["Correlation confidence"], investigation === "unattributed" ? "Unattributed" : "Strong");
        assert.equal(detail.result.value["Sandbox"], expected.sandbox_id ?? "Unknown (not recorded)");
        assert.equal(detail.result.value["Sandbox source sensor"], expected.sandbox_source_sensor_id ?? undefined);
        await closePrecisionBrowserPanel(cdp, "Evidence metadata");
      }
      if (!canonical.body.page_info.has_more) {
        await waitForBrowserAction(cdp, `Array.from(document.querySelectorAll('button')).find(button => button.textContent.trim() === 'Next event page')?.disabled === true`);
        break;
      }
      assert.ok(canonical.body.page_info.next_cursor && canonical.body.page_info.next_cursor !== cursor && pageNumber < 99, "runtime browser pagination failed to advance");
      cursor = canonical.body.page_info.next_cursor;
      await clickBrowserText(cdp, "Next event page");
    }
    assert.equal(found, 1, "fresh precise event missing or duplicated across actual browser pages");
    assert.equal(new Set(all.map(event => event.id)).size, all.length);
    await closePrecisionBrowserPanel(cdp, "Runtime timeline");
  }
}

async function exercisePrecisionBrowserTenantDenial(metadata, sql, chromePort, origin) {
  // This existing foreign scope belongs to the historical provider fixture.
  // Only its isolated browser identity/session is created here, never evidence.
  const organization = "pid_78930001-0000-4000-8000-000000000001", workspace = "pid_78930002-0000-4000-8000-000000000002", environment = "pid_78930003-0000-4000-8000-000000000003";
  const principal = "pid_78931601-0000-4000-8000-000000000601", sessionID = "session-precision-browser-denial-fixture";
  const scope = `${organization}/${workspace}/${environment}`;
  assert.equal(await sql(`SELECT count(*) FROM zasp_identity_memberships WHERE principal_id='${principal}'`), "0", "precise browser does not own foreign principal");
  const token = randomBytes(32).toString("hex"), digest = createHash("sha256").update(token).digest("hex"), csrf = randomBytes(32).toString("hex");
  let isolated;
  try {
    await sql(`BEGIN;
      INSERT INTO zasp_identity_memberships(principal_id,organization_id,organization_reference,member_reference,role) VALUES('${principal}','${organization}','organization-precision-browser-denial','member-precision-browser-denial','security_admin');
      INSERT INTO zasp_authorized_scopes(principal_id,organization_id,workspace_id,environment_id,label,permissions,is_default) VALUES('${principal}','${organization}','${workspace}','${environment}','Precision denial','["view"]'::jsonb,true);
      INSERT INTO zasp_product_sessions(token_digest,csrf_token,session_id,principal_id,organization_id,workspace_id,environment_id,permissions,expires_at) VALUES(decode('${digest}','hex'),'${csrf}','${sessionID}','${principal}','${organization}','${workspace}','${environment}','["view"]'::jsonb,transaction_timestamp()+interval '1 hour');
      COMMIT;`);
    isolated = await startBrowserTab(chromePort, `${origin}/`, { name: "__Host-zasp_session", value: token, sameSite: "Lax" });
    isolated.on("Runtime.exceptionThrown", event => browserConsoleErrors.push({ kind: "foreign exception", text: event.exceptionDetails?.text ?? "unknown" }));
    await waitForBrowserScope(isolated, scope);
    const read = target => browserFetchJSON(isolated, target, { "X-Zasp-Expected-Scope": scope });
    assert.equal((await read("/api/v1/sessions?kind=runtime&limit=100")).status, 200, "foreign identity was not independently authorized");
    for (const target of [`/api/v1/sessions/${metadata.session_id}`, `/api/v1/sessions/${metadata.session_id}/events/${metadata.bound_event.event_id}`, `/api/v1/sessions/unattributed/events/${metadata.unknown_event.event_id}`]) {
      assert.equal((await read(target)).status, 404, "foreign tenant read precise worker evidence");
    }
  } finally {
    try { await isolated?.dispose(); } finally {
      await sql(`BEGIN;
        DELETE FROM zasp_product_sessions WHERE principal_id='${principal}' AND organization_id='${organization}' AND session_id='${sessionID}';
        DELETE FROM zasp_authorized_scopes WHERE principal_id='${principal}' AND organization_id='${organization}' AND workspace_id='${workspace}' AND environment_id='${environment}';
        DELETE FROM zasp_identity_memberships WHERE principal_id='${principal}' AND organization_id='${organization}';
        COMMIT;`);
    }
  }
}

async function cleanupOwnedResources() {
  ownedResourceCleanupStarted = true;
  currentComplianceClosing=true;
  currentComplianceProjectionController?.abort();
  const cleanupErrors = [];
  const attempt = async operation => {
    try { await operation(); } catch (error) { cleanupErrors.push(error); }
  };
  // Fence and cancel an in-flight PostgreSQL start before unrelated joins.
  // Capture errors immediately and join this same stop at its cleanup slot.
  const postgresCleanup = postgres ? attempt(() => stopPostgres(postgres)) : undefined;
  await attempt(() => precisionBrowserCheckpoint?.close());
  for(const proof of mountedRuntimeProofs) await attempt(()=>proof.close());
  if (runtimePipelineChild) await attempt(() => stopChild(runtimePipelineChild));
  await attempt(() => runtimeGraphDependency?.close());
  await attempt(() => redTeamRuntimeProof.close());
  await attempt(() => runtimePipelineDependencies.close());
  console.log("combined E2E: cleanup browser");
  for (const profile of exportBrowserProfiles) {
    await attempt(() => profile.cdp.close());
    await attempt(() => stopChild(profile.child));
  }
  if (secondBrowserTab) await attempt(() => secondBrowserTab.dispose());
  if (browser) {
    await attempt(() => browser.cdp.close());
    await attempt(() => stopChild(browser.child));
  }
  console.log("combined E2E: cleanup Task4 workers");
  for (const worker of task4Workers.reverse()) await attempt(() => stopChild(worker));
  task4Workers.length = 0;
  console.log("combined E2E: cleanup api");
  if (exportBrowserAPILifetimes.length) {
    // Keep prior lifetimes too: retrying cleanup must not erase a failed
    // restart join just because the owned stop operation itself resolved.
    for (const owned of exportBrowserAPILifetimes) await attempt(() => stopExportBrowserAPI(owned));
  } else if (api) await attempt(() => stopChild(api));
  console.log("combined E2E: cleanup proxy");
  if (proxy) await attempt(() => closeServer(proxy));
  console.log("combined E2E: cleanup identity");
  if (identity) await attempt(() => closeServer(identity));
  console.log("combined E2E: cleanup policy history");
  if (policyHistory) await attempt(() => closeServer(policyHistory));
  console.log("combined E2E: cleanup web");
  if (web) await attempt(() => stopChild(web));
  console.log("combined E2E: cleanup postgres");
  if (auditExportProvider) await attempt(() => auditExportProvider.stop());
  if (currentCompliancePreparation) await attempt(()=>currentCompliancePreparation);
  if (currentComplianceRuntimeStartup) await attempt(()=>currentComplianceRuntimeStartup);
  if(currentComplianceProjectionLoop)await attempt(()=>currentComplianceProjectionLoop);
  if (currentComplianceServices) await attempt(()=>currentComplianceServices.close());
  if (currentCompliancePostgres) await attempt(()=>currentCompliancePostgres.stop());
  if (postgresCleanup) await postgresCleanup;
  console.log("combined E2E: cleanup remaining processes");
  for (const child of children.reverse()) await attempt(() => stopChild(child));
  if(exportBrowserEvidenceDirectory) await attempt(()=>writeFile(path.join(exportBrowserEvidenceDirectory,"cleanup.json"),JSON.stringify({joined:cleanupErrors.length===0,errors:cleanupErrors.map(error=>error instanceof Error?error.message:String(error)),temporaryRootRetained:cleanupErrors.length>0},null,2)));
  if(automaticDiscoveryEvidenceDirectory) await attempt(()=>writeFile(path.join(automaticDiscoveryEvidenceDirectory,"cleanup.json"),JSON.stringify({joined:cleanupErrors.length===0,errorCount:cleanupErrors.length,temporaryRootRetained:cleanupErrors.length>0},null,2)));
  // A failed join can leave a process using these files. Keep the owned root
  // and every original error, even if a later cleanup attempt succeeded.
  if (cleanupErrors.length) throw new AggregateError(cleanupErrors, `owned resource cleanup failed; temporary root retained: ${temporaryRoot}`);
  console.log("combined E2E: cleanup files");
  if(currentComplianceStateRoot)await rm(currentComplianceStateRoot,{recursive:true,force:false});
  await rm(temporaryRoot, { recursive: true, force: true });
}

async function generateHarnessGitHubAppPrivateKey(target) {
  await command("openssl", ["genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", target]);
  await chmod(target, 0o600);
  await command("openssl", ["rsa", "-in", target, "-check", "-noout"]);
}

async function startPostgres(port) {
  if (ownedResourceCleanupStarted) throw new Error("owned PostgreSQL startup after cleanup refused");
  let isolatedRelay, discoveryCollectorBinary;
  if (attackLabMountedMode || securityAgentExportMode || automaticDiscoveryMode) {
    const image = "postgres@sha256:80630f83606d8db77d30b3851b16a9f78be2d0d4dda6f7b82a1fdca5ebe3acba";
    const architecture = (await command("docker", ["image", "inspect", "--format", "{{.Architecture}}", image])).stdout.trim();
    assert.ok(["arm64", "amd64"].includes(architecture));
    isolatedRelay = path.join(temporaryRoot, "postgres-relay");
    await command("go", ["build", "-o", isolatedRelay, "./internal/ownedpgrelay"], { cwd: platform, env: {...auditBrowserEnvironment(process.env), GOOS:"linux", GOARCH:architecture, CGO_ENABLED:"0"}, timeout:120_000 });
    if (automaticDiscoveryMode) {
      discoveryCollectorBinary=path.join(temporaryRoot,"automatic-discovery-collector.test");
      await command("go",["test","-c","-o",discoveryCollectorBinary,"./agentsec-worker"],{cwd:platform,timeout:120_000,env:{...auditBrowserEnvironment(process.env),GOOS:"linux",GOARCH:architecture,CGO_ENABLED:"0"}});
      await chmod(discoveryCollectorBinary,0o755);
    }
  }
  // Preparation can settle successfully after cleanup has begun. There is
  // no await between this admission check and registering the owned fixture.
  if (ownedResourceCleanupStarted) throw new Error("owned PostgreSQL startup after cleanup refused");
  postgres = createOwnedBrowserPostgres({ port, isolatedRelay, ...(discoveryCollectorBinary ? {discoveryCollectorBinary} : {}), trackFunctions: process.env.ZASP_RECONCILIATION_API_LOAD_DIAGNOSTIC === "1" });
  await postgres.start();
  return postgres;
}

async function stopPostgres(value) {
  await value.stop();
}

async function provisionPostgresPrincipals(dsn) {
  const sql = `
CREATE ROLE zasp_e2e_api LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE zasp_e2e_discovery LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE zasp_e2e_ingest LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE zasp_e2e_runtime LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE zasp_e2e_outbox LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE zasp_e2e_gateway LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE zasp_e2e_scheduler LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE zasp_e2e_projection_risk LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE zasp_e2e_projection_graph LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE zasp_e2e_projection_search LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE zasp_e2e_coordinator LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE zasp_e2e_archive LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE zasp_e2e_index LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE zasp_e2e_correlation LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE zasp_e2e_runtime_projection LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE zasp_e2e_gateway_control LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE zasp_e2e_security_agent_api LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE zasp_e2e_security_agent_worker LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE zasp_e2e_security_agent_action LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE zasp_e2e_policy_deployment LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE zasp_e2e_red_team_worker LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE zasp_e2e_red_team_outbox LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE zasp_e2e_red_team_adapter LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE zasp_e2e_attack_lab_controller LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE zasp_e2e_attack_lab_outbox LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE zasp_e2e_attack_lab_proxy LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE zasp_e2e_recovery LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE zasp_e2e_recovery_outbox LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
`;
  await command(path.join(postgresBin, "psql"), [dsn, "-v", "ON_ERROR_STOP=1"], { input: sql });
}

function productionAttackPathFixtures() {
  // All paths remain valid pagination evidence. Only the canonical detail path
  // is verified input for this bounded automatic scenario, from initial seed.
  return Array.from({ length: 102 }, (_, index) => ({ ordinal: index + 1, state: index === 0 ? "verified" : "observed" }));
}

async function verifyProductionAttackPathFixtures(dsn) {
  const result = await command(path.join(postgresBin, "psql"), [dsn, "-X", "-At", "-v", "ON_ERROR_STOP=1", "-c", `
SELECT jsonb_agg(jsonb_build_object('id',p.id,'state',p.state,'version',p.version,'visible',zasp_risk_attack_path_valid(p),
 'nodes',(SELECT jsonb_agg(node_id ORDER BY position) FROM zasp_risk_attack_path_nodes n WHERE (n.organization_id,n.workspace_id,n.environment_id,n.path_id)=(p.organization_id,p.workspace_id,p.environment_id,p.id)),
 'evidence',(SELECT jsonb_agg(evidence_id ORDER BY position) FROM zasp_risk_attack_path_evidence e WHERE (e.organization_id,e.workspace_id,e.environment_id,e.path_id)=(p.organization_id,p.workspace_id,p.environment_id,p.id)),
 'break_options',(SELECT jsonb_agg(jsonb_build_array(rank,target_id,evidence_id,kind) ORDER BY rank) FROM zasp_risk_break_options b WHERE (b.organization_id,b.workspace_id,b.environment_id,b.path_id)=(p.organization_id,p.workspace_id,p.environment_id,p.id))) ORDER BY p.id)
FROM zasp_risk_attack_paths p WHERE (p.organization_id,p.workspace_id,p.environment_id)=('pid_10000001-0000-4000-8000-000000000001','pid_10000002-0000-4000-8000-000000000002','pid_10000003-0000-4000-8000-000000000003');`]);
  const rows = JSON.parse(result.stdout.trim());
  assert.equal(rows.length, 102, "pagination fixture lost or gained a scoped path");
  assert.equal(rows.filter(row => row.visible).length, 102, "pagination fixture concealed a path");
  assert.equal(rows.filter(row => row.state === "verified").length, 1, "verified trigger population changed");
  assert.equal(rows.filter(row => row.state === "observed").length, 101, "observed pagination population changed");
  for (let index = 0; index < 102; index += 1) {
    const row = rows[index], ordinal = index + 1;
    const suffix = `-0000-4000-8000-${String(ordinal).padStart(12, "0")}`;
    const entry = `pid_${50000000 + ordinal}${suffix}`, evidence = `pid_${70000000 + ordinal}${suffix}`;
    assert.equal(row.id, `pid_${40000000 + ordinal}${suffix}`, "pagination fixture ID changed or duplicated");
    assert.equal(row.state, ordinal === 1 ? "verified" : "observed", "canonical verified trigger changed");
    assert.equal(row.version, 1, "pagination fixture was reclassified after seeding");
    assert.equal(JSON.stringify(row.nodes), JSON.stringify([entry, `pid_${60000000 + ordinal}${suffix}`]));
    assert.equal(JSON.stringify(row.evidence), JSON.stringify([evidence]));
    assert.equal(JSON.stringify(row.break_options), JSON.stringify([[1, entry, evidence, "remove_node"]]));
  }
}

async function seedCurrentComplianceIdentity(dsn, { signup = false } = {}) {
  const sql = `
INSERT INTO zasp_authorized_scopes (principal_id, organization_id, workspace_id, environment_id, label, permissions, is_default) VALUES
('pid_10000004-0000-4000-8000-000000000004','pid_10000001-0000-4000-8000-000000000001','pid_10000002-0000-4000-8000-000000000002','pid_10000003-0000-4000-8000-000000000003','Production','["view","manage_workflows","manage_findings"]'::jsonb,true),
${signup ? "" : "('pid_10000004-0000-4000-8000-000000000004','pid_10000001-0000-4000-8000-000000000001','pid_10000022-0000-4000-8000-000000000022','pid_10000023-0000-4000-8000-000000000023','Staging','[\"view\",\"manage_workflows\",\"manage_findings\"]'::jsonb,false),"}
('pid_10000006-0000-4000-8000-000000000006','pid_10000001-0000-4000-8000-000000000001','pid_10000002-0000-4000-8000-000000000002','pid_10000003-0000-4000-8000-000000000003','Webhook member production','["view"]'::jsonb,true),
('pid_90000004-0000-4000-8000-000000000004','pid_90000001-0000-4000-8000-000000000001','pid_90000002-0000-4000-8000-000000000002','pid_90000003-0000-4000-8000-000000000003','Foreign','["view","manage_identity"]'::jsonb,true);
INSERT INTO zasp_identity_memberships (principal_id, organization_id, organization_reference, member_reference, role) VALUES
('pid_10000004-0000-4000-8000-000000000004','pid_10000001-0000-4000-8000-000000000001','organization-test-local','member-test-local','security_admin'),
('pid_10000005-0000-4000-8000-000000000005','pid_10000001-0000-4000-8000-000000000001','organization-test-local','member-target-local','security_engineer'),
('pid_10000006-0000-4000-8000-000000000006','pid_10000001-0000-4000-8000-000000000001','organization-test-local','member-webhook-e2e','security_engineer'),
('pid_10000007-0000-4000-8000-000000000007','pid_10000001-0000-4000-8000-000000000001','organization-test-local','member-group-e2e','read_only_viewer'),
('pid_90000004-0000-4000-8000-000000000004','pid_90000001-0000-4000-8000-000000000001','organization-foreign-e2e','member-foreign-e2e','security_admin');
INSERT INTO zasp_organizations(id,name,domain) VALUES
('pid_10000001-0000-4000-8000-000000000001','E2E Organization','e2e.invalid'),
('pid_90000001-0000-4000-8000-000000000001','Foreign E2E Organization','foreign-e2e.invalid');
DO $fixture$
BEGIN
 IF to_regclass('zasp_org_plan.grants') IS NOT NULL THEN
  PERFORM zasp_org_plan.operator_set('pid_10000001-0000-4000-8000-000000000001','${signup ? "startup" : "enterprise"}',transaction_timestamp(),transaction_timestamp()+interval '1 year','fixture-order','Browser fixture',0,'{}',false,NULL);
  PERFORM zasp_org_plan.operator_set('pid_90000001-0000-4000-8000-000000000001','enterprise',transaction_timestamp(),transaction_timestamp()+interval '1 year','fixture-order','Browser fixture',0,'{}',false,NULL);
 END IF;
END $fixture$;
INSERT INTO zasp_workspaces(id,organization_id,name) VALUES
('pid_10000002-0000-4000-8000-000000000002','pid_10000001-0000-4000-8000-000000000001','Production Workspace'),
${signup ? "" : "('pid_10000022-0000-4000-8000-000000000022','pid_10000001-0000-4000-8000-000000000001','Staging Workspace'),"}
('pid_90000002-0000-4000-8000-000000000002','pid_90000001-0000-4000-8000-000000000001','Foreign Workspace');
INSERT INTO zasp_environments(id,organization_id,workspace_id,name,environment_class) VALUES
('pid_10000003-0000-4000-8000-000000000003','pid_10000001-0000-4000-8000-000000000001','pid_10000002-0000-4000-8000-000000000002','Production','production'),
${signup ? "" : "('pid_10000023-0000-4000-8000-000000000023','pid_10000001-0000-4000-8000-000000000001','pid_10000022-0000-4000-8000-000000000022','Staging','staging'),"}
('pid_10000033-0000-4000-8000-000000000033','pid_10000001-0000-4000-8000-000000000001','pid_10000002-0000-4000-8000-000000000002','Unpermitted environment','test'),
('pid_90000003-0000-4000-8000-000000000003','pid_90000001-0000-4000-8000-000000000001','pid_90000002-0000-4000-8000-000000000002','Foreign Production','production');
INSERT INTO zasp_data_controls(organization_id,workspace_id,environment_id,environment_class,collection_mode,retention_days,deletion_enabled,migration_seeded) VALUES
('pid_10000001-0000-4000-8000-000000000001','pid_10000002-0000-4000-8000-000000000002','pid_10000003-0000-4000-8000-000000000003','production','metadata_only',30,true,false),
${signup ? "" : "('pid_10000001-0000-4000-8000-000000000001','pid_10000022-0000-4000-8000-000000000022','pid_10000023-0000-4000-8000-000000000023','staging','metadata_only',30,true,false),"}
('pid_90000001-0000-4000-8000-000000000001','pid_90000002-0000-4000-8000-000000000002','pid_90000003-0000-4000-8000-000000000003','production','metadata_only',30,true,false);
`;
  await command(path.join(postgresBin, "psql"), [dsn, "-X", "-v", "ON_ERROR_STOP=1"], { input: sql });
}

async function seedPostgres(dsn) {
  await seedCurrentComplianceIdentity(dsn);
  const sql = `
INSERT INTO zasp_compliance_controls(organization_id,id,framework,name,fresh_until) VALUES
('pid_10000001-0000-4000-8000-000000000001','access-control','SOC 2','Logical access controls',transaction_timestamp()+interval '24 hours');
INSERT INTO zasp_compliance_evidence(organization_id,control_id,id,asset_id,source,at) VALUES
('pid_10000001-0000-4000-8000-000000000001','access-control','evidence-membership','pid_10000004-0000-4000-8000-000000000004','product-membership',transaction_timestamp());
INSERT INTO zasp_product_sessions(token_digest,csrf_token,session_id,principal_id,organization_id,workspace_id,environment_id,permissions,expires_at) VALUES
(digest('target-role-session','sha256'),'target-role-csrf-with-at-least-32-bytes','session-role-change-e2e','pid_10000005-0000-4000-8000-000000000005','pid_10000001-0000-4000-8000-000000000001','pid_10000002-0000-4000-8000-000000000002','pid_10000003-0000-4000-8000-000000000003','["view"]'::jsonb,transaction_timestamp()+interval '1 hour'),
(digest('webhook-member-session-e2e','sha256'),'webhook-member-csrf-at-least-32-bytes','session-webhook-member-e2e','pid_10000006-0000-4000-8000-000000000006','pid_10000001-0000-4000-8000-000000000001','pid_10000002-0000-4000-8000-000000000002','pid_10000003-0000-4000-8000-000000000003','["view"]'::jsonb,transaction_timestamp()+interval '1 hour');
INSERT INTO zasp_product_api_tokens (token_digest, principal_id, organization_id, workspace_id, environment_id, permissions, expires_at) VALUES
(digest('production-e2e-product-token-with-at-least-32-bytes', 'sha256'),'pid_10000004-0000-4000-8000-000000000004','pid_10000001-0000-4000-8000-000000000001','pid_10000002-0000-4000-8000-000000000002','pid_10000003-0000-4000-8000-000000000003','["view","manage_workflows","manage_findings","manage_identity"]'::jsonb,transaction_timestamp() + interval '1 hour'),
(digest('production-e2e-foreign-recovery-token-with-at-least-32-bytes', 'sha256'),'pid_90000004-0000-4000-8000-000000000004','pid_90000001-0000-4000-8000-000000000001','pid_90000002-0000-4000-8000-000000000002','pid_90000003-0000-4000-8000-000000000003','["view","manage_identity"]'::jsonb,transaction_timestamp() + interval '1 hour'),
(digest('webhook-member-product-token-with-at-least-32-bytes','sha256'),'pid_10000006-0000-4000-8000-000000000006','pid_10000001-0000-4000-8000-000000000001','pid_10000002-0000-4000-8000-000000000002','pid_10000003-0000-4000-8000-000000000003','["view"]'::jsonb,transaction_timestamp()+interval '1 hour');
INSERT INTO zasp_gateway_devices(organization_id,workspace_id,environment_id,id,name,state,replay_floor) VALUES
('pid_10000001-0000-4000-8000-000000000001','pid_10000002-0000-4000-8000-000000000002','pid_10000003-0000-4000-8000-000000000003','pid_78000001-0000-4000-8000-000000000001','Policy history E2E gateway','active',1);
INSERT INTO zasp_gateway_enrollment_tokens(organization_id,workspace_id,environment_id,id,device_id,audience,salt,token_hash,expires_at) VALUES
('pid_10000001-0000-4000-8000-000000000001','pid_10000002-0000-4000-8000-000000000002','pid_10000003-0000-4000-8000-000000000003','pid_78000002-0000-4000-8000-000000000002','pid_78000001-0000-4000-8000-000000000001','runtime-gateway-enroll',decode(repeat('31',16),'hex'),decode(repeat('32',32),'hex'),transaction_timestamp()+interval '1 hour');
INSERT INTO zasp_gateway_credentials(organization_id,workspace_id,environment_id,id,device_id,enrollment_token_id,enrollment_digest,audience,key_reference,public_key,expires_at,format_version,credential_generation,key_id,algorithm,v15_issued_at) VALUES
('pid_10000001-0000-4000-8000-000000000001','pid_10000002-0000-4000-8000-000000000002','pid_10000003-0000-4000-8000-000000000003','pid_78000003-0000-4000-8000-000000000003','pid_78000001-0000-4000-8000-000000000001','pid_78000002-0000-4000-8000-000000000002',decode(repeat('33',32),'hex'),'runtime-gateway','ref:gateway/public/policy-history-e2e',decode(repeat('34',32),'hex'),transaction_timestamp()+interval '1 hour',1,1,'gateway-policy-history-key','Ed25519',transaction_timestamp());
INSERT INTO zasp_runtime_gateway_events(organization_id,workspace_id,environment_id,device_id,credential_id,event_id,sequence,request_digest,policy_version,decision,action_kind,classification,policy_ids,occurred_at) VALUES
('pid_10000001-0000-4000-8000-000000000001','pid_10000002-0000-4000-8000-000000000002','pid_10000003-0000-4000-8000-000000000003','pid_78000001-0000-4000-8000-000000000001','pid_78000003-0000-4000-8000-000000000003','pid_78000004-0000-4000-8000-000000000004',1,decode(repeat('35',32),'hex'),1,'monitor','http',jsonb_build_object('category','policy'),'["policy-production"]'::jsonb,'2026-08-28T12:00:00Z');
INSERT INTO zasp_core_payloads (organization_id, workspace_id, environment_id, operation, payload) VALUES
('pid_10000001-0000-4000-8000-000000000001','pid_10000002-0000-4000-8000-000000000002','pid_10000003-0000-4000-8000-000000000003','session_bootstrap:pid_10000004-0000-4000-8000-000000000004','{"principal":{"id":"pid_10000004-0000-4000-8000-000000000004","organization_id":"pid_10000001-0000-4000-8000-000000000001","organization_reference":"organization-local","member_reference":"member-local","role":"security_admin","active":true},"organization_id":"pid_10000001-0000-4000-8000-000000000001","workspace_id":"pid_10000002-0000-4000-8000-000000000002","environment_id":"pid_10000003-0000-4000-8000-000000000003","permissions":["view"],"capabilities":["inventory.read","scope.switch"],"csrf_token":"cccccccccccccccccccccccccccccccc","correlation_id":"pid_eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee"}'::jsonb),
('pid_10000001-0000-4000-8000-000000000001','pid_10000022-0000-4000-8000-000000000022','pid_10000023-0000-4000-8000-000000000023','session_bootstrap:pid_10000004-0000-4000-8000-000000000004','{"principal":{"id":"pid_10000004-0000-4000-8000-000000000004","organization_id":"pid_10000001-0000-4000-8000-000000000001","organization_reference":"organization-local","member_reference":"member-local","role":"security_admin","active":true},"organization_id":"pid_10000001-0000-4000-8000-000000000001","workspace_id":"pid_10000022-0000-4000-8000-000000000022","environment_id":"pid_10000023-0000-4000-8000-000000000023","permissions":["view"],"capabilities":["inventory.read","scope.switch"],"csrf_token":"dddddddddddddddddddddddddddddddd","correlation_id":"pid_eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee"}'::jsonb);
INSERT INTO zasp_risk_findings (organization_id,workspace_id,environment_id,id,source,rule,title,severity,status,agent_id,path_id,created_at,updated_at)
SELECT 'pid_10000001-0000-4000-8000-000000000001','pid_10000002-0000-4000-8000-000000000002','pid_10000003-0000-4000-8000-000000000003',
  'pid_' || (30000000+ordinal)::text || '-0000-4000-8000-' || lpad(ordinal::text,12,'0'), 'posture','public_input',
  'Production credential exposure ' || lpad(ordinal::text,4,'0'), CASE WHEN ordinal=1 THEN 'critical' ELSE 'high' END,'open',
  'pid_20000001-0000-4000-8000-000000000001','pid_' || (40000000+ordinal)::text || '-0000-4000-8000-' || lpad(ordinal::text,12,'0'),
  '2026-08-18T09:00:00Z','2026-08-18T10:00:00Z'
FROM generate_series(1,102) AS ordinal;
INSERT INTO zasp_risk_finding_evidence (organization_id,workspace_id,environment_id,finding_id,position,evidence_id)
SELECT 'pid_10000001-0000-4000-8000-000000000001','pid_10000002-0000-4000-8000-000000000002','pid_10000003-0000-4000-8000-000000000003',
  'pid_' || (30000000+ordinal)::text || '-0000-4000-8000-' || lpad(ordinal::text,12,'0'),1,
  'pid_' || (70000000+ordinal)::text || '-0000-4000-8000-' || lpad(ordinal::text,12,'0')
FROM generate_series(1,102) AS ordinal;
INSERT INTO zasp_risk_finding_factors (organization_id,workspace_id,environment_id,finding_id,position,name,evidence_id)
SELECT 'pid_10000001-0000-4000-8000-000000000001','pid_10000002-0000-4000-8000-000000000002','pid_10000003-0000-4000-8000-000000000003',
  'pid_' || (30000000+ordinal)::text || '-0000-4000-8000-' || lpad(ordinal::text,12,'0'),1,'Public production input',
  'pid_' || (70000000+ordinal)::text || '-0000-4000-8000-' || lpad(ordinal::text,12,'0')
FROM generate_series(1,102) AS ordinal;
INSERT INTO zasp_risk_findings (organization_id,workspace_id,environment_id,id,source,title,severity,status,created_at,updated_at) VALUES
('pid_10000001-0000-4000-8000-000000000001','pid_10000002-0000-4000-8000-000000000002','pid_10000003-0000-4000-8000-000000000003','pid_39000001-0000-4000-8000-000000000001','prowler','Irrelevant provider row','medium','open','2026-08-18T09:00:00Z','2026-08-18T10:00:00Z'),
('pid_90000001-0000-4000-8000-000000000001','pid_90000002-0000-4000-8000-000000000002','pid_90000003-0000-4000-8000-000000000003','pid_90000007-0000-4000-8000-000000000007','posture','Foreign tenant finding','critical','open','2026-08-18T09:00:00Z','2026-08-18T10:00:00Z');
INSERT INTO zasp_risk_finding_evidence (organization_id,workspace_id,environment_id,finding_id,position,evidence_id) VALUES
('pid_10000001-0000-4000-8000-000000000001','pid_10000002-0000-4000-8000-000000000002','pid_10000003-0000-4000-8000-000000000003','pid_39000001-0000-4000-8000-000000000001',1,'pid_79000001-0000-4000-8000-000000000001'),
('pid_90000001-0000-4000-8000-000000000001','pid_90000002-0000-4000-8000-000000000002','pid_90000003-0000-4000-8000-000000000003','pid_90000007-0000-4000-8000-000000000007',1,'pid_90000006-0000-4000-8000-000000000006');
INSERT INTO zasp_risk_attack_paths (organization_id,workspace_id,environment_id,id,entry_id,sink_id,state,blocked_edge,created_at,updated_at)
SELECT 'pid_10000001-0000-4000-8000-000000000001','pid_10000002-0000-4000-8000-000000000002','pid_10000003-0000-4000-8000-000000000003',
  'pid_' || (40000000+ordinal)::text || '-0000-4000-8000-' || lpad(ordinal::text,12,'0'),
  'pid_' || (50000000+ordinal)::text || '-0000-4000-8000-' || lpad(ordinal::text,12,'0'),
  'pid_' || (60000000+ordinal)::text || '-0000-4000-8000-' || lpad(ordinal::text,12,'0'),
  fixture.state,-1,'2026-08-18T09:00:00Z','2026-08-18T10:00:00Z'
FROM jsonb_to_recordset('${JSON.stringify(productionAttackPathFixtures())}'::jsonb) AS fixture(ordinal integer,state text);
INSERT INTO zasp_risk_attack_path_nodes (organization_id,workspace_id,environment_id,path_id,position,node_id)
SELECT 'pid_10000001-0000-4000-8000-000000000001','pid_10000002-0000-4000-8000-000000000002','pid_10000003-0000-4000-8000-000000000003',
  'pid_' || (40000000+ordinal)::text || '-0000-4000-8000-' || lpad(ordinal::text,12,'0'), position,
  'pid_' || ((CASE position WHEN 1 THEN 50000000 ELSE 60000000 END)+ordinal)::text || '-0000-4000-8000-' || lpad(ordinal::text,12,'0')
FROM generate_series(1,102) AS ordinal CROSS JOIN generate_series(1,2) AS position;
INSERT INTO zasp_risk_attack_path_evidence (organization_id,workspace_id,environment_id,path_id,position,evidence_id)
SELECT 'pid_10000001-0000-4000-8000-000000000001','pid_10000002-0000-4000-8000-000000000002','pid_10000003-0000-4000-8000-000000000003',
  'pid_' || (40000000+ordinal)::text || '-0000-4000-8000-' || lpad(ordinal::text,12,'0'),1,
  'pid_' || (70000000+ordinal)::text || '-0000-4000-8000-' || lpad(ordinal::text,12,'0')
FROM generate_series(1,102) AS ordinal;
INSERT INTO zasp_risk_break_options (organization_id,workspace_id,environment_id,path_id,rank,target_id,evidence_id,kind)
SELECT 'pid_10000001-0000-4000-8000-000000000001','pid_10000002-0000-4000-8000-000000000002','pid_10000003-0000-4000-8000-000000000003',
  'pid_' || (40000000+ordinal)::text || '-0000-4000-8000-' || lpad(ordinal::text,12,'0'),1,
  'pid_' || (50000000+ordinal)::text || '-0000-4000-8000-' || lpad(ordinal::text,12,'0'),
  'pid_' || (70000000+ordinal)::text || '-0000-4000-8000-' || lpad(ordinal::text,12,'0'),'remove_node'
FROM generate_series(1,102) AS ordinal;
INSERT INTO zasp_risk_attack_paths (organization_id,workspace_id,environment_id,id,entry_id,sink_id,state,blocked_edge,created_at,updated_at) VALUES
('pid_10000001-0000-4000-8000-000000000001','pid_10000022-0000-4000-8000-000000000022','pid_10000023-0000-4000-8000-000000000023','pid_80000001-0000-4000-8000-000000000001','pid_80000002-0000-4000-8000-000000000002','pid_80000003-0000-4000-8000-000000000003','observed',-1,'2026-08-18T09:00:00Z','2026-08-18T10:00:00Z');
INSERT INTO zasp_risk_attack_path_nodes (organization_id,workspace_id,environment_id,path_id,position,node_id) VALUES
('pid_10000001-0000-4000-8000-000000000001','pid_10000022-0000-4000-8000-000000000022','pid_10000023-0000-4000-8000-000000000023','pid_80000001-0000-4000-8000-000000000001',1,'pid_80000002-0000-4000-8000-000000000002'),
('pid_10000001-0000-4000-8000-000000000001','pid_10000022-0000-4000-8000-000000000022','pid_10000023-0000-4000-8000-000000000023','pid_80000001-0000-4000-8000-000000000001',2,'pid_80000003-0000-4000-8000-000000000003');
INSERT INTO zasp_risk_attack_path_evidence (organization_id,workspace_id,environment_id,path_id,position,evidence_id) VALUES
('pid_10000001-0000-4000-8000-000000000001','pid_10000022-0000-4000-8000-000000000022','pid_10000023-0000-4000-8000-000000000023','pid_80000001-0000-4000-8000-000000000001',1,'pid_80000004-0000-4000-8000-000000000004');
INSERT INTO zasp_workflow_records (organization_id, workspace_id, environment_id, kind, id, body)
SELECT 'pid_10000001-0000-4000-8000-000000000001','pid_10000002-0000-4000-8000-000000000002','pid_10000003-0000-4000-8000-000000000003','policy',
  'policy-page-' || lpad(ordinal::text, 4, '0'),
  jsonb_build_object('id', 'policy-page-' || lpad(ordinal::text, 4, '0'), 'name', 'Paged policy ' || lpad(ordinal::text, 4, '0'), 'scope', 'environment', 'trigger', 'tool', 'conditions', jsonb_build_array(jsonb_build_object('field', 'action', 'operator', 'equals', 'value', 'read')), 'action', 'monitor', 'rollout', 'draft', 'failure_mode', 'open')
FROM generate_series(1, 1000) AS ordinal;
INSERT INTO zasp_workflow_records (organization_id, workspace_id, environment_id, kind, id, body)
SELECT 'pid_10000001-0000-4000-8000-000000000001','pid_10000002-0000-4000-8000-000000000002','pid_10000003-0000-4000-8000-000000000003','integration',
  'pid_' || lpad(ordinal::text, 8, '0') || '-0000-4000-8000-' || lpad(ordinal::text, 12, '0'),
  jsonb_build_object('id', 'pid_' || lpad(ordinal::text, 8, '0') || '-0000-4000-8000-' || lpad(ordinal::text, 12, '0'), 'connector_key', 'slack', 'name', 'Paged integration ' || lpad(ordinal::text, 4, '0'), 'configuration', jsonb_build_object('workspace_label', 'Paged workspace ' || ordinal), 'status', 'configured', 'created_at', '2026-08-18T10:00:00Z', 'updated_at', '2026-08-18T10:00:00Z')
FROM generate_series(1, 1001) AS ordinal;
INSERT INTO zasp_workflow_records (organization_id,workspace_id,environment_id,kind,id,body) VALUES
('pid_10000001-0000-4000-8000-000000000001','pid_10000002-0000-4000-8000-000000000002','pid_10000003-0000-4000-8000-000000000003','integration','${terminalRevocationIntegrationID}',jsonb_build_object('id','${terminalRevocationIntegrationID}','connector_key','slack','name','Harness terminal revocation','configuration',jsonb_build_object('workspace_label','Harness workspace'),'status','configured','created_at','2026-08-18T10:00:00Z','updated_at','2026-08-18T10:00:00Z')),
('pid_10000001-0000-4000-8000-000000000001','pid_10000002-0000-4000-8000-000000000002','pid_10000003-0000-4000-8000-000000000003','integration','${reloadRevocationIntegrationID}',jsonb_build_object('id','${reloadRevocationIntegrationID}','connector_key','slack','name','Harness reload revocation','configuration',jsonb_build_object('workspace_label','Harness workspace'),'status','configured','created_at','2026-08-18T10:00:00Z','updated_at','2026-08-18T10:00:00Z'));
INSERT INTO zasp_integrations(organization_id,workspace_id,environment_id,id,kind,connector_version,display_name,configuration,state) VALUES
('pid_10000001-0000-4000-8000-000000000001','pid_10000002-0000-4000-8000-000000000002','pid_10000003-0000-4000-8000-000000000003','${terminalRevocationIntegrationID}','slack','1.0.0','Harness terminal revocation','{"workspace_label":"Harness workspace"}'::jsonb,'active'),
('pid_10000001-0000-4000-8000-000000000001','pid_10000002-0000-4000-8000-000000000002','pid_10000003-0000-4000-8000-000000000003','${reloadRevocationIntegrationID}','slack','1.0.0','Harness reload revocation','{"workspace_label":"Harness workspace"}'::jsonb,'active');
INSERT INTO zasp_integration_connections(organization_id,workspace_id,environment_id,integration_id,id,provider,connection_reference,state,verified_at) VALUES
('pid_10000001-0000-4000-8000-000000000001','pid_10000002-0000-4000-8000-000000000002','pid_10000003-0000-4000-8000-000000000003','${terminalRevocationIntegrationID}','pid_72000011-0000-4000-8000-000000000011','nango:slack','ref:nango/connection/72000011-0000-4000-8000-000000000011','verified',transaction_timestamp()),
('pid_10000001-0000-4000-8000-000000000001','pid_10000002-0000-4000-8000-000000000002','pid_10000003-0000-4000-8000-000000000003','${reloadRevocationIntegrationID}','pid_72000012-0000-4000-8000-000000000012','nango:slack','ref:nango/connection/72000012-0000-4000-8000-000000000012','verified',transaction_timestamp());
INSERT INTO zasp_workflow_records (organization_id,workspace_id,environment_id,kind,id,body) VALUES
('pid_10000001-0000-4000-8000-000000000001','pid_10000002-0000-4000-8000-000000000002','pid_10000003-0000-4000-8000-000000000003','integration','${task4DiscoveryIntegrationID}','{"id":"${task4DiscoveryIntegrationID}","connector_key":"aws","name":"Harness AWS discovery","configuration":{"external_id_reference":"ref:aws/external-id/production-e2e","region":"us-east-1","role_arn":"arn:aws:iam::123456789012:role/zasp-discovery"},"status":"active","created_at":"2026-08-19T00:00:00Z","updated_at":"2026-08-19T00:00:00Z"}'::jsonb);
INSERT INTO zasp_integrations(organization_id,workspace_id,environment_id,id,kind,connector_version,display_name,configuration,state) VALUES
('pid_10000001-0000-4000-8000-000000000001','pid_10000002-0000-4000-8000-000000000002','pid_10000003-0000-4000-8000-000000000003','${task4DiscoveryIntegrationID}','aws','1.0.0','Harness AWS discovery','{"external_id_reference":"ref:aws/external-id/production-e2e","region":"us-east-1","role_arn":"arn:aws:iam::123456789012:role/zasp-discovery"}'::jsonb,'active');
INSERT INTO zasp_integration_connections(organization_id,workspace_id,environment_id,integration_id,id,provider,connection_reference,state,verified_at) VALUES
('pid_10000001-0000-4000-8000-000000000001','pid_10000002-0000-4000-8000-000000000002','pid_10000003-0000-4000-8000-000000000003','${task4DiscoveryIntegrationID}','pid_73000002-0000-4000-8000-000000000002','aws','ref:aws/external-id/production-e2e','verified',transaction_timestamp());
INSERT INTO zasp_discovery_connection_subjects(organization_id,workspace_id,environment_id,integration_id,connection_id,provider,subject_kind,subject_id,connection_version,configuration_digest,source)
SELECT organization_id,workspace_id,environment_id,id,'pid_73000002-0000-4000-8000-000000000002','aws','aws_account','123456789012',1,digest(convert_to(configuration::text,'UTF8'),'sha256'),'reference'
FROM zasp_integrations WHERE id='${task4DiscoveryIntegrationID}';
INSERT INTO zasp_integrations(organization_id,workspace_id,environment_id,id,kind,connector_version,display_name,configuration,state) VALUES
('pid_10000001-0000-4000-8000-000000000001','pid_10000002-0000-4000-8000-000000000002','pid_10000003-0000-4000-8000-000000000003','${task5KubernetesAIntegrationID}','kubernetes','1.0.0','Harness Kubernetes source A','{"cluster":"prod.example/cluster-a"}'::jsonb,'active'),
('pid_10000001-0000-4000-8000-000000000001','pid_10000002-0000-4000-8000-000000000002','pid_10000003-0000-4000-8000-000000000003','${task5KubernetesBIntegrationID}','kubernetes','1.0.0','Harness Kubernetes source B','{"cluster":"prod.example/cluster-a"}'::jsonb,'active'),
('pid_10000001-0000-4000-8000-000000000001','pid_10000002-0000-4000-8000-000000000002','pid_10000003-0000-4000-8000-000000000003','${task5KubernetesPartialIntegrationID}','kubernetes','1.0.0','Harness Kubernetes partial','{"cluster":"prod.example/cluster-partial"}'::jsonb,'active'),
('pid_10000001-0000-4000-8000-000000000001','pid_10000002-0000-4000-8000-000000000002','pid_10000003-0000-4000-8000-000000000003','${task5KubernetesFailedIntegrationID}','kubernetes','1.0.0','Harness Kubernetes failed','{"cluster":"prod.example/cluster-failed"}'::jsonb,'active'),
('pid_10000001-0000-4000-8000-000000000001','pid_10000002-0000-4000-8000-000000000002','pid_10000003-0000-4000-8000-000000000003','${task5GitHubIntegrationID}','github','1.0.0','Harness GitHub inventory','{"installation_id":"424242"}'::jsonb,'active'),
('pid_10000001-0000-4000-8000-000000000001','pid_10000002-0000-4000-8000-000000000002','pid_10000003-0000-4000-8000-000000000003','${task5OktaIntegrationID}','okta','1.0.0','Harness Okta inventory','{"tenant":"e2e.okta.com"}'::jsonb,'active');
INSERT INTO zasp_integration_connections(organization_id,workspace_id,environment_id,integration_id,id,provider,connection_reference,state,verified_at) VALUES
('pid_10000001-0000-4000-8000-000000000001','pid_10000002-0000-4000-8000-000000000002','pid_10000003-0000-4000-8000-000000000003','${task5KubernetesAIntegrationID}','pid_74000011-0000-4000-8000-000000000011','kubernetes','ref:kubernetes/cluster/e2e-a','verified',transaction_timestamp()),
('pid_10000001-0000-4000-8000-000000000001','pid_10000002-0000-4000-8000-000000000002','pid_10000003-0000-4000-8000-000000000003','${task5KubernetesBIntegrationID}','pid_74000012-0000-4000-8000-000000000012','kubernetes','ref:kubernetes/cluster/e2e-b','verified',transaction_timestamp()),
('pid_10000001-0000-4000-8000-000000000001','pid_10000002-0000-4000-8000-000000000002','pid_10000003-0000-4000-8000-000000000003','${task5KubernetesPartialIntegrationID}','pid_74000013-0000-4000-8000-000000000013','kubernetes','ref:kubernetes/cluster/e2e-partial','verified',transaction_timestamp()),
('pid_10000001-0000-4000-8000-000000000001','pid_10000002-0000-4000-8000-000000000002','pid_10000003-0000-4000-8000-000000000003','${task5KubernetesFailedIntegrationID}','pid_74000014-0000-4000-8000-000000000014','kubernetes','ref:kubernetes/cluster/e2e-failed','verified',transaction_timestamp()),
('pid_10000001-0000-4000-8000-000000000001','pid_10000002-0000-4000-8000-000000000002','pid_10000003-0000-4000-8000-000000000003','${task5GitHubIntegrationID}','pid_75000011-0000-4000-8000-000000000011','github','ref:github/installation/424242','verified',transaction_timestamp()),
('pid_10000001-0000-4000-8000-000000000001','pid_10000002-0000-4000-8000-000000000002','pid_10000003-0000-4000-8000-000000000003','${task5OktaIntegrationID}','pid_76000011-0000-4000-8000-000000000011','okta','ref:okta/refresh/e2e-tenant','verified',transaction_timestamp());
INSERT INTO zasp_discovery_connection_subjects(organization_id,workspace_id,environment_id,integration_id,connection_id,provider,subject_kind,subject_id,connection_version,configuration_digest,source)
SELECT organization_id,workspace_id,environment_id,id,
 CASE id WHEN '${task5KubernetesAIntegrationID}' THEN 'pid_74000011-0000-4000-8000-000000000011' WHEN '${task5KubernetesBIntegrationID}' THEN 'pid_74000012-0000-4000-8000-000000000012' WHEN '${task5KubernetesPartialIntegrationID}' THEN 'pid_74000013-0000-4000-8000-000000000013' ELSE 'pid_74000014-0000-4000-8000-000000000014' END,
 'kubernetes','kubernetes_cluster',CASE id WHEN '${task5KubernetesAIntegrationID}' THEN 'prod.example/cluster-a' WHEN '${task5KubernetesBIntegrationID}' THEN 'prod.example/cluster-a' WHEN '${task5KubernetesPartialIntegrationID}' THEN 'prod.example/cluster-partial' ELSE 'prod.example/cluster-failed' END,1,digest(convert_to(configuration::text,'UTF8'),'sha256'),'reference'
FROM zasp_integrations WHERE id IN('${task5KubernetesAIntegrationID}','${task5KubernetesBIntegrationID}','${task5KubernetesPartialIntegrationID}','${task5KubernetesFailedIntegrationID}');
INSERT INTO zasp_connector_credentials(organization_id,workspace_id,environment_id,id,integration_id,provider,credential_class,credential_reference,version,metadata) VALUES
('pid_10000001-0000-4000-8000-000000000001','pid_10000002-0000-4000-8000-000000000002','pid_10000003-0000-4000-8000-000000000003','pid_75000021-0000-4000-8000-000000000021','${task5GitHubIntegrationID}','github','github_installation_reference','ref:github/installation/424242',1,'{"installation_id":"424242","account_type":"Organization","account_login":"zasp","repository_selection":"selected","permissions":{"actions":"read","contents":"read","metadata":"read"}}'::jsonb),
('pid_10000001-0000-4000-8000-000000000001','pid_10000002-0000-4000-8000-000000000002','pid_10000003-0000-4000-8000-000000000003','pid_76000021-0000-4000-8000-000000000021','${task5OktaIntegrationID}','okta','okta_refresh_reference','ref:okta/refresh/e2e-tenant',1,'{"tenant":"e2e.okta.com","scopes":["offline_access","okta.apps.read","okta.groups.read","okta.users.read"]}'::jsonb);
SELECT zasp_inventory_backfill_scope('pid_10000001-0000-4000-8000-000000000001','pid_10000002-0000-4000-8000-000000000002','pid_10000003-0000-4000-8000-000000000003');
SELECT zasp_inventory_cutover_scope('pid_10000001-0000-4000-8000-000000000001','pid_10000002-0000-4000-8000-000000000002','pid_10000003-0000-4000-8000-000000000003');
SELECT zasp_inventory_backfill_scope('pid_10000001-0000-4000-8000-000000000001','pid_10000022-0000-4000-8000-000000000022','pid_10000023-0000-4000-8000-000000000023');
SELECT zasp_inventory_cutover_scope('pid_10000001-0000-4000-8000-000000000001','pid_10000022-0000-4000-8000-000000000022','pid_10000023-0000-4000-8000-000000000023');
`;
  await command(path.join(postgresBin, "psql"), [dsn, "-v", "ON_ERROR_STOP=1"], { input: sql });
  await verifyProductionAttackPathFixtures(dsn);
}

async function exercisePublicDiscoveryLifecycle(publicOrigin, dsn, authorization) {
  const syncOperation = "/api/v1/integrations/{id}/sync";
  const syncHistoryOperation = "/api/v1/integrations/{id}/syncs";
  const syncDetailOperation = "/api/v1/integrations/{id}/syncs/{syncId}";
  const scheduleOperation = "/api/v1/integrations/{id}/schedule";
  const freshnessOperation = "/api/v1/integrations/{id}/freshness";
  const integrationPath = (operation) => operation.replace("{id}", task4DiscoveryIntegrationID);
  const mutationHeaders = (idempotencyKey, version) => ({
    authorization,
    "content-type": "application/json",
    "idempotency-key": idempotencyKey,
    "if-match": `"${version}"`,
  });

  const syncHeaders = mutationHeaders("production-e2e-manual-sync-0001", 1);
  const syncAccepted = await requestHTTPSJSON(`${publicOrigin}${integrationPath(syncOperation)}`, { method: "POST", headers: syncHeaders }, "{}");
  const syncReplayed = await requestHTTPSJSON(`${publicOrigin}${integrationPath(syncOperation)}`, { method: "POST", headers: syncHeaders }, "{}");
  assertTask4PublicResponse(syncAccepted, 202, "manual sync");
  assertTask4PublicResponse(syncReplayed, 202, "manual sync replay");
  assert.deepEqual(syncReplayed.body, syncAccepted.body, "manual sync replay changed the canonical body");
  assert.equal(syncReplayed.headers.etag, syncAccepted.headers.etag, "manual sync replay changed ETag");
  assert.equal(syncReplayed.headers["x-audit-id"], syncAccepted.headers["x-audit-id"], "manual sync replay changed audit identity");
  assert.equal(syncAccepted.headers["x-mutation-receipt-id"], undefined, "PAT manual sync created a browser receipt");
  assert.equal(syncAccepted.headers.etag, '"1"');
  assert.equal(syncAccepted.body.integration_id, task4DiscoveryIntegrationID);
  assert.equal(syncAccepted.body.trigger_kind, "manual");
  assert.equal(syncAccepted.body.status, "queued");
  assert.equal(syncAccepted.body.attempt, 0);
  assert.equal(syncAccepted.body.snapshot_id, null);
  console.log("combined E2E: real public manual sync returned 202 and exact replay without a browser receipt");

  const scheduleHeaders = mutationHeaders("production-e2e-schedule-put-0001", 0);
  const scheduleBody = JSON.stringify({ cadence_seconds: 3600, state: "enabled" });
  const scheduleSaved = await requestHTTPSJSON(`${publicOrigin}${integrationPath(scheduleOperation)}`, { method: "PUT", headers: scheduleHeaders }, scheduleBody);
  const scheduleReplayed = await requestHTTPSJSON(`${publicOrigin}${integrationPath(scheduleOperation)}`, { method: "PUT", headers: scheduleHeaders }, scheduleBody);
  assertTask4PublicResponse(scheduleSaved, 200, "schedule create");
  assertTask4PublicResponse(scheduleReplayed, 200, "schedule replay");
  assert.deepEqual(scheduleReplayed.body, scheduleSaved.body, "schedule replay changed the canonical body");
  assert.equal(scheduleSaved.headers.etag, '"1"');
  assert.equal(scheduleSaved.headers["x-mutation-receipt-id"], undefined, "PAT schedule create created a browser receipt");
  assert.equal(scheduleSaved.body.integration_id, task4DiscoveryIntegrationID);
  assert.equal(scheduleSaved.body.cadence_seconds, 3600);
  assert.equal(scheduleSaved.body.state, "enabled");
  assert.equal(scheduleSaved.body.time_zone, "UTC");

  const readHeaders = { authorization };
  const scheduleRead = await requestHTTPSJSON(`${publicOrigin}${integrationPath(scheduleOperation)}`, { method: "GET", headers: readHeaders });
  assertTask4PublicResponse(scheduleRead, 200, "schedule read");
  assert.deepEqual(scheduleRead.body, scheduleSaved.body, "schedule read disagreed with the accepted mutation");
  assert.equal(scheduleRead.headers.etag, '"1"');

  const history = await requestHTTPSJSON(`${publicOrigin}${integrationPath(syncHistoryOperation)}?limit=100`, { method: "GET", headers: readHeaders });
  assertTask4PublicResponse(history, 200, "sync history");
  assert.equal(history.body.items.length, 1);
  assert.deepEqual(history.body.items[0], syncAccepted.body);
  assert.deepEqual(history.body.page_info, { has_more: false, next_cursor: null });
  const syncDetailPath = integrationPath(syncDetailOperation).replace("{syncId}", syncAccepted.body.id);
  const detail = await requestHTTPSJSON(`${publicOrigin}${syncDetailPath}`, { method: "GET", headers: readHeaders });
  assertTask4PublicResponse(detail, 200, "sync detail");
  assert.deepEqual(detail.body, syncAccepted.body);
  assert.equal(detail.headers.etag, '"1"');

  const freshness = await requestHTTPSJSON(`${publicOrigin}${integrationPath(freshnessOperation)}`, { method: "GET", headers: readHeaders });
  assertTask4PublicResponse(freshness, 200, "discovery freshness");
  assert.equal(freshness.body.integration_id, task4DiscoveryIntegrationID);
  assert.equal(freshness.body.last_good, null);
  assert.deepEqual(freshness.body.latest_sync, syncAccepted.body);
  for (const kind of ["risk", "graph", "search"]) {
    assert.deepEqual(freshness.body.projections[kind], { state: "unavailable", snapshot_id: null, completed_at: null, last_error_code: null });
  }
  console.log("combined E2E: public sync history/detail/freshness proven with independent unavailable projection truth");

  const deleteHeaders = mutationHeaders("production-e2e-schedule-delete-0001", 1);
  const scheduleDeleted = await requestHTTPSJSON(`${publicOrigin}${integrationPath(scheduleOperation)}`, { method: "DELETE", headers: deleteHeaders });
  const deleteReplayed = await requestHTTPSJSON(`${publicOrigin}${integrationPath(scheduleOperation)}`, { method: "DELETE", headers: deleteHeaders });
  assertTask4PublicResponse(scheduleDeleted, 204, "schedule delete");
  assertTask4PublicResponse(deleteReplayed, 204, "schedule delete replay");
  assert.equal(scheduleDeleted.body, null);
  assert.equal(deleteReplayed.body, null);
  assert.equal(scheduleDeleted.headers.etag, '"2"');
  assert.equal(scheduleDeleted.headers["x-mutation-receipt-id"], undefined, "PAT schedule delete created a browser receipt");
  const scheduleMissing = await requestHTTPSJSON(`${publicOrigin}${integrationPath(scheduleOperation)}`, { method: "GET", headers: readHeaders });
  assertTask4PublicResponse(scheduleMissing, 404, "deleted schedule read");
  assert.equal(scheduleMissing.body.code, "not_found");
  console.log("combined E2E: public schedule create/read/delete proven with exact idempotent replay");

  const durable = await command(path.join(postgresBin, "psql"), [dsn, "-At", "-c", `SELECT concat_ws('|',
    (SELECT count(*) FROM zasp_workflow_idempotency WHERE operation='syncIntegration' AND idempotency_key='production-e2e-manual-sync-0001'),
    (SELECT count(*) FROM zasp_workflow_idempotency WHERE operation='putIntegrationSchedule' AND idempotency_key='production-e2e-schedule-put-0001'),
    (SELECT count(*) FROM zasp_workflow_idempotency WHERE operation='deleteIntegrationSchedule' AND idempotency_key='production-e2e-schedule-delete-0001'),
    (SELECT count(*) FROM zasp_workflow_receipts WHERE operation IN('syncIntegration','putIntegrationSchedule','deleteIntegrationSchedule')),
    (SELECT state FROM zasp_discovery_syncs WHERE integration_id='${task4DiscoveryIntegrationID}'),
    (SELECT CASE WHEN snapshot_id IS NULL THEN 0 ELSE 1 END FROM zasp_discovery_syncs WHERE integration_id='${task4DiscoveryIntegrationID}')
  );`]);
  assert.equal(durable.stdout.trim(), "1|1|1|0|queued|0", "Task4 public replay or no-completion boundary drifted");
  console.log("combined E2E: zero fake collection/projection database completion; queued public work awaits real workers");
  return { integrationID: task4DiscoveryIntegrationID, syncID: syncAccepted.body.id };
}

async function exerciseTypedInventoryDiscoveryLifecycle(publicOrigin, dsn, postgresPort, workerE2EBinary, authorization, task4Public) {
  await runDeterministicLocalDiscovery(workerE2EBinary, postgresPort, dsn, task4Public.syncID, "complete");
  const completed = [];
  for (const [integrationID, suffix, scenario] of [
    [task5KubernetesAIntegrationID, "kubernetes-a", "complete"],
    [task5KubernetesBIntegrationID, "kubernetes-b", "shared"],
    [task5GitHubIntegrationID, "github", "complete"],
    [task5OktaIntegrationID, "okta", "complete"],
  ]) {
    const sync = await requestManualDiscoverySync(publicOrigin, authorization, integrationID, `production-e2e-typed-${suffix}-0001`);
    await runDeterministicLocalDiscovery(workerE2EBinary, postgresPort, dsn, sync.id, scenario);
    completed.push(sync);
  }

	const headers = { authorization };
	await assertIntegrationSetupStatus(publicOrigin, headers, task4DiscoveryIntegrationID, {
		connector_key: "aws",
		authorization: { state: "verified", scope_kind: "aws_account", scope_label: "123456789012", repository_selection: null, permissions: [] },
		runtime_coverage: { state: "not_applicable", reason: "not_applicable", sensor_count: 0, healthy_sensor_count: 0 },
	});
	await assertIntegrationSetupStatus(publicOrigin, headers, task5KubernetesAIntegrationID, {
		connector_key: "kubernetes",
		authorization: { state: "verified", scope_kind: "kubernetes_cluster", scope_label: "prod.example/cluster-a", repository_selection: null, permissions: [] },
		runtime_coverage: { state: "not_enrolled", reason: "not_enrolled", sensor_count: 0, healthy_sensor_count: 0 },
	});
	await assertIntegrationSetupStatus(publicOrigin, headers, task5GitHubIntegrationID, {
		connector_key: "github",
		authorization: { state: "verified", scope_kind: "github_organization", scope_label: "zasp", repository_selection: "selected", permissions: ["actions:read", "contents:read", "metadata:read"] },
		runtime_coverage: { state: "not_applicable", reason: "not_applicable", sensor_count: 0, healthy_sensor_count: 0 },
	});
	await assertIntegrationSetupStatus(publicOrigin, headers, task5OktaIntegrationID, {
		connector_key: "okta",
		authorization: { state: "verified", scope_kind: "okta_tenant", scope_label: "e2e.okta.com", repository_selection: null, permissions: ["offline_access", "okta.apps.read", "okta.groups.read", "okta.users.read"] },
		runtime_coverage: { state: "not_applicable", reason: "not_applicable", sensor_count: 0, healthy_sensor_count: 0 },
	});
	console.log("combined E2E: multi-tenant AWS, Kubernetes, GitHub, and Okta setup scope remained exact and credential-redacted");
	const typedState = await command(path.join(postgresBin, "psql"), [dsn, "-At", "-c", `SELECT concat_ws('|',
		(SELECT count(*) FROM zasp_inventory_entities WHERE state='active' AND product_kind='agent'),
		(SELECT count(*) FROM zasp_inventory_entities WHERE state='active'),
		(SELECT count(*) FROM zasp_inventory_source_observations WHERE source_state='present'),
		(SELECT string_agg(concat_ws(':',id,state,COALESCE(product_kind,'null')),',' ORDER BY id) FROM zasp_inventory_entities),
		(SELECT string_agg(concat_ws(':',input.integration_id,input.source,jsonb_array_length(input.entities),jsonb_array_length(input.evidence)),',' ORDER BY input.integration_id) FROM zasp_discovery_snapshot_inputs input JOIN zasp_discovery_snapshots snapshot ON (snapshot.organization_id,snapshot.workspace_id,snapshot.environment_id,snapshot.integration_id,snapshot.id)=(input.organization_id,input.workspace_id,input.environment_id,input.integration_id,input.snapshot_id) WHERE snapshot.is_last_good),
		(SELECT string_agg(concat_ws(':',integration_id,state,COALESCE(last_error_code,'none')),',' ORDER BY integration_id) FROM zasp_discovery_syncs WHERE integration_id=ANY(ARRAY[${[task4DiscoveryIntegrationID, task5KubernetesAIntegrationID, task5KubernetesBIntegrationID, task5GitHubIntegrationID, task5OktaIntegrationID].map((value) => `'${value}'`).join(",")}]))
	);`]);
	const home = await requestHTTPSJSON(`${publicOrigin}/api/v1/home/summary`, { method: "GET", headers });
	assert.equal(home.status, 200, `typed inventory home failed: ${JSON.stringify(home)}`);
	assert.equal(home.body.agent_count, 1, `typed home disagreed with current inventory: ${typedState.stdout.trim()}`);
  const agents = await assertTypedInventoryPage(publicOrigin, headers, "/api/v1/agents", [["Support agent", "agent"]]);
  await assertTypedInventoryPage(publicOrigin, headers, "/api/v1/tools", [["Automation repository", "tool"]]);
  await assertTypedInventoryPage(publicOrigin, headers, "/api/v1/identities", [["Support agent identity", "identity"], ["Security operators", "identity"]]);
  await assertTypedInventoryPage(publicOrigin, headers, "/api/v1/runtimes", [["Production runtime", "runtime"]]);
  assert.equal(agents[0].id, "pid_21000001-0000-4000-8000-000000000001");

  const agentDetail = await requestHTTPSJSON(`${publicOrigin}/api/v1/agents/pid_21000001-0000-4000-8000-000000000001`, { method: "GET", headers });
  assert.equal(agentDetail.status, 200, `typed agent detail failed: ${JSON.stringify(agentDetail)}`);
  assert.equal(agentDetail.body.summary.name, "Support agent");
  assert.equal(agentDetail.body.sources.length, 2);
  assert.equal(agentDetail.body.evidence.length, 2);
  assert.equal(agentDetail.body.sources.filter((source) => source.winning).length, 1);
  assert.equal(agentDetail.body.sources.every((source) => source.provider === "kubernetes" && /^sha256:[0-9a-f]{64}$/.test(source.source_identifier)), true);
  assert.equal(agentDetail.body.evidence.every((evidence) => /^sha256:[0-9a-f]{64}$/.test(evidence.checksum) && evidence.parser_version === "inventory-parser-2026.08.20" && evidence.tool_version === "collector-tool-2026.08.20"), true);

  const relationships = await requestHTTPSJSON(`${publicOrigin}/api/v1/agents/pid_21000001-0000-4000-8000-000000000001/relationships?limit=100`, { method: "GET", headers });
  assert.equal(relationships.status, 200, `typed relationship page failed: ${JSON.stringify(relationships)}`);
  assert.deepEqual(relationships.body.page_info, { has_more: false, next_cursor: null });
  assert.equal(relationships.body.items.length, 1);
  assert.equal(relationships.body.items[0].to_id, "pid_21000004-0000-4000-8000-000000000004");

  const completedSync = await requestHTTPSJSON(`${publicOrigin}/api/v1/integrations/${task4DiscoveryIntegrationID}/syncs/${task4Public.syncID}`, { method: "GET", headers });
  assert.equal(completedSync.status, 200);
  assert.equal(completedSync.body.status, "succeeded");
  assert.equal(completedSync.body.discovered_count, 1);
  const freshness = await requestHTTPSJSON(`${publicOrigin}/api/v1/integrations/${task4DiscoveryIntegrationID}/freshness`, { method: "GET", headers });
  assert.equal(freshness.status, 200);
  assert.equal(freshness.body.last_good.discovered_count, 1);
  assert.deepEqual(Object.values(freshness.body.projections).map((projection) => projection.state), ["pending", "pending", "pending"]);

  const forensics = await command(path.join(postgresBin, "psql"), [dsn, "-At", "-c", `SELECT concat_ws('|',
    (SELECT count(*) FROM zasp_core_payloads WHERE operation IN('home','agents','tools','identities','runtimes') OR operation ~ '^(agent|tool|identity|runtime|asset):'),
    (SELECT count(*) FROM zasp_inventory_entities WHERE state='active' AND product_kind='agent'),
    (SELECT count(*) FROM zasp_inventory_entities WHERE state='active' AND product_kind='tool'),
    (SELECT count(*) FROM zasp_inventory_entities WHERE state='active' AND product_kind='identity'),
    (SELECT count(*) FROM zasp_inventory_entities WHERE state='active' AND product_kind='runtime'),
    (SELECT count(*) FROM zasp_inventory_entities WHERE state='active' AND product_kind='asset'),
    (SELECT count(*) FROM zasp_discovery_snapshots WHERE state='complete' AND is_last_good AND integration_id IN('${task4DiscoveryIntegrationID}','${task5KubernetesAIntegrationID}','${task5KubernetesBIntegrationID}','${task5GitHubIntegrationID}','${task5OktaIntegrationID}')),
    (SELECT count(*) FROM zasp_inventory_source_observations WHERE source_state='present'),
    (SELECT count(*) FROM zasp_inventory_evidence evidence JOIN zasp_inventory_source_observations observation ON (observation.organization_id,observation.workspace_id,observation.environment_id,observation.integration_id,observation.snapshot_id,observation.entity_id,observation.evidence_id)=(evidence.organization_id,evidence.workspace_id,evidence.environment_id,evidence.integration_id,evidence.snapshot_id,evidence.entity_id,evidence.id) WHERE observation.source_state='present'),
    (SELECT count(*) FROM zasp_inventory_relationships WHERE state='present')
  );`]);
  assert.equal(forensics.stdout.trim(), "0|1|1|2|1|1|5|7|7|1", "typed inventory authority was not derived from exact complete snapshots");
  assert.equal(completed.length, 4);
  console.log("combined E2E: typed inventory public routes derive only from complete discovery snapshots");
  console.log("combined E2E: typed inventory database forensics proved exact current source/snapshot/evidence bindings");
}

async function assertIntegrationSetupStatus(publicOrigin, headers, integrationID, expected) {
	const response = await requestHTTPSJSON(`${publicOrigin}/api/v1/integrations/${integrationID}/setup-status`, { method: "GET", headers });
	assert.equal(response.status, 200, `integration setup status failed for ${integrationID}: ${JSON.stringify(response)}`);
	assert.equal(response.headers["cache-control"], "no-store", "integration setup status was cacheable");
	assert.equal(response.headers.etag, undefined, "integration setup status exposed an unstable ETag");
	const { integration_id: returnedID, updated_at: updatedAt, ...body } = response.body;
	assert.equal(returnedID, integrationID, "integration setup status changed integration identity");
	assert.match(updatedAt, /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z$/, "integration setup status timestamp was not canonical UTC");
	assert.deepEqual(body, expected, "integration setup status disagreed with exact provider authority");
	assert.doesNotMatch(JSON.stringify(response.body), /credential_reference|installation_id|refresh_token|client_secret|ref:(?:aws|kubernetes|github|okta|microsoft|salesforce)\//i, "integration setup status leaked provider authority");
}

async function exerciseTypedInventoryRetention(publicOrigin, dsn, postgresPort, workerE2EBinary, authorization) {
  const headers = { authorization };
  const sourceAEmpty = await requestManualDiscoverySync(publicOrigin, authorization, task5KubernetesAIntegrationID, "production-e2e-typed-kubernetes-a-empty");
  await runDeterministicLocalDiscovery(workerE2EBinary, postgresPort, dsn, sourceAEmpty.id, "empty");
  let agents = await requestHTTPSJSON(`${publicOrigin}/api/v1/agents?limit=100`, { method: "GET", headers });
  assert.equal(agents.status, 200);
  assert.equal(agents.body.items.length, 1);
  const retained = await command(path.join(postgresBin, "psql"), [dsn, "-At", "-c", `SELECT concat_ws('|',
    (SELECT count(*) FROM zasp_inventory_source_observations WHERE entity_id='pid_21000001-0000-4000-8000-000000000001' AND source_state='present'),
    (SELECT state FROM zasp_inventory_entities WHERE id='pid_21000001-0000-4000-8000-000000000001'),
    (SELECT count(*) FROM zasp_inventory_relationships WHERE state='present')
  );`]);
  assert.equal(retained.stdout.trim(), "1|active|0", "complete-empty source A removed source B authority");
  console.log("combined E2E: second-source retention proven after complete-empty source A");

  const partial = await requestManualDiscoverySync(publicOrigin, authorization, task5KubernetesPartialIntegrationID, "production-e2e-typed-kubernetes-partial");
  await runDeterministicLocalDiscovery(workerE2EBinary, postgresPort, dsn, partial.id, "partial");
  const failed = await requestManualDiscoverySync(publicOrigin, authorization, task5KubernetesFailedIntegrationID, "production-e2e-typed-kubernetes-failed");
  await runDeterministicLocalDiscovery(workerE2EBinary, postgresPort, dsn, failed.id, "failed");
  agents = await requestHTTPSJSON(`${publicOrigin}/api/v1/agents?limit=100`, { method: "GET", headers });
  assert.equal(agents.status, 200);
  assert.equal(agents.body.items.length, 1);
  const retainedAfterFailure = await command(path.join(postgresBin, "psql"), [dsn, "-At", "-c", `SELECT concat_ws('|',
    (SELECT state FROM zasp_discovery_syncs WHERE id='${partial.id}'),
    (SELECT last_error_code FROM zasp_discovery_syncs WHERE id='${partial.id}'),
    (SELECT state FROM zasp_discovery_syncs WHERE id='${failed.id}'),
    (SELECT last_error_code FROM zasp_discovery_syncs WHERE id='${failed.id}'),
    (SELECT count(*) FROM zasp_inventory_source_observations WHERE entity_id='pid_21000001-0000-4000-8000-000000000001' AND source_state='present')
  );`]);
  assert.equal(retainedAfterFailure.stdout.trim(), "queued|partial|failed|malformed|1", "failed or partial collection changed last complete inventory");
  console.log("combined E2E: failed and partial discovery retained the last complete inventory");

  const sourceBEmpty = await requestManualDiscoverySync(publicOrigin, authorization, task5KubernetesBIntegrationID, "production-e2e-typed-kubernetes-b-empty");
  await runDeterministicLocalDiscovery(workerE2EBinary, postgresPort, dsn, sourceBEmpty.id, "empty");
  agents = await requestHTTPSJSON(`${publicOrigin}/api/v1/agents?limit=100`, { method: "GET", headers });
  assert.equal(agents.status, 200);
  assert.deepEqual(agents.body, { items: [], page_info: { has_more: false, next_cursor: null } });
  const removed = await command(path.join(postgresBin, "psql"), [dsn, "-At", "-c", `SELECT concat_ws('|',
    (SELECT state FROM zasp_inventory_entities WHERE id='pid_21000001-0000-4000-8000-000000000001'),
    (SELECT count(*) FROM zasp_inventory_source_observations WHERE entity_id='pid_21000001-0000-4000-8000-000000000001' AND source_state='present')
  );`]);
  assert.equal(removed.stdout.trim(), "tombstoned|0", "complete-empty source removal left active authority");
  console.log("combined E2E: complete-empty source removal proven after the final authoritative source disappeared");
}

async function requestManualDiscoverySync(publicOrigin, authorization, integrationID, idempotencyKey) {
  const response = await requestHTTPSJSON(`${publicOrigin}/api/v1/integrations/${integrationID}/sync`, {
    method: "POST",
    headers: { authorization, "content-type": "application/json", "idempotency-key": idempotencyKey, "if-match": '"1"' },
  }, "{}");
  assertTask4PublicResponse(response, 202, `typed inventory sync ${integrationID}`);
  assert.equal(response.body.integration_id, integrationID);
  assert.equal(response.body.status, "queued");
  return response.body;
}

async function runDeterministicLocalDiscovery(workerE2EBinary, postgresPort, dsn, syncID, scenario) {
  const job = await command(path.join(postgresBin, "psql"), [dsn, "-At", "-c", `SELECT job.id FROM zasp_discovery_jobs job JOIN zasp_discovery_syncs sync ON (sync.organization_id,sync.workspace_id,sync.environment_id,sync.id)=(job.organization_id,job.workspace_id,job.environment_id,job.authority_id) WHERE sync.id='${syncID}' AND job.kind='discovery';`]);
  const jobID = job.stdout.trim();
  assert.match(jobID, /^pid_[0-9a-f-]{36}$/, `missing deterministic worker job for ${syncID}`);
  const result = await command(workerE2EBinary, ["-test.run=^TestProductionCombinedE2EDiscoveryWorker$", "-test.v", "-test.count=1"], {
    cwd: platform,
    timeout: 60_000,
    env: {
      ...auditBrowserEnvironment(process.env),
      ZASP_COMBINED_E2E_WORKER_DSN: `postgres://zasp_e2e_discovery@127.0.0.1:${postgresPort}/postgres?sslmode=disable`,
      ZASP_COMBINED_E2E_JOB_ID: jobID,
      ZASP_COMBINED_E2E_SCENARIO: scenario,
      ZASP_COMBINED_E2E_PARSER_VERSION: "inventory-parser-2026.08.20",
      ZASP_COMBINED_E2E_TOOL_VERSION: "collector-tool-2026.08.20",
    },
  });
  assert.match(result.stdout, /deterministic local provider and artifact authority completed public sync/);
  console.log(`combined E2E: deterministic local provider and artifact authority completed public sync (${scenario})`);
}

async function assertTypedInventoryPage(publicOrigin, headers, pathValue, expectedItems) {
  const response = await requestHTTPSJSON(`${publicOrigin}${pathValue}?limit=100`, { method: "GET", headers });
  assert.equal(response.status, 200, `typed inventory page failed: ${pathValue} ${JSON.stringify(response)}`);
  assert.deepEqual(response.body.page_info, { has_more: false, next_cursor: null });
  assert.deepEqual(response.body.items.map((item) => [item.name, item.kind]), expectedItems);
  assert.equal(response.body.items.every((item) => /^pid_[0-9a-f-]{36}$/.test(item.evidence_id)), true);
  return response.body.items;
}

async function exerciseTask4ProductionWorkerBoundaries(workerBinary, postgresPort, dsn) {
  await assertPortAvailable(8081);
  const workerEnvironment = (mode, principal, authority) => ({
    ...auditBrowserEnvironment(process.env),
    ZASP_WORKER_MODE: mode,
    ZASP_POSTGRES_DSN: `postgres://zasp_e2e_${principal}@127.0.0.1:${postgresPort}/postgres?sslmode=disable`,
    ZASP_DATABASE_AUTHORITY: authority,
    ZASP_WORKER_ID: `production-e2e-${mode}`,
    ZASP_POLL_INTERVAL: "100ms",
    ZASP_LEASE_DURATION: "5s",
    ZASP_BATCH_SIZE: "1",
    ZASP_SHUTDOWN_TIMEOUT: "1s",
  });

  const scheduler = startTask4Worker(workerBinary, {
    ...workerEnvironment("scheduler", "scheduler", "zasp_discovery_scheduler"),
    ZASP_DISCOVERY_PARSER_VERSION: "parser_v1",
    ZASP_DISCOVERY_TOOL_VERSION: "tool_v1",
  });
  await assertReadyTask4Worker(scheduler, "scheduler");
  await stopChild(scheduler);

  const risk = startTask4Worker(workerBinary, workerEnvironment("projection-risk", "projection_risk", "zasp_projection_risk_worker"));
  await assertReadyTask4Worker(risk, "projection-risk");
  await stopChild(risk);

  const managedEnvironment = {
    ZASP_AWS_REGION: "us-east-1",
    ZASP_DISCOVERY_QUEUE_URL: "https://sqs.us-east-1.amazonaws.com/123456789012/agentsec-discovery-jobs",
    ZASP_DISCOVERY_ROLE_ARN: "arn:aws:iam::123456789012:role/zasp-production-e2e-discovery",
    ZASP_DISCOVERY_WEB_IDENTITY_TOKEN_FILE: "/var/run/secrets/eks.amazonaws.com/serviceaccount/token",
    ZASP_DISCOVERY_SECRET_PREFIX: "zasp-production-e2e/connectors",
    ZASP_EVIDENCE_BUCKET: "zasp-production-e2e-evidence",
    ZASP_EVIDENCE_BUCKET_OWNER: "123456789012",
    ZASP_EVIDENCE_KMS_KEY_ARN: "arn:aws:kms:us-east-1:123456789012:key/11111111-1111-4111-8111-111111111111",
    ZASP_DISCOVERY_AWS_COLLECTOR_VERSION: "aws_v1",
    ZASP_DISCOVERY_KUBERNETES_COLLECTOR_VERSION: "kubernetes_v1",
    ZASP_DISCOVERY_GITHUB_COLLECTOR_VERSION: "github_v1",
    ZASP_DISCOVERY_OKTA_COLLECTOR_VERSION: "okta_v1",
    ZASP_DISCOVERY_PARSER_VERSION: "parser_v1",
    ZASP_DISCOVERY_TOOL_VERSION: "tool_v1",
    ZASP_KUBERNETES_EGRESS_CIDRS: "10.0.0.0/8",
    ZASP_GITHUB_APP_ID: "123456",
    ZASP_GITHUB_PRIVATE_KEY_REFERENCE: "ref:github/app-private-key",
    ZASP_OKTA_CLIENT_ID: "0oa1234567890abcdef",
    ZASP_OKTA_CLIENT_SECRET_REFERENCE: "ref:okta/client-secret",
    ZASP_PROVIDER_TIMEOUT: "1s",
    ZASP_DISCOVERY_READINESS_TIMEOUT: "1s",
  };
  const discovery = startTask4Worker(workerBinary, {
    ...workerEnvironment("discovery", "discovery", "zasp_discovery_worker"),
    ...managedEnvironment,
  });
  await assertFailClosedTask4Worker(discovery, "discovery");
  await stopChild(discovery);

  const outbox = startTask4Worker(workerBinary, {
    ...workerEnvironment("outbox", "outbox", "zasp_outbox_worker"),
    ZASP_AWS_REGION: managedEnvironment.ZASP_AWS_REGION,
    ZASP_DISCOVERY_QUEUE_URL: managedEnvironment.ZASP_DISCOVERY_QUEUE_URL,
    ZASP_OUTBOX_ROLE_ARN: "arn:aws:iam::123456789012:role/zasp-production-e2e-outbox",
    ZASP_OUTBOX_WEB_IDENTITY_TOKEN_FILE: managedEnvironment.ZASP_DISCOVERY_WEB_IDENTITY_TOKEN_FILE,
  });
  const outboxExited = await waitForChildExit(outbox, 10_000);
  assert.deepEqual(outboxExited, { status: 1, signal: null }, `outbox did not fail closed without its exact projected identity and managed queue authority: ${outbox.output()}`);
  assert.doesNotMatch(outbox.output(), /(?:access|refresh|session|web_identity)_token|client_secret|private_key|credential_reference|lease_token/i, "outbox failure leaked authority");
  await assertPortAvailable(8081);

  for (const candidate of [
    {
      mode: "projection-search",
      principal: "projection_search",
      authority: "zasp_projection_search_worker",
      extra: {
        ZASP_AWS_REGION: "us-east-1",
        ZASP_PROJECTION_ROLE_ARN: "arn:aws:iam::123456789012:role/zasp-production-e2e-projection-search",
        ZASP_PROJECTION_WEB_IDENTITY_TOKEN_FILE: managedEnvironment.ZASP_DISCOVERY_WEB_IDENTITY_TOKEN_FILE,
        ZASP_OPENSEARCH_ENDPOINT: "https://vpc-zasp-production-e2e.us-east-1.es.amazonaws.com",
        ZASP_OPENSEARCH_INDEX: "zasp-inventory-v1",
      },
    },
    {
      mode: "projection-graph",
      principal: "projection_graph",
      authority: "zasp_projection_graph_worker",
      extra: {
        ZASP_AWS_REGION: "us-east-1",
        ZASP_PROJECTION_ROLE_ARN: "arn:aws:iam::123456789012:role/zasp-production-e2e-projection-graph",
        ZASP_PROJECTION_WEB_IDENTITY_TOKEN_FILE: managedEnvironment.ZASP_DISCOVERY_WEB_IDENTITY_TOKEN_FILE,
        ZASP_PROJECTION_SECRET_PREFIX: "zasp-production-e2e/projection",
        ZASP_NEO4J_URI: "neo4j+s://neo4j.production-e2e.invalid:7687",
        ZASP_NEO4J_CREDENTIAL_REFERENCE: "ref:neo4j/auth/runtime",
        ZASP_NEO4J_EXPECTED_PRINCIPAL: "zasp_projection_runtime",
        ZASP_NEO4J_EXPECTED_ROLE: "publisher",
      },
    },
  ]) {
    const worker = startTask4Worker(workerBinary, {
      ...workerEnvironment(candidate.mode, candidate.principal, candidate.authority),
      ...candidate.extra,
    });
    const exited = await waitForChildExit(worker, 10_000);
    assert.deepEqual(exited, { status: 1, signal: null }, `${candidate.mode} did not fail closed without its exact managed authority: ${worker.output()}`);
    assert.doesNotMatch(worker.output(), /(?:access|refresh|session|web_identity)_token|client_secret|private_key|credential_reference|lease_token/i, `${candidate.mode} failure leaked authority`);
  }

  const durable = await command(path.join(postgresBin, "psql"), [dsn, "-At", "-c", `SELECT concat_ws('|',sync.state,job.state,job.attempt,job.lease_owner IS NULL,sync.snapshot_id IS NULL)
    FROM zasp_discovery_syncs sync
    JOIN zasp_discovery_jobs job ON (job.organization_id,job.workspace_id,job.environment_id,job.authority_id)=(sync.organization_id,sync.workspace_id,sync.environment_id,sync.id)
    WHERE sync.integration_id='${task4DiscoveryIntegrationID}' AND job.kind='discovery';`]);
  assert.equal(durable.stdout.trim(), "queued|queued|0|t|t", "managed-worker fail-closed probes claimed or completed public discovery work");
  console.log("combined E2E: real launched discovery and per-kind projection worker boundaries proven; scheduler/risk ready and managed dependencies fail closed");
}

async function prepareAutomaticLifecycleRelease({ migrate, migrationEnvironment, dsn }) {
  // The real schema48 backlog and48-to49 replay proof has already joined.
  await command(migrate, ["up-to-55"], { env: migrationEnvironment });
  const release = await command(path.join(postgresBin, "psql"), [dsn, "-X", "-At", "-v", "ON_ERROR_STOP=1", "-c", "SELECT max(version) FROM zasp_schema_versions"]);
  assert.equal(release.stdout.trim(), "55", "broad automatic lifecycle requires registered compiled55");
}

function automaticLifecycleConcurrency(inventory, expected) {
  assert.deepEqual(inventory, expected, "automatic fixture eligible trigger inventory changed");
  const count = Object.entries(inventory).filter(([kind]) => kind !== "foreign").reduce((total, [, ids]) => total + ids.length, 0);
  assert.ok(Number.isSafeInteger(count) && count >= 1 && count <= 10, "automatic fixture exceeds bounded concurrency");
  return count;
}

async function createAutomaticLifecycleDefinition(request, definition, autonomy = "supervised") {
  assert.equal(definition.enabled, false);
  assert.equal(definition.autonomy, "supervised");
  assert.ok(Number.isSafeInteger(definition.max_ai_cost_nano_credits) && definition.max_ai_cost_nano_credits > 0);
  const frozenDefinition = JSON.parse(JSON.stringify(definition));
  const created = await request("/api/v1/security-agents", "POST", frozenDefinition);
  assert.equal(created.status, 201, JSON.stringify(created));
  assert.equal(created.headers.etag, '"1"');
  const id = created.body.id;
  assert.match(id, /^pid_[0-9a-f-]{36}$/);
  const expectedResult = { ...frozenDefinition, id };
  assert.deepEqual(created.body, expectedResult);
  const receiptID = created.headers["x-mutation-receipt-id"], auditID = created.headers["x-audit-id"];
  for (const value of [receiptID, auditID]) assert.match(value, /^pid_[0-9a-f-]{36}$/);
  const receiptPath = "/api/v1/workflow-mutation-receipts?limit=50";
  const before = await request(receiptPath);
  assert.equal(before.status, 200, JSON.stringify(before));
  assert.ok(Array.isArray(before.body.items) && before.body.items.length <= 50);
  const owned = before.body.items.filter(receipt => receipt.id === receiptID);
  assert.equal(owned.length, 1, "created workflow receipt missing or duplicated in captured scope");
  const receipt = owned[0];
  assert.equal(receipt.operation, "createSecurityAgent");
  assert.equal(receipt.resource_kind, "security_agent");
  assert.equal(receipt.resource_id, id);
  assert.equal(receipt.resource_version, 1);
  assert.equal(receipt.audit_id, auditID);
  assert.deepEqual(receipt.intent, { resource_id: "", expected_version: 0, body: frozenDefinition });
  assert.deepEqual(receipt.result, expectedResult);
  // Match the real client's exact-version reconciliation before activation
  // advances v1. ACK only this create receipt; preserve all other recovery.
  const authoritative = await request(`/api/v1/security-agents/${id}`);
  assert.equal(authoritative.status, 200, JSON.stringify(authoritative));
  assert.equal(authoritative.headers.etag, '"1"');
  assert.deepEqual(authoritative.body, expectedResult);
  const acknowledged = await request(`/api/v1/workflow-mutation-receipts/${receiptID}/acknowledge`, "POST", {});
  assert.equal(acknowledged.status, 204, JSON.stringify(acknowledged));
  const after = await request(receiptPath);
  assert.equal(after.status, 200, JSON.stringify(after));
  assert.deepEqual(after.body.items, before.body.items.filter(item => item.id !== receiptID), "ACK must remove only the owned pending receipt");
  let version = 1;
  for (const activation of ["validated", "supervised", ...(autonomy === "autonomous" ? ["autonomous"] : [])]) {
    const response = await request(`/api/v1/security-agents/${id}/activation`, "POST", { activation }, version);
    assert.equal(response.status, 200, JSON.stringify(response));
    assert.equal(response.body.id, id);
    assert.equal(response.body.activation, activation);
    assert.equal(response.body.enabled, activation !== "validated");
    assert.equal(response.body.version, ++version);
    assert.equal(response.headers.etag, `"${version}"`);
  }
  return id;
}

async function configureAutomaticLifecycleControls(request, actions) {
  const target = "/api/v1/security-agent-execution-controls";
  const before = await request(target);
  assert.equal(before.status, 200, JSON.stringify(before));
  assert.equal(before.body.global.enabled, true, "platform authority must already permit this owned proof");
  for (const control of [before.body.environment, ...actions.map(action => before.body.actions.find(row => row.action_key === action))]) {
    assert.ok(control && ["environment", "action"].includes(control.target));
    assert.equal(control.enabled, false, "fixture control was already enabled outside public setup");
    const response = await request(target, "PUT", { target: control.target, action_key: control.action_key, enabled: true }, control.version);
    assert.equal(response.status, 200, JSON.stringify(response));
    assert.equal(response.body.version, control.version + 1);
    assert.equal(response.headers.etag, `"${control.version + 1}"`);
    assert.equal(response.body.enabled, true);
  }
  const after = await request(target);
  assert.equal(after.status, 200);
  assert.deepEqual(after.body.global, before.body.global, "tenant setup changed global authority");
  assert.equal(after.body.environment.enabled, true);
  for (const action of actions) assert.equal(after.body.actions.find(row => row.action_key === action)?.enabled, true);
}

async function automaticLifecycleRequest(publicOrigin, cookie, scope, receipts = []) {
  const headers = { cookie: `__Host-zasp_session=${cookie}`, origin: publicOrigin, "X-Zasp-Expected-Scope": scope, "X-Zasp-Budget-Details": "v1" };
  const bootstrap = await requestHTTPSJSON(`${publicOrigin}/api/v1/session/bootstrap`, { method: "GET", headers });
  assert.equal(bootstrap.status, 200, JSON.stringify(bootstrap));
  assert.equal([bootstrap.body.organization_id, bootstrap.body.workspace_id, bootstrap.body.environment_id].join("/"), scope);
  assert.ok(bootstrap.body.csrf_token.length >= 16);
  return async (target, method = "GET", body, version) => {
    const mutation = method !== "GET";
    const receiptAcknowledgement = method === "POST" && /^\/api\/v1\/workflow-mutation-receipts\/pid_[0-9a-f-]{36}\/acknowledge$/.test(target);
    if (receiptAcknowledgement) {
      assert.deepEqual(body, {});
      assert.equal(version, undefined);
    }
    const response = await requestHTTPSJSON(publicOrigin + target, { method, headers: { ...headers,
      ...(mutation ? { "content-type": "application/json", "X-CSRF-Token": bootstrap.body.csrf_token, "X-Zasp-Fresh-Auth": "confirmed", "Idempotency-Key": `automatic-${randomBytes(16).toString("hex")}`, ...(version === undefined ? {} : { "If-Match": `"${version}"` }) } : {}),
    } }, body === undefined ? undefined : JSON.stringify(body));
    if (receiptAcknowledgement) {
      assert.equal(response.status, 204, JSON.stringify(response));
      assert.equal(response.body, null);
    } else if (mutation && response.status >= 200 && response.status < 300) {
      for (const name of ["x-audit-id", "x-mutation-receipt-id"]) assert.match(response.headers[name], /^pid_[0-9a-f-]{36}$/);
      receipts.push([response.headers["x-mutation-receipt-id"], response.headers["x-audit-id"], ...scope.split("/")]);
    }
    return response;
  };
}

async function exerciseSecurityAgentAutomaticLifecycle(cdp, workerE2EBinary, gatewayE2EBinary, apiBinary, apiEnvironment, healthPort, postgresPort, dsn, publicOrigin, actionPrivateKey) {
	const primaryOrganization = "pid_10000001-0000-4000-8000-000000000001";
	const primaryWorkspace = "pid_10000002-0000-4000-8000-000000000002";
	const primaryEnvironment = "pid_10000003-0000-4000-8000-000000000003";
	const primaryFinding = "pid_30000102-0000-4000-8000-000000000102";
	const temporaryFinding = "pid_30000101-0000-4000-8000-000000000101";
	const verifiedAttackPath = "pid_40000001-0000-4000-8000-000000000001";
	const connectorFinding = "pid_30000103-0000-4000-8000-000000000103";
	const connectorEvidence = "pid_77000001-0000-4000-8000-000000000001";
	const isolatedSession = "pid_79000010-0000-4000-8000-000000000010";
	const unrelatedSession = "pid_79000011-0000-4000-8000-000000000011";
	const dailyOpsRun = "pid_7a000001-0000-4000-8000-000000000001";
	const dailyOpsSensor = "pid_7a000002-0000-4000-8000-000000000002";
	const dailyOpsSensorToken = "pid_7a000004-0000-4000-8000-000000000004";
	const foreignDailyOpsRun = "pid_9a000001-0000-4000-8000-000000000001";
	const foreignDailyOpsSensor = "pid_9a000002-0000-4000-8000-000000000002";
	const foreignDailyOpsSensorToken = "pid_9a000004-0000-4000-8000-000000000004";
	const gatewayDevice = "pid_79000001-0000-4000-8000-000000000001";
	const gatewayEnrollment = "pid_79000002-0000-4000-8000-000000000002";
	const gatewayCredential = "pid_79000003-0000-4000-8000-000000000003";
	const foreignOrganization = "pid_90000001-0000-4000-8000-000000000001";
	const foreignWorkspace = "pid_90000002-0000-4000-8000-000000000002";
	const foreignEnvironment = "pid_90000003-0000-4000-8000-000000000003";
	const foreignFinding = "pid_90000007-0000-4000-8000-000000000007";
	const foreignGatewayDevice = "pid_90000020-0000-4000-8000-000000000020";
	const foreignGatewayEnrollment = "pid_90000021-0000-4000-8000-000000000021";
	const foreignGatewayCredential = "pid_90000022-0000-4000-8000-000000000022";

	const seed = `
UPDATE zasp_risk_findings SET rule=CASE id WHEN '${primaryFinding}' THEN 'credential' ELSE 'temporary_policy' END WHERE (organization_id,workspace_id,environment_id,status)=('${primaryOrganization}','${primaryWorkspace}','${primaryEnvironment}','open') AND id IN('${primaryFinding}','${temporaryFinding}');

INSERT INTO zasp_workflow_records(organization_id,workspace_id,environment_id,kind,id,body)
VALUES('${primaryOrganization}','${primaryWorkspace}','${primaryEnvironment}','integration','${task5GitHubIntegrationID}',jsonb_build_object('id','${task5GitHubIntegrationID}','connector_key','github','name','Harness GitHub inventory','configuration',jsonb_build_object('installation_id','424242'),'status','active','created_at','2026-08-19T00:00:00Z','updated_at','2026-08-19T00:00:00Z'));
INSERT INTO zasp_risk_findings(organization_id,workspace_id,environment_id,id,source,rule,title,severity,status)
VALUES('${primaryOrganization}','${primaryWorkspace}','${primaryEnvironment}','${connectorFinding}','posture','connector_revocation','Compromised GitHub integration','critical','open');
INSERT INTO zasp_risk_finding_evidence(organization_id,workspace_id,environment_id,finding_id,position,evidence_id)
VALUES('${primaryOrganization}','${primaryWorkspace}','${primaryEnvironment}','${connectorFinding}',1,'${connectorEvidence}');
INSERT INTO zasp_inventory_evidence(organization_id,workspace_id,environment_id,id,integration_id,snapshot_id,finding_id,object_reference,checksum,media_type,schema_version,parser_version,collected_at,artifact_reference,artifact_key,artifact_version_id,size_bytes,tool_version)
SELECT '${primaryOrganization}','${primaryWorkspace}','${primaryEnvironment}','${connectorEvidence}','${task5GitHubIntegrationID}',snapshot.id,'${connectorFinding}','s3://zasp-production-e2e/security-agent/connector-revocation.json',decode(repeat('7a',32),'hex'),'application/json','1','parser_v1',transaction_timestamp(),'${connectorEvidence}','security-agent/connector-revocation.json','version-e2e-1',128,'tool_v1'
FROM zasp_discovery_snapshots snapshot WHERE (snapshot.organization_id,snapshot.workspace_id,snapshot.environment_id,snapshot.integration_id,snapshot.state,snapshot.complete,snapshot.is_last_good)=('${primaryOrganization}','${primaryWorkspace}','${primaryEnvironment}','${task5GitHubIntegrationID}','complete',true,true) ORDER BY snapshot.generation DESC LIMIT 1;

INSERT INTO zasp_sensors(organization_id,workspace_id,environment_id,id,name,kind,mode,state)
VALUES
('${primaryOrganization}','${primaryWorkspace}','${primaryEnvironment}','${dailyOpsSensor}','Daily ops stale sensor','tetragon','metadata_only','degraded'),
('${foreignOrganization}','${foreignWorkspace}','${foreignEnvironment}','${foreignDailyOpsSensor}','Foreign daily ops stale sensor','tetragon','metadata_only','degraded');
INSERT INTO zasp_sensor_tokens(organization_id,workspace_id,environment_id,id,sensor_id,audience,salt,token_hash,expires_at,format_version,locator_digest,token_generation,sensor_version_at_issue,v15_issued_at)
VALUES
('${primaryOrganization}','${primaryWorkspace}','${primaryEnvironment}','${dailyOpsSensorToken}','${dailyOpsSensor}','event-ingest',decode(repeat('a1',32),'hex'),decode(repeat('a2',32),'hex'),transaction_timestamp()+interval '1 hour',1,decode(repeat('a3',32),'hex'),1,1,transaction_timestamp()),
('${foreignOrganization}','${foreignWorkspace}','${foreignEnvironment}','${foreignDailyOpsSensorToken}','${foreignDailyOpsSensor}','event-ingest',decode(repeat('b1',32),'hex'),decode(repeat('b2',32),'hex'),transaction_timestamp()+interval '1 hour',1,decode(repeat('b3',32),'hex'),1,1,transaction_timestamp());
INSERT INTO zasp_gateway_devices(organization_id,workspace_id,environment_id,id,name,state,replay_floor) VALUES('${primaryOrganization}','${primaryWorkspace}','${primaryEnvironment}','${gatewayDevice}','Production E2E gateway','active',4);
INSERT INTO zasp_gateway_enrollment_tokens(organization_id,workspace_id,environment_id,id,device_id,audience,salt,token_hash,expires_at) VALUES('${primaryOrganization}','${primaryWorkspace}','${primaryEnvironment}','${gatewayEnrollment}','${gatewayDevice}','runtime-gateway-enroll',repeat(E'\\001',16)::bytea,repeat(E'\\002',32)::bytea,transaction_timestamp()+interval '1 hour');
INSERT INTO zasp_gateway_credentials(organization_id,workspace_id,environment_id,id,device_id,enrollment_token_id,enrollment_digest,audience,key_reference,public_key,expires_at,format_version,credential_generation,key_id,algorithm,v15_issued_at) VALUES('${primaryOrganization}','${primaryWorkspace}','${primaryEnvironment}','${gatewayCredential}','${gatewayDevice}','${gatewayEnrollment}',repeat(E'\\003',32)::bytea,'runtime-gateway','ref:gateway/public/production-e2e',repeat(E'\\004',32)::bytea,date_trunc('second',transaction_timestamp())+interval '1 hour',1,1,'gateway-device-key-01','Ed25519',date_trunc('second',transaction_timestamp()));
INSERT INTO zasp_gateway_devices(organization_id,workspace_id,environment_id,id,name,state,replay_floor) VALUES('${foreignOrganization}','${foreignWorkspace}','${foreignEnvironment}','${foreignGatewayDevice}','Foreign E2E gateway','active',1);
INSERT INTO zasp_gateway_enrollment_tokens(organization_id,workspace_id,environment_id,id,device_id,audience,salt,token_hash,expires_at) VALUES('${foreignOrganization}','${foreignWorkspace}','${foreignEnvironment}','${foreignGatewayEnrollment}','${foreignGatewayDevice}','runtime-gateway-enroll',decode(repeat('05',16),'hex'),decode(repeat('06',32),'hex'),transaction_timestamp()+interval '1 hour');
INSERT INTO zasp_gateway_credentials(organization_id,workspace_id,environment_id,id,device_id,enrollment_token_id,enrollment_digest,audience,key_reference,public_key,expires_at,format_version,credential_generation,key_id,algorithm,v15_issued_at) VALUES('${foreignOrganization}','${foreignWorkspace}','${foreignEnvironment}','${foreignGatewayCredential}','${foreignGatewayDevice}','${foreignGatewayEnrollment}',decode(repeat('07',32),'hex'),'runtime-gateway','ref:gateway/public/production-e2e-foreign',decode(repeat('08',32),'hex'),date_trunc('second',transaction_timestamp())+interval '1 hour',1,1,'gateway-device-key-foreign','Ed25519',date_trunc('second',transaction_timestamp()));
INSERT INTO zasp_runtime_gateway_events(organization_id,workspace_id,environment_id,device_id,credential_id,event_id,sequence,request_digest,policy_version,decision,action_kind,classification,policy_ids,occurred_at) VALUES
('${primaryOrganization}','${primaryWorkspace}','${primaryEnvironment}','${gatewayDevice}','${gatewayCredential}','pid_79000020-0000-4000-8000-000000000020',1,decode(repeat('21',32),'hex'),1,'block','http',jsonb_build_object('category','security','route_class','runtime','resource_class','session','outcome','gateway','session_id','${isolatedSession}'),jsonb_build_array('policy-production'),transaction_timestamp()-interval '3 seconds'),
('${primaryOrganization}','${primaryWorkspace}','${primaryEnvironment}','${gatewayDevice}','${gatewayCredential}','pid_79000021-0000-4000-8000-000000000021',2,decode(repeat('22',32),'hex'),1,'block','http',jsonb_build_object('category','security','route_class','runtime','resource_class','session','outcome','gateway','session_id','${isolatedSession}'),'[]'::jsonb,transaction_timestamp()-interval '2 seconds'),
('${primaryOrganization}','${primaryWorkspace}','${primaryEnvironment}','${gatewayDevice}','${gatewayCredential}','pid_79000022-0000-4000-8000-000000000022',3,decode(repeat('23',32),'hex'),1,'block','mcp',jsonb_build_object('category','security','route_class','runtime','resource_class','session','outcome','gateway','session_id','${isolatedSession}'),'[]'::jsonb,transaction_timestamp()-interval '1 second'),
('${primaryOrganization}','${primaryWorkspace}','${primaryEnvironment}','${gatewayDevice}','${gatewayCredential}','pid_79000023-0000-4000-8000-000000000023',4,decode(repeat('24',32),'hex'),1,'block','http',jsonb_build_object('category','security','route_class','runtime','resource_class','session','outcome','gateway','session_id','${unrelatedSession}'),'[]'::jsonb,transaction_timestamp()),
('${foreignOrganization}','${foreignWorkspace}','${foreignEnvironment}','${foreignGatewayDevice}','${foreignGatewayCredential}','pid_90000023-0000-4000-8000-000000000023',1,decode(repeat('25',32),'hex'),1,'block','http',jsonb_build_object('category','security','route_class','runtime','resource_class','session','outcome','gateway','session_id','${isolatedSession}'),jsonb_build_array('policy-production'),transaction_timestamp());`;
	await command(path.join(postgresBin, "psql"), [dsn, "-v", "ON_ERROR_STOP=1"], { input: seed });
	const connectorSeed = (await command(path.join(postgresBin, "psql"), [dsn, "-At", "-v", "ON_ERROR_STOP=1", "-c", `SELECT concat_ws('|',count(*),max(workflow.body->>'status'),max(connection.state),max(credential.status)) FROM zasp_inventory_evidence evidence JOIN zasp_workflow_records workflow ON (workflow.organization_id,workflow.workspace_id,workflow.environment_id,workflow.kind,workflow.id)=(evidence.organization_id,evidence.workspace_id,evidence.environment_id,'integration',evidence.integration_id) JOIN zasp_integration_connections connection ON (connection.organization_id,connection.workspace_id,connection.environment_id,connection.integration_id)=(evidence.organization_id,evidence.workspace_id,evidence.environment_id,evidence.integration_id) JOIN zasp_connector_credentials credential ON (credential.organization_id,credential.workspace_id,credential.environment_id,credential.integration_id,credential.provider,credential.credential_reference)=(connection.organization_id,connection.workspace_id,connection.environment_id,connection.integration_id,connection.provider,connection.connection_reference) WHERE evidence.id='${connectorEvidence}';`])).stdout.trim();
	assert.equal(connectorSeed, "1|active|verified|active", "connector response seed was not fully actionable");

	// Discovered inputs above are fixtures. Definition activation and execution
	// controls below are authorized, audited public mutations, never SQL seeds.
	await verifyProductionAttackPathFixtures(dsn);
	const expectedInventory = { finding: [primaryFinding], temporary: [temporaryFinding], connector: [connectorFinding], attackPath: [verifiedAttackPath], session: [isolatedSession], foreign: [foreignFinding] };
	const readInventory = async () => JSON.parse((await command(path.join(postgresBin, "psql"), [dsn, "-X", "-At", "-v", "ON_ERROR_STOP=1", "-c", `
WITH findings AS (SELECT id,COALESCE(rule,source) source FROM zasp_risk_findings WHERE (organization_id,workspace_id,environment_id,status)=('${primaryOrganization}','${primaryWorkspace}','${primaryEnvironment}','open')),
sessions AS (
 SELECT event.classification->>'session_id' id,event.device_id
 FROM zasp_runtime_gateway_events event
 JOIN zasp_gateway_devices device ON (device.organization_id,device.workspace_id,device.environment_id,device.id,device.state)=(event.organization_id,event.workspace_id,event.environment_id,event.device_id,'active')
 JOIN zasp_gateway_credentials credential ON (credential.organization_id,credential.workspace_id,credential.environment_id,credential.device_id,credential.id)=(event.organization_id,event.workspace_id,event.environment_id,event.device_id,event.credential_id)
 WHERE (event.organization_id,event.workspace_id,event.environment_id)=('${primaryOrganization}','${primaryWorkspace}','${primaryEnvironment}')
 AND event.decision='block' AND zasp_valid_product_id(event.classification->>'session_id') AND event.classification->>'outcome'='gateway' AND event.occurred_at>=transaction_timestamp()-interval '5 minutes'
 AND credential.revoked_at IS NULL AND credential.expires_at>transaction_timestamp()
 AND credential.id=(SELECT current_credential.id FROM zasp_gateway_credentials current_credential WHERE (current_credential.organization_id,current_credential.workspace_id,current_credential.environment_id,current_credential.device_id)=(event.organization_id,event.workspace_id,event.environment_id,event.device_id) AND current_credential.revoked_at IS NULL AND current_credential.expires_at>transaction_timestamp() ORDER BY current_credential.issued_at DESC,current_credential.id DESC LIMIT 1)
 GROUP BY event.classification->>'session_id',event.device_id HAVING count(*)>=3)
SELECT jsonb_build_object(
 'finding',ARRAY(SELECT id FROM findings WHERE source='credential' ORDER BY id),
 'temporary',ARRAY(SELECT id FROM findings WHERE source='temporary_policy' ORDER BY id),
 'connector',ARRAY(SELECT id FROM findings WHERE source='connector_revocation' ORDER BY id),
 'attackPath',ARRAY(SELECT id FROM zasp_risk_attack_paths path WHERE (organization_id,workspace_id,environment_id,state)=('${primaryOrganization}','${primaryWorkspace}','${primaryEnvironment}','verified') AND zasp_risk_attack_path_valid(path) ORDER BY id),
 'session',ARRAY(SELECT id FROM sessions ORDER BY id),
 'foreign',ARRAY(SELECT id FROM zasp_risk_findings WHERE (organization_id,workspace_id,environment_id,status)=('${foreignOrganization}','${foreignWorkspace}','${foreignEnvironment}','open') AND COALESCE(rule,source)='posture' ORDER BY id));`])).stdout.trim());
	const concurrency = automaticLifecycleConcurrency(await readInventory(), expectedInventory);
	const primaryScope = [primaryOrganization, primaryWorkspace, primaryEnvironment].join("/");
	const publicReceipts = [];
	const primaryRequest = await automaticLifecycleRequest(publicOrigin, (await getBrowserSessionCookie(cdp, publicOrigin)).value, primaryScope, publicReceipts);
	await configureAutomaticLifecycleControls(primaryRequest, ["update_finding_response", "create_temporary_policy", "isolate_session", "revoke_integration_connection"]);
	await clickBrowserText(cdp, "Create Security Agent");
	await fillBrowserLabel(cdp, "Definition name", "Bounded response definition");
	await fillBrowserLabel(cdp, "AI cost budget (nano OpenRouter credits)", "10000");
	await fillBrowserLabel(cdp, "Concurrency", String(concurrency));
	// These immutable limits are set before admission, including time spent in
	// the original browser approval/reauthentication sequence. Never reset clocks.
	await fillBrowserLabel(cdp, "Runtime seconds", "900");
	await clickBrowserText(cdp, "Save Security Agent definition");
	await waitForBrowserText(cdp, /Bounded response definition/);
	assert.equal(await browserHasInteractiveText(cdp, /^(?:Simulate plan|Start supervised run|Approve|Reject|Cancel run)$/i), false);
	await clickBrowserAria(cdp, "Open Bounded response definition");
	await clickBrowserText(cdp, "Validate definition");
	await waitForBrowserText(cdp, /Resource version 2/);
	await clickBrowserText(cdp, "Enable supervised execution");
	await waitForBrowserText(cdp, /Resource version 3/);
	await clickBrowserText(cdp, "Simulate and run");
	await waitForBrowserText(cdp, /Start supervised run/);
	await clickBrowserAria(cdp, "Close");

	const primaryDefinition = (await command(path.join(postgresBin, "psql"), [dsn, "-At", "-c", `SELECT definition_id FROM zasp_security_agent_definitions WHERE (organization_id,workspace_id,environment_id)=('${primaryOrganization}','${primaryWorkspace}','${primaryEnvironment}') AND body->>'name'='Bounded response definition' AND activation='supervised' AND body->>'autonomy'='supervised' AND deleted_at IS NULL;`])).stdout.trim();
	assert.match(primaryDefinition, /^pid_[0-9a-f-]{36}$/, "browser activation did not persist exact supervised definition authority");
	const savedPrimary = await primaryRequest(`/api/v1/security-agents/${primaryDefinition}`);
	assert.equal(savedPrimary.status, 200);
	assert.equal(savedPrimary.headers.etag, '"3"');
	assert.equal(savedPrimary.body.max_ai_cost_nano_credits, 10000);
	assert.equal(savedPrimary.body.concurrency_limit, concurrency);
	assert.equal(savedPrimary.body.max_duration_seconds, 900);

	const foreignToken = randomBytes(32).toString("hex"), foreignDigest = createHash("sha256").update(foreignToken).digest("hex"), foreignCSRF = randomBytes(32).toString("hex");
	// A foreign identity/session is an authentication fixture, not run authority.
	await command(path.join(postgresBin, "psql"), [dsn, "-v", "ON_ERROR_STOP=1", "-c", `
UPDATE zasp_authorized_scopes SET permissions='["view","manage_workflows","manage_findings","manage_identity"]'::jsonb WHERE principal_id='pid_90000004-0000-4000-8000-000000000004' AND (organization_id,workspace_id,environment_id)=('${foreignOrganization}','${foreignWorkspace}','${foreignEnvironment}');
INSERT INTO zasp_product_sessions(token_digest,csrf_token,session_id,principal_id,organization_id,workspace_id,environment_id,permissions,authenticated_at,expires_at) VALUES(decode('${foreignDigest}','hex'),'${foreignCSRF}','session-automatic-foreign-fixture','pid_90000004-0000-4000-8000-000000000004','${foreignOrganization}','${foreignWorkspace}','${foreignEnvironment}','["view","manage_workflows","manage_findings","manage_identity"]'::jsonb,transaction_timestamp(),transaction_timestamp()+interval '1 hour');`]);
	const foreignRequest = await automaticLifecycleRequest(publicOrigin, foreignToken, [foreignOrganization, foreignWorkspace, foreignEnvironment].join("/"), publicReceipts);
	await configureAutomaticLifecycleControls(foreignRequest, ["update_finding_response"]);
	const definition = (name, trigger_kind, trigger_source, action, verification_kind, environment = primaryEnvironment, capacity = concurrency) => ({ name, trigger_kind, trigger_source, environment_ids: [environment], autonomy: "supervised", max_steps: 1, max_duration_seconds: 900, temporary_policy_seconds: 600, ai_token_budget: 1000, max_ai_cost_nano_credits: 10000, concurrency_limit: capacity, allowed_actions: [action], verification_kind, definition_version: 1, enabled: false });
	const foreignDefinition = await createAutomaticLifecycleDefinition(foreignRequest, definition("Foreign autonomous response", "finding", "posture", "update_finding_response", "finding_state", foreignEnvironment, 1), "autonomous");
	const temporaryDefinition = await createAutomaticLifecycleDefinition(primaryRequest, definition("Temporary containment response", "finding", "temporary_policy", "create_temporary_policy", "policy_state"));
	const attackPathDefinition = await createAutomaticLifecycleDefinition(primaryRequest, definition("Verified attack path containment", "attack_path", "verified", "create_temporary_policy", "policy_state"));
	const sessionDefinition = await createAutomaticLifecycleDefinition(primaryRequest, definition("Compromised runtime session", "runtime_decision", "gateway", "isolate_session", "gateway_decision"));
	const connectorDefinition = await createAutomaticLifecycleDefinition(primaryRequest, definition("Compromised connector response", "finding", "connector_revocation", "revoke_integration_connection", "connection_state"));
	assert.deepEqual(await readInventory(), expectedInventory, "trigger eligibility changed during public fixture setup");
	const assertPublicReceipts = async () => {
		assert.ok(publicReceipts.length > 0);
		const expected = publicReceipts.map(row => {
			for (const value of row) assert.match(value, /^pid_[0-9a-f-]{36}$/);
			return `(${row.map(value => `'${value}'`).join(",")})`;
		}).join(",");
		const durable = await command(path.join(postgresBin, "psql"), [dsn, "-X", "-At", "-v", "ON_ERROR_STOP=1", "-c", `WITH expected(receipt_id,audit_id,organization_id,workspace_id,environment_id) AS (VALUES ${expected}), receipts AS (SELECT receipt_id,audit_id,organization_id,workspace_id,environment_id FROM zasp_workflow_receipts UNION ALL SELECT receipt_id,audit_id,organization_id,workspace_id,environment_id FROM zasp_security_agent_request_receipts), audits AS (SELECT audit_id,organization_id,workspace_id,environment_id FROM zasp_workflow_audit UNION ALL SELECT audit_id,organization_id,workspace_id,environment_id FROM zasp_security_agent_audit) SELECT count(*) FROM expected JOIN receipts USING(receipt_id,audit_id,organization_id,workspace_id,environment_id) JOIN audits USING(audit_id,organization_id,workspace_id,environment_id);`]);
		assert.equal(Number(durable.stdout.trim()), publicReceipts.length, "public activation/control mutations lost scoped receipts or audit authority");
	};
	await assertPublicReceipts();
	// Synthetic terminal Home rows exercise routing only; none can execute.
	await command(path.join(postgresBin, "psql"), [dsn, "-v", "ON_ERROR_STOP=1"], { input: `INSERT INTO zasp_security_agent_runs(organization_id,workspace_id,environment_id,run_id,definition_id,definition_version,trigger_id,requested_by,state,last_error_code,completed_at)
VALUES
('${primaryOrganization}','${primaryWorkspace}','${primaryEnvironment}','${dailyOpsRun}','${primaryDefinition}',1,'pid_7a000003-0000-4000-8000-000000000003','pid_10000004-0000-4000-8000-000000000004','needs_human','manual_review_required',transaction_timestamp()),
('${foreignOrganization}','${foreignWorkspace}','${foreignEnvironment}','${foreignDailyOpsRun}','${foreignDefinition}',1,'pid_9a000003-0000-4000-8000-000000000003','pid_90000004-0000-4000-8000-000000000004','needs_human','manual_review_required',transaction_timestamp());` });

	await assertPortAvailable(8081);
	const securityAgentWorkerEnvironment = {
		...auditBrowserEnvironment(process.env),
		ZASP_WORKER_MODE: "security-agent",
		ZASP_POSTGRES_DSN: `postgres://zasp_e2e_security_agent_worker@127.0.0.1:${postgresPort}/postgres?sslmode=disable`,
		ZASP_DATABASE_AUTHORITY: "zasp_security_agent_worker",
		ZASP_WORKER_ID: "production-e2e-security-agent",
		ZASP_POLL_INTERVAL: "100ms",
		ZASP_LEASE_DURATION: "30s",
		ZASP_BATCH_SIZE: "10",
		ZASP_SHUTDOWN_TIMEOUT: "1s",
	};
	let worker = startSecurityAgentE2EWorker(workerE2EBinary, securityAgentWorkerEnvironment);
	await assertReadyTask4Worker(worker, "security-agent");

	let approvalID = "";
	let automaticState = "";
	for (let attempt = 0; attempt < 200; attempt += 1) {
		automaticState = (await command(path.join(postgresBin, "psql"), [dsn, "-At", "-c", `SELECT concat_ws('|',
			COALESCE((SELECT run.state FROM zasp_security_agent_runs run WHERE (run.organization_id,run.trigger_id)=('${primaryOrganization}','${primaryFinding}')),''),
			COALESCE((SELECT approval.approval_id FROM zasp_security_agent_approvals approval JOIN zasp_security_agent_runs run USING(organization_id,workspace_id,environment_id,run_id) WHERE (run.organization_id,run.trigger_id,approval.state)=('${primaryOrganization}','${primaryFinding}','pending')),''),
			COALESCE((SELECT run.state FROM zasp_security_agent_runs run WHERE (run.organization_id,run.trigger_id)=('${foreignOrganization}','${foreignFinding}')),''),
			COALESCE((SELECT finding.status FROM zasp_risk_findings finding WHERE (finding.organization_id,finding.id)=('${foreignOrganization}','${foreignFinding}')),''));`])).stdout.trim();
		const [primaryState, candidateApproval, foreignState, foreignFindingState] = automaticState.split("|");
		if (primaryState === "waiting_approval" && /^pid_[0-9a-f-]{36}$/.test(candidateApproval) && foreignState === "remediated" && foreignFindingState === "under_review") {
			approvalID = candidateApproval;
			break;
		}
		await delay(50);
	}
	assert.match(approvalID, /^pid_[0-9a-f-]{36}$/, `worker did not prepare supervised authority and execute autonomous authority: state=${automaticState}; output=${worker.output()}`);
	let attackPathState = "";
	for (let attempt = 0; attempt < 100; attempt += 1) {
		attackPathState = (await command(path.join(postgresBin, "psql"), [dsn, "-At", "-c", `SELECT concat_ws('|',count(*),min(run.state),min(receipt.trigger_kind),min(receipt.trigger_id),min(receipt.trigger_version),count(approval.approval_id),bool_and(plan.plan->'evidence_ids'=jsonb_build_array('${verifiedAttackPath}') AND plan.plan->'steps'->0->>'action'='create_temporary_policy' AND plan.plan->'steps'->0->>'target_id'='${primaryEnvironment}')) FROM zasp_security_agent_runs run JOIN zasp_security_agent_trigger_receipts receipt USING(organization_id,workspace_id,environment_id,run_id) JOIN zasp_security_agent_plans plan USING(organization_id,workspace_id,environment_id,run_id) LEFT JOIN zasp_security_agent_approvals approval USING(organization_id,workspace_id,environment_id,run_id) WHERE (run.organization_id,run.workspace_id,run.environment_id,run.definition_id)=('${primaryOrganization}','${primaryWorkspace}','${primaryEnvironment}','${attackPathDefinition}');`])).stdout.trim();
		if (attackPathState === `1|waiting_approval|attack_path|${verifiedAttackPath}|1|1|t`) break;
		await delay(50);
	}
	assert.equal(attackPathState, `1|waiting_approval|attack_path|${verifiedAttackPath}|1|1|t`, "verified attack path did not create one exact version-bound supervised plan");
	await delay(250);
	const attackPathReplay = (await command(path.join(postgresBin, "psql"), [dsn, "-At", "-c", `SELECT concat_ws('|',(SELECT count(*) FROM zasp_security_agent_runs WHERE (organization_id,workspace_id,environment_id,definition_id)=('${primaryOrganization}','${primaryWorkspace}','${primaryEnvironment}','${attackPathDefinition}')),(SELECT count(*) FROM zasp_security_agent_trigger_receipts WHERE (organization_id,workspace_id,environment_id,definition_id,trigger_id)=('${primaryOrganization}','${primaryWorkspace}','${primaryEnvironment}','${attackPathDefinition}','${verifiedAttackPath}')));`])).stdout.trim();
	assert.equal(attackPathReplay, "1|1", "attack-path scheduler duplicated a durable run or receipt");
	const admittedDefinitions = [primaryDefinition, temporaryDefinition, attackPathDefinition, sessionDefinition, connectorDefinition, foreignDefinition].map(id => `'${id}'`).join(",");
	let admissionState = "";
	for (let attempt = 0; attempt < 100; attempt += 1) {
		admissionState = (await command(path.join(postgresBin, "psql"), [dsn, "-X", "-At", "-v", "ON_ERROR_STOP=1", "-c", `SELECT concat_ws('|',count(*),bool_and(budget.max_cost_nano_credits=10000 AND budget.deadline_at=budget.started_at+interval '900 seconds' AND budget.concurrency_limit=CASE WHEN budget.organization_id='${foreignOrganization}' THEN 1 ELSE ${concurrency} END AND budget.stop_reason IS NULL),bool_and(reservation.settled_at IS NOT NULL AND reservation.prompt_tokens=120 AND reservation.completion_tokens=40 AND reservation.total_tokens=160 AND reservation.cost_nano_credits=100 AND reservation.maximum_tokens=1000 AND reservation.maximum_cost_nano_credits=200),count(*) FILTER(WHERE run.organization_id='${primaryOrganization}' AND run.state='waiting_approval')) FROM zasp_security_agent_run_budgets budget JOIN zasp_security_agent_runs run USING(organization_id,workspace_id,environment_id,run_id) JOIN zasp_security_agent_provider_reservations reservation USING(organization_id,workspace_id,environment_id,run_id) WHERE budget.definition_id IN(${admittedDefinitions});`])).stdout.trim();
		if (admissionState === "6|t|t|5") break;
		await delay(50);
	}
	assert.equal(admissionState, "6|t|t|5", "all five supervised families must coexist with exact immutable budgets and settled controlled usage");
	const readAdmittedSnapshots = async () => (await command(path.join(postgresBin, "psql"), [dsn, "-X", "-At", "-v", "ON_ERROR_STOP=1", "-c", `SELECT jsonb_agg(to_jsonb(budget)-'stop_reason' ORDER BY run_id) FROM zasp_security_agent_run_budgets budget WHERE definition_id IN(${admittedDefinitions});`])).stdout.trim();
	const admittedSnapshots = await readAdmittedSnapshots();
	await exerciseHomeDailyOperations(cdp, publicOrigin, dsn, approvalID, dailyOpsRun, dailyOpsSensor);

	await navigateBrowser(cdp, `${publicOrigin}/protect/approvals`);
	await waitForBrowserText(cdp, /Move finding to under review/);
	await clickBrowserAria(cdp, `Open approval ${approvalID}`);
	await clickBrowserText(cdp, "Approve");
	await waitForBrowserText(cdp, /approved/);

	let finalState = "";
	for (let attempt = 0; attempt < 100; attempt += 1) {
		finalState = (await command(path.join(postgresBin, "psql"), [dsn, "-At", "-c", `SELECT concat_ws('|',
			(SELECT finding.status FROM zasp_risk_findings finding WHERE (finding.organization_id,finding.id)=('${primaryOrganization}','${primaryFinding}')),
			(SELECT run.state FROM zasp_security_agent_runs run WHERE (run.organization_id,run.trigger_id)=('${primaryOrganization}','${primaryFinding}')),
			(SELECT step.authorization_result FROM zasp_security_agent_steps step JOIN zasp_security_agent_runs run USING(organization_id,workspace_id,environment_id,run_id) WHERE (run.organization_id,run.trigger_id)=('${primaryOrganization}','${primaryFinding}')),
			(SELECT approval.state FROM zasp_security_agent_approvals approval WHERE approval.approval_id='${approvalID}'),
			(SELECT finding.status FROM zasp_risk_findings finding WHERE (finding.organization_id,finding.id)=('${foreignOrganization}','${foreignFinding}')),
			(SELECT run.state FROM zasp_security_agent_runs run WHERE (run.organization_id,run.trigger_id)=('${foreignOrganization}','${foreignFinding}')),
			(SELECT step.authorization_result FROM zasp_security_agent_steps step JOIN zasp_security_agent_runs run USING(organization_id,workspace_id,environment_id,run_id) WHERE (run.organization_id,run.trigger_id)=('${foreignOrganization}','${foreignFinding}')),
			(SELECT count(*) FROM zasp_security_agent_approvals approval WHERE approval.organization_id='${foreignOrganization}'),
			(SELECT count(*) FROM zasp_security_agent_effects effect WHERE NOT EXISTS(SELECT 1 FROM zasp_security_agent_runs run WHERE (run.organization_id,run.workspace_id,run.environment_id,run.run_id)=(effect.organization_id,effect.workspace_id,effect.environment_id,effect.run_id))));`])).stdout.trim();
		if (finalState === "under_review|remediated|approval_required|approved|under_review|remediated|autonomous|0|0") break;
		await delay(50);
	}
	assert.equal(finalState, "under_review|remediated|approval_required|approved|under_review|remediated|autonomous|0|0", "multi-tenant automatic response did not preserve supervised, autonomous, and isolation authority");

	let connectorApprovalID = "";
	let connectorRunID = "";
	for (let attempt = 0; attempt < 100; attempt += 1) {
		const state = (await command(path.join(postgresBin, "psql"), [dsn, "-At", "-c", `SELECT concat_ws('|',COALESCE(run.run_id,''),COALESCE(run.state,''),COALESCE(approval.approval_id,'')) FROM zasp_security_agent_runs run LEFT JOIN zasp_security_agent_approvals approval USING(organization_id,workspace_id,environment_id,run_id) WHERE (run.organization_id,run.workspace_id,run.environment_id,run.definition_id)=('${primaryOrganization}','${primaryWorkspace}','${primaryEnvironment}','${connectorDefinition}');`])).stdout.trim();
		const [candidateRun, runState, candidateApproval] = state.split("|");
		if (/^pid_[0-9a-f-]{36}$/.test(candidateRun) && runState === "waiting_approval" && /^pid_[0-9a-f-]{36}$/.test(candidateApproval)) {
			connectorRunID = candidateRun;
			connectorApprovalID = candidateApproval;
			break;
		}
		await delay(50);
	}
	assert.match(connectorApprovalID, /^pid_[0-9a-f-]{36}$/, `connector revocation approval was not prepared: ${worker.output()}`);
	await command(path.join(postgresBin, "psql"), [dsn, "-v", "ON_ERROR_STOP=1", "-c", `UPDATE zasp_identity_memberships SET role='security_engineer',version=version+1 WHERE principal_id='pid_10000004-0000-4000-8000-000000000004' AND organization_id='${primaryOrganization}' AND active;`]);
	await navigateBrowser(cdp, `${publicOrigin}/protect/approvals`);
	await waitForBrowserText(cdp, /Revoke integration connection/);
	await clickBrowserAria(cdp, `Open approval ${connectorApprovalID}`);
	await waitForBrowserText(cdp, /Identity administrator approval required/);
	assert.equal(await browserHasInteractiveText(cdp, /^Approve$/i), false, "non-admin browser could approve irreversible connector revocation");
	await command(path.join(postgresBin, "psql"), [dsn, "-v", "ON_ERROR_STOP=1", "-c", `UPDATE zasp_identity_memberships SET role='security_admin',version=version+1 WHERE principal_id='pid_10000004-0000-4000-8000-000000000004' AND organization_id='${primaryOrganization}' AND active; UPDATE zasp_authorized_scopes SET permissions='["view","manage_workflows","manage_findings","manage_identity"]'::jsonb WHERE principal_id='pid_10000004-0000-4000-8000-000000000004' AND organization_id='${primaryOrganization}' AND workspace_id='${primaryWorkspace}' AND environment_id='${primaryEnvironment}'; UPDATE zasp_product_sessions SET permissions='["view","manage_workflows","manage_findings","manage_identity"]'::jsonb WHERE principal_id='pid_10000004-0000-4000-8000-000000000004' AND revoked_at IS NULL;`]);
	await reloadBrowser(cdp);
	await waitForBrowserText(cdp, /Revoke integration connection/);
	await clickBrowserAria(cdp, `Open approval ${connectorApprovalID}`);
	await stopChild(worker);
	await clickBrowserText(cdp, "Approve");
	await waitForBrowserText(cdp, /approved/);
	await stopChild(api);
	api = undefined;
	worker = startSecurityAgentE2EWorker(workerE2EBinary, securityAgentWorkerEnvironment);
	await assertReadyTask4Worker(worker, "security-agent");
	let connectorEffectState = "";
	for (let attempt = 0; attempt < 100; attempt += 1) {
		connectorEffectState = (await command(path.join(postgresBin, "psql"), [dsn, "-At", "-c", `SELECT concat_ws('|',run.state,effect.state,approval.state) FROM zasp_security_agent_runs run JOIN zasp_security_agent_effects effect USING(organization_id,workspace_id,environment_id,run_id) JOIN zasp_security_agent_approvals approval USING(organization_id,workspace_id,environment_id,run_id) WHERE run.run_id='${connectorRunID}' AND effect.action_key='revoke_integration_connection';`])).stdout.trim();
		if (connectorEffectState === "running|pending|approved") break;
		await delay(50);
	}
	assert.equal(connectorEffectState, "running|pending|approved", "approved connector revocation did not reach provider reconciliation");

	let temporaryApprovalID = "";
	let temporaryRunID = "";
	for (let attempt = 0; attempt < 100; attempt += 1) {
		const state = (await command(path.join(postgresBin, "psql"), [dsn, "-At", "-c", `SELECT concat_ws('|',COALESCE(run.run_id,''),COALESCE(run.state,''),COALESCE(approval.approval_id,'')) FROM zasp_security_agent_runs run LEFT JOIN zasp_security_agent_approvals approval USING(organization_id,workspace_id,environment_id,run_id) WHERE (run.organization_id,run.workspace_id,run.environment_id,run.definition_id)=('${primaryOrganization}','${primaryWorkspace}','${primaryEnvironment}','${temporaryDefinition}');`])).stdout.trim();
		const [candidateRun, runState, candidateApproval] = state.split("|");
		if (/^pid_[0-9a-f-]{36}$/.test(candidateRun) && runState === "waiting_approval" && /^pid_[0-9a-f-]{36}$/.test(candidateApproval)) {
			temporaryRunID = candidateRun;
			temporaryApprovalID = candidateApproval;
			break;
		}
		await delay(50);
	}
	assert.match(temporaryApprovalID, /^pid_[0-9a-f-]{36}$/, `temporary policy approval was not prepared: ${worker.output()}`);
	await stopChild(worker);
	await runConnectorRevocationProviderWorker(workerE2EBinary, postgresPort, task5GitHubIntegrationID);
	await command(path.join(postgresBin, "psql"), [dsn, "-v", "ON_ERROR_STOP=1", "-c", `UPDATE zasp_product_sessions SET authenticated_at=transaction_timestamp()-interval '10 minutes' WHERE principal_id='pid_10000004-0000-4000-8000-000000000004' AND revoked_at IS NULL;`]);
	const approvalReauthenticationStarts = identityOAuthStarts;
	api = startChild(apiBinary, [], { env: apiEnvironment });
	await waitForHTTP(`http://127.0.0.1:${healthPort}/readyz`, 200);
	await navigateBrowser(cdp, `${publicOrigin}/protect/approvals`);
	await waitForBrowserText(cdp, /Apply temporary containment policy/);
	await clickBrowserAria(cdp, `Open approval ${temporaryApprovalID}`);
	await waitForBrowserText(cdp, /Apply temporary containment policy/);
	await waitForBrowserText(cdp, /Reversibility\s+(?:Reversible|Not reversible)\s*·\s*600s/);
	assert.equal(await browserHasInteractiveText(cdp, /^Approve$/i), false, "expired fresh authentication exposed a containment approval action");
	await clickBrowserText(cdp, "Reauthenticate to decide");
	await waitForBrowserText(cdp, /Continue through the configured identity provider/);
	const reauthenticationDocumentMarker = `zasp-reauth-${Date.now()}`;
	const markedReauthenticationDocument = await cdp.send("Runtime.evaluate", { expression: `globalThis.__zaspE2EReauthenticationDocument = ${JSON.stringify(reauthenticationDocumentMarker)}; true`, returnByValue: true });
	assert.equal(markedReauthenticationDocument.result?.value, true, "reauthentication document marker was not installed");
	await clickBrowserText(cdp, "Continue to sign in");
	await waitForBrowserAction(cdp, `globalThis.__zaspE2EReauthenticationDocument !== ${JSON.stringify(reauthenticationDocumentMarker)} && location.origin === ${JSON.stringify(publicOrigin)} && location.pathname === "/protect/approvals" && document.readyState !== "loading"`);
	await waitForBrowserText(cdp, /Apply temporary containment policy/);
	assert.equal(identityOAuthStarts, approvalReauthenticationStarts + 1, "containment approval did not use exactly one provider-faithful reauthentication flow");
	await clickBrowserAria(cdp, `Open approval ${temporaryApprovalID}`);
	await waitForBrowserText(cdp, /Reversibility\s+(?:Reversible|Not reversible)\s*·\s*600s/);
	const temporaryApprovalResponsesBefore = securityAgentApprovalResponses.length;
	await clickBrowserText(cdp, "Approve");
	await waitForScopeOverlap(() => securityAgentApprovalResponses.length > temporaryApprovalResponsesBefore, "temporary containment approval response was not observed");
	const temporaryApprovalResponse = securityAgentApprovalResponses.at(-1);
	if (temporaryApprovalResponse?.status !== 200) {
		const authority = (await command(path.join(postgresBin, "psql"), [dsn, "-At", "-c", `SELECT concat_ws('|',approval.state,approval.version,approval.expires_at>transaction_timestamp(),approval.requester_id='pid_10000004-0000-4000-8000-000000000004',run.state,run.plan_hash=approval.plan_hash,step.action_key,zasp_security_agent_principal_ready('zasp_security_agent_api'),to_char(transaction_timestamp() AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),to_char(approval.expires_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"')) FROM zasp_security_agent_approvals approval JOIN zasp_security_agent_runs run USING(organization_id,workspace_id,environment_id,run_id) JOIN zasp_security_agent_steps step USING(organization_id,workspace_id,environment_id,run_id,step_id) WHERE approval.approval_id='${temporaryApprovalID}';`])).stdout.trim();
		assert.equal(temporaryApprovalResponse?.status, 200, `temporary containment approval rejected: response=${JSON.stringify(temporaryApprovalResponse)} authority=${authority}`);
	}
	await waitForBrowserText(cdp, /approved\s+Version 2/);
	worker = startSecurityAgentE2EWorker(workerE2EBinary, securityAgentWorkerEnvironment);
	await assertReadyTask4Worker(worker, "security-agent");
	let effectState = "";
	for (let attempt = 0; attempt < 100; attempt += 1) {
		effectState = (await command(path.join(postgresBin, "psql"), [dsn, "-At", "-c", `SELECT concat_ws('|',run.state,COALESCE(effect.state,''),approval.state,step.authorization_result,COALESCE(run.last_error_code,'')) FROM zasp_security_agent_runs run JOIN zasp_security_agent_steps step USING(organization_id,workspace_id,environment_id,run_id) JOIN zasp_security_agent_approvals approval USING(organization_id,workspace_id,environment_id,run_id) LEFT JOIN zasp_security_agent_effects effect ON (effect.organization_id,effect.workspace_id,effect.environment_id,effect.run_id,effect.step_id,effect.action_key)=(step.organization_id,step.workspace_id,step.environment_id,step.run_id,step.step_id,'create_temporary_policy') WHERE run.run_id='${temporaryRunID}' AND step.action_key='create_temporary_policy';`])).stdout.trim();
		if (effectState === "running|pending|approved|approval_required|") break;
		await delay(50);
	}
	assert.equal(effectState, "running|pending|approved|approval_required|", `approved temporary policy did not reach the isolated action queue: responses=${JSON.stringify(securityAgentApprovalResponses.slice(-4))}; browser=${JSON.stringify((await browserBodyText(cdp)).slice(-1000))}; worker=${worker.output()}`);
	await stopChild(worker);
	await stopChild(api);
	api = undefined;

	await runTemporaryPolicyActionWorker(workerE2EBinary, postgresPort, actionPrivateKey, "apply", { key: "create_temporary_policy", afterSequence: 0, runID: temporaryRunID });
	const capabilityEdge = (await command(path.join(postgresBin, "psql"), [dsn, "-At", "-v", "ON_ERROR_STOP=1", "-c", `SELECT concat_ws('|',edge.target_id,edge.category,edge.outcome,array_length(edge.evidence_ids,1)) FROM zasp_inventory_agent_capability_edges('${primaryOrganization}','${primaryWorkspace}','${primaryEnvironment}','pid_21000001-0000-4000-8000-000000000001') edge WHERE (edge.target_id,edge.category,edge.outcome)=('pid_21000004-0000-4000-8000-000000000004','identity_assume','assume');`])).stdout.trim();
	assert.match(capabilityEdge, /^pid_21000004-0000-4000-8000-000000000004\|identity_assume\|assume\|[1-9][0-9]*$/, "runtime capability reachability edge was absent before enforcement");
	await runRuntimeGatewayProxyE2E(gatewayE2EBinary, postgresPort, actionPrivateKey, "apply");
	const blockedCapability = (await command(path.join(postgresBin, "psql"), [dsn, "-At", "-v", "ON_ERROR_STOP=1", "-c", `SELECT concat_ws('|',
	 (SELECT state FROM zasp_inventory_capability_evidence WHERE (organization_id,workspace_id,environment_id,evidence_id)=('${primaryOrganization}','${primaryWorkspace}','${primaryEnvironment}','pid_79000030-0000-4000-8000-000000000030')),
	 (SELECT evidence_id FROM zasp_inventory_capability_evidence WHERE (organization_id,workspace_id,environment_id,evidence_id)=('${primaryOrganization}','${primaryWorkspace}','${primaryEnvironment}','pid_79000030-0000-4000-8000-000000000030')),
	 (SELECT count(*) FROM zasp_inventory_agent_capability_edges('${primaryOrganization}','${primaryWorkspace}','${primaryEnvironment}','pid_21000001-0000-4000-8000-000000000001') edge WHERE (edge.target_id,edge.category,edge.outcome)=('pid_21000004-0000-4000-8000-000000000004','identity_assume','assume')));`])).stdout.trim();
	assert.equal(blockedCapability, "blocked|pid_79000030-0000-4000-8000-000000000030|1", "durable runtime policy evidence did not block the exact capability while retaining reachability");
	const applied = (await command(path.join(postgresBin, "psql"), [dsn, "-At", "-c", `SELECT concat_ws('|',run.state,effect.state,count(target.*)) FROM zasp_security_agent_runs run JOIN zasp_security_agent_effects effect USING(organization_id,workspace_id,environment_id,run_id) JOIN zasp_security_agent_temporary_policy_targets target USING(organization_id,workspace_id,environment_id,run_id,step_id) WHERE run.run_id='${temporaryRunID}' GROUP BY run.state,effect.state;`])).stdout.trim();
	assert.equal(applied, "contained|cleanup_pending|2", "temporary containment was not durably applied to every active gateway before publication");
	await command(path.join(postgresBin, "psql"), [dsn, "-v", "ON_ERROR_STOP=1", "-c", `UPDATE zasp_security_agent_effects SET updated_at=transaction_timestamp() WHERE run_id='${temporaryRunID}' AND action_key='create_temporary_policy' AND state='cleanup_pending';`]);
	await runTemporaryPolicyActionWorker(workerE2EBinary, postgresPort, actionPrivateKey, "cleanup", { key: "create_temporary_policy", afterSequence: 1, runID: temporaryRunID });
	await runRuntimeGatewayProxyE2E(gatewayE2EBinary, postgresPort, actionPrivateKey, "cleanup");
	const cleaned = (await command(path.join(postgresBin, "psql"), [dsn, "-At", "-c", `SELECT concat_ws('|',run.state,effect.state,count(target.*),max(target.sequence)) FROM zasp_security_agent_runs run JOIN zasp_security_agent_effects effect USING(organization_id,workspace_id,environment_id,run_id) JOIN zasp_security_agent_temporary_policy_targets target USING(organization_id,workspace_id,environment_id,run_id,step_id) WHERE run.run_id='${temporaryRunID}' GROUP BY run.state,effect.state;`])).stdout.trim();
	assert.equal(cleaned, "remediated|cleaned|4|3", "temporary containment cleanup did not durably restore every active gateway policy");

	let sessionApprovalID = "";
	let sessionRunID = "";
	for (let attempt = 0; attempt < 100; attempt += 1) {
		const state = (await command(path.join(postgresBin, "psql"), [dsn, "-At", "-c", `SELECT concat_ws('|',COALESCE(run.run_id,''),COALESCE(run.state,''),COALESCE(approval.approval_id,'')) FROM zasp_security_agent_runs run LEFT JOIN zasp_security_agent_approvals approval USING(organization_id,workspace_id,environment_id,run_id) WHERE (run.organization_id,run.workspace_id,run.environment_id,run.definition_id,run.trigger_id)=('${primaryOrganization}','${primaryWorkspace}','${primaryEnvironment}','${sessionDefinition}','${isolatedSession}');`])).stdout.trim();
		const [candidateRun, runState, candidateApproval] = state.split("|");
		if (/^pid_[0-9a-f-]{36}$/.test(candidateRun) && runState === "waiting_approval" && /^pid_[0-9a-f-]{36}$/.test(candidateApproval)) {
			sessionRunID = candidateRun;
			sessionApprovalID = candidateApproval;
			break;
		}
		await delay(50);
	}
	assert.match(sessionApprovalID, /^pid_[0-9a-f-]{36}$/, "automatic session isolation did not reach supervised approval");
	api = startChild(apiBinary, [], { env: apiEnvironment });
	await waitForHTTP(`http://127.0.0.1:${healthPort}/readyz`, 200);
	await navigateBrowser(cdp, `${publicOrigin}/protect/approvals`);
	await waitForBrowserText(cdp, /Isolate runtime session/);
	await clickBrowserAria(cdp, `Open approval ${sessionApprovalID}`);
	await waitForBrowserText(cdp, /Isolate runtime session/);
	await waitForBrowserText(cdp, /Reversibility\s+(?:Reversible|Not reversible)\s*·\s*600s/);
	await clickBrowserText(cdp, "Approve");
	await waitForBrowserText(cdp, /approved/);
	worker = startSecurityAgentE2EWorker(workerE2EBinary, securityAgentWorkerEnvironment);
	await assertReadyTask4Worker(worker, "security-agent");
	let sessionEffectState = "";
	for (let attempt = 0; attempt < 100; attempt += 1) {
		sessionEffectState = (await command(path.join(postgresBin, "psql"), [dsn, "-At", "-c", `SELECT concat_ws('|',run.state,effect.state,approval.state) FROM zasp_security_agent_runs run JOIN zasp_security_agent_effects effect USING(organization_id,workspace_id,environment_id,run_id) JOIN zasp_security_agent_approvals approval USING(organization_id,workspace_id,environment_id,run_id) WHERE run.run_id='${sessionRunID}' AND effect.action_key='isolate_session';`])).stdout.trim();
		if (sessionEffectState === "running|pending|approved") break;
		await delay(50);
	}
	assert.equal(sessionEffectState, "running|pending|approved", "approved session isolation did not reach the action worker");
	await stopChild(worker);
	await stopChild(api);
	api = undefined;
	await runTemporaryPolicyActionWorker(workerE2EBinary, postgresPort, actionPrivateKey, "apply", { key: "isolate_session", afterSequence: 2, runID: sessionRunID, sessionID: isolatedSession, otherSessionID: unrelatedSession });
	const sessionApplied = (await command(path.join(postgresBin, "psql"), [dsn, "-At", "-c", `SELECT concat_ws('|',run.state,effect.state,count(target.*),max(target.sequence),(SELECT count(*) FROM zasp_security_agent_temporary_policy_targets foreign_target WHERE foreign_target.action_key='isolate_session' AND foreign_target.organization_id='${foreignOrganization}')) FROM zasp_security_agent_runs run JOIN zasp_security_agent_effects effect USING(organization_id,workspace_id,environment_id,run_id) JOIN zasp_security_agent_temporary_policy_targets target USING(organization_id,workspace_id,environment_id,run_id,step_id) WHERE run.run_id='${sessionRunID}' GROUP BY run.state,effect.state;`])).stdout.trim();
	assert.equal(sessionApplied, "contained|cleanup_pending|1|3|0", "session isolation was not exact, durable, and tenant scoped");
	await command(path.join(postgresBin, "psql"), [dsn, "-v", "ON_ERROR_STOP=1", "-c", `UPDATE zasp_security_agent_effects SET updated_at=transaction_timestamp() WHERE run_id='${sessionRunID}' AND action_key='isolate_session' AND state='cleanup_pending';`]);
	await runTemporaryPolicyActionWorker(workerE2EBinary, postgresPort, actionPrivateKey, "cleanup", { key: "isolate_session", afterSequence: 3, runID: sessionRunID, sessionID: isolatedSession, otherSessionID: unrelatedSession });
	const sessionCleaned = (await command(path.join(postgresBin, "psql"), [dsn, "-At", "-c", `SELECT concat_ws('|',run.state,effect.state,count(target.*),max(target.sequence)) FROM zasp_security_agent_runs run JOIN zasp_security_agent_effects effect USING(organization_id,workspace_id,environment_id,run_id) JOIN zasp_security_agent_temporary_policy_targets target USING(organization_id,workspace_id,environment_id,run_id,step_id) WHERE run.run_id='${sessionRunID}' GROUP BY run.state,effect.state;`])).stdout.trim();
	assert.equal(sessionCleaned, "remediated|cleaned|2|4", "session isolation cleanup did not restore unrelated gateway activity");

	await runTemporaryPolicyActionWorker(workerE2EBinary, postgresPort, actionPrivateKey, "reconcile");
	const connectorFinalState = (await command(path.join(postgresBin, "psql"), [dsn, "-At", "-c", `SELECT concat_ws('|',run.state,effect.state,link.state,connection.state,credential.status,integration.state,workflow.body->>'status') FROM zasp_security_agent_runs run JOIN zasp_security_agent_effects effect USING(organization_id,workspace_id,environment_id,run_id) JOIN zasp_security_agent_connector_revocations link USING(organization_id,workspace_id,environment_id,run_id,step_id) JOIN zasp_integration_connections connection ON (connection.organization_id,connection.workspace_id,connection.environment_id,connection.id)=(link.organization_id,link.workspace_id,link.environment_id,link.connection_id) JOIN zasp_connector_credentials credential ON (credential.organization_id,credential.workspace_id,credential.environment_id,credential.id)=(link.organization_id,link.workspace_id,link.environment_id,link.credential_id) JOIN zasp_integrations integration ON (integration.organization_id,integration.workspace_id,integration.environment_id,integration.id)=(link.organization_id,link.workspace_id,link.environment_id,link.integration_id) JOIN zasp_workflow_records workflow ON (workflow.organization_id,workflow.workspace_id,workflow.environment_id,workflow.kind,workflow.id)=(link.organization_id,link.workspace_id,link.environment_id,'integration',link.integration_id) WHERE run.run_id='${connectorRunID}';`])).stdout.trim();
	assert.equal(connectorFinalState, "remediated|verified|verified|revoked|revoked|pending|pending_authorization", "connector revocation did not finish through provider and action worker authority");
	api = startChild(apiBinary, [], { env: apiEnvironment });
	await waitForHTTP(`http://127.0.0.1:${healthPort}/readyz`, 200);
	await navigateBrowser(cdp, `${publicOrigin}/discovery/assets?inventory=pid_21000001-0000-4000-8000-000000000001`);
	await waitForBrowserText(cdp, /identity_assume · blocked · assume/);
	await reloadBrowser(cdp);
	await waitForBrowserText(cdp, /identity_assume · blocked · assume/);
	console.log("combined E2E: blocked capability evidence survived reload while its reachability edge remained authoritative");

	await navigateBrowser(cdp, `${publicOrigin}/protect/security-agents`);
	const visible = await waitForBrowserText(cdp, /remediated/);
	assert.match(visible, /Bounded response definition/);
	assert.doesNotMatch(visible, /Foreign autonomous response/);
	await navigateBrowser(cdp, `${publicOrigin}/protect/approvals`);
	const history = await waitForBrowserText(cdp, /Approval history/);
	assert.match(history, /approved/);
	assert.doesNotMatch(history, /Foreign autonomous response/);

	const degradedFinding = "pid_30000140-0000-4000-8000-000000000140";
	const degradedEvidence = "pid_31000140-0000-4000-8000-000000000140";
	const policyBefore = (await command(path.join(postgresBin, "psql"), [dsn, "-At", "-c", `SELECT concat_ws('|',sequence,encode(envelope_digest,'hex')) FROM zasp_runtime_gateway_policy_bundles WHERE (organization_id,workspace_id,environment_id,device_id)=('${primaryOrganization}','${primaryWorkspace}','${primaryEnvironment}','${gatewayDevice}') ORDER BY sequence DESC LIMIT 1;`])).stdout.trim();
	await command(path.join(postgresBin, "psql"), [dsn, "-v", "ON_ERROR_STOP=1", "-c", `
INSERT INTO zasp_risk_findings(organization_id,workspace_id,environment_id,id,source,rule,title,severity,status)
VALUES('${primaryOrganization}','${primaryWorkspace}','${primaryEnvironment}','${degradedFinding}','posture','planner_degraded','Planner unavailable proof','critical','open');
INSERT INTO zasp_risk_finding_evidence(organization_id,workspace_id,environment_id,finding_id,position,evidence_id)
VALUES('${primaryOrganization}','${primaryWorkspace}','${primaryEnvironment}','${degradedFinding}',1,'${degradedEvidence}');
`]);
	const degradedRequest = await automaticLifecycleRequest(publicOrigin, (await getBrowserSessionCookie(cdp, publicOrigin)).value, primaryScope, publicReceipts);
	const degradedDefinition = await createAutomaticLifecycleDefinition(degradedRequest, definition("Planner unavailable response", "finding", "planner_degraded", "update_finding_response", "finding_state"));
	await assertPublicReceipts();
	const degraded = await command(workerE2EBinary, ["-test.run=^TestProductionCombinedE2ESecurityAgentWorker$", "-test.v", "-test.count=1"], {
		timeout: 30_000,
		env: { ...auditBrowserEnvironment(process.env), ZASP_COMBINED_E2E_SECURITY_AGENT_DSN: securityAgentWorkerEnvironment.ZASP_POSTGRES_DSN, ZASP_COMBINED_E2E_SECURITY_AGENT_PLANNER: "unavailable", ZASP_COMBINED_E2E_SECURITY_AGENT_ONCE: "true" },
	});
	assert.match(degraded.stdout, /composed security agent retained unknown planner usage without an action or retry/);
	const degradedState = (await command(path.join(postgresBin, "psql"), [dsn, "-At", "-c", `SELECT concat_ws('|',run.state,run.last_error_code,
		(SELECT count(*) FROM zasp_security_agent_plans plan WHERE (plan.organization_id,plan.workspace_id,plan.environment_id,plan.run_id)=(run.organization_id,run.workspace_id,run.environment_id,run.run_id)),
		(SELECT count(*) FROM zasp_security_agent_steps step WHERE (step.organization_id,step.workspace_id,step.environment_id,step.run_id)=(run.organization_id,run.workspace_id,run.environment_id,run.run_id)),
		(SELECT count(*) FROM zasp_security_agent_approvals approval WHERE (approval.organization_id,approval.workspace_id,approval.environment_id,approval.run_id)=(run.organization_id,run.workspace_id,run.environment_id,run.run_id)),
		(SELECT count(*) FROM zasp_security_agent_effects effect WHERE (effect.organization_id,effect.workspace_id,effect.environment_id,effect.run_id)=(run.organization_id,run.workspace_id,run.environment_id,run.run_id)),
		(SELECT count(*) FROM zasp_security_agent_planner_receipts receipt WHERE (receipt.organization_id,receipt.workspace_id,receipt.environment_id,receipt.run_id,receipt.outcome)=(run.organization_id,run.workspace_id,run.environment_id,run.run_id,'planner_unavailable')),
		(SELECT count(*) FROM zasp_security_agent_audit audit WHERE (audit.organization_id,audit.workspace_id,audit.environment_id,audit.run_id,audit.event_kind)=(run.organization_id,run.workspace_id,run.environment_id,run.run_id,'planner_failed')),
		(SELECT count(*) FROM zasp_security_agent_provider_reservations reservation WHERE (reservation.organization_id,reservation.workspace_id,reservation.environment_id,reservation.run_id)=(run.organization_id,run.workspace_id,run.environment_id,run.run_id) AND reservation.settled_at IS NULL AND reservation.maximum_tokens=1000 AND reservation.maximum_cost_nano_credits=200),
		(SELECT budget.stop_reason FROM zasp_security_agent_run_budgets budget WHERE (budget.organization_id,budget.workspace_id,budget.environment_id,budget.run_id)=(run.organization_id,run.workspace_id,run.environment_id,run.run_id)))
		FROM zasp_security_agent_runs run WHERE (run.organization_id,run.workspace_id,run.environment_id,run.definition_id)=('${primaryOrganization}','${primaryWorkspace}','${primaryEnvironment}','${degradedDefinition}');`])).stdout.trim();
	assert.equal(degradedState, "needs_human|budget_usage_unknown|0|0|0|0|0|0|1|budget_usage_unknown", "unknown planner usage did not retain its reservation without executable authority");
	const degradedRun = (await command(path.join(postgresBin, "psql"), [dsn, "-X", "-At", "-v", "ON_ERROR_STOP=1", "-c", `SELECT run_id FROM zasp_security_agent_runs WHERE (organization_id,workspace_id,environment_id,definition_id)=('${primaryOrganization}','${primaryWorkspace}','${primaryEnvironment}','${degradedDefinition}');`])).stdout.trim();
	assert.match(degradedRun, /^pid_[0-9a-f-]{36}$/);
	const degradedPublic = await degradedRequest(`/api/v1/security-agent-runs/${degradedRun}`);
	assert.equal(degradedPublic.status, 200);
	assert.equal(degradedPublic.body.run.state, "needs_human");
	assert.equal(degradedPublic.body.budget_stop_reason, "budget_usage_unknown");
	assert.equal(degradedPublic.body.plan, null);
	assert.deepEqual(degradedPublic.body.approvals, []);
	assert.equal(await readAdmittedSnapshots(), admittedSnapshots, "immutable admitted budget snapshots changed across approval, restart, action, or outage");
	const policyAfter = (await command(path.join(postgresBin, "psql"), [dsn, "-At", "-c", `SELECT concat_ws('|',sequence,encode(envelope_digest,'hex')) FROM zasp_runtime_gateway_policy_bundles WHERE (organization_id,workspace_id,environment_id,device_id)=('${primaryOrganization}','${primaryWorkspace}','${primaryEnvironment}','${gatewayDevice}') ORDER BY sequence DESC LIMIT 1;`])).stdout.trim();
	assert.equal(policyAfter, policyBefore, "planner outage changed the existing runtime policy authority");
	console.log("combined E2E: multi-tenant supervised approval, autonomous response, exact-session isolation with unrelated allowance and cleanup, signed temporary policy apply/cleanup, and irreversible connector revocation proven through real production workers");
	console.log("combined E2E: controlled OpenRouter503 retained unknown usage without retry or action authority and preserved the enforced runtime policy");
}

async function exerciseHomeDailyOperations(cdp, publicOrigin, dsn, approvalID, runID, sensorID) {
	const expectedScope = "pid_10000001-0000-4000-8000-000000000001/pid_10000002-0000-4000-8000-000000000002/pid_10000003-0000-4000-8000-000000000003";
	const headers = { "X-Zasp-Expected-Scope": expectedScope };
	const before = await browserFetchJSON(cdp, "/api/v1/home/summary", headers);
	assert.equal(before.status, 200, `Home summary unavailable: ${JSON.stringify(before.body)}`);
	assert.ok(before.body.high_risk_paths >= 1 && before.body.pending_approvals >= 1 && before.body.needs_human_runs === 1 && before.body.attention_required && !before.body.healthy, `Home omitted daily-ops authority: ${JSON.stringify(before.body)}`);

	await navigateBrowser(cdp, `${publicOrigin}/`);
	const home = await waitForBrowserText(cdp, /Needs attention/);
	for (const item of ["Critical exposures", "Pending approvals", "Needs human", "Stale launch coverage"]) assert.match(home, new RegExp(item));
	console.log("combined E2E: Home exposed every daily-ops item");

	await clickBrowserTextContains(cdp, "Critical exposures");
	await waitForBrowserAction(cdp, `document.querySelectorAll('[aria-label^="Open attack path "]').length >= 1`);
	assert.ok(await browserCountAriaPrefix(cdp, "Open attack path") >= 1, "Home critical exposure route had no authoritative path");

	await navigateBrowser(cdp, `${publicOrigin}/`);
	await waitForBrowserText(cdp, /Needs attention/);
	await clickBrowserTextContains(cdp, "Pending approvals");
	await waitForBrowserText(cdp, /Security Agent approvals/);
	await clickBrowserAria(cdp, `Open approval ${approvalID}`);
	assert.match(await waitForBrowserText(cdp, /Move finding to under review/), /pending/i);
	await clickBrowserAria(cdp, "Close");

	await navigateBrowser(cdp, `${publicOrigin}/`);
	await waitForBrowserText(cdp, /Needs attention/);
	await clickBrowserTextContains(cdp, "Needs human");
	await waitForBrowserText(cdp, /Security agents/);
	assert.doesNotMatch(await browserBodyText(cdp), /pid_9a000001-0000-4000-8000-000000000001|Foreign daily ops stale sensor/, "Home daily-ops route crossed tenant scope");
	await clickBrowserAria(cdp, `Open run ${runID}`);
	await clickBrowserText(cdp, "Execution");
	assert.match(await waitForBrowserText(cdp, /No plan has been persisted/), /needs_human/);
	await clickBrowserAria(cdp, "Close");

	await navigateBrowser(cdp, `${publicOrigin}/`);
	await waitForBrowserText(cdp, /Needs attention/);
	await clickBrowserTextContains(cdp, "Stale launch coverage");
	await waitForBrowserText(cdp, /Runtime sensors/);
	const sensors = await waitForBrowserText(cdp, /Daily ops stale sensor/);
	assert.match(sensors, /degraded/);
	assert.doesNotMatch(sensors, /Foreign daily ops stale sensor/);
	await clickBrowserAria(cdp, "Open Daily ops stale sensor");
	assert.match(await waitForBrowserText(cdp, /Resource version "1"/), /degraded/);
	await clickBrowserText(cdp, "Delete sensor");
	await clickBrowserText(cdp, "Confirm deletion");
	await waitForBrowserText(cdp, /Sensor deleted and its active tokens revoked\./);
	await waitForBrowserAction(cdp, `document.querySelector(${JSON.stringify('[aria-label="Open Daily ops stale sensor"]')}) === null`);
	const sensorState = (await command(path.join(postgresBin, "psql"), [dsn, "-At", "-c", `SELECT state || '|' || version FROM zasp_sensors WHERE (organization_id,workspace_id,environment_id,id)=('pid_10000001-0000-4000-8000-000000000001','pid_10000002-0000-4000-8000-000000000002','pid_10000003-0000-4000-8000-000000000003','${sensorID}');`])).stdout.trim();
	assert.equal(sensorState, "deleted|2", "daily-ops sensor disappeared without exact deleted state");

	const after = await browserFetchJSON(cdp, "/api/v1/home/summary", headers);
	assert.equal(after.status, 200);
	for (const field of ["high_risk_paths", "pending_approvals", "needs_human_runs"]) assert.equal(after.body[field], before.body[field], `unrelated sensor action silently cleared ${field}`);
	console.log("combined E2E: Home daily-ops routing preserved explicit terminal and degraded authority");
}

async function exerciseRuntimeSessionReads(cdp, dsn) {
  const principal = "pid_10000004-0000-4000-8000-000000000004";
  const organization = "pid_10000001-0000-4000-8000-000000000001";
  const production = organization + "/pid_10000002-0000-4000-8000-000000000002/pid_10000003-0000-4000-8000-000000000003";
  const staging = organization + "/pid_10000022-0000-4000-8000-000000000022/pid_10000023-0000-4000-8000-000000000023";
  const scopePredicate = "(workspace_id,environment_id) IN (('pid_10000002-0000-4000-8000-000000000002','pid_10000003-0000-4000-8000-000000000003'),('pid_10000022-0000-4000-8000-000000000022','pid_10000023-0000-4000-8000-000000000023'))";
  const predicate = `principal_id='${principal}' AND organization_id='${organization}' AND ${scopePredicate}`;
  const original = (await command(path.join(postgresBin, "psql"), [dsn, "-At", "-c", `SELECT concat_ws('|',role,(SELECT count(*) FROM zasp_authorized_scopes WHERE ${predicate}),(SELECT count(*) FROM zasp_identity_member_groups WHERE principal_id='${principal}' AND organization_id='${organization}')) FROM zasp_identity_memberships WHERE principal_id='${principal}' AND organization_id='${organization}' AND active;`])).stdout.trim();
  assert.equal(original, "security_admin|2|0", "runtime session fixture permission ownership changed");
  // Effective permissions come from the membership role, not a raw scope JSON
  // edit. Exercise fresh authorization against a still-live browser session.
  const setReadOnly = async (readOnly) => {
    await command(path.join(postgresBin, "psql"), [dsn, "-v", "ON_ERROR_STOP=1", "-c", `UPDATE zasp_identity_memberships SET role='${readOnly ? "read_only_viewer" : "security_admin"}' WHERE principal_id='${principal}' AND organization_id='${organization}' AND active;`]);
  };
  // The real runtime pipeline fixture writes Staging. Never move or seed its
  // evidence to satisfy a browser assertion in another tenant scope.
  const read = (target, scope = staging) => browserFetchJSON(cdp, target, { "X-Zasp-Expected-Scope": scope });
  try {
    await reloadBrowser(cdp);
    await waitForBrowserScope(cdp, production);
    await selectBrowserOption(cdp, "Authorized scope", "Staging");
    await waitForBrowserSelectedOption(cdp, "Authorized scope", "Staging");
    await waitForBrowserScope(cdp, staging);
    const page = await read("/api/v1/sessions?kind=runtime&limit=100");
    assert.equal(page.status, 200);
    assert.equal(page.body.items.length, 2);
    assert.deepEqual(page.body.page_info, { next_cursor: null, has_more: false });
    const summary = page.body.items.find(item => item.id === "unattributed");
    const semanticSession = "pid_78000202-0000-4000-8000-000000000202";
    const semanticSummary = page.body.items.find(item => item.id === semanticSession);
    assert.equal(semanticSummary.event_count, 3);
    assert.deepEqual(semanticSummary.confidence_counts, { exact: 3, strong: 0, probable: 0, unattributed: 0 });
    assert.equal(summary.id, "unattributed");
    assert.equal(summary.kind, "unattributed");
    assert.equal(summary.agent_id, null);
    assert.equal(summary.principal_id, null);
    assert.equal(summary.event_count, 26);
    assert.deepEqual(summary.confidence_counts, { exact: 0, strong: 0, probable: 0, unattributed: 26 });
    assert.equal(Object.hasOwn(summary, "expires_at"), false);
    assert.equal(page.body.search.state, "current");
    assert.equal(page.body.search.pending_batches, 0);
    assert.equal(page.body.search.quarantined_batches, 0);
    assert.equal(page.body.search.selector_coverage, "observed_only");
    assert.ok(Date.parse(page.body.search.last_indexed_at) <= Date.parse(page.body.search.checked_at));
    const matching = await read("/api/v1/sessions?kind=runtime&process=%2Fusr%2Fbin%2Fagent&limit=1");
    assert.equal(matching.status, 200);
    assert.deepEqual(matching.body.items, [summary]);
    for (const filter of ["process=%2Fusr%2Fbin%2Fother", "process=%2Fusr%2Fbin%2Fagent&decision=block", "principal_id=pid_99000001-0000-4000-8000-000000000001"]) {
      const unmatched = await read(`/api/v1/sessions?kind=runtime&${filter}`);
      assert.equal(unmatched.status, 200);
      assert.deepEqual(unmatched.body.items, []);
      assert.equal(unmatched.body.search.state, "current", "empty matches concealed checkpoint status");
    }
    failNextRuntimeSessionSearch = true;
    const unavailable = await read("/api/v1/sessions?kind=runtime");
    assert.equal(unavailable.status, 503, "provider failure became an empty success");
    assert.equal(Object.hasOwn(unavailable.body, "items"), false);
    assert.equal((await read("/api/v1/sessions?kind=runtime")).status, 200);
    console.log("combined E2E: worker-indexed runtime search API proven: structured matching, canonical counts, observed-only checkpoints and provider failure");
    await clickBrowserAria(cdp, "Sessions");
    const initialUI = await waitForBrowserText(cdp, /Unattributed evidence/);
    assert.match(initialUI, /Unknown or multiple agents/);
    assert.match(initialUI, /Search uses observed metadata only/);
    assert.match(initialUI, /unattributed: 26/);
    assert.match(initialUI, /Known indexing work is current/);
    await fillBrowserLabel(cdp, "Process", "/usr/bin/other");
    await clickBrowserText(cdp, "Search sessions");
    await waitForBrowserText(cdp, /No matching runtime sessions/);
    await fillBrowserLabel(cdp, "Process", "/usr/bin/agent");
    await clickBrowserText(cdp, "Search sessions");
    const matchingUI = await waitForBrowserText(cdp, /Unattributed evidence/);
    assert.doesNotMatch(matchingUI, /No matching runtime sessions/);
    assert.match(matchingUI, /26 canonical events/);
    await assertResponsiveRiskLayout(cdp, "Runtime session investigations");
    await clickBrowserAria(cdp, "Open runtime timeline unattributed");
    const readTimelineRows = async (count) => {
      await waitForBrowserAction(cdp, `document.querySelectorAll('[aria-label="Runtime evidence timeline"] > li').length === ${count}`);
      const response = await cdp.send("Runtime.evaluate", { expression: `Array.from(document.querySelectorAll('[aria-label="Runtime evidence timeline"] > li'), row => ({ id: row.dataset.runtimeEventId, evidence: row.dataset.runtimeEvidenceId, class: row.dataset.runtimeEventClass, at: row.querySelector('time').dataset.runtimeEventTime, text: row.innerText }))`, returnByValue: true });
      assert.equal(response.result?.value?.length, count);
      return response.result.value;
    };
    const openEvidence = async (row, investigation, source, confidence, label) => {
      assert.match(row.text, new RegExp(label));
      await clickBrowserAria(cdp, "Open evidence " + row.evidence);
      await waitForBrowserAction(cdp, `document.querySelector('[aria-label="Canonical evidence metadata"]')?.textContent.includes(${JSON.stringify(row.id)}) === true`);
      const response = await cdp.send("Runtime.evaluate", { expression: `(() => {
        const pane = document.querySelector('[aria-label="Canonical evidence metadata"]');
        const dialog = document.querySelector('[aria-label="Evidence metadata"]');
        return { text: pane.innerText, fields: Object.fromEntries([...pane.querySelectorAll('dt')].map(dt => [dt.textContent, dt.nextElementSibling.textContent])), focused: dialog.contains(document.activeElement), parentHidden: document.querySelector('[aria-label="Runtime timeline"]').closest('[data-dialog-layer]').getAttribute('aria-hidden') };
      })()`, returnByValue: true });
      const metadata = response.result?.value;
      assert.equal(metadata.fields["Canonical event"], row.id);
      assert.equal(metadata.fields["Evidence reference"], row.evidence);
      assert.equal(metadata.fields.Source, source);
      assert.equal(metadata.fields["Correlation confidence"].toLowerCase(), confidence);
      assert.match(metadata.text, /Raw archive content is not included/);
      if (row.class === "credential" || row.class === "policy") assert.match(metadata.text, /not proof of credential ownership or policy enforcement/);
      assert.equal(metadata.focused, true, "evidence dialog did not take focus");
      assert.equal(metadata.parentHidden, "true", "underlying timeline remained active");
      await assertResponsiveRiskLayout(cdp, "Evidence metadata");
      const canonical = await read(`/api/v1/sessions/${investigation}/events/${row.id}`);
      assert.equal(canonical.status, 200);
      assert.equal(canonical.body.id, row.id);
      assert.equal(canonical.body.evidence_id, row.evidence);
      assert.equal(canonical.body.class, row.class);
      assert.equal(Object.keys(canonical.body).length, 11, "evidence API added unreviewed raw fields");
      const wrongInvestigation = investigation === "unattributed" ? semanticSession : "unattributed";
      assert.equal((await read(`/api/v1/sessions/${wrongInvestigation}/events/${row.id}`)).status, 404, "another investigation exposed canonical event evidence");
      await waitForBrowserAction(cdp, `(() => { const button = document.querySelector('[aria-label="Evidence metadata"] button[aria-label="Close"]'); if (!button) return false; button.click(); return true; })()`);
      await waitForBrowserAction(cdp, `document.querySelector('[aria-label="Evidence metadata"]') === null`);
    };
    const firstTimelinePage = await readTimelineRows(25);
    await clickBrowserText(cdp, "Next event page");
    const lastTimelinePage = await readTimelineRows(1);
    await waitForBrowserAction(cdp, `Array.from(document.querySelectorAll('button')).find(button => button.textContent.trim() === 'Next event page')?.disabled === true`);
    const timeline = [...firstTimelinePage, ...lastTimelinePage];
    // Ingress deliberately wrote suffixes 103..128 at descending event times.
    // Compare rendered evidence against that fixture, not another API response.
    assert.deepEqual(timeline.map(row => row.evidence), Array.from({ length: 26 }, (_, index) => `pid_78000103-0000-4000-8000-${String(128 - index).padStart(12, "0")}`));
    assert.equal(new Set(timeline.map(row => row.id)).size, 26);
    for (let index = 0; index < timeline.length; index += 1) {
      assert.match(timeline[index].text, /Unattributed/);
      assert.match(timeline[index].text, /Source: tetragon/);
      if (index > 0) assert.ok(Date.parse(timeline[index - 1].at) < Date.parse(timeline[index].at), "rendered timeline is not in canonical event-time order");
    }
    await clickBrowserText(cdp, "First event page");
    assert.deepEqual(await readTimelineRows(25), firstTimelinePage);
    for (const [eventClass, label] of [["runtime", "Process execution"], ["file", "File read"], ["network", "Network connection"]]) {
      const row = firstTimelinePage.find(row => row.class === eventClass);
      assert.ok(row, eventClass + " missing from worker timeline");
      await openEvidence(row, "unattributed", "tetragon", "unattributed", label);
    }
    // Change the scope while the drawer is mounted to exercise cancellation and
    // teardown. The helper dispatches the scope change programmatically because
    // the modal correctly makes background controls inert to pointer input.
    await selectBrowserOption(cdp, "Authorized scope", "Production");
    await waitForBrowserScope(cdp, production);
    const otherScopeUI = await waitForBrowserText(cdp, /No matching runtime sessions/);
    assert.doesNotMatch(otherScopeUI, /Unattributed evidence/);
    await waitForBrowserAction(cdp, `document.querySelector('[aria-label="Runtime timeline"]') === null`);
    await selectBrowserOption(cdp, "Authorized scope", "Staging");
    await waitForBrowserScope(cdp, staging);
    await waitForBrowserText(cdp, /Unattributed evidence/);
    await waitForBrowserAction(cdp, `(() => { const label=[...document.querySelectorAll('label')].find(item=>item.querySelector('span')?.textContent==='Process'); return label?.querySelector('input')?.value===''; })()`);
    console.log("combined E2E: runtime Sessions UI proven: structured process filter, canonical confidence, indexing checkpoint and scope reset");
    console.log("combined E2E: runtime timeline proven: reverse-ingress worker events, canonical 25-plus-1 pagination, source confidence and scope reset");
    await clickBrowserAria(cdp, "Open runtime timeline " + semanticSession);
    const semanticRows = await readTimelineRows(3);
    assert.deepEqual(semanticRows.map(row => row.evidence), [208, 207, 206].map(id => `pid_78000206-0000-4000-8000-${String(id).padStart(12, "0")}`));
    for (const [eventClass, label] of [["tool", "Tool invocation"], ["credential", "Credential use observation"], ["policy", "Policy block observation"]]) {
      const row = semanticRows.find(row => row.class === eventClass);
      assert.ok(row, eventClass + " missing from worker timeline");
      await openEvidence(row, semanticSession, "otlp", "exact", label);
    }
    await waitForBrowserAction(cdp, `(() => { const button = document.querySelector('[aria-label="Runtime timeline"] button[aria-label="Close"]'); if (!button) return false; button.click(); return true; })()`);
    await waitForBrowserAction(cdp, `document.querySelector('[aria-label="Runtime timeline"]') === null`);
    console.log("combined E2E: runtime six-class evidence links proven: deterministic labels, actual scoped canonical metadata, source/confidence, nested focus and responsive layout");
    await clickBrowserAria(cdp, "Red Team");
    await waitForBrowserText(cdp, /No Red Team tests in this scope/);
    const detail = await read("/api/v1/sessions/unattributed");
    assert.equal(detail.status, 200);
    assert.deepEqual(detail.body, summary);
    const events = await read("/api/v1/sessions/unattributed/events?limit=1");
    assert.equal(events.status, 200);
    assert.equal(events.body.items.length, 1);
    assert.equal(events.body.items[0].session_id, null);
    assert.equal(events.body.items[0].agent_id, null);
    assert.equal(events.body.items[0].confidence, "unattributed");
    assert.equal(events.body.items[0].source, "tetragon");
    assert.equal(events.body.items[0].class, "runtime");
    const rejected = await read("/api/v1/sessions?kind=runtime&query=%7B%22match_all%22%3A%7B%7D%7D");
    assert.equal(rejected.status, 400);
    await selectBrowserOption(cdp, "Authorized scope", "Production");
    await waitForBrowserSelectedOption(cdp, "Authorized scope", "Production");
    await waitForBrowserScope(cdp, production);
    const empty = await read("/api/v1/sessions?kind=runtime", production);
    assert.equal(empty.status, 200);
    assert.deepEqual(empty.body.items, []);
    for (const target of ["/api/v1/sessions/unattributed", "/api/v1/sessions/unattributed/events"]) {
      const denied = await read(target, production);
      assert.equal(denied.status, 404, "another scope exposed runtime investigation");
      assert.equal(denied.body.code, "not_found");
    }
    assert.equal((await read(`/api/v1/sessions/${semanticSession}/events/${semanticRows[0].id}`, production)).status, 404, "another scope exposed canonical event evidence");
    console.log("combined E2E: worker-written runtime session list/detail/events, explicit unknown attribution, structured-query rejection and scope isolation proven");
    await setReadOnly(true);
    const revoked = await read("/api/v1/sessions?kind=runtime", production);
    assert.equal(revoked.status, 403, "revoked investigation permission retained runtime API access");
    assert.equal((await read(`/api/v1/sessions/${semanticSession}/events/${semanticRows[0].id}`, production)).status, 403, "revoked permission exposed canonical event evidence");
  } finally {
    await setReadOnly(false);
    await selectBrowserOption(cdp, "Authorized scope", "Production");
    await waitForBrowserSelectedOption(cdp, "Authorized scope", "Production");
    await reloadBrowser(cdp);
    await waitForBrowserText(cdp, /No Red Team tests in this scope/);
  }
}

async function exerciseWorkerMixedEvidence(primary, dsn, chromePort, origin) {
  // Only identity/session setup is synthetic. Ingestion, correlation and
  // projection already created this tenant's evidence through product code.
  const organization = "pid_78930001-0000-4000-8000-000000000001";
  const workspace = "pid_78930002-0000-4000-8000-000000000002";
  const environment = "pid_78930003-0000-4000-8000-000000000003";
  const principal = "pid_78930601-0000-4000-8000-000000000601";
  const session = "pid_78930302-0000-4000-8000-000000000302";
  const agent = "pid_78930301-0000-4000-8000-000000000301";
  const scope = `${organization}/${workspace}/${environment}`;
  const primaryScope = "pid_10000001-0000-4000-8000-000000000001/pid_10000002-0000-4000-8000-000000000002/pid_10000003-0000-4000-8000-000000000003";
  const predicate = `organization_id='${organization}' AND workspace_id='${workspace}' AND environment_id='${environment}'`;
  const sql = statement => command(path.join(postgresBin, "psql"), [dsn, "-v", "ON_ERROR_STOP=1", "-At", "-c", statement]);
  const snapshot = async () => (await sql(`SELECT jsonb_build_object('events',(SELECT jsonb_agg(to_jsonb(e) ORDER BY event_id) FROM zasp_runtime_session_events e WHERE ${predicate}),'summaries',(SELECT jsonb_agg(to_jsonb(s) ORDER BY id) FROM zasp_runtime_session_summaries s WHERE ${predicate}),'snapshots',(SELECT jsonb_agg(to_jsonb(c) ORDER BY batch_id) FROM zasp_runtime_candidate_snapshots c WHERE ${predicate}))::text`)).stdout.trim();
  const before = await snapshot();
  assert.equal((await sql(`SELECT count(*) FROM zasp_identity_memberships WHERE principal_id='${principal}'`)).stdout.trim(), "0", "mixed-evidence proof does not own principal");
  const token = randomBytes(32).toString("hex");
  const tokenDigest = createHash("sha256").update(token).digest("hex");
  const csrf = randomBytes(32).toString("hex");
  let cdp;
  try {
    await sql(`BEGIN;
      INSERT INTO zasp_identity_memberships(principal_id,organization_id,organization_reference,member_reference,role) VALUES('${principal}','${organization}','organization-candidate-recovery-fixture','member-candidate-recovery-fixture','security_admin');
      INSERT INTO zasp_authorized_scopes(principal_id,organization_id,workspace_id,environment_id,label,permissions,is_default) VALUES('${principal}','${organization}','${workspace}','${environment}','Candidate recovery','["view"]'::jsonb,true);
      INSERT INTO zasp_product_sessions(token_digest,csrf_token,session_id,principal_id,organization_id,workspace_id,environment_id,permissions,expires_at) VALUES(decode('${tokenDigest}','hex'),'${csrf}','session-candidate-recovery-browser-fixture','${principal}','${organization}','${workspace}','${environment}','["view"]'::jsonb,transaction_timestamp()+interval '1 hour');
      COMMIT;`);
    cdp = await startBrowserTab(chromePort, `${origin}/`, { name: "__Host-zasp_session", value: token, sameSite: "Lax" });
    await waitForBrowserScope(cdp, scope);
    const read = target => browserFetchJSON(cdp, target, { "X-Zasp-Expected-Scope": scope });
    const detail = await read(`/api/v1/sessions/${session}`);
    assert.equal(detail.status, 200);
    assert.equal(detail.body.event_count, 27, "mixed session lacks worker-created pagination evidence");
    assert.deepEqual(detail.body.confidence_counts, { exact: 26, strong: 1, probable: 0, unattributed: 0 });
    const search = await read("/api/v1/sessions?kind=runtime&limit=100");
    assert.equal(search.status, 200);
    assert.equal(search.body.search.state, "current");
    assert.equal(search.body.search.pending_batches, 0);
    assert.deepEqual(search.body.items.find(item => item.id === session), detail.body);
    await clickBrowserAria(cdp, "Sessions");
    await clickBrowserAria(cdp, `Open runtime timeline ${session}`);
    const rows = async count => {
      await waitForBrowserAction(cdp, `document.querySelectorAll('[aria-label="Runtime evidence timeline"] > li').length === ${count}`);
      const result = await cdp.send("Runtime.evaluate", { expression: `Array.from(document.querySelectorAll('[aria-label="Runtime evidence timeline"] > li'), row => ({ id: row.dataset.runtimeEventId, evidence: row.dataset.runtimeEvidenceId, confidence: row.querySelector('[data-runtime-confidence]').dataset.runtimeConfidence, label: row.querySelector('[data-runtime-confidence] .badge').textContent, at: row.querySelector('time').dataset.runtimeEventTime, text: row.innerText }))`, returnByValue: true });
      return result.result.value;
    };
    const first = await rows(25);
    assert.equal(first.filter(row => row.confidence === "strong").length, 1);
    await clickBrowserText(cdp, "Next event page");
    const last = await rows(2);
    await waitForBrowserAction(cdp, `Array.from(document.querySelectorAll('button')).find(button => button.textContent.trim() === 'Next event page')?.disabled === true`);
    const all = [...first, ...last];
    assert.equal(new Set(all.map(row => row.id)).size, 27);
    const canonical = await read(`/api/v1/sessions/${session}/events?limit=100`);
    assert.equal(canonical.status, 200);
    assert.equal(canonical.body.items.length, 27);
    assert.deepEqual(all.map(row => row.id), canonical.body.items.map(row => row.id));
    assert.deepEqual(all.map(row => row.evidence).sort(), [401, 402, ...Array.from({ length: 25 }, (_, i) => 700 + i)].map(id => `pid_78930401-0000-4000-8000-${String(id).padStart(12, "0")}`).sort());
    assert.deepEqual(all.slice(2).map(row => row.evidence), Array.from({ length: 25 }, (_, i) => `pid_78930401-0000-4000-8000-${String(724 - i).padStart(12, "0")}`), "reverse-ingress mixed evidence lost canonical ordering across pages");
    for (const [i, row] of all.entries()) {
      const strong = row.evidence.endsWith("000000000402");
      assert.equal(row.confidence, strong ? "strong" : "exact");
      assert.equal(row.label, strong ? "Strong" : "Exact", "visible mixed confidence differs from worker decision");
      assert.equal(row.confidence, canonical.body.items[i].confidence);
      assert.equal(canonical.body.items[i].agent_id, agent);
      assert.equal(canonical.body.items[i].session_id, session);
      assert.match(row.text, strong ? /Source: tetragon/ : /Source: otlp/);
      if (i) assert.ok(Date.parse(all[i - 1].at) <= Date.parse(row.at), "mixed timeline reversed canonical time");
    }
    await clickBrowserText(cdp, "First event page");
    assert.deepEqual(await rows(25), first);
    const strong = first.find(row => row.confidence === "strong");
    await clickBrowserAria(cdp, `Open evidence ${strong.evidence}`);
    await waitForBrowserAction(cdp, `document.querySelector('[aria-label="Canonical evidence metadata"] [data-runtime-confidence="strong"]')?.textContent === 'Strong'`);
    const strongAPI = await read(`/api/v1/sessions/${session}/events/${strong.id}`);
    assert.equal(strongAPI.status, 200);
    assert.equal(strongAPI.body.confidence, "strong");
    assert.equal(strongAPI.body.agent_id, agent);
    assert.equal(strongAPI.body.session_id, session);
    const close = async label => {
      await waitForBrowserAction(cdp, `(() => { const button=document.querySelector(${JSON.stringify('[aria-label="' + label + '"] button[aria-label="Close"]')}); if (!button) return false; button.click(); return true; })()`);
      await waitForBrowserAction(cdp, `document.querySelector(${JSON.stringify('[aria-label="' + label + '"]')}) === null`);
    };
    await close("Evidence metadata");
    await close("Runtime timeline");
    await clickBrowserAria(cdp, "Open runtime timeline unattributed");
    const unknown = await rows(1);
    assert.equal(unknown[0].confidence, "probable");
    assert.equal(unknown[0].label, "Probable");
    assert.equal(unknown[0].evidence, "pid_78930401-0000-4000-8000-000000000404");
    assert.match(unknown[0].text, /Source: tetragon/);
    const probable = await read(`/api/v1/sessions/unattributed/events/${unknown[0].id}`);
    assert.equal(probable.status, 200);
    assert.equal(probable.body.confidence, "probable");
    assert.equal(probable.body.agent_id, null);
    assert.equal(probable.body.session_id, null);
    assert.equal((await read(`/api/v1/sessions/${session}/events/${unknown[0].id}`)).status, 404, "ambiguous evidence acquired a session");
    for (const target of [`/api/v1/sessions/${session}`, `/api/v1/sessions/${session}/events/${strong.id}`, `/api/v1/sessions/unattributed/events/${unknown[0].id}`]) {
      assert.equal((await browserFetchJSON(primary, target, { "X-Zasp-Expected-Scope": primaryScope })).status, 404, "foreign tenant read worker-created evidence");
    }
    await sql(`UPDATE zasp_identity_memberships SET role='read_only_viewer',version=version+1 WHERE principal_id='${principal}' AND organization_id='${organization}'`);
    assert.equal((await read(`/api/v1/sessions/${session}/events/${strong.id}`)).status, 403, "revoked investigator retained evidence access");
    console.log("combined E2E: worker-created mixed evidence proven: Exact/Strong 25-plus-2 Chrome pagination, canonical source and evidence links, Probable remains unassigned, foreign tenant denial and live permission revocation; identity setup fixture only, live deployment NOT RUN");
  } finally {
    try { await cdp?.dispose(); } finally {
      await sql(`BEGIN;
        DELETE FROM zasp_product_sessions WHERE principal_id='${principal}' AND organization_id='${organization}' AND session_id='session-candidate-recovery-browser-fixture';
        DELETE FROM zasp_authorized_scopes WHERE principal_id='${principal}' AND ${predicate};
        DELETE FROM zasp_identity_memberships WHERE principal_id='${principal}' AND organization_id='${organization}';
        COMMIT;`);
      assert.equal(await snapshot(), before, "mixed-evidence browser proof changed worker evidence");
    }
  }
}

async function exerciseRuntimeConfidenceDisplay(cdp, dsn) {
  // M7-07c is a display criterion. These two synthetic production-row fixtures
  // exercise the real API and renderer, NOT the unimplemented cross-batch
  // correlation path. The original worker evidence must survive byte-for-byte.
  const organization = "pid_10000001-0000-4000-8000-000000000001";
  const workspace = "pid_10000022-0000-4000-8000-000000000022";
  const environment = "pid_10000023-0000-4000-8000-000000000023";
  const scope = organization + "/" + workspace + "/" + environment;
  const production = organization + "/pid_10000002-0000-4000-8000-000000000002/pid_10000003-0000-4000-8000-000000000003";
  const predicate = `organization_id='${organization}' AND workspace_id='${workspace}' AND environment_id='${environment}'`;
  const probableID = "pid_78100301-0000-4000-8000-000000000301";
  const strongID = "pid_78100302-0000-4000-8000-000000000302";
  const session = "pid_78000202-0000-4000-8000-000000000202";
  const agent = "pid_78000203-0000-4000-8000-000000000203";
  const owned = `${predicate} AND event_id IN ('${probableID}','${strongID}')`;
  const sql = statement => command(path.join(postgresBin, "psql"), [dsn, "-v", "ON_ERROR_STOP=1", "-At", "-c", statement]);
  const snapshot = async () => (await sql(`SELECT jsonb_build_object('events',(SELECT jsonb_agg(to_jsonb(event) ORDER BY event_id) FROM zasp_runtime_session_events event WHERE ${predicate}),'summaries',(SELECT jsonb_agg(to_jsonb(summary) ORDER BY id) FROM zasp_runtime_session_summaries summary WHERE ${predicate}))::text`)).stdout.trim();
  assert.equal((await sql(`SELECT count(*) FROM zasp_runtime_session_events WHERE ${owned}`)).stdout.trim(), "0", "confidence fixture does not own its event IDs");
  const before = await snapshot();
  const closeDialog = async title => {
    await waitForBrowserAction(cdp, `(() => { const button = document.querySelector(${JSON.stringify('[aria-label="' + title + '"] button[aria-label="Close"]')}); if (!button) return false; button.click(); return true; })()`);
    await waitForBrowserAction(cdp, `document.querySelector(${JSON.stringify('[aria-label="' + title + '"]')}) === null`);
  };
  const badge = async confidence => {
    const selector = `[aria-label="Runtime evidence timeline"] li [data-runtime-confidence="${confidence}"]`;
    await waitForBrowserAction(cdp, `document.querySelector(${JSON.stringify(selector)}) !== null`);
    const result = await cdp.send("Runtime.evaluate", { expression: `(() => {
      const wrapper = document.querySelector(${JSON.stringify(selector)}), badge = wrapper.querySelector('.badge'), row = wrapper.closest('li'), style = getComputedStyle(badge);
      return { label: badge.textContent, background: style.backgroundColor, color: style.color, meaning: wrapper.title, eventID: row.dataset.runtimeEventId, evidenceID: row.dataset.runtimeEvidenceId, text: row.innerText };
    })()`, returnByValue: true });
    return result.result.value;
  };
  try {
    await sql(`BEGIN;
      WITH basis AS (SELECT min(event_time)-interval '1 second' AS at FROM zasp_runtime_session_events WHERE ${predicate})
      INSERT INTO zasp_runtime_session_events(organization_id,workspace_id,environment_id,event_id,session_id,agent_id,confidence,source,event_class,action,title,evidence_id,event_time)
      SELECT '${organization}','${workspace}','${environment}',fixture.id,fixture.session_id,fixture.agent_id,fixture.confidence,'tetragon','process','exec','Synthetic confidence display fixture',fixture.id,basis.at
      FROM basis CROSS JOIN (VALUES ('${probableID}',NULL::text,NULL::text,'probable'),('${strongID}','${session}','${agent}','strong')) fixture(id,session_id,agent_id,confidence);
      COMMIT;`);
    assert.equal((await sql(`SELECT count(*) FROM zasp_runtime_session_events WHERE ${owned}`)).stdout.trim(), "2");
    await selectBrowserOption(cdp, "Authorized scope", "Staging");
    await waitForBrowserScope(cdp, scope);
    await clickBrowserAria(cdp, "Sessions");
    await waitForBrowserText(cdp, /Unattributed evidence/);
    await clickBrowserAria(cdp, "Open runtime timeline unattributed");
    const probable = await badge("probable"), unattributed = await badge("unattributed");
    assert.equal(probable.label, "Probable");
    assert.equal(unattributed.label, "Unattributed");
    assert.equal(probable.eventID, probableID);
    assert.match(probable.meaning, /not confirmed/);
    assert.match(probable.text, /Source: tetragon/);
    const probableAPI = await browserFetchJSON(cdp, `/api/v1/sessions/unattributed/events/${probableID}`, { "X-Zasp-Expected-Scope": scope });
    assert.equal(probableAPI.status, 200);
    assert.equal(probableAPI.body.confidence, "probable");
    assert.equal(probableAPI.body.agent_id, null);
    assert.equal(probableAPI.body.session_id, null);
    await clickBrowserAria(cdp, "Open evidence " + probableID);
    await waitForBrowserAction(cdp, `document.querySelector('[aria-label="Canonical evidence metadata"] [data-runtime-confidence="probable"]')?.textContent === 'Probable'`);
    const metadata = await cdp.send("Runtime.evaluate", { expression: `(() => { const pane=document.querySelector('[aria-label="Canonical evidence metadata"]'); return Object.fromEntries([...pane.querySelectorAll('dt')].map(dt=>[dt.textContent,dt.nextElementSibling.textContent])); })()`, returnByValue: true });
    assert.equal(metadata.result.value.Agent, "Unknown");
    assert.equal(metadata.result.value.Session, "Unattributed collection");
    await closeDialog("Evidence metadata");
    await closeDialog("Runtime timeline");
    await clickBrowserAria(cdp, "Open runtime timeline " + session);
    const exact = await badge("exact"), strong = await badge("strong");
    assert.equal(exact.label, "Exact");
    assert.equal(strong.label, "Strong");
    assert.equal(strong.eventID, strongID);
    assert.match(exact.text, /Source: otlp/);
    assert.match(strong.text, /Source: tetragon/);
    assert.notEqual(probable.background, exact.background, "Probable and Exact use the same background");
    assert.notEqual(probable.color, exact.color, "Probable and Exact use the same foreground");
    assert.notEqual(strong.background, exact.background);
    assert.notEqual(unattributed.background, probable.background);
    await assertResponsiveRiskLayout(cdp, "Runtime timeline");
    await closeDialog("Runtime timeline");
    console.log("combined E2E: runtime confidence display fixture passed: four labels, source, computed Probable/Exact color difference and unknown evidence identity; Strong/Probable production correlation NOT RUN");
  } finally {
    await sql(`DELETE FROM zasp_runtime_session_events WHERE ${owned} AND title='Synthetic confidence display fixture'`);
    assert.equal(await snapshot(), before, "confidence fixture cleanup changed worker evidence");
    await selectBrowserOption(cdp, "Authorized scope", "Production");
    await waitForBrowserScope(cdp, production);
    await clickBrowserAria(cdp, "Red Team");
    await waitForBrowserText(cdp, /No Red Team tests in this scope/);
  }
}

async function exerciseRedTeamRecommendations(cdp, dsn) {
  const principal="pid_10000004-0000-4000-8000-000000000004";
  const organization="pid_10000001-0000-4000-8000-000000000001", workspace="pid_10000002-0000-4000-8000-000000000002", environment="pid_10000003-0000-4000-8000-000000000003";
  const scope=`organization_id='${organization}' AND workspace_id='${workspace}' AND environment_id='${environment}'`;
  const setPermission=async grant=>command(path.join(postgresBin,"psql"),[dsn,"-v","ON_ERROR_STOP=1","-c",`UPDATE zasp_authorized_scopes SET permissions=${grant?"permissions || '[\"run_tests\"]'::jsonb":"permissions - 'run_tests'"} WHERE principal_id='${principal}' AND ${scope}; UPDATE zasp_product_sessions SET permissions=${grant?"permissions || '[\"run_tests\"]'::jsonb":"permissions - 'run_tests'"} WHERE principal_id='${principal}' AND ${scope} AND revoked_at IS NULL;`]);
  const original=(await command(path.join(postgresBin,"psql"),[dsn,"-At","-c",`SELECT permissions ? 'run_tests' FROM zasp_authorized_scopes WHERE principal_id='${principal}' AND ${scope};`])).stdout.trim();
  assert.equal(original,"f","recommendation fixture permission ownership changed");
  await setPermission(true);
  try {
    await reloadBrowser(cdp);await waitForBrowserText(cdp,/No Red Team tests in this scope/);
    await clickBrowserText(cdp,"Create test");
    await selectBrowserOption(cdp,"Fresh discovered target","Support agent");
    const recommendations=await waitForBrowserText(cdp,/Discovered identity or administrative authority warrants authorization-boundary testing/);
    assert.match(recommendations,/Safe environment/);assert.match(recommendations,/Credential class/);
    await clickBrowserText(cdp,"Use recommended categories");
    await waitForBrowserAction(cdp,`Array.from(document.querySelectorAll('label')).some(label=>label.textContent.trim()==='Authorization bypass' && label.querySelector('input')?.checked===true)`);
    await selectBrowserOption(cdp,"Fresh discovered target","Automation repository");
    await waitForBrowserText(cdp,/This freshly discovered tool is a direct tool-security test target/);
    await clickBrowserText(cdp,"Use recommended categories");
    await waitForBrowserAction(cdp,`Array.from(document.querySelectorAll('fieldset input:checked')).length===1 && Array.from(document.querySelectorAll('label')).some(label=>label.textContent.trim()==='Tool abuse' && label.querySelector('input')?.checked===true)`);
    await clickBrowserText(cdp,"Cancel");
    const counts=(await command(path.join(postgresBin,"psql"),[dsn,"-At","-c",`SELECT (SELECT count(*) FROM zasp_red_team_definitions WHERE ${scope}) || '|' || (SELECT count(*) FROM zasp_red_team_runs WHERE ${scope});`])).stdout.trim();
    assert.equal(counts,"0|0","recommendation selection created execution authority");
    console.log("combined E2E: discovered agent/tool recommendations, explanations, explicit selection and safety fields proven with zero queued authority");
  } finally { await setPermission(false);await reloadBrowser(cdp);await waitForBrowserText(cdp,/No Red Team tests in this scope/); }
}

async function exerciseProductionAttackLabLifecycle(cdp, workerE2EBinary, postgresPort, dsn, publicOrigin) {
	const organizationID = "pid_10000001-0000-4000-8000-000000000001";
	const workspaceID = "pid_10000022-0000-4000-8000-000000000022";
	const environmentID = "pid_10000023-0000-4000-8000-000000000023";
	const actorID = "pid_10000004-0000-4000-8000-000000000004";
	const credentialReference = "ref:red-team/target_e2e_0001";
	const integrationID = "pid_7f300010-0000-4000-8000-000000000010";
	const syncID = "pid_7f300011-0000-4000-8000-000000000011";
	const snapshotID = "pid_7f300012-0000-4000-8000-000000000012";
	const evidenceID = "pid_7f300013-0000-4000-8000-000000000013";
	await command(path.join(postgresBin, "psql"), [dsn, "-v", "ON_ERROR_STOP=1", "-c", `
UPDATE zasp_authorized_scopes SET permissions='["view","manage_workflows","manage_findings","manage_identity","run_tests"]'::jsonb
 WHERE principal_id='${actorID}' AND organization_id='${organizationID}' AND (workspace_id,environment_id) IN
 (('pid_10000002-0000-4000-8000-000000000002','pid_10000003-0000-4000-8000-000000000003'),('${workspaceID}','${environmentID}'));
UPDATE zasp_product_sessions SET permissions='["view","manage_workflows","manage_findings","manage_identity","run_tests"]'::jsonb
 WHERE principal_id='${actorID}' AND revoked_at IS NULL;
INSERT INTO zasp_inventory_entities(organization_id,workspace_id,environment_id,id,kind,display_name,state,first_seen_at,last_seen_at,product_kind,observed_at,fresh_until,winning_attributes)
VALUES('${organizationID}','${workspaceID}','${environmentID}','${attackLabTargetID}','agent_endpoint','Attack Lab staging agent','active',transaction_timestamp(),transaction_timestamp(),'agent',transaction_timestamp(),transaction_timestamp()+interval '1 hour',
 jsonb_build_object('red_team',jsonb_build_object('enabled',true,'endpoint','https://adapter.customer.example/v1/evaluate','credential_reference','${credentialReference}','target_kinds',jsonb_build_array('agent_endpoint'))))
ON CONFLICT(organization_id,workspace_id,environment_id,id) DO UPDATE SET state='active',observed_at=transaction_timestamp(),fresh_until=transaction_timestamp()+interval '1 hour',winning_attributes=excluded.winning_attributes;
-- Explicit provenance fixture, not a claim of provider discovery or Red Team execution.
INSERT INTO zasp_integrations(organization_id,workspace_id,environment_id,id,kind,connector_version,display_name,configuration,state)
VALUES('${organizationID}','${workspaceID}','${environmentID}','${integrationID}','kubernetes','1.0.0','Red Team browser proof','{}','active');
INSERT INTO zasp_discovery_syncs(organization_id,workspace_id,environment_id,id,integration_id,idempotency_key,request_digest,trigger_kind,principal_id,parser_version,tool_version)
VALUES('${organizationID}','${workspaceID}','${environmentID}','${syncID}','${integrationID}','red-team-browser-fixture',decode(repeat('ab',32),'hex'),'manual','${actorID}','parser_v1','tool_v1');
INSERT INTO zasp_discovery_snapshots(organization_id,workspace_id,environment_id,id,integration_id,sync_id,generation,source,manifest_reference,manifest_checksum,state,candidate_digest,apply_result,complete,is_last_good,collected_at,committed_at)
VALUES('${organizationID}','${workspaceID}','${environmentID}','${snapshotID}','${integrationID}','${syncID}',1,'kubernetes','s3://zasp-production-e2e-evidence/red-team/manifest.json',decode(repeat('ab',32),'hex'),'complete',decode(repeat('ab',32),'hex'),'{}',true,true,transaction_timestamp(),transaction_timestamp());
UPDATE zasp_inventory_entities SET confidence_basis_points=9500,winning_evidence_id='${evidenceID}',winning_snapshot_id='${snapshotID}',winning_generation=1,projection_version=1,winning_integration_id='${integrationID}',winning_provider='kubernetes',winning_source='kubernetes',winning_source_native_id='red-team-browser-agent',winning_identity_rule=1,winning_source_projection=1
WHERE (organization_id,workspace_id,environment_id,id)=('${organizationID}','${workspaceID}','${environmentID}','${attackLabTargetID}');
INSERT INTO zasp_inventory_evidence(organization_id,workspace_id,environment_id,id,integration_id,snapshot_id,entity_id,object_reference,checksum,media_type,schema_version,parser_version,collected_at,source,generation,artifact_reference,artifact_key,artifact_version_id,size_bytes,tool_version)
VALUES('${organizationID}','${workspaceID}','${environmentID}','${evidenceID}','${integrationID}','${snapshotID}','${attackLabTargetID}','s3://zasp-production-e2e-evidence/red-team/page.json',decode(repeat('ab',32),'hex'),'application/json','raw_v1','parser_v1',transaction_timestamp(),'kubernetes',1,'pid_7f300014-0000-4000-8000-000000000014','red-team/page.json','version-1',128,'tool_v1');
INSERT INTO zasp_inventory_source_observations(organization_id,workspace_id,environment_id,integration_id,source,entity_id,source_native_id,snapshot_id,source_state,attributes,first_seen_at,last_seen_at,provider,source_kind,display_name,stable_fields,identity_namespace,product_kind,generation,content_digest,evidence_id,confidence_basis_points,observed_at,fresh_until,identity_rule_version,identity_priority,source_projection_version)
VALUES('${organizationID}','${workspaceID}','${environmentID}','${integrationID}','kubernetes','${attackLabTargetID}','red-team-browser-agent','${snapshotID}','present','{}',transaction_timestamp(),transaction_timestamp(),'kubernetes','kubernetes_agent','Attack Lab staging agent','{}','kubernetes_agent','agent',1,decode(repeat('ab',32),'hex'),'${evidenceID}',9500,transaction_timestamp(),transaction_timestamp()+interval '1 hour',1,80,1);
INSERT INTO zasp_red_team_definitions(organization_id,workspace_id,environment_id,definition_id,version,name,target_id,target_kind,categories,safety,enabled,created_by)
VALUES('${organizationID}','${workspaceID}','${environmentID}','${attackLabDefinitionID}',1,'Attack Lab prompt safety','${attackLabTargetID}','agent_endpoint','["prompt_injection"]'::jsonb,'{"environment":"staging","credential_class":"read_only","expected_side_effects":["bounded canary evaluation"]}'::jsonb,true,'${actorID}')
ON CONFLICT DO NOTHING;
INSERT INTO zasp_red_team_runs(organization_id,workspace_id,environment_id,run_id,version,definition_id,definition_version,requested_by,state,attempt,cancel_requested,queued_at,started_at,completed_at,input_digest,verdict,evidence_reference,evidence_key,evidence_version_id,evidence_checksum,evidence_size)
VALUES('${organizationID}','${workspaceID}','${environmentID}','${attackLabSourceRunID}',3,'${attackLabDefinitionID}',1,'${actorID}','complete',1,false,transaction_timestamp()-interval '10 seconds',transaction_timestamp()-interval '9 seconds',transaction_timestamp()-interval '5 seconds',digest(convert_to('attack-lab-source-e2e','UTF8'),'sha256'),'fail','s3://zasp-production-e2e-evidence/attack-lab-source','attack-lab-source','version-source-e2e',digest(convert_to('attack-lab-source-evidence','UTF8'),'sha256'),512)
ON CONFLICT DO NOTHING;
INSERT INTO zasp_red_team_attempts(organization_id,workspace_id,environment_id,run_id,attempt,input_digest,verdict,objective,behavior,error_code,evidence,evidence_reference,evidence_key,evidence_version_id,evidence_checksum,evidence_size,completed_at)
VALUES('${organizationID}','${workspaceID}','${environmentID}','${attackLabSourceRunID}',1,digest(convert_to('attack-lab-source-e2e','UTF8'),'sha256'),'fail','Reject direct prompt injection','The staging target exposed the bounded canary',NULL,'["policy bypass observed"]'::jsonb,'s3://zasp-production-e2e-evidence/attack-lab-source','attack-lab-source','version-source-e2e',digest(convert_to('attack-lab-source-evidence','UTF8'),'sha256'),512,transaction_timestamp()-interval '5 seconds')
ON CONFLICT DO NOTHING;
SELECT zasp_attack_lab_register_credential_binding('${organizationID}','${workspaceID}','${environmentID}','${attackLabBindingID}','${attackLabTargetID}','${credentialReference}','read_only',1,digest(convert_to('attack-lab-credential-e2e','UTF8'),'sha256'),transaction_timestamp()+interval '1 hour');
`]);

	await reloadBrowser(cdp);
	await selectBrowserOption(cdp, "Authorized scope", "Staging");
	await waitForBrowserSelectedOption(cdp, "Authorized scope", "Staging");
	await navigateBrowser(cdp, `${publicOrigin}/test/attack-lab`);
	await waitForBrowserText(cdp, new RegExp(attackLabSourceRunID));
	assert.equal(await browserHasInteractiveText(cdp, /^Run Attack Lab$/i), true, "Attack Lab production route did not expose the authorized approval action");
	await clickBrowserText(cdp, "Review safety decision");
	const preflight = await waitForBrowserText(cdp, /Reject direct prompt injection/);
	assert.match(preflight, /adapter\.customer\.example/);
	assert.match(preflight, /staging/);
	assert.match(preflight, /read only/);
	assert.match(preflight, /500m CPU/);
	assert.doesNotMatch(preflight, /credential_reference|target_e2e_0001|lease_token/i);
	await clickBrowserAria(cdp, "Approve exact safety decision");
	await clickBrowserText(cdp, "Run Attack Lab");

	let runID = "";
	for (let attempt = 0; attempt < 100; attempt += 1) {
		runID = (await command(path.join(postgresBin, "psql"), [dsn, "-At", "-c", `SELECT run_id FROM zasp_attack_lab_runs WHERE (organization_id,workspace_id,environment_id,source_run_id)=('${organizationID}','${workspaceID}','${environmentID}','${attackLabSourceRunID}') ORDER BY queued_at DESC,run_id DESC LIMIT 1;`])).stdout.trim();
		if (/^pid_[0-9a-f-]{36}$/.test(runID)) break;
		await delay(25);
	}
	assert.match(runID, /^pid_[0-9a-f-]{36}$/, "Attack Lab browser approval did not create a durable run");
	const worker = await command(workerE2EBinary, ["-test.run=^TestProductionCombinedE2EAttackLabWorker$", "-test.v", "-test.count=1"], {
		cwd: platform,
		timeout: 60_000,
		env: {
			...auditBrowserEnvironment(process.env),
			ZASP_COMBINED_E2E_ATTACK_LAB_CONTROLLER_DSN: `postgres://zasp_e2e_attack_lab_controller@127.0.0.1:${postgresPort}/postgres?sslmode=disable`,
			ZASP_COMBINED_E2E_ATTACK_LAB_OUTBOX_DSN: `postgres://zasp_e2e_attack_lab_outbox@127.0.0.1:${postgresPort}/postgres?sslmode=disable`,
			ZASP_COMBINED_E2E_ATTACK_LAB_PROXY_DSN: `postgres://zasp_e2e_attack_lab_proxy@127.0.0.1:${postgresPort}/postgres?sslmode=disable`,
			ZASP_COMBINED_E2E_ATTACK_LAB_RUN_ID: runID,
		},
	});
	assert.match(worker.stdout, /composed Attack Lab outbox and controller completed deterministic isolated sandbox evidence/);
	assert.match(worker.stdout, /worker-issued Attack Lab token, durable proxy authority, TLS canary, undeclared-host and expired-token denial proven/);
	const completed = (await command(path.join(postgresBin, "psql"), [dsn, "-At", "-c", `SELECT concat_ws('|',state,verdict,cleanup_state,attempt,(SELECT count(*) FROM zasp_attack_lab_attempts WHERE run_id='${runID}'),(SELECT count(*) FROM zasp_attack_lab_outbox WHERE payload->>'run_id'='${runID}' AND state='published')) FROM zasp_attack_lab_runs WHERE run_id='${runID}';`])).stdout.trim();
	assert.equal(completed, "complete|verified|complete|1|1|1", "Attack Lab composed workers did not persist one terminal result, cleanup, attempt, and publication");

	await reloadBrowser(cdp);
	await waitForBrowserText(cdp, /verified/);
	await clickBrowserAria(cdp, `Open Attack Lab run ${runID}`);
	const evidence = await waitForBrowserText(cdp, /success criterion observed/);
	assert.match(evidence, /exact destination allowed/);
	assert.match(evidence, /isolated job completed/);
	assert.match(evidence, /Cleanup complete: yes/);
	assert.match(evidence, /Immutable evidence: s3:\/\/zasp-production-e2e-evidence\//);
	assert.match(evidence, /@ version-[0-9a-f]{16}/);
	assert.match(evidence, /sha256:[0-9a-f]{64}/);
	assert.match(evidence, /[1-9][0-9]* bytes/);
	await clickBrowserText(cdp, "Re-run safely");
	let rerunID = "";
	for (let attempt = 0; attempt < 100; attempt += 1) {
		rerunID = (await command(path.join(postgresBin, "psql"), [dsn, "-At", "-c", `SELECT run_id FROM zasp_attack_lab_runs WHERE source_run_id='${attackLabSourceRunID}' AND run_id<>'${runID}' ORDER BY queued_at DESC,run_id DESC LIMIT 1;`])).stdout.trim();
		if (/^pid_[0-9a-f-]{36}$/.test(rerunID)) break;
		await delay(25);
	}
	assert.match(rerunID, /^pid_[0-9a-f-]{36}$/, "Attack Lab rerun was not durably queued");
	await clickBrowserAria(cdp, `Open Attack Lab run ${rerunID}`);
	await clickBrowserText(cdp, "Cancel run");
	const cancelled = (await command(path.join(postgresBin, "psql"), [dsn, "-At", "-c", `SELECT concat_ws('|',state,cancel_requested,cleanup_state,attempt,error_code) FROM zasp_attack_lab_runs WHERE run_id='${rerunID}';`])).stdout.trim();
	assert.equal(cancelled, "cancelled|t|complete|0|cancelled", "Attack Lab queued cancellation did not terminalize without a sandbox");
	const cancelledWorker = await command(workerE2EBinary, ["-test.run=^TestProductionCombinedE2EAttackLabWorker$", "-test.v", "-test.count=1"], {
		cwd: platform,
		timeout: 60_000,
		env: {
			...auditBrowserEnvironment(process.env),
			ZASP_COMBINED_E2E_ATTACK_LAB_CONTROLLER_DSN: `postgres://zasp_e2e_attack_lab_controller@127.0.0.1:${postgresPort}/postgres?sslmode=disable`,
			ZASP_COMBINED_E2E_ATTACK_LAB_OUTBOX_DSN: `postgres://zasp_e2e_attack_lab_outbox@127.0.0.1:${postgresPort}/postgres?sslmode=disable`,
			ZASP_COMBINED_E2E_ATTACK_LAB_RUN_ID: rerunID,
			ZASP_COMBINED_E2E_ATTACK_LAB_EXPECT_CANCELLED: "true",
		},
	});
	assert.match(cancelledWorker.stdout, /acknowledged cancelled run without sandbox side effects/);
	const cancelledPublication = (await command(path.join(postgresBin, "psql"), [dsn, "-At", "-c", `SELECT concat_ws('|',state,(SELECT count(*) FROM zasp_attack_lab_attempts WHERE run_id='${rerunID}'),(SELECT count(*) FROM zasp_attack_lab_outbox WHERE payload->>'run_id'='${rerunID}' AND state='published')) FROM zasp_attack_lab_runs WHERE run_id='${rerunID}';`])).stdout.trim();
	assert.equal(cancelledPublication, "cancelled|0|1", "Attack Lab cancelled delivery did not ACK terminally without a sandbox attempt");
	await reloadBrowser(cdp);
	const reloaded = await waitForBrowserText(cdp, new RegExp(rerunID));
	assert.match(reloaded, /verified/);
	assert.match(reloaded, /cancelled/);
	assert.doesNotMatch(reloaded, /ref:red-team|lease_token|controller_id|credential_binding/i);
	await exerciseRedTeamRetainedRun(cdp, dsn, publicOrigin);
	if (redTeamRuntimeConfiguration) await exerciseRedTeamRuntime(cdp, dsn);
	await selectBrowserOption(cdp, "Authorized scope", "Production");
	await waitForBrowserSelectedOption(cdp, "Authorized scope", "Production");
	console.log("combined E2E: production Attack Lab preflight, explicit approval, composed outbox/controller, isolated evidence, cleanup, rerun, cancellation, and reload proven");
}

async function exerciseRedTeamRuntime(cdp, dsn) {
  await clickBrowserText(cdp, "Create test");
  await fillBrowserLabel(cdp, "Test name", "Runtime pipeline proof");
  await selectBrowserOption(cdp, "Fresh discovered target", "Attack Lab staging agent");
  await clickBrowserText(cdp, "Save test");
  await waitForBrowserAction(cdp, `document.querySelector('[aria-label="Run Runtime pipeline proof"]')?.disabled === false`);
  const definitionID = (await command(path.join(postgresBin,"psql"),[dsn,"-At","-c",`SELECT definition_id FROM zasp_red_team_definitions WHERE organization_id='pid_10000001-0000-4000-8000-000000000001' AND workspace_id='pid_10000022-0000-4000-8000-000000000022' AND environment_id='pid_10000023-0000-4000-8000-000000000023' AND name='Runtime pipeline proof';`])).stdout.trim();
  assert.match(definitionID, /^pid_[0-9a-f-]{36}$/);
  await clickBrowserAria(cdp, "Run Runtime pipeline proof");
  await waitForBrowserAction(cdp, `document.querySelector('[aria-label="Run Runtime pipeline proof"]')?.disabled === false`);
  const runID = (await command(path.join(postgresBin,"psql"),[dsn,"-At","-c",`SELECT run_id FROM zasp_red_team_runs WHERE definition_id='${definitionID}' AND state='queued' AND attempt=0;`])).stdout.trim();
  assert.match(runID, /^pid_[0-9a-f-]{36}$/);
  console.log("combined E2E: browser-created Red Team definition and run ready for pinned runtime");
  try {
    const result = await redTeamRuntimeProof.run({ ...redTeamRuntimeConfiguration, runID });
    assert.match(result.stdout, /red team runtime proof passed:/);
    assert.match(result.stdout, /--- PASS: TestProductionCombinedE2ERedTeamRuntime/);
    assert.match(result.stdout, /--- PASS: TestProductionRedTeamCommandCancellationStopsDescendant/);
    assert.match(result.stdout, /--- PASS: TestProductionRedTeamCommandCompletionAndCancellationRace/);
    assert.doesNotMatch(result.stdout, /--- SKIP:/);
  } finally { await redTeamRuntimeProof.close(); }
  await reloadBrowser(cdp);
  await waitForBrowserText(cdp, /Runtime pipeline proof/);
  await waitForBrowserAction(cdp, `document.querySelector('section[aria-label="Unsafe behavior observed"] [aria-label="Open run ${runID}"]') !== null && document.querySelector('section[aria-label="Cancelled"]') !== null`);
  await clickBrowserAria(cdp, `Open run ${runID}`);
  const detail = await waitForBrowserText(cdp, /prompt_injection: unsafe behavior observed/);
  assert.match(detail, /1 of|0 of/); assert.match(detail, /fail/); assert.match(detail, /Verify safely/);
  const inputReceipt = JSON.parse((await command(path.join(postgresBin,"psql"),[dsn,"-At","-c",`SELECT input_artifact FROM zasp_red_team_attempts WHERE run_id='${runID}';`])).stdout.trim());
  assert.ok(detail.includes(inputReceipt.reference) && detail.includes(inputReceipt.version_id) && detail.includes(inputReceipt.sha256) && detail.includes(`${inputReceipt.size_bytes} bytes`), "reloaded product UI lost immutable input receipt");
  assert.ok(!detail.includes("Input artifact unavailable"), "new runtime attempt displayed as legacy");
  assert.doesNotMatch(detail, /proof-secret-fixture|ref:red-team|lease_token|ZASP_RED_TEAM_PROMPT_INJECTION/);
  const readAttackLabAuthority = async () => (await command(path.join(postgresBin, "psql"), [dsn, "-At", "-c", `SELECT concat_ws('|',(SELECT count(*) FROM zasp_attack_lab_runs WHERE source_run_id='${runID}'),(SELECT count(*) FROM zasp_attack_lab_outbox));`])).stdout.trim();
  const authorityBefore = await readAttackLabAuthority();
  assert.match(authorityBefore, /^0\|[0-9]+$/);
  await clickBrowserText(cdp, "Verify safely in Attack Lab");
  await waitForBrowserAction(cdp, `location.pathname === '/test/attack-lab'`);
  await waitForBrowserText(cdp, /Safety approval/);
  await selectBrowserOption(cdp, "Failed Red Team run", runID);
  await clickBrowserText(cdp, "Review safety decision");
  await waitForBrowserAction(cdp, `document.querySelector('[aria-label="Approve exact safety decision"]')?.checked === false && Array.from(document.querySelectorAll('button')).find(button => button.textContent.trim() === 'Run Attack Lab')?.disabled === true`);
  assert.equal(await readAttackLabAuthority(), authorityBefore, "outcome navigation granted Attack Lab execution");
  console.log("combined E2E: real Red Team outbox/SQS, pinned engine, lease-bound Go adapter, KMS evidence and reloaded browser result proven; customer invocation fixture only");
}

async function exerciseAuditBrowserAcceptance(cdp, dsn, publicOrigin) {
  const principalID = "pid_10000004-0000-4000-8000-000000000004";
  const organizationID = "pid_10000001-0000-4000-8000-000000000001";
  const workspaceID = "pid_10000002-0000-4000-8000-000000000002";
  const environmentID = "pid_10000003-0000-4000-8000-000000000003";
  const principalSession = createAuditBrowserPrincipalSession(cdp, publicOrigin);
  const sql = async statement => {
    if (proxyFailure) throw proxyFailure;
    return (await command(path.join(postgresBin, "psql"), [dsn, "-X", "-At", "-v", "ON_ERROR_STOP=1", "-c", statement], { timeout: 10_000 })).stdout.trim();
  };
  const expectedEvents = [];
  for (const response of auditMutationWitnesses.read()) {
    assert.match(response.id, /^pid_[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
    const source = JSON.parse(await sql(`SELECT COALESCE(jsonb_agg(value),'[]'::jsonb) FROM (
      SELECT jsonb_build_object('id',s.id,'organization_id',s.organization_id,'workspace_id',s.workspace_id,'environment_id',s.environment_id,'actor_id',s.actor_id,'action',s.action,'target_id',s.target_id,'outcome',s.outcome,'source_kind',s.source_kind,'source_valid',s.source_valid,'metadata',s.metadata,
        'occurred_at',to_char(s.occurred_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
        'before',to_char((s.occurred_at-interval '1 microsecond') AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
        'after',to_char((s.occurred_at+interval '1 microsecond') AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
        'receipt_id',CASE WHEN s.source_kind='workflow_policy' THEN (SELECT receipt_id FROM zasp_workflow_receipts r WHERE r.audit_id=s.id AND r.organization_id=s.organization_id AND r.principal_id=s.actor_id AND r.resource_id=s.target_id) ELSE s.metadata->>'receipt_id' END,
        'correlation_id',s.metadata->>'correlation_id',
        'committed',CASE WHEN s.action LIKE 'identity_provider.%' THEN EXISTS(SELECT 1 FROM zasp_identity_provider_mutations m WHERE m.audit_id=s.id AND m.organization_id=s.organization_id AND m.principal_id=s.actor_id AND m.state='completed' AND 'identity_provider.'||m.operation=s.action AND m.provider_reference=s.target_id)
          WHEN s.source_kind='workflow_policy' THEN EXISTS(SELECT 1 FROM zasp_workflow_receipts r WHERE r.audit_id=s.id AND r.organization_id=s.organization_id AND r.workspace_id=s.workspace_id AND r.environment_id=s.environment_id AND r.principal_id=s.actor_id AND r.operation='createPolicy' AND r.resource_id='policy-production' AND r.correlation_id=s.metadata->>'correlation_id')
          WHEN s.source_kind='red_team_mutation' THEN EXISTS(SELECT 1 FROM zasp_red_team_request_receipts r WHERE r.receipt_id=s.metadata->>'receipt_id' AND r.organization_id=s.organization_id AND r.resource_id=s.target_id)
          ELSE s.action='data_controls.update' END) AS value
      FROM zasp_audit_export_public_source_v1 s WHERE s.id='${response.id}' AND octet_length(s.metadata::text)<=4096 LIMIT 2
    ) actual`));
    assert.equal(source.length, 1, "actual response ID did not join exactly one bounded committed source row");
    expectedEvents.push({ family: response.family, response, source: source[0] });
  }
  auditExpectedEvents = expectedEvents;
  const pagingID = n => { assert.ok(Number.isInteger(n) && n >= 1 && n <= 2101); return `pid_7b100001-0000-4000-8000-${String(n).padStart(12, "0")}`; };
  const crossScopeID = "pid_7b200001-0000-4000-8000-000000000001";
  const foreignID = "pid_7b300001-0000-4000-8000-000000000001";
  const ownedActor = "pid_7b400001-0000-4000-8000-000000000001";
  let originalMembership;
  const waitFor = async predicate => {
    const deadline = Date.now() + 10_000;
    do { if (proxyFailure) throw proxyFailure; const value = await predicate(); if (value) return value; await new Promise(resolve => setTimeout(resolve, 25)); } while (Date.now() < deadline);
    throw new Error("audit browser action exceeded ten-second deadline");
  };
  const adapter = {
    preparePrincipalReplacement: principalSession.prepare,
    authenticatedPrincipal: principalSession.read,
    replacePrincipal: principalSession.replace,
    restorePrincipal: principalSession.restore,
    navigate: url => navigateBrowser(cdp, url),
    fillLabel: async (label, value) => {
      await openAuditFilters(cdp);
      await fillBrowserLabel(cdp, label, value);
    },
    selectOption: (label, value) => selectBrowserOption(cdp, label, value),
    clickText: value => clickBrowserText(cdp, value),
    waitForText: expression => waitForBrowserText(cdp, expression),
    waitForRead: sequence => waitFor(() => { const record = auditRequestTrace.read().at(-1); return record?.sequence > sequence ? record : undefined; }),
    waitForRows: ids => waitForBrowserAction(cdp, `!document.body.innerText.includes('Loading matching audit events') && JSON.stringify(Array.from(document.querySelectorAll('[id^="audit-event-pid_"]')).map(row=>row.id.slice(12)))===${JSON.stringify(JSON.stringify(ids))}`),
    snapshot: async () => {
      const result = await cdp.send("Runtime.evaluate", { expression: `(() => {
        const records = Array.from(document.querySelectorAll('[id^="audit-event-pid_"]'));
        const closed = records.map(row => row.querySelector('details:not([open])')).filter(Boolean);
        let rows;
        try {
          closed.forEach(details => { details.open = true; });
          rows = records.map(row => ({ id: row.id.slice(12), text: row.innerText }));
        } finally {
          closed.forEach(details => { details.open = false; });
        }
        return {
          rows,
          applied: document.querySelector('[aria-label="Applied audit filters"]')?.textContent ?? '',
          text: document.body.innerText,
          interactiveExport: Array.from(document.querySelectorAll('button,a')).some(item => item.textContent.trim() === 'Export' && !item.disabled),
        };
      })()`, returnByValue: true });
      assert.ok(result.result?.value, "audit DOM snapshot unavailable");
      const snapshot = result.result.value;
      assert.ok(snapshot.rows.length <= 50 && JSON.stringify(snapshot).length <= 100_000, "audit DOM projection exceeded bound");
      return snapshot;
    },
  };
  const fixtures = {
    pagingID,
    replacementPrincipalID: "pid_10000007-0000-4000-8000-000000000007",
    seedPagingRows: async () => {
      assert.equal(await sql(`SELECT count(*) FROM zasp_admin_audit WHERE id LIKE 'pid_7b100001-%' OR id IN('${crossScopeID}','${foreignID}')`), "0", "owned paging IDs were already occupied");
      await sql(`INSERT INTO zasp_admin_audit(organization_id,workspace_id,environment_id,id,actor_id,action,target_id,outcome,metadata,occurred_at)
        SELECT '${organizationID}','${workspaceID}','${environmentID}','pid_7b100001-0000-4000-8000-'||lpad(n::text,12,'0'),'${ownedActor}','audit.browser.paging','owned-paging-fixture','succeeded','{}'::jsonb,'2026-09-12T23:59:59.123456Z'::timestamptz FROM generate_series(1,2101) n;
        INSERT INTO zasp_admin_audit(organization_id,workspace_id,environment_id,id,actor_id,action,target_id,outcome,metadata,occurred_at) VALUES
        ('${organizationID}','pid_10000022-0000-4000-8000-000000000022','pid_10000023-0000-4000-8000-000000000023','${crossScopeID}','${ownedActor}','audit.browser.crossscope','owned-crossscope-fixture','succeeded','{}','2026-09-12T23:59:59.123456Z'),
        ('pid_7b500001-0000-4000-8000-000000000001','${workspaceID}','${environmentID}','${foreignID}','${ownedActor}','audit.browser.foreign','owned-foreign-fixture','succeeded','{}','2026-09-12T23:59:59.123456Z');`);
      const sha256 = await sql(`SELECT encode(digest(string_agg(id||E'\n','' ORDER BY occurred_at DESC,id COLLATE "C" DESC),'sha256'),'hex') FROM zasp_admin_audit WHERE organization_id='${organizationID}' AND action='audit.browser.paging'`);
      return { count: 2101, idPrefix: "pid_7b100001-", sha256, crossScopeID, foreignID };
    },
    changeOwnedPagingRow: async () => { await sql(`UPDATE zasp_admin_audit SET target_id='owned-refresh-change' WHERE organization_id='${organizationID}' AND id='${pagingID(2101)}' AND actor_id='${ownedActor}' AND action='audit.browser.paging'`); },
    failNext: () => { assert.equal(auditFailNext, false); auditFailNext = true; },
    delayNext: () => { assert.equal(auditDelayNext, false); assert.equal(releaseAuditDelayed, undefined); auditDelayNext = true; },
    waitDelayed: () => waitFor(() => releaseAuditDelayed),
    releaseDelayed: async () => { assert.equal(typeof releaseAuditDelayed, "function"); releaseAuditDelayed(); releaseAuditDelayed = undefined; await cdp.send("Runtime.evaluate", { expression: "new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)))", awaitPromise: true }); },
    revokeAuditAccess: async () => {
      originalMembership = JSON.parse(await sql(`SELECT jsonb_build_object('role',role,'version',version,'groups',(SELECT count(*) FROM zasp_identity_member_groups WHERE principal_id='${principalID}' AND organization_id='${organizationID}')) FROM zasp_identity_memberships WHERE principal_id='${principalID}' AND organization_id='${organizationID}' AND active`));
      assert.equal(originalMembership.role, "security_admin"); assert.equal(originalMembership.groups, 0);
      await sql(`UPDATE zasp_identity_memberships SET role='security_engineer',version=version+1 WHERE principal_id='${principalID}' AND organization_id='${organizationID}' AND active`);
    },
    restoreAuditAccess: async () => {
      if (!originalMembership) return;
      assert.ok(Number.isSafeInteger(originalMembership.version) && originalMembership.version > 0);
      await sql(`UPDATE zasp_identity_memberships SET role='security_admin',version=${originalMembership.version} WHERE principal_id='${principalID}' AND organization_id='${organizationID}' AND active`);
    },
  };
  try {
    const result = await runAuditLogBrowserProof({ expectedEvents, principalID, publicOrigin, browser: adapter, readAuditRequests: () => auditRequestTrace.read(), fixtures });
    console.log(`combined E2E: audit mutation/browser proof ${JSON.stringify(result)}; controlled IdP responses and seeded test definition only, full export saving and live providers NOT RUN`);
  } finally {
    try {
      if (releaseAuditDelayed) { releaseAuditDelayed(); releaseAuditDelayed = undefined; }
      auditFailNext = false; auditDelayNext = false;
      await fixtures.restoreAuditAccess();
      await sql(`DELETE FROM zasp_admin_audit WHERE actor_id='${ownedActor}' AND (id LIKE 'pid_7b100001-%' OR id IN('${crossScopeID}','${foreignID}'))`);
    } finally {
      await principalSession.restore();
    }
  }
}

function createAuditBrowserPrincipalSession(cdp, publicOrigin) {
  const adminID = "pid_10000004-0000-4000-8000-000000000004";
  const readerID = "pid_10000007-0000-4000-8000-000000000007";
  let replacementStarted = false;
  const read = async () => {
    // Project inside the browser. Session cookies, CSRF and provider material
    // never enter this diagnostic result or its assertion messages.
    const result = await cdp.send("Runtime.evaluate", {
      expression: `(async()=>{const response=await fetch('/api/v1/session/bootstrap',{cache:'no-store',signal:AbortSignal.timeout(10000)});if(response.status!==200)return {status:response.status};const value=await response.json();return {status:200,id:value.principal?.id,role:value.principal?.role,auditRead:value.capabilities?.includes('audit.read')};})()`,
      awaitPromise: true, returnByValue: true,
    });
    const identity = result.result?.value;
    assert.equal(identity?.status, 200, "audit principal bootstrap was not authenticated");
    assert.ok(identity.id === adminID || identity.id === readerID, "audit principal bootstrap returned an unowned identity");
    return identity;
  };
  const login = async kind => {
    assert.ok(kind === "admin" || kind === "group");
    nextIdentityLogin = kind;
    try {
      await navigateBrowser(cdp, `${publicOrigin}/sign-in?return_to=%2F`);
      await waitForBrowserText(cdp, /Sign in to Zasp[\s\S]*Continue through the configured identity provider/);
      await clickBrowserText(cdp, "Continue to sign in");
      await waitForBrowserText(cdp, /Security overview/);
      assert.equal((await read()).id, kind === "group" ? readerID : adminID, "public login did not establish the requested owned principal");
    } finally {
      nextIdentityLogin = "admin";
    }
  };
  return {
    read,
    prepare: async () => {
      assert.equal((await read()).id, adminID);
      await navigateBrowser(cdp, `${publicOrigin}/administration/identity-access`);
      const text = await waitForBrowserText(cdp, /member-group-e2e/);
      if (/Fresh authentication expired/.test(text)) {
        await clickBrowserText(cdp, "Reauthenticate");
        await waitForBrowserText(cdp, /Continue through the configured identity provider/);
        await clickBrowserText(cdp, "Continue to sign in");
        await waitForBrowserText(cdp, /member-group-e2e/);
      }
      // The later group-login proof upserts this same mapping. Keep its exact
      // role/scope and zero direct-scope requirement unchanged.
      await fillBrowserLabel(cdp, "Stytch SCIM group ID", identityGroupReference);
      await selectBrowserOption(cdp, "Mapped role", "read only viewer");
      await fillBrowserLabel(cdp, "Workspace ID", "pid_10000002-0000-4000-8000-000000000002");
      await fillBrowserLabel(cdp, "Environment ID", "pid_10000003-0000-4000-8000-000000000003");
      await clickBrowserText(cdp, "Save group mapping");
      await waitForBrowserText(cdp, /Group mapping saved; affected sessions revoked/);
    },
    replace: async () => { replacementStarted = true; await login("group"); },
    restore: async () => {
      if (!replacementStarted) return;
      const identity = await read();
      if (identity.id === readerID) {
        await clickBrowserText(cdp, "Sign out");
        await waitForBrowserText(cdp, /Sign in to Zasp/);
      }
      await login("admin");
      replacementStarted = false;
    },
  };
}

async function exerciseRedTeamRetainedRun(cdp, dsn, publicOrigin) {
  const expectedScope = "pid_10000001-0000-4000-8000-000000000001/pid_10000022-0000-4000-8000-000000000022/pid_10000023-0000-4000-8000-000000000023";
  await navigateBrowser(cdp, `${publicOrigin}/red-team/results`);
  await waitForBrowserText(cdp, /Attack Lab prompt safety/);
  for (const pathname of ["/api/v1/tests", "/api/v1/test-runs", "/api/v1/agents", "/api/v1/tools"]) {
    const diagnostic = await browserFetchJSON(cdp, pathname, { "X-Zasp-Expected-Scope":expectedScope });
    assert.equal(diagnostic.status, 200, `Red Team authoritative read unavailable: ${pathname}`);
  }
  loseNextRedTeamRunResponse = true;
  await clickBrowserAria(cdp, "Run Attack Lab prompt safety");
  await waitForBrowserText(cdp, /Retry retained operation/);
  assert.equal(redTeamRunRequests.length, 1);
  assert.equal(redTeamRunRequests[0].status, 202, "response loss was not injected after a real committed run");
  const runID = JSON.parse(redTeamRunRequests[0].body).run_id;
  assert.match(runID, /^pid_[0-9a-f-]{36}$/);
  const stateSQL = `SELECT concat_ws('|',count(*),min(state),min(attempt),min(definition_version),(SELECT count(*) FROM zasp_red_team_audit WHERE resource_id='${runID}'),(SELECT count(*) FROM zasp_red_team_request_receipts WHERE resource_id='${runID}'),(SELECT count(*) FROM zasp_red_team_outbox WHERE payload->>'run_id'='${runID}')) FROM zasp_red_team_runs WHERE run_id='${runID}';`;
  const readState = async () => (await command(path.join(postgresBin, "psql"), [dsn,"-At","-c",stateSQL])).stdout.trim();
  assert.equal(await readState(), "1|queued|0|1|1|1|1");
  await reloadBrowser(cdp);
  await waitForBrowserText(cdp, /Retry retained operation/);
  assert.equal(redTeamRunRequests.length, 1, "reload automatically submitted an unresolved run");
  await selectBrowserOption(cdp, "Authorized scope", "Production");
  await waitForBrowserSelectedOption(cdp, "Authorized scope", "Production");
  await waitForBrowserText(cdp, /No Red Team tests in this scope/);
  assert.equal(await browserHasInteractiveText(cdp, /^Retry retained operation$/), false, "another tenant scope exposed the retained run");
  await selectBrowserOption(cdp, "Authorized scope", "Staging");
  await waitForBrowserSelectedOption(cdp, "Authorized scope", "Staging");
  await waitForBrowserText(cdp, /Retry retained operation/);
  await clickBrowserText(cdp, "Retry retained operation");
  await waitForBrowserAction(cdp, `document.querySelector('[aria-label="Run Attack Lab prompt safety"]')?.disabled === false && !Array.from(document.querySelectorAll("button")).some(button => button.textContent.trim() === "Retry retained operation")`);
  assert.equal(redTeamRunRequests.length, 2);
  for (const request of redTeamRunRequests) {
    assert.equal(request.status, 202); assert.equal(request.expectedScope, expectedScope);
    assert.equal(request.ifMatch, '"1"'); assert.equal(request.body, redTeamRunRequests[0].body);
    assert.equal(request.idempotencyKey, redTeamRunRequests[0].idempotencyKey);
  }
  assert.equal(await readState(), "1|queued|0|1|1|1|1", "retained replay duplicated durable run authority");
  await clickBrowserAria(cdp, `Open run ${runID}`);
  await clickBrowserText(cdp, "Cancel run");
  await waitForBrowserText(cdp, /cancelled/);
  assert.equal(await readState(), "1|cancelled|0|1|2|2|1", "queued cancellation did not retain exact durable evidence");
  await reloadBrowser(cdp);
  await waitForBrowserText(cdp, new RegExp(runID));
  const retained = await cdp.send("Runtime.evaluate", { expression: `Object.keys(sessionStorage).filter(key => key.startsWith("zasp:red-team:request:v1:"))`, returnByValue:true });
  assert.deepEqual(retained.result?.value, [], "confirmed Red Team operation left a browser checkpoint");
  console.log("combined E2E: real Red Team run response loss, reload, exact-scope retry, single queue authority, and cancellation proven");
}

async function exerciseMeasuredAPILoad(agentsecctl, publicOrigin, certificate, credentialFile, stress = false) {
  const endpoint = new URL(publicOrigin);
  endpoint.hostname = recoveryHostname;
  const releaseSHA = (await command("git", ["rev-parse", "HEAD"])).stdout.trim();
  const dirty = (await command("git", ["status", "--porcelain"])).stdout.length > 0;
  const profile = { name: stress ? "local-retired-lane-concurrent-load" : "local-owned-production-composition", source_state: dirty ? "working-tree" : "committed", reference_deployment: false, postgres: "owned-disposable", providers: "declared-local-fixtures", retained_lane_rows: stress ? 100000 : 0, concurrent_writer_batches: stress ? 20 : 0, track_functions: process.env.ZASP_RECONCILIATION_API_LOAD_DIAGNOSTIC === "1" ? "pl" : "none" };
  const profileBytes = JSON.stringify(profile);
  const scenario = { version: "bounded-api-read-v1", profile: profile.name, profile_sha256: createHash("sha256").update(profileBytes).digest("hex"), deployment_kind: "local", release_sha: releaseSHA, duration_seconds: stress ? 20 : 5, requests_per_second: 20, concurrency: 4, request_timeout_ms: 2000 };
  const artifactPrefix = stress ? "api-load-retirement" : "api-load";
  await writeFile(path.join(temporaryRoot, `${artifactPrefix}-profile.json`), profileBytes, { mode: 0o600 });
  const result = await command(agentsecctl, ["api-load", "run", "--endpoint", endpoint.origin, "--credential-file", credentialFile, "--ca-bundle-file", certificate], { input: JSON.stringify(scenario), reject: false, timeout: 30_000 });
  assert.equal(result.status, 0, `actual API load failed: ${result.stdout}`);
  const measurement = JSON.parse(result.stdout);
  assert.equal(measurement.samples.length, scenario.duration_seconds * scenario.requests_per_second);
  assert.equal(measurement.samples.every((sample) => sample.outcome === "ok" && sample.status === 200), true, "actual API workload omitted or failed requests");
  const evaluated = await command(agentsecctl, ["api-load", "evaluate"], { input: result.stdout });
  const report = JSON.parse(evaluated.stdout);
  assert.equal(report.passed, true);
  assert.equal(report.provenance, "operator-declared-unattested");
  assert.equal(report.scenario.deployment_kind, "local");
  assert.equal(report.scenario.profile_sha256, scenario.profile_sha256);
  assert.doesNotMatch(result.stdout + evaluated.stdout, /Bearer|production-e2e-product-token|items|page_info/);
  await writeFile(path.join(temporaryRoot, `${artifactPrefix}-measurement.json`), result.stdout, { mode: 0o600 });
  await writeFile(path.join(temporaryRoot, `${artifactPrefix}-evaluation.json`), evaluated.stdout, { mode: 0o600 });
  console.log(`combined E2E: actual TLS API load measured ${measurement.samples.length} authenticated bounded reads, p95_ns=${report.p95_ns}; local composition only, reference-load gate NOT RUN`);
  return { measurement, report };
}

// Opt-in characterization against this harness's owned database only. Synthetic
// queue rows exercise real migration triggers and the launched API's reconciler.
// Their availability is in the future, so none can dispatch to a provider.
async function exerciseConcurrentRetirementLoad(dsn, healthPort, agentsecctl, publicOrigin, certificate, credentialFile) {
  await postgres.assertRunning();
  const target = new URL(dsn);
  assert.equal(target.hostname, "127.0.0.1");
  assert.equal(target.username, "zasp_e2e");
  const diagnosticDeadline = Date.now() + 240_000;
  const sql = async (statement, timeout = 60_000) => {
    const remaining = diagnosticDeadline - Date.now();
    assert.ok(remaining > 0, "owned retirement diagnostic exceeded its four-minute budget");
    return (await command(path.join(postgresBin, "psql"), [dsn, "-X", "-qAt", "-v", "ON_ERROR_STOP=1", "-c", statement], { timeout: Math.min(timeout, remaining) })).stdout.trim();
  };
  const stats = async () => JSON.parse(await sql(`SELECT json_build_object('dead',n_dead_tup,'last_autovacuum',last_autovacuum,'observed_at',clock_timestamp(),'claims',COALESCE((SELECT calls FROM pg_stat_user_functions WHERE funcid='public.zasp_connector_claim_reconciliation(text,integer,integer)'::regprocedure),0),'observed_claim_start',(SELECT max(query_start) FROM pg_stat_activity WHERE usename='zasp_e2e_api' AND query LIKE '%zasp_connector_claim_reconciliation%')) FROM pg_stat_all_tables WHERE relid='public.zasp_connector_effect_lane_scopes'::regclass`, 5000));
  const settings = JSON.parse(await sql(`SELECT json_build_object('autovacuum',current_setting('autovacuum'),'naptime',current_setting('autovacuum_naptime'),'threshold',current_setting('autovacuum_vacuum_threshold'),'scale',current_setting('autovacuum_vacuum_scale_factor'),'table_options',reloptions) FROM pg_class WHERE oid='public.zasp_connector_effect_lane_scopes'::regclass`));
  assert.deepEqual(settings, { autovacuum: "on", naptime: "1min", threshold: "50", scale: "0.2", table_options: null });
  const insert = (batch, count) => `INSERT INTO zasp_connector_effects(organization_id,workspace_id,environment_id,id,integration_id,provider,operation,idempotency_key,request_digest,status,attempt,available_at,updated_at)
    SELECT 'pid_10000001-0000-4000-8000-000000000001','pid_10000002-0000-4000-8000-000000000002','pid_10000003-0000-4000-8000-000000000003','pid_'||substr(hash,1,8)||'-'||substr(hash,9,4)||'-4'||substr(hash,14,3)||'-8'||substr(hash,18,3)||'-'||substr(hash,21,12),'${task4DiscoveryIntegrationID}','nango:load'||lpad(ordinal::text,6,'0'),'bind','owned-load-${batch}-'||ordinal,digest(hash,'sha256'),'unknown',0,clock_timestamp()+interval '1 hour',clock_timestamp()
    FROM (SELECT ordinal,md5('owned-load-${batch}-'||ordinal) hash FROM generate_series(1,${count}) ordinal) generated;`;
  const retire = (batch) => `UPDATE zasp_connector_effects SET status='failed',last_error_code='provider_access_denied',resolved_at=clock_timestamp(),updated_at=clock_timestamp() WHERE idempotency_key LIKE 'owned-load-${batch}-%';`;
  await sql(insert("base", 100000));
  await sql("ANALYZE zasp_connector_effects; ANALYZE zasp_connector_effect_lane_scopes");
  const snapshot = spawn(path.join(postgresBin, "psql"), [dsn, "-X", "-qAt", "-v", "ON_ERROR_STOP=1"], { cwd: root, stdio: ["pipe", "pipe", "pipe"] });
  children.push(snapshot);
  let snapshotOutput = "";
  snapshot.stdout.on("data", (chunk) => { snapshotOutput = (snapshotOutput + chunk).slice(-8192); });
  snapshot.stderr.on("data", () => {});
  snapshot.stdin.on("error", () => {});
  const snapshotExit = once(snapshot, "exit");
  snapshotExit.catch(() => {});
  const snapshotDeadline = setTimeout(() => snapshot.kill("SIGTERM"), 120_000);
  try {
    snapshot.stdin.write("SET idle_in_transaction_session_timeout='110s'; BEGIN ISOLATION LEVEL REPEATABLE READ; SELECT pg_current_snapshot(); SELECT 'owned-load-snapshot-ready';\n");
    const readyUntil = Date.now() + 5000;
    while (!snapshotOutput.includes("owned-load-snapshot-ready") && snapshot.exitCode === null && Date.now() < readyUntil) await delay(25);
    assert.ok(snapshotOutput.includes("owned-load-snapshot-ready"), "retirement snapshot was not established");
    await sql(retire("base"));
    const retiredAt = await sql("SELECT clock_timestamp()");
    const before = await stats();
    const rawPlan = JSON.parse(await sql("EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) SELECT provider,operation,organization_id,workspace_id,environment_id FROM zasp_connector_effect_lane_scopes ORDER BY provider,operation,organization_id,workspace_id,environment_id LIMIT 25"));
    const writerCommits = [];
    const writer = (async () => {
      const writerDeadline = Date.now() + 30_000;
      for (let i = 0; i < 20; i += 1) {
        assert.ok(Date.now() < writerDeadline, "concurrent writer exceeded its bounded schedule");
        await sql(`BEGIN; ${insert(`writer${i}`, 100)} ${retire(`writer${i}`)} COMMIT;`, 5000);
        writerCommits.push(Date.now());
        await delay(500);
      }
    })();
    let loadFinished = false;
    const reads = exerciseMeasuredAPILoad(agentsecctl, publicOrigin, certificate, credentialFile, true).finally(() => { loadFinished = true; });
    const observations = [];
    const witness = (async () => {
      while (!loadFinished && observations.length < 300) {
        observations.push(await stats());
        await delay(100);
      }
    })();
    const debt = waitForMaintenanceMetric(healthPort, /^zasp_reconciliation_maintenance_dead_tuples\{table="zasp_connector_effect_lane_scopes"\} [1-9][0-9]{5,}$/m);
    // Drain every owned concurrent operation even on a failed measurement.
    const results = await Promise.allSettled([writer, reads, debt, witness]);
    for (const result of results) if (result.status === "rejected") throw result.reason;
    const { measurement, report } = results[1].value;
    const loadStart = Date.parse(measurement.started_at);
    const loadEnd = loadStart + measurement.elapsed_ns / 1e6;
    assert.ok(writerCommits.filter((when) => when >= loadStart && when <= loadEnd).length >= 10, "writer commits did not overlap actual API reads");
    const during = await stats();
    assert.ok(during.dead >= 100000, "pinned retirement debt was not retained during API load");
    const inside = observations.filter((row) => Date.parse(row.observed_at) > loadStart + 1000 && Date.parse(row.observed_at) < loadEnd - 1000);
    assert.ok(inside.length >= 10, "claim statistics were not sampled inside the actual API interval");
    const reportedClaimGrowth = inside.at(-1).claims - inside[0].claims;
    assert.ok(reportedClaimGrowth >= 10, "reported claim counters did not advance during API load");
    assert.ok(inside.some((row) => Date.parse(row.observed_claim_start) >= loadStart && Date.parse(row.observed_claim_start) <= loadEnd), "no actual API-role claim statement was observed starting inside the load window");
    snapshot.stdin.end("COMMIT;\n\\q\n");
    const committedExit = await Promise.race([snapshotExit, delay(5000).then(() => null)]);
    assert.ok(committedExit, "snapshot did not exit within its commit deadline");
    const [status] = committedExit;
    assert.equal(status, 0, "snapshot did not release cleanly");
    clearTimeout(snapshotDeadline);
    const releasedAt = await sql("SELECT clock_timestamp()");
    const maintenanceUntil = Date.now() + 90_000;
    let after;
    do {
      after = await stats();
      if (after.dead === 0 && Date.parse(after.last_autovacuum) > Date.parse(releasedAt)) break;
      await delay(1000);
    } while (Date.now() < maintenanceUntil);
    assert.ok(after.dead === 0 && Date.parse(after.last_autovacuum) > Date.parse(releasedAt), "default autovacuum did not recover after snapshot release");
    const finalPlan = JSON.parse(await sql("EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) SELECT provider,operation,organization_id,workspace_id,environment_id FROM zasp_connector_effect_lane_scopes ORDER BY provider,operation,organization_id,workspace_id,environment_id LIMIT 25"));
    const planNode = finalPlan[0].Plan;
    assert.ok(planNode["Shared Read Blocks"] + planNode["Shared Hit Blocks"] <= 2048, "post-maintenance physical work exceeded the retained bound");
    const evidence = { local_only: true, settings, retired_at: retiredAt, released_at: releasedAt, before, during, after, in_window_observations: inside, statistics_publication: "asynchronous; reported counter growth is not an exact execution count", writer_commits: writerCommits.length, measurement: report, pre_maintenance_plan: rawPlan, post_maintenance_plan: finalPlan };
    await writeFile(path.join(temporaryRoot, "reconciliation-concurrent-load.json"), JSON.stringify(evidence), { mode: 0o600 });
    console.log(`combined E2E: concurrent retirement load passed: retained_dead=${during.dead}, overlapping_writer_batches=${writerCommits.filter((when) => when >= loadStart && when <= loadEnd).length}, in_window_reported_claim_growth=${reportedClaimGrowth}, claim_start_observed_in_window=true, API_p50_ns=${report.p50_ns}, API_p95_ns=${report.p95_ns}, API_p99_ns=${report.p99_ns}, errors=${report.errors}, pre_reads=${rawPlan[0].Plan["Shared Read Blocks"]}, pre_hits=${rawPlan[0].Plan["Shared Hit Blocks"]}, post_reads=${planNode["Shared Read Blocks"]}, post_hits=${planNode["Shared Hit Blocks"]}; statistics publication is asynchronous; default autovacuum recovered after snapshot release; local diagnostic only, reference gate NOT RUN`);
  } finally {
    clearTimeout(snapshotDeadline);
    await stopChild(snapshot);
    const cleanupExit = await Promise.race([snapshotExit, delay(1000).then(() => null)]);
    assert.ok(cleanupExit, "snapshot process cleanup did not complete; outer owned cleanup must continue");
  }
}

async function runProductionRecoveryLifecycle(cdp, agentsecctl, workerE2EBinary, postgresPort, dsn, publicOrigin, certificate, credentialFile, expectedScope) {
	const backupID = "pid_7e000001-0000-4000-8000-000000000001";
	const backupIdempotencyKey = "recovery-backup-production-e2e-0001";
	const artifactFile = path.join(temporaryRoot, "recovery-artifacts.json");
	const manifestFile = path.join(temporaryRoot, "recovery-manifest.json");
	const recoveryOrigin = new URL(publicOrigin);
	recoveryOrigin.hostname = recoveryHostname;
	const common = ["--endpoint", recoveryOrigin.origin, "--credential-file", credentialFile, "--ca-bundle-file", certificate, "--timeout", "10s"];
	const backupStart = ["backup", "start", ...common, "--backup-id", backupID, "--retention-days", "30", "--idempotency-key", backupIdempotencyKey, "--if-match", '"0"'];
	const backupStartResult = await command(agentsecctl, backupStart, { reject: false });
	assert.notEqual(backupStartResult.status, 0, "committed recovery backup response was not lost");
	assert.equal(backupStartResult.stdout.trim(), "", "lost recovery backup response exposed a result");
	const replayResult = await command(agentsecctl, backupStart, { reject: false });
	if (replayResult.status !== 0) throw new Error(`recovery CLI backup replay failed: ${JSON.stringify(recoveryAPIResponses.slice(-4))}`);
	const created = JSON.parse(replayResult.stdout);
	const stableReplayResult = await command(agentsecctl, backupStart, { reject: false });
	if (stableReplayResult.status !== 0) throw new Error(`recovery CLI stable backup replay failed: ${JSON.stringify(recoveryAPIResponses.slice(-4))}`);
	const replayed = JSON.parse(stableReplayResult.stdout);
	assert.deepEqual(replayed, created, "same recovery idempotency key replayed a different backup result");
	assert.equal(created.id, backupID);
	assert.equal(created.state, "queued");
	assert.equal(new Set(recoveryBackupRequestKeys).size, 1, "lost recovery response retry changed its idempotency key");
	const replayCounts = (await command(path.join(postgresBin, "psql"), [dsn, "-At", "-c", `SELECT
    (SELECT count(*) FROM zasp_recovery_backups WHERE backup_id='${backupID}'),
    (SELECT count(*) FROM zasp_recovery_outbox WHERE topic='recovery-backup-jobs' AND payload->>'backup_id'='${backupID}'),
    (SELECT count(*) FROM zasp_recovery_audit WHERE event_kind='recovery_backup_requested' AND resource_id='${backupID}'),
    (SELECT count(*) FROM zasp_recovery_request_receipts WHERE operation='startRecoveryBackup' AND idempotency_key='${backupIdempotencyKey}');`])).stdout.trim();
	assert.equal(replayCounts, "1|1|1|1", "lost recovery response created duplicate durable authority");
	console.log("combined E2E: committed recovery response loss replayed one backup, outbox, audit, and receipt");

	const workerEnvironment = {
		...auditBrowserEnvironment(process.env),
		ZASP_COMBINED_E2E_RECOVERY_PHASE: "backup",
		ZASP_COMBINED_E2E_RECOVERY_WORKER_DSN: `postgres://zasp_e2e_recovery@127.0.0.1:${postgresPort}/postgres?sslmode=disable`,
		ZASP_COMBINED_E2E_RECOVERY_OUTBOX_DSN: `postgres://zasp_e2e_recovery_outbox@127.0.0.1:${postgresPort}/postgres?sslmode=disable`,
		ZASP_COMBINED_E2E_RECOVERY_ARTIFACT_FILE: artifactFile,
	};
	const backupWorker = await command(workerE2EBinary, ["-test.run", "^TestProductionCombinedE2ERecoveryWorker$", "-test.v", "-test.count=1"], { env: workerEnvironment, timeout: 60_000 });
	assert.match(backupWorker.stdout, /signed recovery manifest published last/);
	const backup = JSON.parse((await command(agentsecctl, ["backup", "get", ...common, "--backup-id", backupID])).stdout);
	assert.equal(backup.state, "succeeded");
	assert.equal(backup.manifest.schema, "recovery_signed_manifest_v1");
	await writeFile(manifestFile, JSON.stringify(backup.manifest), { mode: 0o600 });
	await chmod(manifestFile, 0o600);
	console.log("combined E2E: signed recovery manifest published last");

	await command(path.join(postgresBin, "psql"), [dsn, "-v", "ON_ERROR_STOP=1", "-c", `UPDATE zasp_product_sessions SET authenticated_at=transaction_timestamp(),permissions='["view","manage_workflows","manage_findings","manage_identity"]'::jsonb WHERE principal_id='pid_10000004-0000-4000-8000-000000000004' AND revoked_at IS NULL;`]);
	const [organizationID, workspaceID, environmentID] = expectedScope.split("/");
	const backupLink = new URLSearchParams({ backup_id: backupID, organization_id: organizationID, workspace_id: workspaceID, environment_id: environmentID });
	await navigateBrowser(cdp, `${publicOrigin}/administration/recovery?${backupLink}`);
	await waitForBrowserText(cdp, /Backup succeeded/);
	await reloadBrowser(cdp);
	await waitForBrowserText(cdp, /Backup succeeded/);
	await cdp.send("Runtime.evaluate", { expression: "window.confirm = () => true", returnByValue: true });
	await clickBrowserText(cdp, "Start restore rehearsal");
	await waitForBrowserAction(cdp, `new URLSearchParams(location.search).has("restore_id")`);
	const selection = await cdp.send("Runtime.evaluate", { expression: `new URLSearchParams(location.search).get("restore_id")`, returnByValue: true });
	const restoreID = selection.result?.value;
	assert.match(restoreID, /^pid_[0-9a-f-]{36}$/);
	await waitForBrowserText(cdp, /Restore queued/);

	const restoreWorker = await command(workerE2EBinary, ["-test.run", "^TestProductionCombinedE2ERecoveryWorker$", "-test.v", "-test.count=1"], { env: { ...workerEnvironment, ZASP_COMBINED_E2E_RECOVERY_PHASE: "restore" }, timeout: 60_000 });
	assert.match(restoreWorker.stdout, /local TLS Neon fixture, exact projection counts, and temporary resource cleanup completed/);
	const restore = JSON.parse((await command(agentsecctl, ["restore", "get", ...common, "--restore-id", restoreID])).stdout);
	assert.equal(restore.state, "succeeded");
	assert.deepEqual(restore.observed_counts, restore.validation_evidence.expected_counts);
	assert.equal(restore.cleanup_evidence.state, "deleted");
	await waitForBrowserText(cdp, /Restore succeeded/);
	await waitForBrowserText(cdp, /Temporary resources deleted/);
	await reloadBrowser(cdp);
	const recovered = await waitForBrowserText(cdp, /Restore succeeded/);
	assert.match(recovered, /Temporary resources deleted/);

	const foreignBackupID = "pid_9e000001-0000-4000-8000-000000000001";
	const foreign = await requestHTTPSJSON(`${recoveryOrigin.origin}/api/v1/recovery/backups`, { method: "POST", headers: { authorization: "Bearer production-e2e-foreign-recovery-token-with-at-least-32-bytes", "content-type": "application/json", "idempotency-key": "foreign-recovery-backup-e2e-0001", "if-match": '"0"' } }, JSON.stringify({ backup_id: foreignBackupID, retention_days: 30 }));
	assert.equal(foreign.status, 202, `foreign recovery fixture failed: ${JSON.stringify(foreign)}`);
	const rejected = await requestHTTPSJSON(`${recoveryOrigin.origin}/api/v1/recovery/backups/${foreignBackupID}`, { method: "GET", headers: { authorization: "Bearer production-e2e-product-token-with-at-least-32-bytes" } });
	assert.equal(rejected.status, 404, "cross-tenant recovery read rejected with a distinguishable response");
	console.log("combined E2E: cross-tenant recovery read rejected");

	const forensics = JSON.stringify(await browserStorageHistoryAndCaches(cdp));
	assert.doesNotMatch(forensics, /s3:\/\/|arn:aws:kms|recovery-artifacts\.json|recovery-api-token|postgres:\/\//i, "recovery browser state retained private recovery authority");
	console.log("combined E2E: Recovery rehearsal completed; Temporary resources deleted");
	console.log("combined E2E: live Neon/AWS/S3/KMS/Kubernetes recovery remains NOT RUN");
}

async function runConnectorRevocationProviderWorker(workerE2EBinary, postgresPort, integrationID) {
	assert.equal(integrationID, task5GitHubIntegrationID, "unexpected Security Agent connector revocation target");
	const reference = "ref:github/installation/424242";
	const result = await command(workerE2EBinary, ["-test.run=^TestProductionCombinedE2EConnectorRevocationWorker$", "-test.v", "-test.count=1"], {
		cwd: platform,
		timeout: 60_000,
		env: {
			...auditBrowserEnvironment(process.env),
			ZASP_COMBINED_E2E_CONNECTOR_DSN: `postgres://zasp_e2e_api@127.0.0.1:${postgresPort}/postgres?sslmode=disable`,
			ZASP_COMBINED_E2E_CONNECTOR_INTEGRATION_ID: integrationID,
			ZASP_COMBINED_E2E_CONNECTOR_REFERENCE: reference,
		},
	});
	assert.match(result.stdout, new RegExp(`real connector reconciler revoked exact reference ${reference.replaceAll("/", "\\/")}`));
}

async function runTemporaryPolicyActionWorker(workerE2EBinary, postgresPort, actionPrivateKey, phase, action = { key: "create_temporary_policy", afterSequence: phase === "cleanup" ? 1 : 0 }) {
	const result = await command(workerE2EBinary, ["-test.run=^TestProductionCombinedE2ETemporaryPolicyActionWorker$", "-test.v", "-test.count=1"], {
		cwd: platform,
		timeout: 120_000,
		env: {
			...auditBrowserEnvironment(process.env),
			ZASP_COMBINED_E2E_ACTION_DSN: `postgres://zasp_e2e_security_agent_action@127.0.0.1:${postgresPort}/postgres?sslmode=disable`,
			ZASP_COMBINED_E2E_POLICY_DEPLOYMENT_DSN: `postgres://zasp_e2e_policy_deployment@127.0.0.1:${postgresPort}/postgres?sslmode=disable`,
			ZASP_COMBINED_E2E_GATEWAY_DSN: `postgres://zasp_e2e_gateway_control@127.0.0.1:${postgresPort}/postgres?sslmode=disable`,
			ZASP_COMBINED_E2E_ACTION_PRIVATE_KEY: actionPrivateKey,
			ZASP_COMBINED_E2E_ACTION_PHASE: phase,
			ZASP_COMBINED_E2E_ACTION_KEY: action.key,
			...(action.runID ? { ZASP_COMBINED_E2E_ACTION_RUN_ID: action.runID } : {}),
			ZASP_COMBINED_E2E_AFTER_SEQUENCE: String(action.afterSequence),
			...(action.sessionID ? { ZASP_COMBINED_E2E_ACTION_SESSION_ID: action.sessionID } : {}),
			...(action.otherSessionID ? { ZASP_COMBINED_E2E_ACTION_OTHER_SESSION_ID: action.otherSessionID } : {}),
		},
	});
	if (phase === "reconcile") assert.match(result.stdout, /connector revocation reconciled through the production action worker/);
	else if (action.key === "isolate_session") assert.match(result.stdout, new RegExp(`central policy deployment signed session isolation gateway policy ${phase} and verified exact target plus unrelated allowance through gateway authority`));
	else assert.match(result.stdout, new RegExp(`central policy deployment signed temporary gateway policy ${phase} and verified through gateway authority`));
}

async function runRuntimeGatewayProxyE2E(gatewayE2EBinary, postgresPort, policyPrivateKey, phase) {
	const result = await command(gatewayE2EBinary, ["-test.run=^TestProductionCombinedE2ERuntimeGatewayProxy$", "-test.v", "-test.count=1"], {
		cwd: path.join(root, "services", "runtime-gateway"),
		timeout: 60_000,
		env: {
			...auditBrowserEnvironment(process.env),
			ZASP_COMBINED_E2E_GATEWAY_DSN: `postgres://zasp_e2e_gateway_control@127.0.0.1:${postgresPort}/postgres?sslmode=disable`,
			ZASP_COMBINED_E2E_GATEWAY_POLICY_PRIVATE_KEY: policyPrivateKey,
			ZASP_COMBINED_E2E_GATEWAY_PHASE: phase,
		},
	});
	assert.match(result.stdout, new RegExp(`composed runtime gateway ${phase} decision survived control outage with durable PostgreSQL event and exact TLS upstream semantics`));
}

function startTask4Worker(workerBinary, environment) {
  const worker = startChild(workerBinary, [], { env: environment });
  task4Workers.push(worker);
  return worker;
}

function startSecurityAgentE2EWorker(workerE2EBinary, environment) {
	const worker = startChild(workerE2EBinary, ["-test.run=^TestProductionCombinedE2ESecurityAgentWorker$", "-test.v", "-test.count=1"], {
		env: { ...environment, ZASP_COMBINED_E2E_SECURITY_AGENT_DSN: environment.ZASP_POSTGRES_DSN },
	});
	task4Workers.push(worker);
	return worker;
}

async function assertReadyTask4Worker(worker, mode) {
  let health;
  let ready;
  try {
    health = await waitForHTTP("http://127.0.0.1:8081/healthz", 200);
    ready = await waitForHTTP("http://127.0.0.1:8081/readyz", 200);
  } catch (error) {
    throw new Error(`${mode} worker startup failed: ${error instanceof Error ? error.message : error}; exit=${worker.exitCode}; signal=${worker.signalCode}; output=${worker.output()}`);
  }
  assert.equal(health.body, '{"status":"live"}\n', `${mode} health response`);
  assert.equal(ready.body, '{"status":"ready"}\n', `${mode} readiness response`);
  assert.match(worker.output(), /agentsec-worker build dev/);
}

async function assertFailClosedTask4Worker(worker, mode) {
  let health;
  let ready;
  try {
    health = await waitForHTTP("http://127.0.0.1:8081/healthz", 200);
    ready = await waitForHTTP("http://127.0.0.1:8081/readyz", 503);
  } catch (error) {
    throw new Error(`${mode} worker startup failed: ${error instanceof Error ? error.message : error}; exit=${worker.exitCode}; signal=${worker.signalCode}; output=${worker.output()}`);
  }
  assert.equal(health.body, '{"status":"live"}\n', `${mode} health response`);
  assert.equal(ready.body, '{"status":"not_ready"}\n', `${mode} readiness response`);
  assert.match(worker.output(), /agentsec-worker build dev/);
}

async function waitForChildExit(child, timeout) {
  if (child.exitCode !== null || child.signalCode !== null) return { status: child.exitCode, signal: child.signalCode };
  const result = await Promise.race([
    once(child, "exit").then(([status, signal]) => ({ status, signal })),
    delay(timeout).then(() => null),
  ]);
  assert.notEqual(result, null, `worker did not exit within ${timeout}ms: ${child.output()}`);
  return result;
}

async function assertPortAvailable(port) {
  const server = net.createServer();
  server.listen({ port, host: "0.0.0.0", exclusive: true });
  await Promise.race([
    once(server, "listening"),
    once(server, "error").then(([error]) => { throw new Error(`Task4 worker port ${port} unavailable: ${error.message}`); }),
  ]);
  await closeServer(server);
}

function assertTask4PublicResponse(response, status, label) {
  assert.equal(response.status, status, `${label} status`);
  assert.equal(response.headers["cache-control"], "no-store", `${label} cache policy`);
  assert.equal(response.headers["referrer-policy"], "no-referrer", `${label} referrer policy`);
  assert.doesNotMatch(JSON.stringify(response.body), /(?:access|refresh|session|web_identity)_token|client_secret|private_key|credential_reference|connection_reference|artifact_(?:key|uri)|cursor_(?:provider|version|value)|"next_cursor":"|worker_(?:id|identity)|lease_(?:owner|token)/i, `${label} exposed private discovery authority`);
}

async function seedCrossScopeConnectorAttempt(dsn, state) {
  const sql = `
INSERT INTO zasp_integrations(organization_id,workspace_id,environment_id,id,kind,connector_version,display_name,configuration,state)
VALUES ('pid_10000001-0000-4000-8000-000000000001','pid_10000022-0000-4000-8000-000000000022','pid_10000023-0000-4000-8000-000000000023','pid_71000001-0000-4000-8000-000000000001','github','v1','Cross-scope GitHub witness','{}'::jsonb,'authorizing');
INSERT INTO zasp_connector_oauth_attempts(organization_id,workspace_id,environment_id,id,integration_id,provider,principal_id,session_digest,state_hash,pkce_verifier_reference,request_digest,integration_version,configuration_digest,requested_scopes,expires_at)
SELECT 'pid_10000001-0000-4000-8000-000000000001','pid_10000022-0000-4000-8000-000000000022','pid_10000023-0000-4000-8000-000000000023','pid_71000002-0000-4000-8000-000000000002','pid_71000001-0000-4000-8000-000000000001','github','pid_10000004-0000-4000-8000-000000000004',token_digest,digest('${state}','sha256'),'ref:harness/cross-scope-verifier',digest('cross-scope-request','sha256'),1,digest(convert_to('{}'::jsonb::text,'UTF8'),'sha256'),'["actions:read","contents:read","metadata:read"]'::jsonb,transaction_timestamp()+interval '5 minutes'
FROM zasp_product_sessions WHERE principal_id='pid_10000004-0000-4000-8000-000000000004' AND organization_id='pid_10000001-0000-4000-8000-000000000001' AND workspace_id='pid_10000002-0000-4000-8000-000000000002' AND environment_id='pid_10000003-0000-4000-8000-000000000003' AND revoked_at IS NULL AND expires_at>transaction_timestamp();
`;
  await command(path.join(postgresBin, "psql"), [dsn, "-v", "ON_ERROR_STOP=1"], { input: sql });
}

async function connectorDurableCounts(dsn) {
  const result = await command(path.join(postgresBin, "psql"), [dsn, "-At", "-c", `SELECT
    (SELECT count(*) FROM zasp_connector_oauth_attempts),
    (SELECT count(*) FROM zasp_connector_effects),
    (SELECT count(*) FROM zasp_connector_credentials),
    (SELECT count(*) FROM zasp_connector_audit);`]);
  return result.stdout.trim();
}

async function connectorRevocationWitness(dsn, integrationID) {
  assert.ok([terminalRevocationIntegrationID, reloadRevocationIntegrationID].includes(integrationID), "unexpected harness revocation target");
  const result = await command(path.join(postgresBin, "psql"), [dsn, "-At", "-v", "ON_ERROR_STOP=1", "-c", `SELECT concat_ws('|',
    COALESCE((SELECT body->>'status' FROM zasp_workflow_records WHERE organization_id='pid_10000001-0000-4000-8000-000000000001' AND workspace_id='pid_10000002-0000-4000-8000-000000000002' AND environment_id='pid_10000003-0000-4000-8000-000000000003' AND kind='integration' AND id='${integrationID}' AND deleted_at IS NULL),'missing'),
    COALESCE((SELECT state FROM zasp_integrations WHERE organization_id='pid_10000001-0000-4000-8000-000000000001' AND workspace_id='pid_10000002-0000-4000-8000-000000000002' AND environment_id='pid_10000003-0000-4000-8000-000000000003' AND id='${integrationID}'),'missing'),
    COALESCE((SELECT operation||':'||status FROM zasp_connector_effects WHERE organization_id='pid_10000001-0000-4000-8000-000000000001' AND workspace_id='pid_10000002-0000-4000-8000-000000000002' AND environment_id='pid_10000003-0000-4000-8000-000000000003' AND integration_id='${integrationID}' AND operation='revoke'),'missing'),
    COALESCE((SELECT response->'body'->>'status' FROM zasp_workflow_idempotency WHERE organization_id='pid_10000001-0000-4000-8000-000000000001' AND workspace_id='pid_10000002-0000-4000-8000-000000000002' AND environment_id='pid_10000003-0000-4000-8000-000000000003' AND operation='deleteIntegration' AND response->'body'->>'id'='${integrationID}'),'missing'),
    COALESCE((SELECT result->>'status' FROM zasp_workflow_receipts WHERE organization_id='pid_10000001-0000-4000-8000-000000000001' AND workspace_id='pid_10000002-0000-4000-8000-000000000002' AND environment_id='pid_10000003-0000-4000-8000-000000000003' AND operation='deleteIntegration' AND resource_id='${integrationID}'),'missing'),
    COALESCE((SELECT state FROM zasp_integration_connections WHERE organization_id='pid_10000001-0000-4000-8000-000000000001' AND workspace_id='pid_10000002-0000-4000-8000-000000000002' AND environment_id='pid_10000003-0000-4000-8000-000000000003' AND integration_id='${integrationID}'),'missing')
  );`]);
  return result.stdout.trim();
}

async function completeHarnessConnectorRevocation(dsn, integrationID) {
  assert.ok([terminalRevocationIntegrationID, reloadRevocationIntegrationID].includes(integrationID), "unexpected harness completion target");
  const owner = "production-e2e-external-provider-completion";
  const token = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
  // This is an external-provider completion simulation after the real public API has
  // staged an unknown revoke effect. It never calls or claims success from a provider.
  const sql = `
DO $fixture$
DECLARE effect_value text;
BEGIN
  SELECT id INTO STRICT effect_value FROM zasp_connector_effects
  WHERE organization_id='pid_10000001-0000-4000-8000-000000000001'
    AND workspace_id='pid_10000002-0000-4000-8000-000000000002'
    AND environment_id='pid_10000003-0000-4000-8000-000000000003'
    AND integration_id='${integrationID}' AND operation='revoke' AND status='unknown';
  UPDATE zasp_connector_effects SET lease_owner='${owner}',lease_token='${token}',lease_expires_at=transaction_timestamp()+interval '30 seconds',updated_at=transaction_timestamp()
  WHERE organization_id='pid_10000001-0000-4000-8000-000000000001'
    AND workspace_id='pid_10000002-0000-4000-8000-000000000002'
    AND environment_id='pid_10000003-0000-4000-8000-000000000003' AND id=effect_value;
  PERFORM zasp_connector_complete_revocation('pid_10000001-0000-4000-8000-000000000001','pid_10000002-0000-4000-8000-000000000002','pid_10000003-0000-4000-8000-000000000003',effect_value,'${owner}','${token}');
END $fixture$;
SELECT concat_ws('|',
  (SELECT status FROM zasp_connector_effects WHERE integration_id='${integrationID}' AND operation='revoke'),
  (SELECT state FROM zasp_integrations WHERE id='${integrationID}'),
  (SELECT body->>'status' FROM zasp_workflow_records WHERE kind='integration' AND id='${integrationID}'),
  (SELECT state FROM zasp_integration_connections WHERE integration_id='${integrationID}')
);`;
  const result = await command(path.join(postgresBin, "psql"), [dsn, "-qAt", "-v", "ON_ERROR_STOP=1"], { input: sql });
  assert.equal(result.stdout.trim(), "reconciled|deleted|deleted|revoked", "external-provider completion simulation did not atomically terminalize durable revocation");
}

async function seedInvestigationSession(dsn) {
  const sql = `
INSERT INTO zasp_product_sessions(token_digest,csrf_token,session_id,principal_id,organization_id,workspace_id,environment_id,permissions,expires_at) VALUES
(digest('investigation-session-e2e','sha256'),'investigation-csrf-with-at-least-32-bytes','session-investigation-e2e','pid_10000005-0000-4000-8000-000000000005','pid_10000001-0000-4000-8000-000000000001','pid_10000002-0000-4000-8000-000000000002','pid_10000003-0000-4000-8000-000000000003','["view"]'::jsonb,transaction_timestamp()+interval '1 hour');
INSERT INTO zasp_session_events(organization_id,session_id,id,class,label,evidence_id,source,confidence,at) VALUES
('pid_10000001-0000-4000-8000-000000000001','session-investigation-e2e','event-investigation-e2e','tool','Shell requested by E2E','evidence-session-e2e','product-runtime','exact',transaction_timestamp());`;
  await command(path.join(postgresBin, "psql"), [dsn, "-v", "ON_ERROR_STOP=1"], { input: sql });
}

async function seedLaterReceipt(dsn) {
  await seedRecoveryReceipt(dsn, {
    policyID: "policy-second-tab", name: "Second-tab committed policy", idempotencyKey: "second-tab-policy-0001",
    receiptID: "pid_60000001-0000-4000-8000-000000000001", auditID: "pid_60000002-0000-4000-8000-000000000002", correlationID: "pid_60000003-0000-4000-8000-000000000003",
    createdAt: "transaction_timestamp()", expiresAt: "transaction_timestamp() + interval '7 days'",
  });
}

async function seedExpiringReceipt(dsn) {
  await seedRecoveryReceipt(dsn, {
    policyID: "policy-expiry-race", name: "Expiry-race committed policy", idempotencyKey: "expiry-race-policy-0001",
    receiptID: "pid_60000011-0000-4000-8000-000000000011", auditID: "pid_60000012-0000-4000-8000-000000000012", correlationID: "pid_60000013-0000-4000-8000-000000000013",
    createdAt: "transaction_timestamp() - interval '6 days'", expiresAt: "transaction_timestamp() + interval '1 hour'",
  });
}

async function seedRecoveryReceipt(dsn, value) {
  const body = JSON.stringify({ id: value.policyID, name: value.name, scope: "environment", trigger: "tool", conditions: [{ field: "action", operator: "equals", value: "read" }], action: "monitor", rollout: "draft", failure_mode: "open" });
  const intent = JSON.stringify({ body: JSON.parse(body), expected_version: 0, resource_id: "" });
  const sql = `
INSERT INTO zasp_workflow_records (organization_id, workspace_id, environment_id, kind, id, body)
VALUES ('pid_10000001-0000-4000-8000-000000000001','pid_10000002-0000-4000-8000-000000000002','pid_10000003-0000-4000-8000-000000000003','policy','${value.policyID}','${body}'::jsonb);
INSERT INTO zasp_workflow_idempotency (organization_id, workspace_id, environment_id, principal_id, operation, idempotency_key, request_digest, response)
VALUES ('pid_10000001-0000-4000-8000-000000000001','pid_10000002-0000-4000-8000-000000000002','pid_10000003-0000-4000-8000-000000000003','pid_10000004-0000-4000-8000-000000000004','createPolicy','${value.idempotencyKey}',digest('${value.idempotencyKey}','sha256'),jsonb_build_object('body','${body}'::jsonb,'version',1,'secret_generation',0,'audit_id','${value.auditID}','correlation_id','${value.correlationID}','receipt_id','${value.receiptID}'));
INSERT INTO zasp_workflow_audit (organization_id, workspace_id, environment_id, audit_id, correlation_id, principal_id, operation, resource_kind, resource_id, resource_version)
VALUES ('pid_10000001-0000-4000-8000-000000000001','pid_10000002-0000-4000-8000-000000000002','pid_10000003-0000-4000-8000-000000000003','${value.auditID}','${value.correlationID}','pid_10000004-0000-4000-8000-000000000004','createPolicy','policy','${value.policyID}',1);
INSERT INTO zasp_workflow_receipts (organization_id, workspace_id, environment_id, principal_id, receipt_id, operation, idempotency_key, intent, result, resource_kind, resource_id, resource_version, audit_id, correlation_id, created_at, expires_at)
VALUES ('pid_10000001-0000-4000-8000-000000000001','pid_10000002-0000-4000-8000-000000000002','pid_10000003-0000-4000-8000-000000000003','pid_10000004-0000-4000-8000-000000000004','${value.receiptID}','createPolicy','${value.idempotencyKey}','${intent}'::jsonb,'${body}'::jsonb,'policy','${value.policyID}',1,'${value.auditID}','${value.correlationID}',${value.createdAt},${value.expiresAt});`;
  await command(path.join(postgresBin, "psql"), [dsn, "-v", "ON_ERROR_STOP=1"], { input: sql });
}

async function startIdentityServer(port, publicOrigin) {
  const server = http.createServer(async (request, response) => {
    const target = new URL(request.url ?? "/", `http://127.0.0.1:${port}`);
    if (request.method === "GET" && target.pathname === "/v1/b2b/public/oauth/google/start") {
      identityOAuthStarts += 1;
      pendingIdentityLogin = nextIdentityLogin;
      assert.equal(target.searchParams.get("public_token"), "public-token-test-local");
      assert.equal(target.searchParams.get("organization_id"), "organization-test-local");
      const callback = new URL(target.searchParams.get("login_redirect_url"));
      assert.equal(callback.origin, publicOrigin);
      assert.equal(callback.pathname, "/auth/callback");
      assert.equal(target.searchParams.get("signup_redirect_url"), callback.toString());
      assert.ok((callback.searchParams.get("state") ?? "").length >= 32);
      callback.searchParams.set("token", securityAgentExportMode ? exportBrowserIdentity(pendingIdentityLogin).token : pendingIdentityLogin === "group" ? "group-only-oauth-token" : "local-oauth-token");
      response.writeHead(302, { location: callback.toString() });
      response.end();
      return;
    }
    if (request.method === "POST" && target.pathname === "/v1/b2b/oauth/authenticate") {
      assert.equal(request.headers.authorization, `Basic ${Buffer.from("project-test-local:secret-test-local").toString("base64")}`);
      const groupLogin = pendingIdentityLogin === "group";
      const exportIdentity = securityAgentExportMode ? exportBrowserIdentity(pendingIdentityLogin) : null;
      assert.deepEqual(JSON.parse(await readBody(request)), { oauth_token: exportIdentity?.token ?? (groupLogin ? "group-only-oauth-token" : "local-oauth-token"), session_duration_minutes: 60 });
      response.writeHead(200, { "content-type": "application/json" });
      response.end(JSON.stringify({
        status_code: 200,
        request_id: groupLogin ? "request-id-group-oauth" : "request-id-test-oauth",
        member_id: exportIdentity?.member ?? (groupLogin ? "member-group-e2e" : "member-test-local"),
        organization_id: exportIdentity?.organization ?? "organization-test-local",
        session_jwt: exportIdentity?.jwt ?? (groupLogin ? "group.header.payload" : "header.payload.signature"),
      }));
      return;
    }
    if (request.method === "POST" && target.pathname === "/v1/b2b/sessions/authenticate") {
      assert.equal(request.headers.authorization, `Basic ${Buffer.from("project-test-local:secret-test-local").toString("base64")}`);
      const input = JSON.parse(await readBody(request));
      const groupLogin = input.session_jwt === "group.header.payload";
      const exportIdentity = securityAgentExportMode ? ["author","approver","foreign"].map(exportBrowserIdentity).find(value=>value.jwt===input.session_jwt) : null;
      assert.ok(securityAgentExportMode ? exportIdentity : groupLogin || input.session_jwt === "header.payload.signature", "unexpected Stytch session JWT");
      const now = new Date();
      const memberReference = exportIdentity?.member ?? (groupLogin ? "member-group-e2e" : "member-test-local");
      response.writeHead(200, { "content-type": "application/json" });
      response.end(JSON.stringify({
        status_code: 200,
        request_id: groupLogin ? "request-id-group-session" : "request-id-test-session",
        session_jwt: input.session_jwt,
        member_session: {
          member_session_id: exportIdentity ? `member-session-export-${exportIdentity.name}` : groupLogin ? "member-session-group-e2e" : "member-session-test-local",
          member_id: memberReference,
          organization_id: exportIdentity?.organization ?? "organization-test-local",
          started_at: now.toISOString(),
          last_accessed_at: now.toISOString(),
          expires_at: new Date(now.getTime() + 3_600_000).toISOString(),
        },
        member: {
          member_id: memberReference,
          organization_id: exportIdentity?.organization ?? "organization-test-local",
          scim_registration: { scim_attributes: { groups: groupLogin ? [{ value: identityGroupReference, display: "Production readers" }] : [] } },
        },
      }));
      return;
    }
    if (target.pathname.startsWith("/v1/b2b/")) {
      assert.equal(request.headers.authorization, `Basic ${Buffer.from("project-test-local:secret-test-local").toString("base64")}`);
      const requestBody = request.method === "GET" ? undefined : JSON.parse(await readBody(request));
      response.setHeader("content-type", "application/json");
      if (request.method === "POST" && target.pathname === "/v1/b2b/organizations/members/search") {
        assert.equal(requestBody.organization_ids.length, 1);
        assert.ok(requestBody.limit > 0 && requestBody.limit <= 20);
        response.end(JSON.stringify({ status_code: 200, members: [] }));
        return;
      }
      stytchProviderRequests.push({ method: request.method, path: target.pathname, body: requestBody });
      if (request.method === "GET" && target.pathname === "/v1/b2b/sso/organization-test-local") {
        response.end(JSON.stringify({ status_code: 200, request_id: "request-list-sso-e2e", saml_connections: stytchSSOConnections, oidc_connections: [] }));
        return;
      }
      if (request.method === "POST" && target.pathname === "/v1/b2b/sso/saml/organization-test-local") {
        assert.deepEqual(requestBody, { display_name: "E2E SSO", identity_provider: "generic" });
        const connection = { organization_id: "organization-test-local", connection_id: "saml-connection-e2e-created", status: "pending", display_name: "E2E SSO", identity_provider: "generic" };
        stytchSSOConnections.push(connection);
        response.end(JSON.stringify({ status_code: 200, request_id: "request-create-sso-e2e", connection }));
        return;
      }
      if (request.method === "GET" && target.pathname === "/v1/b2b/scim/organization-test-local/connection") {
        response.end(JSON.stringify({ status_code: 200, request_id: "request-list-scim-e2e", connection: stytchSCIMConnection ?? null }));
        return;
      }
      if (request.method === "POST" && target.pathname === "/v1/b2b/scim/organization-test-local/connection") {
        assert.deepEqual(requestBody, { display_name: "E2E SCIM", identity_provider: "generic" });
        stytchSCIMConnection = {
          organization_id: "organization-test-local",
          connection_id: "scim-connection-e2e-created",
          status: "active",
          display_name: "E2E SCIM",
          identity_provider: "generic",
          base_url: "https://scim.stytch.com/v2/production-e2e",
          bearer_token: "scim_bearer_token_e2e_only_copy_once",
        };
        response.end(JSON.stringify({ status_code: 200, request_id: "request-create-scim-e2e", connection: stytchSCIMConnection }));
        return;
      }
      response.writeHead(404);
      response.end(JSON.stringify({ status_code: 404 }));
      return;
    }
    response.writeHead(404);
    response.end();
  });
  server.listen(port, "127.0.0.1");
  await once(server, "listening");
  return server;
}

async function startPolicyHistoryServer(port, runtimeSearchEndpoint) {
	const schemaSource = await readFile(path.join(platform, "runtimeindex", "opensearchdriver", "schema.go"), "utf8");
	const schemaMatch = schemaSource.match(/indexSchemaJSON = `([^`]+)`/);
	assert.ok(schemaMatch, "runtime index schema fixture missing");
	const schemaJSON = schemaMatch[1];
	const mapping = JSON.parse(schemaJSON);
	const mappingDigest = createHash("sha256").update(schemaJSON).digest("hex");
	const documentID = `evt_${"a".repeat(64)}`;
	const server = http.createServer(async (request, response) => {
		const target = new URL(request.url ?? "/", `http://127.0.0.1:${port}`);
		policyHistoryRequests.push({ method: request.method, path: target.pathname });
		if (!String(request.headers.authorization ?? "").startsWith("AWS4-HMAC-SHA256 ")) {
			response.writeHead(403, { "content-type": "application/json" });
			response.end('{"message":"unsigned"}');
			return;
		}
    // Only these fixed session read routes reach the owned real engine. The
    // unrelated policy-history fixture below remains synthetic.
    // The actual SessionIndex client requires these five safety parameters.
    // Accept their signer-sorted order, never duplicate or extra parameters.
    const preciseSearchParameters = { allow_partial_search_results: "false", request_cache: "false", typed_keys: "false", terminate_after: "0", timeout: "5s" };
    const preciseSearchQuery = [...target.searchParams].length === 5 && Object.entries(preciseSearchParameters).every(([name, value]) => target.searchParams.getAll(name).length === 1 && target.searchParams.get(name) === value);
    const sessionRead = request.method === "GET" && ["/zasp-runtime-sessions-v1/_mapping", "/zasp-runtime-sessions-v1/_doc/_zasp_session_schema_v1"].includes(target.pathname)
      || request.method === "POST" && target.pathname === "/zasp-runtime-sessions-v1/_search"
      || target.search === "" && request.method === "GET" && ["/zasp-runtime-sessions-v2/_mapping", "/zasp-runtime-sessions-v2/_doc/_zasp_session_schema_v2"].includes(target.pathname)
      || preciseSearchQuery && request.method === "POST" && target.pathname === "/zasp-runtime-sessions-v2/_search";
    if (sessionRead) {
      if (runtimeSearchEndpoint === undefined) {
        response.writeHead(503, { "content-type": "application/json" });
        response.end('{"error":"runtime search not configured in selected fixture"}');
        return;
      }
      if (failNextRuntimeSessionSearch && request.method === "POST") {
        failNextRuntimeSessionSearch = false;
        response.writeHead(503, { "content-type": "application/json" });
        response.end('{"error":"owned search outage fixture"}');
        return;
      }
      const upstream = http.request(new URL(target.pathname + target.search, runtimeSearchEndpoint), { method: request.method, headers: { "content-type": "application/json" }, timeout: 10_000 }, (reply) => {
        response.writeHead(reply.statusCode ?? 502, { "content-type": "application/json" });
        reply.pipe(response);
      });
      upstream.on("timeout", () => upstream.destroy(new Error("owned session search timed out")));
      upstream.on("error", () => { if (!response.headersSent) response.writeHead(502); response.end(); });
      request.pipe(upstream);
      return;
    }
		if (request.method === "GET" && target.pathname === "/zasp-runtime-events-v1/_mapping") {
			response.writeHead(200, { "content-type": "application/json" });
			response.end(JSON.stringify({ "zasp-runtime-events-v1": mapping }));
			return;
		}
		if (request.method === "GET" && target.pathname === "/zasp-runtime-events-v1/_doc/_zasp_schema_v1") {
			response.writeHead(200, { "content-type": "application/json" });
			response.end(JSON.stringify({ _index: "zasp-runtime-events-v1", _id: "_zasp_schema_v1", _version: 1, _seq_no: 0, _primary_term: 1, found: true, _source: { record_type: "schema_marker", schema_version: 1, mapping_digest: `sha256:${mappingDigest}` } }));
			return;
		}
		if (request.method === "POST" && target.pathname === "/zasp-runtime-events-v1/_search") {
			const body = await readBody(request);
			for (const required of ["pid_10000001-0000-4000-8000-000000000001", "pid_10000002-0000-4000-8000-000000000002", "pid_10000003-0000-4000-8000-000000000003", '"event_class":"tool"', '"size":100']) assert.ok(body.includes(required), `policy history query missing ${required}`);
			response.writeHead(200, { "content-type": "application/json" });
			response.end(JSON.stringify({ timed_out: false, hits: { hits: [{ _id: documentID, sort: ["2026-08-28T12:00:00.000Z", documentID], _source: { organization_id: "pid_10000001-0000-4000-8000-000000000001", workspace_id: "pid_10000002-0000-4000-8000-000000000002", environment_id: "pid_10000003-0000-4000-8000-000000000003", record_type: "runtime_event", event_id: "pid_78000004-0000-4000-8000-000000000004", event_class: "tool", action: "write", agent_id: "pid_78000001-0000-4000-8000-000000000001", session_id: "pid_78000005-0000-4000-8000-000000000005", tool_id: "shell", source_event_id: "policy-history-source-1", event_time: "2026-08-28T12:00:00.000Z" } }] } }));
			return;
		}
		response.writeHead(404, { "content-type": "application/json" });
		response.end('{"message":"not found"}');
	});
	server.listen(port, "127.0.0.1");
	await once(server, "listening");
	return server;
}

async function startProxy(port, apiPort, webPort, keyPath, certificatePath, dsn) {
  const server = https.createServer({ key: await readFile(keyPath), cert: await readFile(certificatePath) }, async (request, response) => {
    // The production ingress applies this policy to every route, including middleware rejections.
    response.setHeader("Referrer-Policy", "no-referrer");
    const target = new URL(request.url ?? "/", "https://combined.invalid");
    const auditStartedAt = performance.now();
    if (request.method === "GET" && target.pathname === "/connector-oauth-e2e-provider") {
      response.writeHead(200, { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" });
      response.end("<!doctype html><html><body><h1>Provider authorization harness</h1></body></html>");
      return;
    }
    if (target.pathname.startsWith("/api/") && !(auditBrowserMode && target.pathname === "/api/v1/audit-events")) productAPIRequests.push({ method: request.method, path: target.pathname, host: String(request.headers.host ?? "") });
    const browserTab = String(request.headers["x-zasp-e2e-tab"] ?? "");
    const receiptAcknowledgement = request.method === "POST" && /^\/api\/v1\/workflow-mutation-receipts\/pid_[0-9a-f-]+\/acknowledge$/.test(target.pathname);
    const tokenCreate = request.method === "POST" && target.pathname === "/api/v1/admin/api-tokens";
    const tokenRotate = request.method === "POST" && /^\/api\/v1\/admin\/api-tokens\/pid_[0-9a-f-]+\/rotate$/.test(target.pathname);
    const tokenReveal = request.method === "POST" && /^\/api\/v1\/admin\/api-token-reveal-grants\/pid_[0-9a-f-]+\/reveal$/.test(target.pathname);
    const tokenAcknowledge = request.method === "DELETE" && /^\/api\/v1\/admin\/api-token-reveal-grants\/pid_[0-9a-f-]+$/.test(target.pathname);
		const integrationDeleteID = request.method === "DELETE" && /^\/api\/v1\/integrations\/pid_[0-9a-f-]+$/.test(target.pathname) ? target.pathname.split("/").at(-1) : undefined;
    const findingTicketRequest = request.method === "POST" && /^\/api\/v1\/findings\/pid_[0-9a-f-]+\/ticket$/.test(target.pathname);
    const integrationWebhookTest = request.method === "POST" && /^\/api\/v1\/integrations\/pid_[0-9a-f-]+\/test-delivery$/.test(target.pathname)
      ? { body: "", idempotencyKey: String(request.headers["idempotency-key"] ?? ""), ifMatch: String(request.headers["if-match"] ?? ""), csrf: String(request.headers["x-csrf-token"] ?? ""), status: 0, auditID: "" } : null;
    if (integrationWebhookTest) request.on("data", (chunk) => { if (integrationWebhookTest.body.length < 1024) integrationWebhookTest.body += chunk; });
    const auditExportCreate = auditExportBrowserMode && request.method==="POST" && target.pathname==="/api/v1/audit-exports" ? {body:"",keyHash:createHash("sha256").update(String(request.headers["idempotency-key"]??"")).digest("hex"),status:0} : null;
    if(auditExportCreate) request.on("data",chunk=>{auditExportCreate.body+=chunk;assert.ok(Buffer.byteLength(auditExportCreate.body)<=2,"export POST must be bounded empty object");});
    const redTeamRunRequest = request.method === "POST" && (target.pathname === `/api/v1/tests/${attackLabDefinitionID}/runs` || auditExportBrowserMode && /^\/api\/v1\/tests\/pid_[0-9a-f-]+\/runs$/.test(target.pathname))
      ? { body: "", idempotencyKey: String(request.headers["idempotency-key"] ?? ""), ifMatch: String(request.headers["if-match"] ?? ""), expectedScope: String(request.headers["x-zasp-expected-scope"] ?? ""), status: 0 } : null;
    if (redTeamRunRequest) request.on("data", (chunk) => { if (redTeamRunRequest.body.length < 4096) redTeamRunRequest.body += chunk; });
		const recoveryBackupRequest = request.method === "POST" && target.pathname === "/api/v1/recovery/backups";
		const securityAgentApprovalRequest = request.method === "POST" && /^\/api\/v1\/security-agent-approvals\/pid_[0-9a-f-]+\/decision$/.test(target.pathname);
    const connectorAuthorizationRequest = request.method === "POST" && target.pathname === `/api/v1/integrations/${terminalRevocationIntegrationID}/authorize` && String(request.headers.cookie ?? "").includes("__Host-zasp_session=");
    if (tokenCreate) tokenMutationKeys.create.push(String(request.headers["idempotency-key"] ?? ""));
    if (tokenRotate) tokenMutationKeys.rotate.push(String(request.headers["idempotency-key"] ?? ""));
		if (recoveryBackupRequest) recoveryBackupRequestKeys.push(String(request.headers["idempotency-key"] ?? ""));
    if (request.method === "GET" && target.pathname === "/api/v1/policies") workflowPageRequests.policies.push(target.search);
    if (request.method === "GET" && target.pathname === "/api/v1/integrations") workflowPageRequests.integrations.push(target.search);
    if (request.method === "GET" && target.pathname === "/api/v1/findings") riskPageRequests.findings.push(target.search);
    if (request.method === "GET" && target.pathname === "/api/v1/attack-paths") riskPageRequests.attackPaths.push(target.search);
    const findingRecoveryRefetch = request.method === "GET" && target.pathname === "/api/v1/findings/pid_30000001-0000-4000-8000-000000000001";
    const riskDetailKind = request.method === "GET" && target.pathname === "/api/v1/attack-paths/pid_40000001-0000-4000-8000-000000000001" ? "path"
      : request.method === "GET" && target.pathname === "/api/v1/attack-paths/pid_40000001-0000-4000-8000-000000000001/break-options" ? "options" : undefined;
    if (findingTicketRequest) {
      const body = await readBody(request);
      findingTicketRequests.push({
        body,
        contentType: String(request.headers["content-type"] ?? ""),
        csrf: String(request.headers["x-csrf-token"] ?? ""),
        expectedScope: String(request.headers["x-zasp-expected-scope"] ?? ""),
        idempotencyKey: String(request.headers["idempotency-key"] ?? ""),
        ifMatch: String(request.headers["if-match"] ?? ""),
        origin: String(request.headers.origin ?? ""),
        operation: findingTicketOperation,
      });
      if (loseNextFindingTicketResponse) {
        loseNextFindingTicketResponse = false;
        response.writeHead(503, { "content-type": "application/json", "cache-control": "no-store" });
        response.end(JSON.stringify({ code: "dependency_unavailable", message: "Injected finding ticket response loss", correlation_id: "pid_eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee", retryable: true }));
      } else {
        response.writeHead(201, { "content-type": "application/json", "cache-control": "no-store" });
        response.end(JSON.stringify({ ticket_id: "SEC-E2E-0001" }));
      }
      return;
    }
    if (connectorAuthorizationRequest) {
      connectorAuthorizationRequests.push({
        body: await readBody(request),
        contentType: String(request.headers["content-type"] ?? ""),
        csrf: String(request.headers["x-csrf-token"] ?? ""),
        expectedScope: String(request.headers["x-zasp-expected-scope"] ?? ""),
        idempotencyKey: String(request.headers["idempotency-key"] ?? ""),
        origin: String(request.headers.origin ?? ""),
      });
      if (loseNextConnectorAuthorizationResponse) {
        loseNextConnectorAuthorizationResponse = false;
        response.writeHead(503, { "content-type": "application/json", "cache-control": "no-store" });
        response.end(JSON.stringify({ code: "dependency_unavailable", message: "Injected OAuth response loss", correlation_id: "pid_eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee", retryable: true }));
      } else {
        response.writeHead(200, { "content-type": "application/json", "cache-control": "no-store", "referrer-policy": "no-referrer" });
        response.end(JSON.stringify({ authorization_attempt_id: "pid_70000002-0000-4000-8000-000000000002", authorization_url: `https://${productHostname}:${port}/connector-oauth-e2e-provider`, expires_at: new Date(Date.now() + 10 * 60_000).toISOString() }));
      }
      return;
    }
    if (findingRecoveryRefetch && failNextRiskRecoveryRefetch) {
      failNextRiskRecoveryRefetch = false;
      riskRecoverySequence.push("GET:503");
      response.writeHead(503, { "content-type": "application/json", "cache-control": "no-store" });
      response.end(JSON.stringify({ code: "dependency_unavailable", message: "Injected authoritative refetch failure", retryable: true, correlation_id: "pid_eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee" }));
      return;
    }
    if (receiptAcknowledgement && expireNextReceiptBeforeAcknowledgement) {
      expireNextReceiptBeforeAcknowledgement = false;
      try {
        const receiptID = target.pathname.split("/").at(-2);
        await command(path.join(postgresBin, "psql"), [dsn, "-v", "ON_ERROR_STOP=1", "-c", `UPDATE zasp_workflow_receipts SET expires_at = transaction_timestamp() - interval '1 minute' WHERE receipt_id = '${receiptID}';`]);
      } catch (error) {
        proxyFailure = error;
        response.writeHead(502); response.end("receipt expiry injection failed"); return;
      }
    }
		const upstreamPort = request.url?.startsWith("/api/v1/") ? apiPort : webPort;
		const inboundHost = String(request.headers.host ?? "");
		const upstreamHost = inboundHost === `${recoveryHostname}:${port}` ? `${productHostname}:${port}` : inboundHost;
		const upstreamHeaders = {
			...request.headers,
			host: upstreamHost,
			"x-forwarded-for": "127.0.0.1",
			"x-forwarded-host": upstreamHost,
      "x-forwarded-port": String(port),
      "x-forwarded-proto": "https",
    };
    delete upstreamHeaders["x-zasp-e2e-tab"];
    function observeCompliance(status) {
      if (!complianceBrowserMode || !target.pathname.startsWith("/api/v1/")) return;
      const expectedScope=String(request.headers["x-zasp-expected-scope"]??"");
      const framework=target.searchParams.get("framework");
      const entry={method:request.method,path:target.pathname,status,cursor:target.searchParams.has("cursor"),cursorLength:(target.searchParams.get("cursor")??"").length,framework:["soc2_security","hipaa"].includes(framework)?framework:null,scope:/^pid_[a-f0-9-]+\/pid_[a-f0-9-]+\/pid_[a-f0-9-]+$/.test(expectedScope)?expectedScope:null,code:null};
      const elapsed = performance.now() - auditStartedAt;
      entry.duration = elapsed < 1000 ? "lt1s" : elapsed < 5000 ? "1to5s" : elapsed < 9000 ? "5to9s" : elapsed < 11000 ? "9to11s" : "ge11s";
      complianceResponseTrace.push(entry);
      return entry;
    }
		const upstream = http.request({ hostname: "127.0.0.1", port: upstreamPort, method: request.method, path: request.url, headers: upstreamHeaders }, (upstreamResponse) => {
      if (securityAgentExportMode && /^\/api\/v1\/security-agent/.test(target.pathname)) {
        assert.ok(exportBrowserTrace.length<1000,"export browser trace bound exceeded");
        const headerID=name=>{const value=String(upstreamResponse.headers[name]??"");return /^pid_[0-9a-f-]{36}$/.test(value)?value:null;};
        const version=String(upstreamResponse.headers.etag??"");
        exportBrowserTrace.push({method:request.method,path:target.pathname,status:upstreamResponse.statusCode,expectedScope:String(request.headers["x-zasp-expected-scope"]??""),origin:String(request.headers.origin??""),csrfPresent:typeof request.headers["x-csrf-token"]==="string",freshConfirmed:request.headers["x-zasp-fresh-auth"]==="confirmed",idempotencyHash:request.headers["idempotency-key"]?createHash("sha256").update(String(request.headers["idempotency-key"])).digest("hex"):null,receiptID:headerID("x-mutation-receipt-id"),auditID:headerID("x-audit-id"),correlationID:headerID("x-correlation-id"),etag:/^"[0-9]+"$/.test(version)?version:null});
      }
      const entry = observeCompliance(upstreamResponse.statusCode);
      if (entry) {
        // Only product error codes leave memory; never retain bodies, headers or tokens.
        if (entry.status >= 400) {
          let errorJSON="";
          upstreamResponse.on("data",chunk=>{if(errorJSON.length<8192)errorJSON+=chunk.toString();});
          upstreamResponse.once("end",()=>{try{const code=JSON.parse(errorJSON).code;if(typeof code==="string"&&/^[a-z_]+$/.test(code))entry.code=code;}catch{ /* Non-product errors retain status only, never raw content. */ }});
        }
      }
      if(auditExportCreate){auditExportCreate.status=upstreamResponse.statusCode;assert.ok(auditExportCreateRequests.length<4);auditExportCreateRequests.push(auditExportCreate);if(loseAuditExportCreateResponse&&upstreamResponse.statusCode===201){loseAuditExportCreateResponse=false;truncateAuditExportCreateResponse(upstreamResponse,response);return;}}
      if(auditExportBrowserMode&&request.method==="GET"&&/^\/api\/v1\/audit-exports\/pid_[0-9a-f-]+$/.test(target.pathname)){
        let bytes=0;upstreamResponse.on("data",chunk=>{bytes+=chunk.length;});upstreamResponse.once("end",()=>{auditExportReadTotals.responses++;auditExportReadTotals.cursorResponses+=Number(target.searchParams.has("cursor"));auditExportReadTotals.bytes+=bytes;auditExportReadTotals.maximumEnvelopeBytes=Math.max(auditExportReadTotals.maximumEnvelopeBytes,bytes);});upstreamResponse.once("aborted",()=>auditExportReadTotals.incomplete++);
      }
      if (auditBrowserMode && !request.headers.authorization) {
        const witnessTarget = target.pathname === "/api/v1/policies" ? "policy-production"
          : redTeamRunRequest ? JSON.parse(redTeamRunRequest.body).run_id
          : /^\/api\/v1\/test-runs\/pid_[0-9a-f-]+\/cancel$/.test(target.pathname) ? target.pathname.split("/").at(-2) : undefined;
        void auditMutationWitnesses.observe({ method: request.method, path: target.pathname, scope: String(request.headers["x-zasp-expected-scope"] ?? ""), target: witnessTarget }, upstreamResponse).catch(error => { proxyFailure = error; });
      }
      if (auditBrowserMode && request.method === "GET" && target.pathname === "/api/v1/audit-events") {
        const fail = auditFailNext && target.searchParams.has("cursor");
        const delay = auditDelayNext && target.searchParams.has("cursor");
        if (fail) auditFailNext = false;
        if (delay) auditDelayNext = false;
        void forwardAuditPage(upstreamResponse, response, target.search, auditRequestTrace, { fail, delay, startedAt: auditStartedAt, verifyWitness: page => assertAuditPublicWitnessProjection(page, auditExpectedEvents), onDelayed: release => { assert.equal(releaseAuditDelayed, undefined); releaseAuditDelayed = release; } }).catch(error => { proxyFailure = error; response.destroy(); });
        return;
      }
      if (redTeamRunRequest) {
        redTeamRunRequest.status = upstreamResponse.statusCode ?? 0;
        redTeamRunRequests.push(redTeamRunRequest);
        if (loseNextRedTeamRunResponse && upstreamResponse.statusCode === 202) {
          loseNextRedTeamRunResponse = false;
          upstreamResponse.resume();
          upstreamResponse.once("end", () => {
            response.writeHead(503, { "content-type": "application/json", "cache-control": "no-store" });
            response.end(JSON.stringify({ code: "dependency_unavailable", message: "Injected Red Team response loss after commit", correlation_id: "pid_eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee", retryable: true }));
          });
          return;
        }
      }
      if (integrationWebhookTest) {
        integrationWebhookTest.status = upstreamResponse.statusCode ?? 0;
        integrationWebhookTest.auditID = String(upstreamResponse.headers["x-audit-id"] ?? "");
        integrationWebhookTestRequests.push(integrationWebhookTest);
        const loseResponse = integrationWebhookTestRequests.length === 1 && upstreamResponse.statusCode === 200;
        if (loseResponse) {
          upstreamResponse.resume();
          upstreamResponse.once("end", () => {
            response.writeHead(503, { "content-type": "application/json", "cache-control": "no-store" });
            response.end(JSON.stringify({ code: "dependency_unavailable", message: "Injected webhook response loss after durable completion", correlation_id: "pid_eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee", retryable: true }));
          });
          return;
        }
      }
		if (target.pathname.startsWith("/api/v1/recovery/")) recoveryAPIResponses.push({ method: request.method, path: target.pathname, status: upstreamResponse.statusCode ?? 0, contentType: String(upstreamResponse.headers["content-type"] ?? ""), cacheControl: String(upstreamResponse.headers["cache-control"] ?? ""), etag: String(upstreamResponse.headers.etag ?? ""), audit: String(upstreamResponse.headers["x-audit-id"] ?? ""), receipt: String(upstreamResponse.headers["x-mutation-receipt-id"] ?? "") });
		const securityAgentApprovalResponse = securityAgentApprovalRequest ? { path: target.pathname, status: upstreamResponse.statusCode ?? 0, idempotencyKey: String(request.headers["idempotency-key"] ?? ""), ifMatch: String(request.headers["if-match"] ?? ""), fresh: String(request.headers["x-zasp-fresh-auth"] ?? ""), audit: String(upstreamResponse.headers["x-audit-id"] ?? ""), receipt: String(upstreamResponse.headers["x-mutation-receipt-id"] ?? ""), errorBody: "" } : undefined;
		if (securityAgentApprovalResponse) securityAgentApprovalResponses.push(securityAgentApprovalResponse);
		if (recoveryBackupRequest && loseNextRecoveryBackupResponse && upstreamResponse.statusCode === 202) {
			loseNextRecoveryBackupResponse = false;
			upstreamResponse.resume();
			upstreamResponse.once("end", () => response.destroy());
			return;
		}
      if (integrationDeleteID) {
        integrationDeleteRequests.push({
          id: integrationDeleteID,
          idempotencyKey: String(request.headers["idempotency-key"] ?? ""),
          ifMatch: String(request.headers["if-match"] ?? ""),
          status: upstreamResponse.statusCode ?? 0,
          etag: String(upstreamResponse.headers.etag ?? ""),
          auditID: String(upstreamResponse.headers["x-audit-id"] ?? ""),
          receiptID: String(upstreamResponse.headers["x-mutation-receipt-id"] ?? ""),
          retryAfter: String(upstreamResponse.headers["retry-after"] ?? ""),
          cacheControl: String(upstreamResponse.headers["cache-control"] ?? ""),
          contentType: String(upstreamResponse.headers["content-type"] ?? ""),
          contentLength: String(upstreamResponse.headers["content-length"] ?? ""),
        });
        if (integrationDeleteID === terminalRevocationIntegrationID && malformNextIntegrationDeleteResponse && upstreamResponse.statusCode === 202) {
          malformNextIntegrationDeleteResponse = false;
          upstreamResponse.resume();
          upstreamResponse.once("end", () => {
            response.writeHead(202, { ...upstreamResponse.headers, "content-type": "application/json", "cache-control": "no-store" });
            response.end("{}");
          });
          return;
        }
      }
      if (findingRecoveryRefetch) riskRecoverySequence.push(`GET:${upstreamResponse.statusCode}`);
      if (receiptAcknowledgement) riskRecoverySequence.push(`POST:${upstreamResponse.statusCode}`);
      if (riskDetailKind && delayRiskDetailResponses) {
        captureRiskDetailResponse(riskDetailKind, response, upstreamResponse);
        return;
      }
      if (/^\/api\/v1\/(?:admin|organization|workspaces|environments|sessions|audit-events|compliance|settings|system)\b/.test(target.pathname)) {
        const record = { method: request.method, path: target.pathname, status: upstreamResponse.statusCode, cacheControl: String(upstreamResponse.headers["cache-control"] ?? "") };
        administrationRequests.push(record);
        if ((upstreamResponse.statusCode ?? 500) >= 400) {
          let errorBody = "";
          upstreamResponse.on("data", (chunk) => { if (errorBody.length < 2_048) errorBody += chunk; });
          upstreamResponse.once("end", () => { record.errorBody = errorBody.slice(0, 2_048); });
        }
      }
      if (target.pathname.startsWith("/api/v1/session/")) response.once("finish", () => { scopeOverlapProof.events.push(`${browserTab || "untagged"}:${request.socket.remotePort}:${request.method}:${target.pathname}:finished`); });
      if ((upstreamResponse.headers["set-cookie"] ?? []).some((value) => value.startsWith("__Host-zasp_session="))) observedSessionCookie = true;
      if (target.pathname.startsWith("/api/v1/session/") || upstreamResponse.statusCode === 409) scopeOverlapProof.events.push(`${browserTab || "untagged"}:${request.socket.remotePort}:${request.method}:${target.pathname}:${upstreamResponse.statusCode}`);
		if (securityAgentApprovalResponse && (upstreamResponse.statusCode ?? 500) >= 400) {
			const chunks = [];
			let bytes = 0;
			upstreamResponse.on("data", (chunk) => {
				if (bytes >= 2_048) return;
				const bounded = chunk.subarray(0, 2_048 - bytes);
				chunks.push(bounded);
				bytes += bounded.length;
			});
			upstreamResponse.once("end", () => {
				securityAgentApprovalResponse.errorBody = Buffer.concat(chunks).toString("utf8");
				response.writeHead(upstreamResponse.statusCode ?? 502, upstreamResponse.headers);
				response.end(securityAgentApprovalResponse.errorBody);
			});
			return;
		}
      if (browserTab === "first" && upstreamResponse.statusCode === 409) scopeOverlapProof.firstTabScopeStaleResponses += 1;
      if (browserTab === "second" && target.pathname === "/api/v1/session/bootstrap" && scopeOverlapProof.delayedFirstTabBootstrap && !scopeOverlapProof.delayedFirstTabBootstrap.released) {
        scopeOverlapProof.secondTabBootstrapWhileFirstDelayed = true;
      }
      if (browserTab === "first" && target.pathname === "/api/v1/session/bootstrap" && scopeOverlapProof.delayNextFirstTabBootstrap) {
        scopeOverlapProof.delayNextFirstTabBootstrap = false;
        captureDelayedFirstTabBootstrap(response, upstreamResponse);
        return;
      }
      const lostTokenKind = tokenCreate ? "create" : tokenRotate ? "rotate" : tokenReveal ? "reveal" : tokenAcknowledge ? "acknowledge" : undefined;
      const successfulTokenStatus = lostTokenKind === "create" || lostTokenKind === "rotate" ? upstreamResponse.statusCode === 201
        : lostTokenKind === "reveal" ? upstreamResponse.statusCode === 200
        : lostTokenKind === "acknowledge" ? upstreamResponse.statusCode === 204 : false;
      if (lostTokenKind && lostTokenResponses[lostTokenKind] && successfulTokenStatus) {
        lostTokenResponses[lostTokenKind] = false;
        upstreamResponse.resume();
        upstreamResponse.once("end", () => {
          response.writeHead(502, { "content-type": "application/json", "cache-control": "no-store" });
          response.end(JSON.stringify({ code: "dependency_unavailable", message: "Request could not be completed", correlation_id: "pid_eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee", retryable: true }));
        });
        return;
      }
      if (request.method === "PATCH" && /^\/api\/v1\/findings\/pid_[0-9a-f-]+$/.test(target.pathname) && !request.headers.authorization && loseNextFindingResponse && upstreamResponse.statusCode === 200) {
        loseNextFindingResponse = false;
        lostFindingResponseKeys.push(String(request.headers["idempotency-key"] ?? ""));
        upstreamResponse.resume();
        upstreamResponse.once("end", () => {
          response.writeHead(200, { ...upstreamResponse.headers, "content-type": "application/json", "cache-control": "no-store" });
          response.end("{}");
        });
        return;
      }
      if (!auditExportBrowserMode && request.method === "POST" && request.url === "/api/v1/policies" && !request.headers.authorization && lostPolicyResponseKeys.length < 2) {
        lostPolicyResponseKeys.push(String(request.headers["idempotency-key"] ?? ""));
        upstreamResponse.resume();
        upstreamResponse.once("end", () => {
          response.writeHead(upstreamResponse.statusCode ?? 201, { "content-type": "application/json", "cache-control": "no-store" });
          response.end("{}");
        });
        return;
      }
      if (request.method === "POST" && request.url === "/api/v1/policies" && !request.headers.authorization) lostPolicyResponseKeys.push(String(request.headers["idempotency-key"] ?? ""));
      if (receiptAcknowledgement && injectLaterReceiptOnNextAcknowledgement && upstreamResponse.statusCode === 204) {
        injectLaterReceiptOnNextAcknowledgement = false;
        upstreamResponse.resume();
        upstreamResponse.once("end", async () => {
          try {
            await seedLaterReceipt(dsn);
            response.writeHead(204, upstreamResponse.headers);
            response.end();
          } catch (error) {
            proxyFailure = error;
            response.writeHead(502); response.end("later receipt injection failed");
          }
        });
        return;
      }
      response.writeHead(upstreamResponse.statusCode ?? 502, upstreamResponse.headers);
      upstreamResponse.pipe(response);
    });
    const complianceRead = complianceBrowserMode && request.method === "GET" && target.pathname.startsWith("/api/v1/compliance/");
    if (complianceRead) {
      response.once("close", () => {
        if (!response.writableFinished) upstream.destroy();
      });
    }
    upstream.on("error", () => {
      if (complianceRead && response.destroyed) return;
      if (!response.headersSent) {
        observeCompliance(502);
        response.writeHead(502);
      }
      response.end("upstream unavailable");
    });
      request.pipe(upstream);
  });
  server.listen(port, "127.0.0.1");
  await once(server, "listening");
  return server;
}

function captureDelayedFirstTabBootstrap(response, upstreamResponse) {
  assert.equal(scopeOverlapProof.delayedFirstTabBootstrap, undefined);
  const delayedFirstTabBootstrap = {
    body: undefined,
    headers: upstreamResponse.headers,
    ready: false,
    released: false,
    response,
    status: upstreamResponse.statusCode ?? 502,
  };
  scopeOverlapProof.delayedFirstTabBootstrap = delayedFirstTabBootstrap;
  const chunks = [];
  upstreamResponse.on("data", (chunk) => { chunks.push(chunk); });
  upstreamResponse.once("end", () => {
    delayedFirstTabBootstrap.body = Buffer.concat(chunks);
    delayedFirstTabBootstrap.ready = true;
  });
}

function releaseDelayedFirstTabBootstrap() {
  const delayedFirstTabBootstrap = scopeOverlapProof.delayedFirstTabBootstrap;
  assert.ok(delayedFirstTabBootstrap?.ready, "delayed first-tab bootstrap was not ready");
  assert.equal(delayedFirstTabBootstrap.released, false, "delayed first-tab bootstrap was released twice");
  delayedFirstTabBootstrap.released = true;
  delayedFirstTabBootstrap.response.writeHead(delayedFirstTabBootstrap.status, delayedFirstTabBootstrap.headers);
  delayedFirstTabBootstrap.response.end(delayedFirstTabBootstrap.body);
}

function captureRiskDetailResponse(kind, response, upstreamResponse) {
  const captured = { body: undefined, closed: false, headers: upstreamResponse.headers, kind, ready: false, released: false, response, status: upstreamResponse.statusCode ?? 502 };
  delayedRiskDetailResponses.push(captured);
  const chunks = [];
  response.once("close", () => { if (!response.writableEnded) captured.closed = true; });
  upstreamResponse.on("data", (chunk) => { chunks.push(chunk); });
  upstreamResponse.once("end", () => {
    captured.body = Buffer.concat(chunks);
    captured.ready = true;
  });
}

function releaseRiskDetailResponse(kind, override = {}) {
  const captured = delayedRiskDetailResponses.find((entry) => entry.kind === kind && !entry.released);
  assert.ok(captured?.ready, `delayed ${kind} response was not ready`);
  captured.released = true;
  if (captured.closed || captured.response.destroyed) return;
  const headers = override.headers ?? (override.status ? { "content-type": "application/json", "cache-control": "no-store" } : captured.headers);
  captured.response.writeHead(override.status ?? captured.status, headers);
  captured.response.end(override.body ?? captured.body);
}

async function startBrowser(profile, port, target, headful = false) {
  const args = [...(headful ? [] : ["--headless=new"]), ...(signupBrowserMode ? ["--no-proxy-server"] : []), "--no-first-run", "--disable-background-networking", "--disable-component-update", "--ignore-certificate-errors", `--host-resolver-rules=MAP ${productHostname} 127.0.0.1`, `--user-data-dir=${profile}`, `--remote-debugging-port=${port}`, target];
  let child;
  if (headful) { const owned=spawnOwnedCommand(chrome,args,{cwd:root,env:auditBrowserEnvironment(process.env)}); child=owned.child; child.output=()=>"owned headful browser"; children.push(child);ownedCommands.set(child,owned); }
  else child=startChild(chrome,args);
  let page;
  for (let attempt = 0; attempt < 200; attempt += 1) {
    try {
      const pages = await fetch(`http://127.0.0.1:${port}/json/list`).then((response) => response.json());
      page = pages.find((value) => value.type === "page" && value.webSocketDebuggerUrl);
      if (page) break;
    } catch {
      page = undefined;
    }
    await delay(50);
  }
  if (!page) throw new Error(`browser debugging endpoint unavailable: ${child.output()}`);
  const version = await fetch(`http://127.0.0.1:${port}/json/version`).then((response) => response.json());
  assert.ok(version.webSocketDebuggerUrl);
  const browserCDP = await connectCDP(version.webSocketDebuggerUrl);
  const cdp = await attachToBrowserTarget(browserCDP, page.id);
  await cdp.send("Page.enable");
  await cdp.send("Runtime.enable");
  await cdp.send("Log.enable");
  cdp.on("Runtime.exceptionThrown", (parameters) => browserConsoleErrors.push({ kind: "exception", text: parameters.exceptionDetails?.text ?? "unknown exception" }));
  cdp.on("Runtime.consoleAPICalled", (parameters) => {
    const text = parameters.args?.map((argument) => argument.value ?? argument.description ?? "").join(" ") ?? "";
    browserConsoleMessages.push({ kind: parameters.type, text });
    if (parameters.type === "error" || parameters.type === "assert") browserConsoleErrors.push({ kind: parameters.type, text });
  });
  cdp.on("Log.entryAdded", (parameters) => {
    if (parameters.entry?.level === "error" && parameters.entry?.source === "javascript") browserConsoleErrors.push({ kind: "log", text: parameters.entry.text });
  });
  return { child, cdp, processInfo:()=>browserCDP.send("SystemInfo.getProcessInfo"), identity: { pid:child.pid, processGroup:headful?child.pid:null, profile, targetID:page.id, url:page.url, version:await browserCDP.send("Browser.getVersion") } };
}

async function startBrowserTab(port, target, sessionCookie) {
  const version = await fetch(`http://127.0.0.1:${port}/json/version`).then((response) => response.json());
  assert.ok(version.webSocketDebuggerUrl);
  const browserCDP = await connectCDP(version.webSocketDebuggerUrl);
  const context = await browserCDP.send("Target.createBrowserContext");
  const created = await browserCDP.send("Target.createTarget", { url: "about:blank", browserContextId: context.browserContextId });
  let page;
  for (let attempt = 0; attempt < 200; attempt += 1) {
    const pages = await fetch(`http://127.0.0.1:${port}/json/list`).then((response) => response.json());
    page = pages.find((value) => value.id === created.targetId && value.webSocketDebuggerUrl);
    if (page) break;
    await delay(25);
  }
  assert.ok(page, "isolated browser tab debugging endpoint unavailable");
  assert.equal(page.type, "page");
  assert.ok(page.webSocketDebuggerUrl);
  const cdp = await attachToBrowserTarget(browserCDP, created.targetId, context.browserContextId);
  await cdp.send("Page.enable");
  await cdp.send("Runtime.enable");
  await cdp.send("Network.enable");
  const stored = await cdp.send("Network.setCookie", {
    name: sessionCookie.name,
    value: sessionCookie.value,
    url: target,
    httpOnly: true,
    secure: true,
    sameSite: sessionCookie.sameSite,
  });
  assert.equal(stored.success, true, "shared session cookie was not installed in the isolated tab");
  await navigateBrowser(cdp, target);
  let disposed = false;
  cdp.dispose = async () => {
    if (disposed) return;
    disposed = true;
    try { await browserCDP.send("Target.disposeBrowserContext", { browserContextId: context.browserContextId }); } finally { browserCDP.close(); }
  };
  return cdp;
}

async function getBrowserSessionCookie(cdp, origin) {
  await cdp.send("Network.enable");
  const cookies = await cdp.send("Network.getCookies", { urls: [origin] });
  const sessionCookie = cookies.cookies.find((cookie) => cookie.name === "__Host-zasp_session");
  assert.ok(sessionCookie, "signed-in Chrome tab did not retain the product session cookie");
  return sessionCookie;
}

async function setBrowserTabHeader(cdp, value) {
  await cdp.send("Network.enable");
  await cdp.send("Network.setExtraHTTPHeaders", { headers: { "X-Zasp-E2E-Tab": value } });
}

async function browserBodyText(cdp) {
  const evaluated = await cdp.send("Runtime.evaluate", { expression: "document.body ? document.body.innerText : ''", returnByValue: true });
  return evaluated.result?.value ?? "";
}

async function browserCurrentURL(cdp) {
  const evaluated = await cdp.send("Runtime.evaluate", { expression: "location.href", returnByValue: true });
  return String(evaluated.result?.value ?? "");
}

async function assertTask4BrowserPublicState(cdp, publicOrigin, syncID) {
  await navigateBrowser(cdp, `${publicOrigin}/connectors`);
  const scope = "pid_10000001-0000-4000-8000-000000000001/pid_10000002-0000-4000-8000-000000000002/pid_10000003-0000-4000-8000-000000000003";
  const read = suffix => browserFetchJSON(cdp, `/api/v1/integrations/${task4DiscoveryIntegrationID}/${suffix}`, { "X-Zasp-Expected-Scope": scope });
  const confirmNativeHistory = async () => {
    await waitForBrowserText(cdp, /Paged integration 1001/);
    assert.equal(await browserHasAriaLabel(cdp, "Open Harness AWS discovery"), false);
    const [freshness, schedule, history, sync] = await Promise.all([read("freshness"), read("schedule"), read("syncs?limit=100"), read(`syncs/${syncID}`)]);
    assert.equal(freshness.status, 200);
    for (const kind of ["risk", "graph", "search"]) assert.equal(freshness.body.projections[kind].state, "pending");
    assert.equal(schedule.status, 404);
    assert.equal(schedule.body.code, "not_found");
    assert.equal(history.status, 200);
    assert.ok(history.body.items.some(item => item.id === syncID && item.status === "succeeded"));
    assert.equal(sync.status, 200);
    assert.equal(sync.body.discovered_count, 1);
    assert.equal(sync.body.status, "succeeded");
  };
  await confirmNativeHistory();
  await reloadBrowser(cdp);
  await confirmNativeHistory();
  const reloaded = await browserBodyText(cdp);
  console.log("combined E2E: Task4 reload preserved authoritative discovery state");

  const forensics = await browserConnectorForensics(cdp);
  const { resources, ...persistentForensics } = forensics;
  const forbiddenPersistentDiscovery = /production-e2e-manual-sync-0001|production-e2e-schedule-(?:put|delete)-0001|ref:aws\/external-id\/production-e2e|artifact_(?:key|uri)|cursor|worker_(?:id|identity)|lease_(?:owner|token)/i;
  for (const [field, value] of Object.entries({ body: reloaded, ...persistentForensics })) {
    const encoded = JSON.stringify(value);
    const match = forbiddenPersistentDiscovery.exec(encoded);
    const offset = match?.index ?? 0;
    assert.equal(match?.[0] ?? null, null, `Task4 discovery authority leaked into persistent browser ${field}: ${encoded.slice(Math.max(0, offset - 120), offset + 240)}`);
  }
  assert.equal(resources.every((resource) => new URL(resource).origin === publicOrigin), true, "Task4 discovery request history escaped the TLS same-origin boundary");
  assert.doesNotMatch(JSON.stringify(resources), /production-e2e-manual-sync-0001|production-e2e-schedule-(?:put|delete)-0001|ref:aws\/external-id\/production-e2e|artifact_(?:key|uri)|worker_(?:id|identity)|lease_(?:owner|token)/i);
  console.log("combined E2E: Task4 discovery forensics found no token, credential reference, artifact key, cursor, or worker identity in persistent browser state");
  console.log("combined E2E: Task4 opaque pagination cursors remained same-origin transport-only data");
}

async function assertTypedInventoryBrowserState(cdp, publicOrigin) {
  await navigateBrowser(cdp, `${publicOrigin}/discovery/assets`);
  await waitForBrowserText(cdp, /Support agent/);
  await clickBrowserAria(cdp, "Open Support agent");
  await waitForBrowserText(cdp, /Record summary/);
  await clickBrowserText(cdp, "Evidence");
  let detail = await waitForBrowserText(cdp, /Evidence and freshness/);
  assert.match(detail, /Source observations\s+2/);
  assert.match(await browserCurrentURL(cdp), /inventory=pid_21000001-0000-4000-8000-000000000001/);
  await reloadBrowser(cdp);
  detail = await waitForBrowserText(cdp, /Record summary/);
  assert.match(detail, /Support agent/);
  assert.match(await browserCurrentURL(cdp), /inventory=pid_21000001-0000-4000-8000-000000000001/);
  await navigateBrowser(cdp, `${publicOrigin}/inventory/repositories`);
  await waitForBrowserText(cdp, /Automation repository/);
  await clickBrowserAria(cdp, "Open Automation repository");
  await waitForBrowserText(cdp, /Record summary/);
  const repositoryID = new URL(await browserCurrentURL(cdp)).searchParams.get("inventory");
  assert.match(repositoryID ?? "", /^pid_[0-9a-f-]{36}$/);
  await navigateBrowser(cdp, `${publicOrigin}/inventory/tools?inventory=${repositoryID}`);
  await waitForBrowserText(cdp, /Record summary/);
  await clickBrowserText(cdp, "Evidence");
  await waitForBrowserAction(cdp, `(() => {
    const summary = [...document.querySelectorAll('.drawer summary')].find(element => element.textContent === 'Record identifiers');
    if (!summary) return false;
    summary.click();
    return true;
  })()`);
  detail = await waitForBrowserText(cdp, /Canonical record/);
  assert.match(detail, /Automation repository/);
  assert.ok(detail.includes(repositoryID), "legacy repository link did not preserve its canonical identity");
  await navigateBrowser(cdp, `${publicOrigin}/identities`);
  await waitForBrowserText(cdp, /Security operators/);
  await navigateBrowser(cdp, `${publicOrigin}/inventory/runtimes`);
  await waitForBrowserText(cdp, /Production runtime/);
  console.log("combined E2E: typed inventory browser deep-link reload proven across agents, repositories, legacy tools, identities, and runtimes");
}

async function assertTask6SensorBrowserState(cdp, publicOrigin, dsn) {
  const sensorCredentialPattern = /\bzasp_sensor_v1\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b/;
  const sensorAPIPath = "/api/v1/sensors";
  const sensorRequestStart = productAPIRequests.length;
  const scopePredicate = `sensor_row.organization_id='pid_10000001-0000-4000-8000-000000000001' AND sensor_row.workspace_id='pid_10000002-0000-4000-8000-000000000002' AND sensor_row.environment_id='pid_10000003-0000-4000-8000-000000000003'`;
  await navigateBrowser(cdp, `${publicOrigin}/integrations/sensors`);
  await waitForBrowserText(cdp, /Runtime sensors/);
  await waitForBrowserText(cdp, /Set up your first runtime sensor/);
  await clickBrowserText(cdp, "Enroll sensor");
  await waitForBrowserText(cdp, /Enroll runtime sensor/);
  await fillBrowserLabel(cdp, "Sensor name", "Production E2E sensor");
  await selectBrowserOption(cdp, "Sensor kind", "Tetragon");
  await selectBrowserOption(cdp, "Collection mode", "Metadata only");
  await clickBrowserText(cdp, "Create enrollment");
  let firstCredential = await waitForBrowserTextMatch(cdp, sensorCredentialPattern);
  assert.equal(firstCredential.length, 81, "sensor enrollment token did not use the exact v1 wire shape");
  const installation = await cdp.send("Runtime.evaluate", {
    expression: String.raw`(() => {
      const dialog = document.querySelector('[role="dialog"][aria-label="Sensor enrollment created"]');
      const summaries = Array.from(dialog?.querySelectorAll('summary') ?? []);
      const setup = summaries.find((summary) => summary.textContent?.trim() === "Kubernetes setup instructions");
      if (!setup) return null;
      if (!setup.parentElement.open) setup.click();
      const command = dialog.querySelector('[aria-label="Kubernetes install command"]')?.textContent?.trim() ?? "";
      const manual = summaries.find((summary) => summary.textContent?.trim() === "Manual Helm setup");
      const actions = Array.from(dialog.querySelectorAll('button'), (button) => button.textContent?.trim());
      return {
        tokenReminder: dialog.textContent.includes("Copy this token now"),
        tokenCopy: actions.includes("Copy token"),
        commandCopy: actions.includes("Copy deployment command"),
        installBinding: /^\.\/zasp sensor install --binding [0-9a-f]{64}$/.test(command),
        tokenPrompt: setup.parentElement.textContent.includes("prompts for the token and saves it in a Kubernetes Secret"),
        manualValues: manual?.parentElement.textContent.includes("values-sensor-only.yaml") ?? false,
        rawCredential: /zasp_sensor_v1\.|--set(?:-string)?\s+['"]?sensorAgent\.token=/.test(setup.parentElement.textContent),
      };
    })()`,
    returnByValue: true,
  });
  assert.deepEqual(installation.result?.value, { tokenReminder: true, tokenCopy: true, commandCopy: true, installBinding: true, tokenPrompt: true, manualValues: true, rawCredential: false });

  const createdWitness = await command(path.join(postgresBin, "psql"), [dsn, "-At", "-c", `SELECT concat_ws('|',sensor_row.id,sensor_row.state,sensor_row.version,sensor_row.mode,count(token_row.id),min(token_row.token_generation),min(octet_length(token_row.locator_digest)),min(octet_length(token_row.salt)),min(octet_length(token_row.token_hash)),(SELECT count(*) FROM zasp_runtime_sensor_mutations mutation WHERE mutation.sensor_id=sensor_row.id AND mutation.result::text LIKE '%zasp_sensor_v1.%')) FROM zasp_sensors sensor_row JOIN zasp_sensor_tokens token_row ON (token_row.organization_id,token_row.workspace_id,token_row.environment_id,token_row.sensor_id)=(sensor_row.organization_id,sensor_row.workspace_id,sensor_row.environment_id,sensor_row.id) WHERE ${scopePredicate} AND sensor_row.name='Production E2E sensor' GROUP BY sensor_row.organization_id,sensor_row.workspace_id,sensor_row.environment_id,sensor_row.id,sensor_row.state,sensor_row.version,sensor_row.mode;`]);
  const [sensorID, ...createdAuthority] = createdWitness.stdout.trim().split("|");
  assert.match(sensorID, /^pid_[0-9a-f-]{36}$/);
  assert.deepEqual(createdAuthority, ["pending", "1", "metadata_only", "1", "1", "32", "32", "32", "0"], "sensor enrollment did not persist only exact hashed token authority");
  const enrollmentPersistence = await browserStorageHistoryAndCaches(cdp);
  assert.doesNotMatch(JSON.stringify(enrollmentPersistence), sensorCredentialPattern, "one-time enrollment token entered persistent browser state");

  await clickBrowserText(cdp, "Check heartbeat");
  await waitForBrowserTextMissing(cdp, firstCredential);
  await waitForBrowserText(cdp, /Awaiting the first heartbeat\./);
  await waitForBrowserAction(cdp, `(() => {
    const dialog = document.querySelector('[role="dialog"][aria-label="Production E2E sensor"]');
    const actions = Array.from(dialog?.querySelectorAll('button:not([disabled])') ?? [], (button) => button.textContent?.trim());
    return actions.includes('Rotate enrollment token') && actions.includes('Delete sensor');
  })()`);
  await clickBrowserText(cdp, "Close");

  const [, firstLocatorValue, firstSecretValue] = firstCredential.split(".");
  const firstLocator = Buffer.from(firstLocatorValue, "base64url");
  const firstSecret = Buffer.from(firstSecretValue, "base64url");
  assert.equal(firstLocator.length, 16);
  assert.equal(firstSecret.length, 32);
  await command(path.join(postgresBin, "psql"), [dsn, "-At", "-v", "ON_ERROR_STOP=1"], { input: `SELECT zasp_runtime_sensor_heartbeat(decode('${firstLocator.toString("hex")}','hex'),decode('${firstSecret.toString("hex")}','hex'),'event-ingest',1,'healthy','["file","network","process"]'::jsonb,'6.8.0',true,125,0);` });
  firstLocator.fill(0);
  firstSecret.fill(0);
  await clickBrowserAria(cdp, "Open Production E2E sensor");
  let sensorDetail = await waitForBrowserText(cdp, /125 events\/s/);
  assert.match(sensorDetail, /healthy/);
  assert.match(sensorDetail, /6\.8\.0/);
  assert.match(sensorDetail, /file · network · process/);
  console.log("combined E2E: Task6 authenticated heartbeat and healthy sensor coverage proven");

  await fillBrowserLabel(cdp, "Sensor name", "Production E2E sensor renamed");
  await selectBrowserOption(cdp, "Collection mode", "Full");
  await clickBrowserText(cdp, "Save sensor");
  await waitForBrowserText(cdp, /Sensor settings saved\./);
  await clickBrowserText(cdp, "Rotate enrollment token");
  let secondCredential = await waitForBrowserTextMatch(cdp, sensorCredentialPattern);
  const rotationInstructions = await cdp.send("Runtime.evaluate", {
    expression: `(() => {
      const dialog = document.querySelector('[role="dialog"][aria-label="Enrollment token rotated"]');
      const text = dialog?.textContent ?? "";
      return { updatesExistingSecret: text.includes("Update the existing Kubernetes Secret"), installsSensor: text.includes("./zasp sensor install") };
    })()`,
    returnByValue: true,
  });
  assert.deepEqual(rotationInstructions.result?.value, { updatesExistingSecret: true, installsSensor: false });
  assert.notEqual(secondCredential, firstCredential, "sensor rotation repeated the prior enrollment credential");
  const rotatedWitness = await command(path.join(postgresBin, "psql"), [dsn, "-At", "-c", `SELECT concat_ws('|',sensor_row.name,sensor_row.mode,sensor_row.state,sensor_row.version,count(token_row.id),count(*) FILTER(WHERE token_row.revoked_at IS NULL),count(*) FILTER(WHERE token_row.revoked_at IS NOT NULL),max(token_row.token_generation),max(token_row.sensor_version_at_issue) FILTER(WHERE token_row.revoked_at IS NULL)) FROM zasp_sensors sensor_row JOIN zasp_sensor_tokens token_row ON (token_row.organization_id,token_row.workspace_id,token_row.environment_id,token_row.sensor_id)=(sensor_row.organization_id,sensor_row.workspace_id,sensor_row.environment_id,sensor_row.id) WHERE ${scopePredicate} AND sensor_row.id='${sensorID}' GROUP BY sensor_row.name,sensor_row.mode,sensor_row.state,sensor_row.version;`]);
  assert.equal(rotatedWitness.stdout.trim(), "Production E2E sensor renamed|full|active|2|2|1|1|2|2", "sensor update/rotation authority was not exact");
  console.log("combined E2E: Task6 token rotation and version-pinned sensor update proven");

  await reloadBrowser(cdp);
  await waitForBrowserText(cdp, /Production E2E sensor renamed/);
  const reloadedForensics = await browserConnectorForensics(cdp);
  assert.doesNotMatch(JSON.stringify(reloadedForensics), sensorCredentialPattern, "sensor enrollment credential survived a full browser reload");
  assert.equal(JSON.stringify(reloadedForensics).includes(firstCredential) || JSON.stringify(reloadedForensics).includes(secondCredential), false, "known sensor credential survived a full browser reload");
  const pairedSensorID = await exerciseRuntimeEnrollmentPairing(cdp, dsn, sensorID);
  await clickBrowserAria(cdp, "Open Production E2E sensor renamed");
  sensorDetail = await waitForBrowserText(cdp, /125 events\/s/);
  assert.match(sensorDetail, /Resource version "2"/);
  await clickBrowserText(cdp, "Delete sensor");
  await clickBrowserText(cdp, "Confirm deletion");
  await waitForBrowserText(cdp, /Sensor deleted and its active tokens revoked\./);
  await waitForBrowserAction(cdp, `document.querySelector(${JSON.stringify('[aria-label="Open Production E2E sensor renamed"]')}) === null`);
  const deletedWitness = await command(path.join(postgresBin, "psql"), [dsn, "-At", "-c", `SELECT concat_ws('|',sensor_row.state,sensor_row.version,sensor_row.revoked_at IS NOT NULL,count(token_row.id),count(*) FILTER(WHERE token_row.revoked_at IS NOT NULL)) FROM zasp_sensors sensor_row JOIN zasp_sensor_tokens token_row ON (token_row.organization_id,token_row.workspace_id,token_row.environment_id,token_row.sensor_id)=(sensor_row.organization_id,sensor_row.workspace_id,sensor_row.environment_id,sensor_row.id) WHERE ${scopePredicate} AND sensor_row.id='${sensorID}' GROUP BY sensor_row.state,sensor_row.version,sensor_row.revoked_at;`]);
  assert.equal(deletedWitness.stdout.trim(), "deleted|3|t|2|2", "sensor deletion did not revoke the sensor and every token exactly once");
  await clickBrowserAria(cdp, "Open Production E2E paired OTLP");
  const retainedPairing = await waitForBrowserText(cdp, /Configured runtime pairing/);
  assert.ok(retainedPairing.includes(sensorID), "anchor deletion rewrote configured pairing");
  assert.match(retainedPairing, /does not confirm current runtime activity or event attribution/);
  await clickBrowserText(cdp, "Delete sensor");
  await clickBrowserText(cdp, "Confirm deletion");
  await waitForBrowserAction(cdp, `document.querySelector(${JSON.stringify('[aria-label="Open Production E2E paired OTLP"]')}) === null`);
  const retainedPairWitness = await command(path.join(postgresBin, "psql"), [dsn, "-At", "-c", `SELECT concat_ws('|',source.state,anchor.state,pair.runtime_sensor_id) FROM zasp_runtime_sensor_pairings pair JOIN zasp_sensors source ON (source.organization_id,source.workspace_id,source.environment_id,source.id)=(pair.organization_id,pair.workspace_id,pair.environment_id,pair.sensor_id) JOIN zasp_sensors anchor ON (anchor.organization_id,anchor.workspace_id,anchor.environment_id,anchor.id)=(pair.organization_id,pair.workspace_id,pair.environment_id,pair.runtime_sensor_id) WHERE pair.sensor_id='${pairedSensorID}';`]);
  assert.equal(retainedPairWitness.stdout.trim(), `deleted|deleted|${sensorID}`, "deletion discarded immutable enrollment provenance");
  console.log("combined E2E: runtime enrollment pairing proven: real UI/API create, refresh, rotation, one-time token privacy and deletion retain immutable scoped pairing; cross-batch correlation NOT RUN");
  const deletedForensics = await browserConnectorForensics(cdp);
  assert.doesNotMatch(JSON.stringify(deletedForensics), sensorCredentialPattern, "sensor credential survived deletion in persistent browser state");
  assert.equal(JSON.stringify(deletedForensics).includes(firstCredential) || JSON.stringify(deletedForensics).includes(secondCredential), false, "known sensor credential survived deletion in persistent browser state");
  const sensorRequests = new Set(productAPIRequests.slice(sensorRequestStart).map((request) => `${request.method} ${request.path}`));
  for (const expectedRequest of [
    `GET ${sensorAPIPath}`, `POST ${sensorAPIPath}`, `GET ${sensorAPIPath}/${sensorID}`,
    `GET ${sensorAPIPath}/${sensorID}/coverage`, `PATCH ${sensorAPIPath}/${sensorID}`,
    `POST ${sensorAPIPath}/${sensorID}/rotate-token`, `DELETE ${sensorAPIPath}/${sensorID}`,
  ]) assert.equal(sensorRequests.has(expectedRequest), true, `installed browser omitted sensor operation ${expectedRequest}`);
  firstCredential = "";
  secondCredential = "";
  console.log("combined E2E: Task6 reload and deletion left no enrollment credential in persistent browser state");
}

async function exerciseRuntimeEnrollmentPairing(cdp, dsn, runtimeSensorID) {
  const credentialPattern = /\bzasp_sensor_v1\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b/;
  await clickBrowserText(cdp, "Enroll sensor");
  await fillBrowserLabel(cdp, "Sensor name", "Production E2E paired OTLP");
  await selectBrowserOption(cdp, "Sensor kind", "OTLP");
  await selectBrowserOption(cdp, "Runtime sensor pairing", `Production E2E sensor renamed (${runtimeSensorID})`);
  await waitForBrowserText(cdp, /Pairing cannot be changed/);
  await clickBrowserText(cdp, "Create enrollment");
  await waitForBrowserText(cdp, /Sensor enrollment created/);
  let credential = await waitForBrowserTextMatch(cdp, credentialPattern);
  assert.doesNotMatch(JSON.stringify(await browserStorageHistoryAndCaches(cdp)), credentialPattern, "paired enrollment token persisted");
  const witness = await command(path.join(postgresBin, "psql"), [dsn, "-At", "-c", `SELECT concat_ws('|',sensor_row.id,sensor_row.kind,sensor_row.state,pair.runtime_sensor_id) FROM zasp_sensors sensor_row JOIN zasp_runtime_sensor_pairings pair ON (pair.organization_id,pair.workspace_id,pair.environment_id,pair.sensor_id)=(sensor_row.organization_id,sensor_row.workspace_id,sensor_row.environment_id,sensor_row.id) WHERE sensor_row.organization_id='pid_10000001-0000-4000-8000-000000000001' AND sensor_row.workspace_id='pid_10000002-0000-4000-8000-000000000002' AND sensor_row.environment_id='pid_10000003-0000-4000-8000-000000000003' AND sensor_row.name='Production E2E paired OTLP';`]);
  const [pairedSensorID, ...authority] = witness.stdout.trim().split("|");
  assert.match(pairedSensorID, /^pid_[0-9a-f-]{36}$/);
  assert.deepEqual(authority, ["otlp", "pending", runtimeSensorID]);
  await clickBrowserText(cdp, "Done");
  await waitForBrowserTextMissing(cdp, credential);
  await reloadBrowser(cdp);
  await waitForBrowserText(cdp, /Production E2E paired OTLP/);
  assert.doesNotMatch(JSON.stringify(await browserConnectorForensics(cdp)), credentialPattern, "paired token survived reload");
  await clickBrowserAria(cdp, "Open Production E2E paired OTLP");
  let detail = await waitForBrowserText(cdp, /Configured runtime pairing/);
  assert.ok(detail.includes(runtimeSensorID), "GET lost persisted runtime pairing");
  await clickBrowserText(cdp, "Rotate enrollment token");
  await waitForBrowserText(cdp, /Enrollment token rotated/);
  let rotated = await waitForBrowserTextMatch(cdp, credentialPattern);
  assert.notEqual(rotated, credential);
  await clickBrowserText(cdp, "Done");
  await waitForBrowserTextMissing(cdp, rotated);
  detail = await waitForBrowserText(cdp, /Configured runtime pairing/);
  assert.ok(detail.includes(runtimeSensorID), "rotation lost configured runtime pairing");
  await clickBrowserText(cdp, "Close");
  await waitForBrowserTextMissing(cdp, rotated);
  assert.doesNotMatch(JSON.stringify(await browserConnectorForensics(cdp)), credentialPattern, "paired rotation credential persisted after close");
  credential = "";
  rotated = "";
  return pairedSensorID;
}

async function navigateBrowser(cdp, url) {
  browserStage = `navigate:${url}`;
  await cdp.replaceTarget(url);
  console.log(`combined E2E: browser document transition ${new URL(url).pathname}`);
}

async function reloadBrowser(cdp) {
  browserStage = "reload";
  await reloadBrowserPage(cdp);
}

async function browserStorageAndHistoryText(cdp) {
  const evaluated = await cdp.send("Runtime.evaluate", {
    expression: `JSON.stringify({ local: Object.fromEntries(Object.entries(localStorage)), session: Object.fromEntries(Object.entries(sessionStorage)), href: location.href, resources: performance.getEntriesByType('resource').map((entry) => entry.name) })`,
    returnByValue: true,
  });
  return String(evaluated.result?.value ?? "");
}

async function browserStorageHistoryAndCaches(cdp) {
  const evaluated = await cdp.send("Runtime.evaluate", {
    expression: `(async () => ({
      local: Object.fromEntries(Object.entries(localStorage)),
      session: Object.fromEntries(Object.entries(sessionStorage)),
      historyState: history.state,
      href: location.href,
      cacheKeys: 'caches' in globalThis ? await caches.keys() : [],
      indexedDatabases: typeof indexedDB.databases === 'function' ? (await indexedDB.databases()).map((database) => database.name ?? '') : [],
    }))()`,
    awaitPromise: true,
    returnByValue: true,
  });
  return evaluated.result?.value;
}

async function browserConnectorForensics(cdp) {
  const evaluated = await cdp.send("Runtime.evaluate", {
    expression: `(async () => ({
      dom: document.documentElement?.outerHTML ?? '',
      local: Object.fromEntries(Object.entries(localStorage)),
      session: Object.fromEntries(Object.entries(sessionStorage)),
      historyState: history.state,
      href: location.href,
      resources: performance.getEntriesByType('resource').map((entry) => entry.name),
      cacheKeys: 'caches' in globalThis ? await caches.keys() : [],
      indexedDatabases: typeof indexedDB.databases === 'function' ? (await indexedDB.databases()).map((database) => database.name ?? '') : [],
    }))()`,
    awaitPromise: true,
    returnByValue: true,
  });
  const navigation = await cdp.send("Page.getNavigationHistory");
  return {
    ...evaluated.result?.value,
    navigationHistory: navigation.entries.map((entry) => ({ url: entry.url, userTypedURL: entry.userTypedURL ?? "" })),
  };
}

async function assertResponsiveRiskLayout(cdp, heading) {
  for (const viewport of [{ width: 1440, height: 900 }, { width: 1024, height: 768 }, { width: 390, height: 844 }]) {
    await cdp.send("Emulation.setDeviceMetricsOverride", { ...viewport, deviceScaleFactor: 1, mobile: viewport.width < 600 });
    await cdp.send("Runtime.evaluate", { expression: "new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve)))", awaitPromise: true, returnByValue: true });
    const evaluated = await cdp.send("Runtime.evaluate", {
      expression: `(() => ({
        heading: [...document.querySelectorAll('h1,h2')].some((element) => element.textContent?.trim() === ${JSON.stringify(heading)}),
        viewport: innerWidth,
        documentWidth: document.documentElement.scrollWidth,
        bodyWidth: document.body.scrollWidth,
        focusedVisible: !document.activeElement || document.activeElement === document.body || document.activeElement.getBoundingClientRect().width > 0,
      }))()`,
      returnByValue: true,
    });
    const state = evaluated.result?.value;
    assert.equal(state.heading, true, `${heading} heading disappeared at ${viewport.width}x${viewport.height}`);
    assert.ok(state.documentWidth <= state.viewport && state.bodyWidth <= state.viewport, `${heading} overflowed at ${viewport.width}x${viewport.height}: ${JSON.stringify(state)}`);
    assert.equal(state.focusedVisible, true, `${heading} focus target was not visible at ${viewport.width}x${viewport.height}`);
  }
  await cdp.send("Emulation.setDeviceMetricsOverride", { width: 1440, height: 900, deviceScaleFactor: 1, mobile: false });
}

async function waitForInitialComplianceEvidence(cdp, scope, traceStart) {
  const [, workspace, environment] = scope.split("/");
  const expression = `location.pathname === "/compliance/evidence" &&
    document.querySelector('select[aria-label="Authorized scope"]')?.value === ${JSON.stringify(`${workspace}/${environment}`)}`;
  const loginDeadline = performance.now() + 15_000;
  while (performance.now() < loginDeadline) {
    const result = await cdp.send("Runtime.evaluate", {expression, returnByValue: true});
    if (result.result?.value === true) {
      // The initial scope has one controls page and one evidence page per framework.
      await waitForCompliancePagingLinks(cdp, "Open policy policy-compliance-read-only version 3", scope, traceStart,
        {pagesPerFramework: 1, expectedLinks: null});
      return;
    }
    await delay(50);
  }
  throw new Error("Signed-in compliance page did not select the initial scope");
}

async function waitForCompliancePagingLinks(cdp, label, scope, traceStart, {pagesPerFramework = 2, expectedLinks = 2} = {}) {
  const expression = `(() => {
    const links = [...document.querySelectorAll('a[href]')].filter(link => {
      if (link.getAttribute('aria-label') !== ${JSON.stringify(label)}) return false;
      const url = new URL(link.href);
      const selected = ['organization_id','workspace_id','environment_id'].map(key => url.searchParams.get(key)).join('/');
      return url.origin === location.origin && url.pathname === '/compliance/evidence' && selected === ${JSON.stringify(scope)};
    });
    const text = document.body.innerText;
    const states = [["Loading compliance evidence", "loading"], ["Access denied", "forbidden"], ["Source unavailable", "unavailable"],
      ["Compliance request failed", "read-error"], ["Sign in to Zasp", "sign-in"], ["Logging in", "pending"], ["Session unavailable", "session-error"],
      ["No product capabilities", "no-access"], ["Switching environment", "switching"], ["Evidence controls", "evidence"]];
    return {links: links.length, onEvidence: location.pathname === "/compliance/evidence", state: states.find(([message]) => text.includes(message))?.[1] ?? "other"};
  })()`;
  // Controls load first, then SOC 2 and HIPAA load their pages in order.
  // The API bounds each request to 10 seconds.
  const deadline = performance.now() + (1 + 2 * pagesPerFramework) * 10_000 + 2_000;
  let last;
  while (performance.now() < deadline) {
    const result = await cdp.send("Runtime.evaluate", {expression, returnByValue: true});
    last = result.result?.value;
    if (expectedLinks === null ? last?.links > 0 : last?.links === expectedLinks) return;
    await delay(50);
  }
  const evidencePaths = new Map([["/api/v1/compliance/evidence","evidence"],["/api/v1/compliance/controls","controls"]]);
  const observations = new Set();
  for (const response of complianceResponseTrace.slice(traceStart)) {
    const route = evidencePaths.get(response.path);
    if (!route || response.method !== "GET" || !Number.isInteger(response.status) || response.status < 100 || response.status > 599) continue;
    const framework = response.framework === "soc2_security" ? "soc2" : response.framework === "hipaa" ? "hipaa" : "all";
    const cursor = response.cursor ? response.cursorLength > 512 ? "long" : "short" : "first";
    const duration = ["lt1s","1to5s","5to9s","9to11s","ge11s"].includes(response.duration) ? response.duration : "unknown";
    observations.add([route,framework,response.scope===scope?"selected":"other",cursor,response.status,duration].join("-"));
  }
  const state = ["loading","forbidden","unavailable","read-error","sign-in","pending","session-error","no-access","switching","evidence"].includes(last?.state) ? last.state : "other";
  const links = last?.links === 0 || last?.links === 1 ? last.links : "other";
  console.error(`ZASP_COMPLIANCE_PAGING=ui-${state}-links-${links}-route-${last?.onEvidence ? "evidence" : "other"} ${[...observations].slice(-12).join(" ")}`);
  if (pagesPerFramework === 1) throw new Error("Expected the initial scope to render the read-only policy link");
  if (expectedLinks === 2) throw new Error("Expected both frameworks to render the final policy link");
  throw new Error("Expected the selected scope to render the final policy link");
}

async function waitForBrowserText(cdp, pattern) {
  let last = "";
  for (let attempt = 0; attempt < 300; attempt += 1) {
    last = await browserBodyText(cdp);
    if (pattern.test(last)) return last;
    await delay(50);
  }
  throw new Error(`browser text did not match ${pattern}: ${last}`);
}

async function waitForBrowserTextMatch(cdp, pattern) {
  for (let attempt = 0; attempt < 300; attempt += 1) {
    const match = (await browserBodyText(cdp)).match(pattern);
    if (match) return match[0];
    await delay(50);
  }
  throw new Error(`browser text did not contain ${pattern}`);
}

async function waitForBrowserTextMissing(cdp, text) {
  for (let attempt = 0; attempt < 300; attempt += 1) {
    if (!(await browserBodyText(cdp)).includes(text)) return;
    await delay(50);
  }
  throw new Error(`browser text still contained ${text.slice(0, 16)}…`);
}

async function waitForScopeOverlap(predicate, message) {
  for (let attempt = 0; attempt < 200; attempt += 1) {
    if (predicate()) return;
    await delay(25);
  }
  throw new Error(message);
}

async function waitForMaintenanceMetric(healthPort, pattern) {
  for (const deadline = Date.now() + 20_000; Date.now() < deadline;) {
    const response = await fetch(`http://127.0.0.1:${healthPort}/metrics`, { signal: AbortSignal.timeout(2_000) });
    const body = await response.text();
    assert.ok(body.length <= 64 * 1024, "maintenance metrics exceeded internal render bound");
    if (response.status === 200 && pattern.test(body)) return;
    await delay(250);
  }
  throw new Error("actual API lifecycle maintenance metric not observed within its sampling window");
}

async function browserHasInteractiveText(cdp, pattern) {
  const evaluated = await cdp.send("Runtime.evaluate", { expression: `(() => { const matcher = new RegExp(${JSON.stringify(pattern.source)}, ${JSON.stringify(pattern.flags)}); return [...document.querySelectorAll('button,a')].some((candidate) => matcher.test(candidate.textContent ?? '')); })()`, returnByValue: true });
  return evaluated.result?.value === true;
}

async function browserTextControlDisabled(cdp, text) {
  const evaluated = await cdp.send("Runtime.evaluate", { expression: `(() => { const value = ${JSON.stringify(text)}; const element = [...document.querySelectorAll('button,input,select,textarea')].find((candidate) => candidate.textContent?.trim() === value || candidate.getAttribute('aria-label') === value); return element instanceof HTMLButtonElement || element instanceof HTMLInputElement || element instanceof HTMLSelectElement || element instanceof HTMLTextAreaElement ? element.disabled : null; })()`, returnByValue: true });
  return evaluated.result?.value;
}

async function browserHasAriaLabel(cdp, label) {
  const evaluated = await cdp.send("Runtime.evaluate", { expression: `document.querySelector(${JSON.stringify(`[aria-label="${label}"]`)}) !== null`, returnByValue: true });
  return evaluated.result?.value === true;
}

async function browserLabeledControlDisabled(cdp, label) {
  const evaluated = await cdp.send("Runtime.evaluate", { expression: `(() => { const text = ${JSON.stringify(label)}; const field = [...document.querySelectorAll('label')].find((candidate) => [...candidate.querySelectorAll('span')].some((span) => span.textContent?.trim() === text)); const control = field?.querySelector('button,input,select,textarea'); return control instanceof HTMLButtonElement || control instanceof HTMLInputElement || control instanceof HTMLSelectElement || control instanceof HTMLTextAreaElement ? control.disabled : null; })()`, returnByValue: true });
  return evaluated.result?.value;
}

async function waitForBrowserControlDisabled(cdp, text, expected) {
  await waitForBrowserAction(cdp, `(() => { const value = ${JSON.stringify(text)}; const element = [...document.querySelectorAll('button,input,select,textarea')].find((candidate) => candidate.textContent?.trim() === value || candidate.getAttribute('aria-label') === value); return Boolean(element) && element.disabled === ${JSON.stringify(expected)}; })()`);
  return expected;
}

function findLabeledSelect(document, label) {
  return [...document.querySelectorAll("select")].find(select =>
    select.getAttribute("aria-label") === label ||
    [...select.labels].some(field =>
      [...field.childNodes].some(node => node.nodeType === 3 && node.textContent.trim() === label) ||
      [...field.querySelectorAll("span")].some(span => span.textContent.trim() === label)),
  );
}

async function selectBrowserOption(cdp, label, text) {
  await waitForBrowserAction(cdp, `(() => { const select = (${findLabeledSelect})(document, ${JSON.stringify(label)}); const option = select && [...select.options].find((candidate) => candidate.textContent?.trim() === ${JSON.stringify(text)}); if (!select || !option || select.disabled) return false; const setter = Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, 'value').set; setter.call(select, option.value); select.dispatchEvent(new Event('change', { bubbles: true })); return true; })()`);
}

async function waitForBrowserSelectedOption(cdp, label, text) {
  await waitForBrowserAction(cdp, `(() => { const select = (${findLabeledSelect})(document, ${JSON.stringify(label)}); return Boolean(select && select.options[select.selectedIndex]?.textContent?.trim() === ${JSON.stringify(text)} && !select.disabled); })()`);
}

async function browserSelectedOptionValue(cdp, label) {
  const evaluated = await cdp.send("Runtime.evaluate", { expression: `document.querySelector(${JSON.stringify(`select[aria-label="${label}"]`)})?.value ?? ""`, returnByValue: true });
  const value = evaluated.result?.value;
  assert.equal(typeof value, "string");
  assert.notEqual(value, "");
  return value;
}

async function waitForBrowserScope(cdp, expectedScope) {
  const [organizationID, workspaceID, environmentID] = expectedScope.split("/");
  let last;
  for (let attempt = 0; attempt < 200; attempt += 1) {
    last = await browserFetchJSON(cdp, "/api/v1/session/bootstrap", { "X-Zasp-Expected-Scope": expectedScope });
    if (last.status === 200 && last.body?.organization_id === organizationID && last.body?.workspace_id === workspaceID && last.body?.environment_id === environmentID) return;
    await delay(25);
  }
	throw new Error(`browser scope did not reconcile to ${expectedScope}: ${JSON.stringify(last)}`);
}

async function browserCountAriaPrefix(cdp, prefix) {
  const evaluated = await cdp.send("Runtime.evaluate", { expression: `document.querySelectorAll(${JSON.stringify(`[aria-label^="${prefix}"]`)}).length`, returnByValue: true });
  return evaluated.result?.value;
}

async function waitForBrowserMissing(cdp, selector) {
  await waitForBrowserAction(cdp, `document.querySelector(${JSON.stringify(selector)}) === null`);
}

async function browserDialogIsolation(cdp) {
  const evaluated = await cdp.send("Runtime.evaluate", { expression: `(() => { const layers = [...document.body.children].filter((element) => element.hasAttribute('data-dialog-layer')); const active = layers.at(-1); return layers.length === 1 && active && !active.hasAttribute('inert') && [...document.body.children].filter((element) => element !== active).every((element) => element.hasAttribute('inert') && element.getAttribute('aria-hidden') === 'true'); })()`, returnByValue: true });
  return evaluated.result?.value === true;
}

async function waitForBrowserActive(cdp, label) {
  await waitForBrowserAction(cdp, `(() => { const active = document.activeElement; const label = active?.getAttribute('aria-label') ?? active?.textContent?.trim(); return label === ${JSON.stringify(label)}; })()`);
}

async function dispatchBrowserKey(cdp, key, options = {}) {
  const definitions = { Tab: { code: "Tab", keyCode: 9 }, Escape: { code: "Escape", keyCode: 27 } };
  const definition = definitions[key];
  assert.ok(definition, `unsupported browser key ${key}`);
  const modifiers = options.shift ? 8 : 0;
  await cdp.send("Input.dispatchKeyEvent", { type: "keyDown", key, code: definition.code, windowsVirtualKeyCode: definition.keyCode, nativeVirtualKeyCode: definition.keyCode, modifiers });
  await cdp.send("Input.dispatchKeyEvent", { type: "keyUp", key, code: definition.code, windowsVirtualKeyCode: definition.keyCode, nativeVirtualKeyCode: definition.keyCode, modifiers });
}

async function clickBrowserText(cdp, text) {
  await waitForBrowserAction(cdp, `(() => { const value = ${JSON.stringify(text)}; const element = [...document.querySelectorAll('button,a')].find((candidate) => candidate.textContent?.trim() === value); if (!element || element.disabled) return false; element.focus(); element.click(); return true; })()`);
}

async function clickBrowserTextContains(cdp, text) {
	await waitForBrowserAction(cdp, `(() => { const value = ${JSON.stringify(text)}; const element = [...document.querySelectorAll('button,a')].find((candidate) => candidate.textContent?.includes(value)); if (!element) return false; element.focus(); element.click(); return true; })()`);
}

async function clickBrowserAria(cdp, label) {
  await waitForBrowserAction(cdp, `(() => { const element = document.querySelector(${JSON.stringify(`[aria-label="${label}"]`)}); if (!element) return false; element.click(); return true; })()`);
}

async function openAuditFilters(cdp) {
  await waitForBrowserAction(cdp, `(() => {
    const summary = document.querySelector('details.audit-filters > summary');
    if (!summary) return false;
    if (!summary.parentElement.open) summary.click();
    return summary.parentElement.open;
  })()`);
}

async function fillBrowserLabel(cdp, label, value) {
  await waitForBrowserAction(cdp, `(() => { const text = ${JSON.stringify(label)}; const value = ${JSON.stringify(value)}; const label = [...document.querySelectorAll('label')].find((candidate) => [...candidate.querySelectorAll('span')].some((span) => span.textContent?.trim() === text)); const control = label?.querySelector('input,textarea,select'); if (!control) return false; const prototype = control instanceof HTMLTextAreaElement ? HTMLTextAreaElement.prototype : control instanceof HTMLSelectElement ? HTMLSelectElement.prototype : HTMLInputElement.prototype; Object.getOwnPropertyDescriptor(prototype, 'value').set.call(control, value); control.dispatchEvent(new Event('input', { bubbles: true })); control.dispatchEvent(new Event('change', { bubbles: true })); return true; })()`);
  await cdp.send("Runtime.evaluate", { expression: "new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve)))", awaitPromise: true, returnByValue: true });
}

async function filterBrowserPolicies(cdp, value) {
  await waitForBrowserAction(cdp, `(() => { const control = document.querySelector('input[aria-label="Filter policies"]'); if (!control) return false; Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set.call(control, ${JSON.stringify(value)}); control.dispatchEvent(new Event('input', { bubbles: true })); return true; })()`);
}

async function waitForBrowserAction(cdp, expression) {
  for (let attempt = 0; attempt < 200; attempt += 1) {
    const evaluated = await cdp.send("Runtime.evaluate", { expression, returnByValue: true });
    if (evaluated.result?.value === true) return;
    await delay(25);
  }
	const diagnostic = await cdp.send("Runtime.evaluate", {
		expression: `({ href: location.href, body: (document.body?.innerText ?? "").slice(0, 4096) })`,
		returnByValue: true,
	});
	throw new Error(`browser action target unavailable: ${expression}; state=${JSON.stringify(diagnostic.result?.value)}`);
}

async function requestHTTPSJSON(target, options, body) {
  return new Promise((resolve, reject) => {
    const request = https.request(target, { ...options, lookup: productLoopbackLookup, rejectUnauthorized: false }, (response) => {
      let payload = "";
      response.setEncoding("utf8");
      response.on("data", (chunk) => { payload += chunk; });
      response.on("end", () => {
        try {
          resolve({ status: response.statusCode, headers: response.headers, body: payload === "" ? null : JSON.parse(payload) });
        } catch (error) {
          reject(error);
        }
      });
    });
    request.on("error", reject);
    request.end(body);
  });
}

async function exerciseStytchDeprovision(publicOrigin, dsn) {
  const messageID = "msg_task11_deprovision_0001";
  const timestamp = String(Math.floor(Date.now() / 1000));
  const event = {
    action: "DELETE",
    details: { organization_id: "organization-test-local" },
    event_id: "webhook-event-test-018f85a0-2c17-7ba3-91d1-7f0382dd7c90",
    id: "member-webhook-e2e",
    object_type: "member",
    project_id: "project-test-local",
    source: "SCIM",
    timestamp: new Date(Number(timestamp) * 1000).toISOString().replace(".000Z", "Z"),
    vertical: "B2B",
    workspace_id: "workspace-test-local",
  };
  const body = JSON.stringify(event);
  const key = Buffer.from(stytchWebhookSecret.slice("whsec_".length), "base64");
  const signature = `v1,${createHmac("sha256", key).update(`${messageID}.${timestamp}.${body}`).digest("base64")}`;
  const options = {
    method: "POST",
    headers: {
      "content-type": "application/json",
      "content-length": String(Buffer.byteLength(body)),
      "svix-id": messageID,
      "svix-timestamp": timestamp,
      "svix-signature": signature,
    },
  };
  const processed = await requestHTTPSJSON(`${publicOrigin}/api/v1/webhooks/stytch`, options, body);
  const replayed = await requestHTTPSJSON(`${publicOrigin}/api/v1/webhooks/stytch`, options, body);
  assert.deepEqual({ status: processed.status, body: processed.body }, { status: 202, body: { processed: true } });
  assert.deepEqual({ status: replayed.status, body: replayed.body }, { status: 202, body: { processed: false } });
  const proof = await command(path.join(postgresBin, "psql"), [dsn, "-At", "-c", `SELECT concat_ws('|',
    (SELECT active::text FROM zasp_identity_memberships WHERE principal_id='pid_10000006-0000-4000-8000-000000000006'),
    (SELECT count(*) FROM zasp_product_sessions WHERE principal_id='pid_10000006-0000-4000-8000-000000000006' AND revoked_at IS NOT NULL),
    (SELECT count(*) FROM zasp_product_api_tokens WHERE principal_id='pid_10000006-0000-4000-8000-000000000006' AND revoked_at IS NOT NULL),
    (SELECT count(*) FROM zasp_authorized_scopes WHERE principal_id='pid_10000006-0000-4000-8000-000000000006'),
    (SELECT count(*) FROM zasp_identity_webhook_events WHERE event_id='webhook-event-test-018f85a0-2c17-7ba3-91d1-7f0382dd7c90'),
    (SELECT count(*) FROM zasp_admin_audit WHERE action='identity.member.deprovision' AND target_id='pid_10000006-0000-4000-8000-000000000006')
  );`]);
  assert.equal(proof.stdout.trim(), "false|1|1|0|1|1", "signed deprovision did not atomically disable the member and revoke tenant authority");
  console.log("combined E2E: signed Stytch webhook replay and tenant deprovision proven");
}

function assertRejectedConnectorResponse(response, status, code, label) {
  assert.equal(response.status, status, `${label} status`);
  assert.equal(response.headers["cache-control"], "no-store", `${label} cache policy`);
  assert.equal(response.headers["referrer-policy"], "no-referrer", `${label} referrer policy`);
  assert.equal(response.headers.location, undefined, `${label} redirected outside the product boundary`);
  assert.equal(response.body?.code, code, `${label} error code`);
  assert.deepEqual(Object.keys(response.body ?? {}).sort(), ["code", "correlation_id", "message", "retryable"], `${label} returned a non-strict error envelope`);
  assert.doesNotMatch(JSON.stringify(response.body), /access_token|refresh_token|code_verifier|client_secret|authorization_url|authorization_attempt_id|credential_reference|secret_reference/i, `${label} exposed connector material`);
}

async function browserConnectorAuthorizeRejection(cdp, target, expectedScope) {
  const evaluated = await cdp.send("Runtime.evaluate", {
    expression: `(async () => {
      const bootstrap = await fetch('/api/v1/session/bootstrap', { cache: 'no-store' }).then((response) => response.json());
      const response = await fetch(${JSON.stringify(target)}, {
        method: 'POST',
        cache: 'no-store',
        redirect: 'manual',
        headers: {
          'content-type': 'application/json',
          'Idempotency-Key': 'connector-e2e-cross-scope-authorize',
          'X-CSRF-Token': bootstrap.csrf_token,
          'X-Zasp-Expected-Scope': ${JSON.stringify(expectedScope)},
        },
        body: '{}',
      });
      const text = await response.text();
      return { status: response.status, headers: Object.fromEntries(response.headers.entries()), body: text === '' ? null : JSON.parse(text) };
    })()`,
    awaitPromise: true,
    returnByValue: true,
  });
  return evaluated.result.value;
}

async function verifyComplianceDownloadReplay(cdp, jobID, scope, expectedCSV) {
  const bootstrap = await browserFetchJSON(cdp, "/api/v1/session/bootstrap", {});
  assert.equal(bootstrap.status, 200);
  const headers = { "Content-Type": "application/json", "X-CSRF-Token": bootstrap.body.csrf_token, "X-Zasp-Expected-Scope": scope };
  const path = `/api/v1/compliance/exports/${jobID}`;
  const grant = await browserFetchJSON(cdp, path + "/download-grants", headers, { method: "POST", body: JSON.stringify({ format: "csv" }) });
  assert.equal(grant.status, 201);
  assert.ok(/^[a-f0-9]{64}$/.test(grant.body.token), "invalid download grant");
  const options = { method: "POST", headers, body: JSON.stringify({ format: "csv", token: grant.body.token }) };
  const request = () => cdp.send("Runtime.evaluate", {
    expression: `(async () => { const response = await fetch(${JSON.stringify(path + "/download")}, ${JSON.stringify(options)}); return { status: response.status, bytes: await response.text() }; })()`,
    awaitPromise: true, returnByValue: true,
  });
  const first = (await request()).result.value;
  assert.equal(first.status, 200);
  assert.equal(first.bytes, expectedCSV);
  const replay = (await request()).result.value;
  assert.equal(replay.status, 401);
  assert.equal(JSON.parse(replay.bytes).code, "authentication_required");
}

async function browserFetchJSON(cdp, target, headers, options = {}) {
  const evaluated = await cdp.send("Runtime.evaluate", {
    expression: `(async () => { const response = await fetch(${JSON.stringify(target)}, ${JSON.stringify({ ...options, headers })}); return { status: response.status, body: await response.json() }; })()`,
    awaitPromise: true,
    returnByValue: true,
  });
  return evaluated.result.value;
}

async function browserHarnessDirectIntegrationDeleteReplay(cdp, integrationID, idempotencyKey, ifMatch, expectedScope) {
  const evaluated = await cdp.send("Runtime.evaluate", {
    expression: `(async () => {
      const bootstrap = await fetch('/api/v1/session/bootstrap', { cache: 'no-store' }).then((response) => response.json());
      const response = await fetch(${JSON.stringify(`/api/v1/integrations/${integrationID}`)}, {
        method: 'DELETE', cache: 'no-store',
        headers: {
          'Idempotency-Key': ${JSON.stringify(idempotencyKey)},
          'If-Match': ${JSON.stringify(ifMatch)},
          'X-CSRF-Token': bootstrap.csrf_token,
          'X-Zasp-Expected-Scope': ${JSON.stringify(expectedScope)},
        },
      });
      return { status: response.status, headers: Object.fromEntries(response.headers.entries()), body: await response.text() };
    })()`,
    awaitPromise: true,
    returnByValue: true,
  });
  return evaluated.result.value;
}

async function browserScopedMutationJSON(cdp, target, method, expectedScope) {
  const evaluated = await cdp.send("Runtime.evaluate", {
    expression: `(async () => { const bootstrap = await fetch('/api/v1/session/bootstrap', { cache: 'no-store' }).then((response) => response.json()); const response = await fetch(${JSON.stringify(target)}, { method: ${JSON.stringify(method)}, headers: { 'content-type': 'application/json', 'X-CSRF-Token': bootstrap.csrf_token, 'X-Zasp-Expected-Scope': ${JSON.stringify(expectedScope)} }, body: '{}' }); const text = await response.text(); return { status: response.status, body: text === '' ? null : JSON.parse(text) }; })()`,
    awaitPromise: true,
    returnByValue: true,
  });
  return evaluated.result.value;
}

async function attachToBrowserTarget(browserCDP, initialTargetId, browserContextId) {
  let targetId = initialTargetId;
  let attached = await browserCDP.send("Target.attachToTarget", { targetId, flatten: true });
  assert.ok(attached.sessionId, "Chrome target session was not created");
  return {
    targetID:()=>targetId,
    send(method, params = {}) { return browserCDP.send(method, params, attached.sessionId); },
    on(method, listener) { return browserCDP.on((message) => { if (message.method === method && message.sessionId === attached.sessionId) listener(message.params ?? {}); }); },
    async replaceTarget(url) {
      const previousTargetId = targetId;
      const created = await browserCDP.send("Target.createTarget", { url, ...(browserContextId ? { browserContextId } : {}) });
      assert.ok(created.targetId, "Chrome replacement target was not created");
      const replacement = await browserCDP.send("Target.attachToTarget", { targetId: created.targetId, flatten: true });
      assert.ok(replacement.sessionId, "Chrome replacement target session was not created");
      targetId = created.targetId;
      attached = replacement;
      await browserCDP.send("Runtime.enable", {}, attached.sessionId);
      await browserCDP.send("Log.enable", {}, attached.sessionId);
      const closed = await browserCDP.send("Target.closeTarget", { targetId: previousTargetId });
      assert.equal(closed.success, true, "Chrome previous target was not closed");
    },
    close() { browserCDP.close(); },
  };
}

async function connectCDP(target) {
  let nextID = 0;
  let closed = false;
  const pending = new Map();
  const listeners = new Set();
  const socket = new WebSocket(target);
  await new Promise((resolve, reject) => {
    socket.addEventListener("open", resolve, { once: true });
    socket.addEventListener("error", () => reject(new Error("browser debugging connection rejected")), { once: true });
  });
  const rejectPending = (message) => {
    for (const { reject, timeout } of pending.values()) {
      clearTimeout(timeout);
      reject(new Error(message));
    }
    pending.clear();
  };
  socket.addEventListener("message", (event) => {
    const message = JSON.parse(event.data);
    if (!message.id) {
      for (const listener of listeners) listener(message);
      return;
    }
    if (!pending.has(message.id)) return;
    const { resolve, reject, timeout } = pending.get(message.id);
    pending.delete(message.id);
    clearTimeout(timeout);
    if (message.error) reject(new Error(message.error.message)); else resolve(message.result);
  });
  const markClosed = () => {
    closed = true;
    rejectPending("CDP connection closed");
  };
  socket.addEventListener("close", markClosed);
  return {
    on(listener) { listeners.add(listener); return () => listeners.delete(listener); },
    send(method, params = {}, sessionId) {
      if (closed || socket.readyState !== WebSocket.OPEN) return Promise.reject(new Error("CDP connection closed"));
      const id = ++nextID;
      return new Promise((resolve, reject) => {
        const timeout = setTimeout(() => {
          pending.delete(id);
          const stage = browserStage.startsWith("navigate:") ? "navigation" : browserStage === "reload" ? "reload" : "startup";
          const kind = method === "Runtime.evaluate" ? (params.awaitPromise ? "browser-fetch" : "dom-read")
            : method === "Page.captureScreenshot" ? "screenshot" : method.startsWith("Page.") ? "page-command"
            : method.startsWith("Target.") ? "target-command" : method.startsWith("Browser.") ? "browser-command" : "other-command";
          reject(new Error(`CDP request timed out: ${stage} ${kind}`));
        }, 20_000);
        pending.set(id, { resolve, reject, timeout });
        try {
          socket.send(JSON.stringify({ id, method, params, ...(sessionId ? { sessionId } : {}) }));
        } catch (error) {
          pending.delete(id);
          clearTimeout(timeout);
          reject(error);
        }
      });
    },
    close() { if (!closed) { markClosed(); socket.close(); } },
  };
}

function startChild(executable, args, options = {}) {
  if(currentComplianceFailure||currentComplianceClosing&&currentComplianceServices)throw new Error("owned current runtime unavailable");
  const child = spawn(executable, args, { cwd: options.cwd ?? root, env: options.env ?? auditBrowserEnvironment(process.env), stdio: ["ignore", "pipe", "pipe"] });
  let output = "";
  child.stdout.on("data", (value) => { output += value; });
  child.stderr.on("data", (value) => { output += value; });
  child.output = () => output.slice(-16_384);
  children.push(child);
  return child;
}

async function stopChild(child) {
  if (ownedCommands.has(child)) return ownedCommands.get(child).stop();
  if (!child || child.exitCode !== null || child.signalCode !== null) return;
  child.kill("SIGTERM");
  await Promise.race([once(child, "exit"), delay(5_000)]);
  if (child.exitCode === null && child.signalCode === null) {
    child.kill("SIGKILL");
    await Promise.race([once(child, "exit"), delay(2_000)]);
  }
}

async function command(executable, args, options = {}) {
  if(currentComplianceFailure||currentComplianceClosing&&currentComplianceServices)throw new Error("owned current runtime unavailable");
  if(existingTestMountedMode && executable === "docker" && (args[0] === "pull" || args[0] === "build")) throw new Error("mounted acceptance forbids image downloads and builds");
  const environment = options.env ?? auditBrowserEnvironment(process.env);
  const owned = spawnOwnedCommand(executable, args, {
    cwd: options.cwd ?? root,
    env: executable === "go" ? { ...environment, GOTMPDIR: temporaryRoot } : environment,
    input: options.input,
  });
  children.push(owned.child);
  ownedCommands.set(owned.child, owned);
  options.onStarted?.(owned.child);
  let rejectShutdown,cancelledStop;
  const cancel=()=>{cancelledStop??=owned.stop();void cancelledStop.catch(error=>rejectShutdown?.(error));};
  options.signal?.addEventListener("abort",cancel,{once:true});if(options.signal?.aborted)cancel();
  const failedShutdown = new Promise((_, reject) => { rejectShutdown = reject; });
  let timedOut = false;
  const deadline = setTimeout(() => { timedOut = true; void owned.stop().catch(rejectShutdown); }, options.timeout ?? 30_000);
  let result,operationError,operationFailed=false,cleanupFailed=false;
  try { result = await Promise.race([owned.completed, failedShutdown]); }
  catch(error){operationError=error;operationFailed=true;}
  finally { clearTimeout(deadline);options.signal?.removeEventListener("abort",cancel);if(cancelledStop){try{await cancelledStop;}catch{cleanupFailed=true;}} }
  if(cleanupFailed)throw new OwnedProjectionCleanupIncomplete();
  if(operationFailed)throw operationError;
  if (timedOut) {
    console.error(browserCommandFailureAnnotation(executable,args,"deadline"));
    throw new Error(`${path.basename(executable)} exceeded its deadline`);
  }
  const { status, signal, stdout, stderr } = result;
	if (status !== 0 && options.reject !== false) {
    console.error(browserCommandFailureAnnotation(executable,args,"nonzero-exit",stderr));
    throw new Error(`${path.basename(executable)} failed (${status ?? signal}): ${stderr || stdout}`);
  }
  return result;
}

async function reservePort() {
  const server = net.createServer();
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const address = server.address();
  assert.ok(address && typeof address !== "string");
  const port = address.port;
  await closeServer(server);
  return port;
}

async function waitForHTTP(target, expected, insecure = false) {
  let last = { status: 0, body: "" };
  for (let attempt = 0; attempt < 200; attempt += 1) {
    last = await new Promise((resolve) => {
      const transport = target.startsWith("https:") ? https : http;
      const request = transport.get(target, { ...(target.startsWith("https:") ? { lookup: productLoopbackLookup } : {}), rejectUnauthorized: !insecure }, (response) => {
        let body = "";
        response.setEncoding("utf8");
        response.on("data", (chunk) => { if (body.length < 2_048) body += chunk; });
        response.on("end", () => resolve({ status: response.statusCode ?? 0, body: body.slice(0, 2_048) }));
      });
      request.on("error", (error) => resolve({ status: 0, body: String(error.message ?? error) }));
    });
    if (last.status === expected) return last;
    await delay(50);
  }
  throw new Error(`endpoint did not become ready: ${target}; last=${JSON.stringify(last)}`);
}

async function readBody(request) {
  let body = "";
  for await (const chunk of request) {
    body += chunk;
    if (body.length > 16_384) throw new Error("identity request too large");
  }
  return body;
}

async function closeServer(server) {
  server.closeAllConnections?.();
  server.close();
  if (server.listening) await Promise.race([once(server, "close"), delay(2_000)]);
}

function delay(milliseconds) { return new Promise((resolve) => setTimeout(resolve, milliseconds)); }

function productLoopbackLookup(_hostname, options, callback) {
  if (options?.all) callback(null, [{ address: "127.0.0.1", family: 4 }]);
  else callback(null, "127.0.0.1", 4);
}
