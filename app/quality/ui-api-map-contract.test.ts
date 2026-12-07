import { readFile } from "node:fs/promises";
import { resolve } from "node:path";
import { JSON_SCHEMA, load } from "js-yaml";
import { describe, expect, it } from "vitest";

const repositoryRoot = resolve(import.meta.dirname, "../..");
type MapAction = { id: string; operation_id: string; availability: string };
type MapScreen = { id: string; label: string; actions: MapAction[] };
type MapDocument = { schema_version: number; screens: MapScreen[] };

const expectedMap: MapDocument = {
  schema_version: 1,
  screens: [
		{
			id: "browser_session",
			label: "Browser Session",
			actions: [
				{ id: "start_browser_session", operation_id: "startSession", availability: "available" },
				{ id: "bootstrap_browser_session", operation_id: "bootstrapSession", availability: "available" },
				{ id: "complete_browser_session_callback", operation_id: "completeSessionCallback", availability: "available" },
				{ id: "sign_out_browser_session", operation_id: "signOutSession", availability: "available" },
				{ id: "list_browser_session_scopes", operation_id: "listSessionScopes", availability: "available" },
				{ id: "switch_browser_session_scope", operation_id: "switchSessionScope", availability: "available" },
				{ id: "start_discovery_session", operation_id: "startDiscoverySession", availability: "available" },
				{ id: "verify_discovery_session", operation_id: "verifyDiscoverySession", availability: "available" },
				{ id: "view_discovery_session", operation_id: "getDiscoverySession", availability: "available" },
				{ id: "complete_discovery_session", operation_id: "completeDiscoverySession", availability: "available" },
				{ id: "start_organization_switch", operation_id: "startOrganizationSwitch", availability: "available" },
				{ id: "start_cli_login", operation_id: "startCLILogin", availability: "api_available" },
				{ id: "approve_cli_login", operation_id: "approveCLILogin", availability: "available" },
				{ id: "exchange_cli_login", operation_id: "exchangeCLILogin", availability: "api_available" },
			],
		},
    {
      id: "workflow_recovery",
      label: "Workflow Recovery",
      actions: [
        { id: "list_workflow_mutation_receipts", operation_id: "listWorkflowMutationReceipts", availability: "available" },
        { id: "acknowledge_workflow_mutation_receipt", operation_id: "acknowledgeWorkflowMutationReceipt", availability: "available" },
      ],
    },
    {
      id: "recovery_operations",
      label: "Recovery Operations",
      actions: [
        { id: "put_recovery_intent", operation_id: "putRecoveryIntent", availability: "available" },
        { id: "get_recovery_intent", operation_id: "getRecoveryIntent", availability: "available" },
        { id: "start_recovery_backup", operation_id: "startRecoveryBackup", availability: "available" },
        { id: "view_recovery_backup", operation_id: "getRecoveryBackup", availability: "available" },
        { id: "start_recovery_restore", operation_id: "startRecoveryRestore", availability: "available" },
        { id: "view_recovery_restore", operation_id: "getRecoveryRestore", availability: "available" },
      ],
    },
    {
      id: "identity_foundation",
      label: "Identity Foundation",
      actions: [
        { id: "view_current_organization", operation_id: "getOrganization", availability: "available" },
        { id: "view_organization_plan", operation_id: "getOrganizationPlan", availability: "available" },
        { id: "update_organization", operation_id: "updateOrganization", availability: "available" },
        { id: "view_workspaces", operation_id: "listWorkspaces", availability: "available" },
        { id: "create_workspace", operation_id: "createWorkspace", availability: "available" },
        { id: "view_workspace", operation_id: "getWorkspace", availability: "api_available" },
        { id: "update_workspace", operation_id: "updateWorkspace", availability: "available" },
        { id: "view_environments", operation_id: "listEnvironments", availability: "available" },
        { id: "create_environment", operation_id: "createEnvironment", availability: "available" },
        { id: "view_environment", operation_id: "getEnvironment", availability: "api_available" },
        { id: "update_environment", operation_id: "updateEnvironment", availability: "available" },
        { id: "view_current_principal", operation_id: "getCurrentPrincipal", availability: "api_available" },
        { id: "view_members", operation_id: "listMembers", availability: "available" },
        { id: "update_member_role", operation_id: "updateMemberRole", availability: "available" },
        { id: "list_member_invitations", operation_id: "listMemberInvitations", availability: "available" },
        { id: "invite_member", operation_id: "inviteMember", availability: "available" },
        { id: "update_member_profile", operation_id: "updateMemberProfile", availability: "available" },
        { id: "remove_member", operation_id: "removeMember", availability: "available" },
        { id: "view_member_access", operation_id: "getMemberAccess", availability: "available" },
        { id: "view_builtin_roles", operation_id: "listBuiltInRoles", availability: "available" },
        { id: "view_sso_connections", operation_id: "listSSOConnections", availability: "available" },
        { id: "create_sso_connection", operation_id: "createSSOConnection", availability: "available" },
        { id: "delete_sso_connection", operation_id: "deleteSSOConnection", availability: "available" },
        { id: "test_sso_connection", operation_id: "testSSOConnection", availability: "available" },
        { id: "view_scim_connections", operation_id: "listSCIMConnections", availability: "available" },
        { id: "create_scim_connection", operation_id: "createSCIMConnection", availability: "available" },
        { id: "delete_scim_connection", operation_id: "deleteSCIMConnection", availability: "available" },
        { id: "view_group_mappings", operation_id: "listGroupMappings", availability: "available" },
        { id: "update_group_mapping", operation_id: "updateGroupMappings", availability: "available" },
        { id: "view_api_tokens", operation_id: "listAPITokens", availability: "available" },
        { id: "read_browser_profile", operation_id: "getBrowserProfile", availability: "available" },
        { id: "bind_browser_profile", operation_id: "registerBrowserProfile", availability: "available" },
        { id: "retire_browser_profile", operation_id: "retireBrowserProfile", availability: "available" },
        { id: "create_api_token", operation_id: "createAPIToken", availability: "available" },
        { id: "configure_assessment_producer", operation_id: "putAssessmentProducerGrant", availability: "available" },
        { id: "view_api_token_reveal_grants", operation_id: "listAPITokenRevealGrants", availability: "available" },
        { id: "reveal_api_token", operation_id: "revealAPIToken", availability: "available" },
        { id: "acknowledge_api_token_reveal_grant", operation_id: "acknowledgeAPITokenRevealGrant", availability: "available" },
        { id: "rotate_api_token", operation_id: "rotateAPIToken", availability: "available" },
        { id: "revoke_api_token", operation_id: "revokeAPIToken", availability: "available" },
        { id: "view_api_token_policy", operation_id: "getAPITokenPolicy", availability: "available" },
        { id: "set_api_token_policy", operation_id: "putAPITokenPolicy", availability: "available" },
        { id: "view_audit_events", operation_id: "listAuditEvents", availability: "available" },
        { id: "view_security_agent_audit_event", operation_id: "getSecurityAgentAuditEvent", availability: "available" },
        { id: "create_audit_export", operation_id: "createAuditExport", availability: "api_available" },
        { id: "view_audit_export", operation_id: "getAuditExport", availability: "api_available" },
      ],
    },
    {
      id: "home",
      label: "Home",
      actions: [
        { id: "view_home_summary", operation_id: "getHomeSummary", availability: "available" },
        { id: "search_all_entities", operation_id: "globalSearch", availability: "available" },
      ],
    },
    {
      id: "findings",
      label: "Findings",
      actions: [
        { id: "view_findings", operation_id: "listFindings", availability: "available" },
        { id: "view_advisory_workload_impact", operation_id: "listAdvisoryImpact", availability: "available" },
        { id: "review_advisory_source_link", operation_id: "reviewAdvisorySourceLink", availability: "available" },
        { id: "view_finding", operation_id: "getFinding", availability: "available" },
        { id: "update_finding", operation_id: "updateFinding", availability: "available" },
        { id: "accept_finding_risk", operation_id: "acceptFindingRisk", availability: "available" },
        { id: "create_finding_ticket", operation_id: "createFindingTicket", availability: "available" },
        { id: "view_finding_fix", operation_id: "getFindingFix", availability: "available" },
        { id: "submit_finding_fix", operation_id: "submitFindingFix", availability: "available" },
        { id: "review_finding_fix", operation_id: "reviewFindingFix", availability: "available" },
        { id: "mutate_finding_occurrence", operation_id: "mutateFindingOccurrence", availability: "available" },
        { id: "review_finding_occurrence", operation_id: "reviewFindingOccurrence", availability: "available" },
        { id: "create_ai_explanation", operation_id: "createAIExplanation", availability: "planned" },
      ],
    },
    {
      id: "attack_paths",
      label: "Attack Paths",
      actions: [
        { id: "view_attack_paths", operation_id: "listAttackPaths", availability: "available" },
        { id: "view_attack_path", operation_id: "getAttackPath", availability: "available" },
        { id: "explore_relationship_evidence", operation_id: "getRelationshipGraph", availability: "available" },
        { id: "view_attack_path_break_options", operation_id: "getAttackPathBreakOptions", availability: "available" },
      ],
    },
    {
      id: "integrations",
      label: "Integrations",
      actions: [
        { id: "search_integration_catalog", operation_id: "listIntegrationCatalog", availability: "available" },
        { id: "view_integrations", operation_id: "listIntegrations", availability: "available" },
        { id: "create_integration", operation_id: "createIntegration", availability: "available" },
        { id: "view_integration", operation_id: "getIntegration", availability: "available" },
        { id: "view_github_repositories", operation_id: "listGitHubRepositories", availability: "available" },
        { id: "request_github_repository_assessment", operation_id: "requestGitHubRepositoryAssessment", availability: "available" },
        { id: "submit_assessment_report", operation_id: "submitAssessmentReport", availability: "api_available" },
        { id: "submit_build_attestation", operation_id: "submitBuildAttestation", availability: "api_available" },
        { id: "update_integration", operation_id: "updateIntegration", availability: "available" },
        { id: "delete_integration", operation_id: "deleteIntegration", availability: "available" },
        { id: "get_saa_ssign_in_attempt", operation_id: "getSaaSSignInAttempt", availability: "available" },
        { id: "authorize_integration", operation_id: "authorizeIntegration", availability: "available" },
        { id: "authorize_integration_reference", operation_id: "authorizeIntegrationReference", availability: "available" },
        { id: "complete_integration_oauth_callback", operation_id: "completeIntegrationOAuthCallback", availability: "api_available" },
        { id: "remediate_integration_authorization", operation_id: "remediateIntegrationAuthorization", availability: "api_available" },
        { id: "sync_integration", operation_id: "syncIntegration", availability: "available" },
        { id: "view_integration_syncs", operation_id: "listIntegrationSyncs", availability: "available" },
        { id: "view_integration_sync", operation_id: "getIntegrationSync", availability: "available" },
        { id: "view_integration_schedule", operation_id: "getIntegrationSchedule", availability: "available" },
        { id: "update_integration_schedule", operation_id: "putIntegrationSchedule", availability: "available" },
        { id: "delete_integration_schedule", operation_id: "deleteIntegrationSchedule", availability: "available" },
        { id: "view_integration_freshness", operation_id: "getIntegrationFreshness", availability: "available" },
        { id: "view_integration_setup_status", operation_id: "getIntegrationSetupStatus", availability: "available" },
        { id: "view_integration_remediation_role", operation_id: "getIntegrationRemediationRole", availability: "available" },
        { id: "set_integration_remediation_role", operation_id: "putIntegrationRemediationRole", availability: "available" },
        { id: "test_integration_webhook", operation_id: "testIntegrationWebhook", availability: "available" },
        { id: "view_integration_webhook_status", operation_id: "getIntegrationWebhookStatus", availability: "available" },
        { id: "record_browser_origin_days", operation_id: "recordBrowserOriginDays", availability: "api_available" },
        { id: "register_endpoint_device", operation_id: "registerEndpointDevice", availability: "available" },
        { id: "read_pretool_policy", operation_id: "getEndpointPolicyCohort", availability: "available" },
        { id: "edit_pretool_policy", operation_id: "updateEndpointPolicyCohort", availability: "available" },
        { id: "review_ticket_cohort", operation_id: "getTicketCohort", availability: "available" },
        { id: "apply_signed_ticket_cohort", operation_id: "publishTicketCohort", availability: "available" },
        { id: "list_endpoint_devices", operation_id: "listEndpointDevices", availability: "available" },
        { id: "get_endpoint_device", operation_id: "getEndpointDevice", availability: "available" },
        { id: "view_endpoint_mcp_device_usage", operation_id: "getEndpointMCPDeviceUsage", availability: "available" },
        { id: "list_managed_endpoint_deployments", operation_id: "listManagedEndpointDeployments", availability: "available" },
        { id: "create_managed_endpoint_deployment", operation_id: "createManagedEndpointDeployment", availability: "available" },
        { id: "replace_managed_endpoint_roster", operation_id: "replaceManagedEndpointRoster", availability: "available" },
        { id: "challenge_managed_endpoint_enrollment", operation_id: "challengeManagedEndpointEnrollment", availability: "api_available" },
        { id: "exchange_managed_endpoint_enrollment", operation_id: "exchangeManagedEndpointEnrollment", availability: "api_available" },
        { id: "rotate_endpoint_credential", operation_id: "rotateEndpointCredential", availability: "available" },
        { id: "retire_endpoint_device", operation_id: "retireEndpointDevice", availability: "available" },
        { id: "publish_endpoint_policy", operation_id: "publishEndpointPolicy", availability: "available" },
        { id: "exchange_endpoint_enrollment", operation_id: "exchangeEndpointEnrollment", availability: "api_available" },
        { id: "record_endpoint_heartbeat", operation_id: "recordEndpointHeartbeat", availability: "api_available" },
        { id: "record_endpoint_inventory", operation_id: "recordEndpointInventory", availability: "api_available" },
        { id: "record_endpoint_observations", operation_id: "recordEndpointObservations", availability: "api_available" },
        { id: "fetch_endpoint_policy", operation_id: "fetchEndpointPolicy", availability: "api_available" },
        { id: "view_sensors", operation_id: "listSensors", availability: "available" },
        { id: "create_sensor_enrollment", operation_id: "createSensorEnrollment", availability: "available" },
        { id: "view_sensor", operation_id: "getSensor", availability: "available" },
        { id: "update_sensor", operation_id: "updateSensor", availability: "available" },
        { id: "delete_sensor", operation_id: "deleteSensor", availability: "available" },
        { id: "rotate_sensor_token", operation_id: "rotateSensorToken", availability: "available" },
        { id: "view_sensor_coverage", operation_id: "getSensorCoverage", availability: "available" },
      ],
    },
    {
      id: "inventory",
      label: "Inventory",
      actions: [
        { id: "list_workforce_inventory", operation_id: "listWorkforceInventory", availability: "available" },
        { id: "verify_agent_discovery", operation_id: "verifyAgentDiscovery", availability: "available" },
        { id: "draft_agent_purpose", operation_id: "draftAgentPurpose", availability: "available" },
        { id: "get_agent_posture_summary", operation_id: "getAgentPostureSummary", availability: "available" },
        { id: "view_agents", operation_id: "listAgents", availability: "available" },
        { id: "view_application_inventory", operation_id: "listApplications", availability: "available" },
        { id: "view_application_lineage", operation_id: "getApplication", availability: "available" },
        { id: "view_agent", operation_id: "getAgent", availability: "available" },
        { id: "update_agent", operation_id: "updateAgent", availability: "available" },
        { id: "view_agent_capabilities", operation_id: "getAgentCapabilities", availability: "available" },
        { id: "view_agent_relationships", operation_id: "getAgentRelationships", availability: "available" },
        { id: "download_agent_evidence_pack", operation_id: "getAgentEvidencePack", availability: "available" },
        { id: "view_agent_sessions", operation_id: "listAgentSessions", availability: "available" },
        { id: "view_agent_access", operation_id: "getAgentAccess", availability: "available" },
        { id: "view_tools", operation_id: "listTools", availability: "available" },
        { id: "view_tool", operation_id: "getTool", availability: "available" },
        { id: "submit_addon_scan", operation_id: "submitAddonScan", availability: "api_available" },
        { id: "prepare_private_addon_scan", operation_id: "createPrivateAddonUpload", availability: "available" },
        { id: "read_addon_scan", operation_id: "getAddonScan", availability: "available" },
        { id: "attest_addon_scan", operation_id: "attestAddonScan", availability: "api_available" },
        { id: "view_addon_version_installations", operation_id: "listAddonVersionInstallations", availability: "available" },
        { id: "read_addon_ci_origin", operation_id: "getAddonCIOrigin", availability: "available" },
        { id: "deep_scan_addon_version", operation_id: "deepScanAddonVersion", availability: "available" },
        { id: "get_addon_deployment_approval", operation_id: "getAddonDeploymentApproval", availability: "available" },
        { id: "review_addon_deployment_approval", operation_id: "reviewAddonDeploymentApproval", availability: "available" },
        { id: "view_addon_versions", operation_id: "listAddonVersions", availability: "available" },
        { id: "view_addon_version", operation_id: "getAddonVersion", availability: "available" },
        { id: "review_addon_version", operation_id: "reviewAddonVersion", availability: "available" },
        { id: "view_mcp_servers", operation_id: "listMCPServers", availability: "available" },
        { id: "view_endpoint_mcp_usage", operation_id: "listEndpointMCPUsage", availability: "available" },
        { id: "view_endpoint_mcp_policy", operation_id: "getEndpointMCPPolicyIntent", availability: "available" },
        { id: "update_endpoint_mcp_policy", operation_id: "updateEndpointMCPPolicyIntent", availability: "available" },
        { id: "record_endpoint_mcp_events", operation_id: "recordEndpointMCPEvents", availability: "api_available" },
        { id: "record_endpoint_mcp_health", operation_id: "recordEndpointMCPHealth", availability: "api_available" },
        { id: "fetch_endpoint_mcp_policy", operation_id: "fetchEndpointMCPPolicy", availability: "api_available" },
        { id: "record_endpoint_mcp_policy_ack", operation_id: "recordEndpointMCPPolicyAck", availability: "api_available" },
        { id: "view_mcp_registry", operation_id: "listMCPRegistry", availability: "available" },
        { id: "decide_mcp_server", operation_id: "putMCPRegistryEntry", availability: "available" },
        { id: "view_mcp_gateway_servers", operation_id: "listMCPGatewayServers", availability: "available" },
        { id: "register_mcp_gateway_server", operation_id: "putMCPGatewayServer", availability: "available" },
        { id: "remove_mcp_gateway_server", operation_id: "deleteMCPGatewayServer", availability: "available" },
        { id: "view_identities", operation_id: "listIdentities", availability: "available" },
        { id: "view_identity", operation_id: "getIdentity", availability: "available" },
        { id: "view_runtimes", operation_id: "listRuntimes", availability: "available" },
        { id: "view_runtime", operation_id: "getRuntime", availability: "available" },
        { id: "view_asset", operation_id: "getAsset", availability: "available" },
      ],
    },
    {
      id: "red_team",
      label: "Red Team",
      actions: [
        { id: "view_tests", operation_id: "listTests", availability: "available" },
        { id: "create_test", operation_id: "createTest", availability: "available" },
        { id: "view_test", operation_id: "getTest", availability: "available" },
        { id: "update_test", operation_id: "updateTest", availability: "available" },
        { id: "run_test", operation_id: "runTest", availability: "available" },
        { id: "view_test_probe_library", operation_id: "getTestProbeCatalog", availability: "available" },
        { id: "view_test_schedule", operation_id: "getTestSchedule", availability: "available" },
        { id: "set_test_schedule", operation_id: "putTestSchedule", availability: "available" },
        { id: "view_test_runs", operation_id: "listTestRuns", availability: "available" },
        { id: "import_ticket_verification", operation_id: "putTicketVerification", availability: "available" },
        { id: "view_ticket_verification", operation_id: "getTicketVerification", availability: "available" },
        { id: "view_test_run", operation_id: "getTestRun", availability: "available" },
        { id: "cancel_test_run", operation_id: "cancelTestRun", availability: "available" },
        { id: "view_attack_lab_runs", operation_id: "listAttackLabRuns", availability: "available" },
        { id: "preflight_attack_lab_run", operation_id: "preflightAttackLabRun", availability: "available" },
        { id: "create_attack_lab_run", operation_id: "createAttackLabRun", availability: "available" },
        { id: "view_attack_lab_run", operation_id: "getAttackLabRun", availability: "available" },
        { id: "cancel_attack_lab_run", operation_id: "cancelAttackLabRun", availability: "available" },
        { id: "rerun_attack_lab_run", operation_id: "rerunAttackLabRun", availability: "available" },
      ],
    },
    {
      id: "policies",
      label: "Policies",
      actions: [
        { id: "view_policies", operation_id: "listPolicies", availability: "available" },
        { id: "create_policy", operation_id: "createPolicy", availability: "available" },
        { id: "view_policy", operation_id: "getPolicy", availability: "available" },
        { id: "update_policy", operation_id: "updatePolicy", availability: "available" },
        { id: "delete_policy", operation_id: "deletePolicy", availability: "available" },
        { id: "view_reviewed_suggestions", operation_id: "listAgentSuggestions", availability: "available" },
        { id: "refresh_runtime_suggestions", operation_id: "refreshAgentSuggestions", availability: "available" },
        { id: "decide_suggestion", operation_id: "reviewAgentSuggestion", availability: "available" },
        { id: "read_agent_action_analysis", operation_id: "getAgentActionAnalysis", availability: "available" },
        { id: "update_agent_action_analysis", operation_id: "putAgentActionAnalysis", availability: "available" },
        { id: "view_agent_purpose", operation_id: "getAgentPurpose", availability: "available" },
        { id: "save_agent_purpose", operation_id: "putAgentPurpose", availability: "available" },
        { id: "simulate_policy", operation_id: "simulatePolicy", availability: "available" },
        { id: "rollout_policy", operation_id: "rolloutPolicy", availability: "available" },
        { id: "disable_policy", operation_id: "disablePolicy", availability: "available" },
        { id: "view_policy_decisions", operation_id: "listPolicyDecisions", availability: "available" },
      ],
    },
    {
      id: "system_health",
      label: "System Health",
      actions: [
        { id: "view_system_status", operation_id: "getSystemStatus", availability: "available" },
        { id: "view_system_components", operation_id: "listSystemComponents", availability: "available" },
        { id: "view_system_version", operation_id: "getSystemVersion", availability: "available" },
      ],
    },
    {
      id: "sessions",
      label: "Sessions",
      actions: [
        { id: "view_sessions", operation_id: "listSessions", availability: "available" },
        { id: "view_session", operation_id: "getSession", availability: "available" },
        { id: "get_analyst_threads", operation_id: "getAnalystThreads", availability: "available" },
        { id: "create_analyst_thread", operation_id: "createAnalystThread", availability: "available" },
        { id: "get_studio_remediation_advisory", operation_id: "getStudioRemediationAdvisory", availability: "available" },
        { id: "request_studio_remediation_advisory", operation_id: "requestStudioRemediationAdvisory", availability: "available" },
        { id: "get_analyst_thread", operation_id: "getAnalystThread", availability: "available" },
        { id: "stream_analyst_thread", operation_id: "streamAnalystThread", availability: "available" },
        { id: "get_session_intent", operation_id: "getSessionIntent", availability: "available" },
        { id: "view_session_events", operation_id: "listSessionEvents", availability: "available" },
        { id: "view_session_event_evidence", operation_id: "getSessionEvent", availability: "available" },
        { id: "revoke_session", operation_id: "revokeSession", availability: "available" },
      ],
    },
    {
      id: "security_agents",
      label: "Security Agents",
      actions: [
        { id: "view_security_agent_templates", operation_id: "listSecurityAgentTemplates", availability: "available" },
        { id: "view_security_actions", operation_id: "listSecurityActions", availability: "available" },
        { id: "view_security_agent_execution_controls", operation_id: "getSecurityAgentExecutionControls", availability: "available" },
        { id: "set_security_agent_execution_control", operation_id: "setSecurityAgentExecutionControl", availability: "available" },
        { id: "list_custom_security_agents", operation_id: "listCustomSecurityAgents", availability: "available" },
        { id: "create_custom_security_agent", operation_id: "createCustomSecurityAgent", availability: "available" },
        { id: "get_custom_security_agent", operation_id: "getCustomSecurityAgent", availability: "available" },
        { id: "update_custom_security_agent", operation_id: "updateCustomSecurityAgent", availability: "available" },
        { id: "view_security_agents", operation_id: "listSecurityAgents", availability: "available" },
        { id: "create_security_agent", operation_id: "createSecurityAgent", availability: "available" },
        { id: "view_security_agent", operation_id: "getSecurityAgent", availability: "available" },
        { id: "update_security_agent", operation_id: "updateSecurityAgent", availability: "available" },
        { id: "delete_security_agent", operation_id: "deleteSecurityAgent", availability: "available" },
        { id: "view_security_agent_activation", operation_id: "getSecurityAgentActivation", availability: "available" },
        { id: "activate_security_agent", operation_id: "activateSecurityAgent", availability: "available" },
        { id: "simulate_security_agent", operation_id: "simulateSecurityAgent", availability: "available" },
        { id: "run_security_agent", operation_id: "runSecurityAgent", availability: "available" },
        { id: "view_security_agent_runs", operation_id: "listSecurityAgentRuns", availability: "available" },
        { id: "get_security_case_verification", operation_id: "getSecurityCaseVerification", availability: "available" },
        { id: "verify_security_case", operation_id: "verifySecurityCase", availability: "available" },
        { id: "view_security_agent_run", operation_id: "getSecurityAgentRun", availability: "available" },
        { id: "view_security_agent_export", operation_id: "getSecurityAgentExport", availability: "api_available" },
        { id: "authorize_security_agent_export_download", operation_id: "createSecurityAgentExportDownloadGrant", availability: "api_available" },
        { id: "download_security_agent_export", operation_id: "downloadSecurityAgentExport", availability: "api_available" },
        { id: "list_security_agent_activity_runs", operation_id: "listSecurityAgentActivityRuns", availability: "api_available" },
        { id: "list_security_agent_run_activity", operation_id: "listSecurityAgentRunActivity", availability: "api_available" },
        { id: "cancel_security_agent_run", operation_id: "cancelSecurityAgentRun", availability: "available" },
        { id: "close_security_agent_run", operation_id: "closeSecurityAgentRun", availability: "available" },
        { id: "set_security_agent_planner_pricing", operation_id: "setSecurityAgentPlannerPricing", availability: "api_available" },
        { id: "view_single_test_cleanup_recovery", operation_id: "getSingleTestCleanupRecovery", availability: "api_available" },
        { id: "request_single_test_cleanup_recovery", operation_id: "requestSingleTestCleanupRecovery", availability: "api_available" },
        { id: "view_security_agent_approvals", operation_id: "listSecurityAgentApprovals", availability: "available" },
        { id: "view_security_agent_approval", operation_id: "getSecurityAgentApproval", availability: "available" },
        { id: "decide_security_agent_approval", operation_id: "decideSecurityAgentApproval", availability: "available" },
      ],
    },
    {
      id: "compliance",
      label: "Compliance",
      actions: [
        { id: "view_framework_editions", operation_id: "listComplianceEditions", availability: "available" },
        { id: "import_framework_edition", operation_id: "importComplianceEdition", availability: "available" },
        { id: "view_framework_coverage", operation_id: "listComplianceCoverage", availability: "available" },
        { id: "view_framework_coverage_evidence", operation_id: "listComplianceCoverageEvidence", availability: "available" },
        { id: "view_compliance_controls", operation_id: "listComplianceControls", availability: "available" },
        { id: "view_compliance_evidence", operation_id: "listComplianceEvidence", availability: "available" },
        { id: "capture_code_cloud_period", operation_id: "createCodeCloudPeriodExport", availability: "available" },
        { id: "download_code_cloud_period", operation_id: "getCodeCloudPeriodExport", availability: "available" },
        { id: "create_compliance_export", operation_id: "createComplianceExport", availability: "available" },
        { id: "view_compliance_export", operation_id: "getComplianceExport", availability: "available" },
        { id: "view_compliance_source", operation_id: "getComplianceEvidence", availability: "available" },
        { id: "request_compliance_download", operation_id: "createComplianceDownloadGrant", availability: "available" },
        { id: "download_compliance_export", operation_id: "downloadComplianceExport", availability: "available" },
      ],
    },
    {
      id: "guardrails",
      label: "Guardrails",
      actions: [
        { id: "authorize_bound_containment", operation_id: "authorizeWorkloadContainment", availability: "available" },
        { id: "view_bound_containment", operation_id: "getWorkloadContainment", availability: "available" },
        { id: "release_bound_containment", operation_id: "releaseWorkloadContainment", availability: "available" },
        { id: "get_workload_delegations", operation_id: "getWorkloadDelegations", availability: "available" },
        { id: "bind_workload_credential", operation_id: "bindWorkloadCredential", availability: "available" },
        { id: "get_workload_credential_binding", operation_id: "getWorkloadCredentialBinding", availability: "available" },
        { id: "receive_claude_enterprise_hook", operation_id: "evaluateClaudeEnterpriseHook", availability: "api_available" },
        { id: "decide_workload_action", operation_id: "createWorkloadActionDecision", availability: "api_available" },
        { id: "record_workload_action_outcome", operation_id: "recordWorkloadActionOutcome", availability: "api_available" },
        { id: "decide_guardrail_interaction", operation_id: "createGuardrailDecision", availability: "api_available" },
        { id: "create_calibration_export", operation_id: "createCalibrationExport", availability: "available" },
        { id: "get_calibration_export", operation_id: "getCalibrationExport", availability: "available" },
        { id: "create_calibration_download_grant", operation_id: "createCalibrationDownloadGrant", availability: "available" },
        { id: "download_calibration_export", operation_id: "downloadCalibrationExport", availability: "available" },
        { id: "get_calibration_metrics", operation_id: "getCalibrationMetrics", availability: "available" },
        { id: "submit_analyst_feedback", operation_id: "submitAnalystFeedback", availability: "available" },
        { id: "get_rule_suppression_mode", operation_id: "getRuleSuppressionMode", availability: "available" },
        { id: "put_rule_suppression_mode", operation_id: "putRuleSuppressionMode", availability: "available" },
        { id: "view_guardrail_policy", operation_id: "getGuardrailPolicy", availability: "available" },
        { id: "set_guardrail_policy", operation_id: "putGuardrailPolicy", availability: "available" },
        { id: "view_gateway_policy", operation_id: "getGatewayPolicy", availability: "available" },
        { id: "set_gateway_policy", operation_id: "putGatewayPolicy", availability: "available" },
        { id: "view_gateway_activity", operation_id: "listGatewayActivity", availability: "available" },
        { id: "issue_runtime_delegation", operation_id: "issueRuntimeDelegation", availability: "api_available" },
        { id: "verify_runtime_delegation", operation_id: "verifyRuntimeDelegation", availability: "api_available" },
        { id: "call_zasp_mcp", operation_id: "callZaspMCP", availability: "api_available" },
        { id: "call_mcp_gateway", operation_id: "callMCPGateway", availability: "api_available" },
        { id: "close_mcp_gateway_session", operation_id: "closeMCPGatewaySession", availability: "api_available" },
        { id: "create_gateway_chat_completion", operation_id: "createGatewayChatCompletion", availability: "api_available" },
        { id: "create_gateway_response", operation_id: "createGatewayResponse", availability: "api_available" },
        { id: "create_gateway_message", operation_id: "createGatewayMessage", availability: "api_available" },
      ],
    },
    {
      id: "data_controls",
      label: "Data Controls",
      actions: [
        { id: "get_organization_ai_controls", operation_id: "getOrganizationAIControls", availability: "available" },
        { id: "update_organization_ai_controls", operation_id: "updateOrganizationAIControls", availability: "available" },
        { id: "get_environment_ai_controls", operation_id: "getEnvironmentAIControls", availability: "available" },
        { id: "update_environment_ai_controls", operation_id: "updateEnvironmentAIControls", availability: "available" },
        { id: "run_model_qualification", operation_id: "runModelQualification", availability: "available" },
        { id: "get_model_qualification_run", operation_id: "getModelQualificationRun", availability: "available" },
        { id: "list_model_qualifications", operation_id: "listModelQualifications", availability: "available" },
        { id: "view_data_controls", operation_id: "getDataControls", availability: "available" },
        { id: "update_data_controls", operation_id: "updateDataControls", availability: "available" },
      ],
    },
    {
      id: "external_data_flows",
      label: "External Data Flows",
      actions: [
        { id: "view_external_data_flows", operation_id: "getExternalDataFlows", availability: "available" },
        { id: "update_external_data_flows", operation_id: "updateExternalDataFlows", availability: "planned" },
      ],
    },
  ],
};

function exactKeys(value: unknown, expected: string[]) {
  expect(value).not.toBeNull();
  expect(Array.isArray(value)).toBe(false);
  expect(typeof value).toBe("object");
  expect(Object.keys(value as object).sort()).toEqual([...expected].sort());
}

function validateMap(value: unknown) {
  exactKeys(value, ["schema_version", "screens"]);
  const document = value as { schema_version: unknown; screens: unknown };
  expect(document.schema_version).toBe(1);
  expect(document.screens).toEqual(expectedMap.screens);

  const screenIDs = new Set<string>();
  const labels = new Set<string>();
  const actionIDs = new Set<string>();
  const operationIDs = new Set<string>();
  for (const screen of document.screens as Array<Record<string, unknown>>) {
    exactKeys(screen, ["id", "label", "actions"]);
    expect(screen.id).toMatch(/^[a-z][a-z0-9]*(?:_[a-z0-9]+)*$/);
    expect(screen.label).toMatch(/^[A-Za-z][A-Za-z ]+$/);
    expect(screenIDs.has(screen.id as string)).toBe(false);
    expect(labels.has(screen.label as string)).toBe(false);
    screenIDs.add(screen.id as string);
    labels.add(screen.label as string);

    expect(Array.isArray(screen.actions)).toBe(true);
    for (const action of screen.actions as Array<Record<string, unknown>>) {
      exactKeys(action, ["id", "operation_id", "availability"]);
      expect(action.id).toMatch(/^[a-z][a-z0-9]*(?:_[a-z0-9]+)*$/);
      expect(action.operation_id).toMatch(/^[a-z][A-Za-z0-9]*$/);
      expect(["planned", "api_available", "available"]).toContain(action.availability);
      expect(actionIDs.has(action.id as string)).toBe(false);
      expect(operationIDs.has(action.operation_id as string)).toBe(false);
      actionIDs.add(action.id as string);
      operationIDs.add(action.operation_id as string);
    }
  }
  return [...operationIDs];
}

function parseStrictMap(source: string) {
  expect(Buffer.byteLength(source, "utf8")).toBeLessThanOrEqual(64 * 1024);
  expect(source).not.toMatch(/[&*][A-Za-z0-9_-]+/);
  expect(source).not.toMatch(/^\s*<<\s*:/m);
  const parsed = load(source, { schema: JSON_SCHEMA, json: false });
  validateMap(parsed);
  return parsed;
}

function resolveAgainst(operationIDs: string[], available: Set<string>) {
  for (const operationID of operationIDs) {
    expect(available.has(operationID)).toBe(true);
  }
  return operationIDs;
}

function markdownRows(markdown: string) {
  return markdown
    .split("\n")
    .filter((line) => line.startsWith("|") && line.endsWith("|"))
    .map((line) => line.slice(1, -1).split("|").map((cell) => cell.trim()));
}

function taskRows(tracker: string, heading: "In progress" | "Complete" | "Blocked") {
  const end = heading === "In progress" ? "Complete" : heading === "Complete" ? "Blocked" : "Review findings";
  const section = tracker.match(new RegExp(`## ${heading}[\\s\\S]*?## ${end}`))?.[0] ?? "";
  return markdownRows(section).slice(2);
}

describe("M1-25 UI API map seed", () => {
  it("binds the source task to the strict planned-map design", async () => {
    const [source, design, plan] = await Promise.all([
      readFile(resolve(repositoryRoot, "docs/internal/agent_security_platform_Technical_Implementation_Plan_v1.5.md"), "utf8"),
      readFile(resolve(repositoryRoot, "docs/internal/2026-08-16-m1-25-ui-api-map-seed-design.md"), "utf8"),
      readFile(resolve(repositoryRoot, "docs/internal/2026-08-16-m1-25-ui-api-map-seed-implementation-plan.md"), "utf8"),
    ]);
    const section = source.match(/\*\*M1-25 - UI API map seed\*\*[\s\S]*?\*\*M1-26 - UI API coverage CI/)?.[0] ?? "";
    const compactDesign = design.replace(/\s+/g, " ");

    expect(section).toContain("Depends on: `M1-24`");
    expect(section).toContain("Create `docs/product/ui-api-map.yaml`");
    expect(section).toContain("concrete Home and System Health entries");
    expect(section).toContain("Coverage script resolves both operation IDs once defined");
    for (const operationID of [
      "getHomeSummary",
      "globalSearch",
      "getSystemStatus",
      "listSystemComponents",
      "getSystemVersion",
    ]) {
      expect(compactDesign).toContain(operationID);
    }
    expect(compactDesign).toContain("Every action is explicitly `planned`");
    expect(compactDesign).toContain("no API is claimed implemented or callable");
    expect(plan).toContain("Every artifact or status behavior change has a witnessed tests-only RED");
    expect(plan).toContain("M1-26 remains Pending");
  });

  it("completes only M1-25 after M1-24 and preserves the blockers", async () => {
    const [tracker, readme] = await Promise.all([
      readFile(resolve(repositoryRoot, "docs/internal/implementation_status_v1.5.md"), "utf8"),
      readFile(resolve(repositoryRoot, "docs/internal/README-status-archive.md"), "utf8"),
    ]);
    const active = taskRows(tracker, "In progress");
    const complete = taskRows(tracker, "Complete");
    const blocked = taskRows(tracker, "Blocked");
    const milestones = markdownRows(tracker.match(/## Milestone summary[\s\S]*?## Execution invariants/)?.[0] ?? "").slice(2);

    expect(readme).toContain("M1-25 is Complete");
    expect(tracker).toContain("| Pending | 0 |");
    expect(tracker).toContain("| In progress | 0 |");
    expect(tracker).toContain("| Complete | 667 |");
    expect(tracker).toContain("| Blocked | 61 |");
    expect(tracker).toContain("`0/0/667/61`");
    expect(milestones.find(([milestone]) => milestone === "M1")).toEqual(["M1", "68", "0", "0", "68", "0"]);
    expect(active.map(([task]) => task)).toEqual([
    ]);
    expect(complete.filter(([task]) => task === "M1-24")).toHaveLength(1);
    expect(complete.filter(([task]) => task === "M1-25")).toHaveLength(1);
    expect(active.filter(([task]) => task === "M1-26")).toHaveLength(0);
    expect(complete.filter(([task]) => task === "M1-26")).toHaveLength(1);
    expect(blocked.map(([task]) => task)).toEqual(["M1A-10", "M1A-09", "M1A-08", "M1A-07", "M3-52", "M3-14", "M8-54", "M8-63", "M8-63e", "M8-63d", "M8-63c", "M8-63b", "M8-63a", "M8-62", "M8-62e", "M8-62d", "M8-62c", "M8-62b", "M8-62a", "M8-61", "M8-61a", "M8-60", "M8-60b", "M8-59", "M8-59b", "M8-58", "M8-58b", "M8-53", "M8-52", "M8-52d", "M8-52c", "M8-52b", "M8-52a", "M8-51", "M8-51e", "M8-51d", "M8-51c", "M8-51b", "M8-51a", "M8-46", "M8-45", "M8-39", "M8-38", "M8-38b", "M8-37", "M8-36", "M8-36b", "M8-35", "M8-34", "M8-33", "M8-32", "M8-31", "M8-30", "M8-29", "M8-28", "M8-27", "M8-26", "M8-25", "M0-09", "M0-18", "M0-19"]);
  });

  it("accepts only the reviewed screen, action and availability map", async () => {
    const source = await readFile(resolve(repositoryRoot, "docs/product/ui-api-map.yaml"), "utf8").catch(() => "");

    expect(parseStrictMap(source)).toEqual(expectedMap);
  });

  it("rejects hostile YAML and semantic seed mutations", async () => {
    const source = await readFile(resolve(repositoryRoot, "docs/product/ui-api-map.yaml"), "utf8").catch(() => "");
    expect(() => parseStrictMap(`${source}\nschema_version: 1\n`)).toThrow();
    expect(() => parseStrictMap("schema_version: &version 1\ncopy: *version\n")).toThrow();
    expect(() => parseStrictMap("schema_version: 1\nscreens:\n  - <<: {id: home}\n")).toThrow();

    for (const mutate of [
      (value: typeof expectedMap) => Object.assign(value, { extra: true }),
      (value: typeof expectedMap) => value.screens.reverse(),
      (value: typeof expectedMap) => value.screens[0].actions.pop(),
      (value: typeof expectedMap) => Object.assign(value.screens[0], { route: "/invented" }),
      (value: typeof expectedMap) => Object.assign(value.screens[0].actions[0], { availability: "active" }),
			(value: typeof expectedMap) => Object.assign(value.screens[5].actions[0], { operation_id: "getHomeSummary" }),
    ]) {
      const value = structuredClone(expectedMap);
      mutate(value);
      expect(() => validateMap(value)).toThrow();
    }
  });

  it("resolves every mapped operation when all references are defined", async () => {
    const source = await readFile(resolve(repositoryRoot, "docs/product/ui-api-map.yaml"), "utf8").catch(() => "");
    const operationIDs = validateMap(parseStrictMap(source));
    const available = new Set(operationIDs);

		expect(resolveAgainst(operationIDs, available)).toEqual([
			"startSession",
			"bootstrapSession",
			"completeSessionCallback",
			"signOutSession",
			"listSessionScopes",
			"switchSessionScope",
			"startDiscoverySession",
			"verifyDiscoverySession",
			"getDiscoverySession",
			"completeDiscoverySession",
			"startOrganizationSwitch",
      "startCLILogin",
      "approveCLILogin",
      "exchangeCLILogin",
      "listWorkflowMutationReceipts",
      "acknowledgeWorkflowMutationReceipt",
      "putRecoveryIntent",
      "getRecoveryIntent",
      "startRecoveryBackup",
      "getRecoveryBackup",
      "startRecoveryRestore",
      "getRecoveryRestore",
      "getOrganization",
      "getOrganizationPlan",
      "updateOrganization",
      "listWorkspaces",
      "createWorkspace",
      "getWorkspace",
      "updateWorkspace",
      "listEnvironments",
      "createEnvironment",
      "getEnvironment",
      "updateEnvironment",
      "getCurrentPrincipal",
      "listMembers",
      "updateMemberRole",
      "listMemberInvitations",
      "inviteMember",
      "updateMemberProfile",
      "removeMember",
      "getMemberAccess",
      "listBuiltInRoles",
      "listSSOConnections",
      "createSSOConnection",
      "deleteSSOConnection",
      "testSSOConnection",
      "listSCIMConnections",
      "createSCIMConnection",
      "deleteSCIMConnection",
      "listGroupMappings",
      "updateGroupMappings",
      "listAPITokens",
      "getBrowserProfile",
      "registerBrowserProfile",
      "retireBrowserProfile",
      "createAPIToken",
      "putAssessmentProducerGrant",
      "listAPITokenRevealGrants",
      "revealAPIToken",
      "acknowledgeAPITokenRevealGrant",
      "rotateAPIToken",
      "revokeAPIToken",
      "getAPITokenPolicy",
      "putAPITokenPolicy",
      "listAuditEvents",
      "getSecurityAgentAuditEvent",
      "createAuditExport",
      "getAuditExport",
      "getHomeSummary",
      "globalSearch",
      "listFindings",
      "listAdvisoryImpact",
      "reviewAdvisorySourceLink",
      "getFinding",
      "updateFinding",
      "acceptFindingRisk",
      "createFindingTicket",
      "getFindingFix",
      "submitFindingFix",
      "reviewFindingFix",
      "mutateFindingOccurrence",
      "reviewFindingOccurrence",
      "createAIExplanation",
      "listAttackPaths",
      "getAttackPath",
      "getRelationshipGraph",
      "getAttackPathBreakOptions",
      "listIntegrationCatalog",
      "listIntegrations",
      "createIntegration",
      "getIntegration",
      "listGitHubRepositories",
      "requestGitHubRepositoryAssessment",
      "submitAssessmentReport",
      "submitBuildAttestation",
      "updateIntegration",
      "deleteIntegration",
      "getSaaSSignInAttempt",
      "authorizeIntegration",
      "authorizeIntegrationReference",
      "completeIntegrationOAuthCallback",
      "remediateIntegrationAuthorization",
      "syncIntegration",
      "listIntegrationSyncs",
      "getIntegrationSync",
      "getIntegrationSchedule",
      "putIntegrationSchedule",
      "deleteIntegrationSchedule",
      "getIntegrationFreshness",
      "getIntegrationSetupStatus",
      "getIntegrationRemediationRole",
      "putIntegrationRemediationRole",
      "testIntegrationWebhook",
      "getIntegrationWebhookStatus",
      "recordBrowserOriginDays",
      "registerEndpointDevice",
      "getEndpointPolicyCohort",
      "updateEndpointPolicyCohort",
      "getTicketCohort",
      "publishTicketCohort",
      "listEndpointDevices",
      "getEndpointDevice",
      "getEndpointMCPDeviceUsage",
      "listManagedEndpointDeployments",
      "createManagedEndpointDeployment",
      "replaceManagedEndpointRoster",
      "challengeManagedEndpointEnrollment",
      "exchangeManagedEndpointEnrollment",
      "rotateEndpointCredential",
      "retireEndpointDevice",
      "publishEndpointPolicy",
      "exchangeEndpointEnrollment",
      "recordEndpointHeartbeat",
      "recordEndpointInventory",
      "recordEndpointObservations",
      "fetchEndpointPolicy",
      "listSensors",
      "createSensorEnrollment",
      "getSensor",
      "updateSensor",
      "deleteSensor",
      "rotateSensorToken",
      "getSensorCoverage",
      "listWorkforceInventory",
      "verifyAgentDiscovery",
      "draftAgentPurpose",
      "getAgentPostureSummary",
      "listAgents",
      "listApplications",
      "getApplication",
      "getAgent",
      "updateAgent",
      "getAgentCapabilities",
      "getAgentRelationships",
      "getAgentEvidencePack",
      "listAgentSessions",
      "getAgentAccess",
      "listTools",
      "getTool",
      "submitAddonScan",
      "createPrivateAddonUpload",
      "getAddonScan",
      "attestAddonScan",
      "listAddonVersionInstallations",
      "getAddonCIOrigin",
      "deepScanAddonVersion",
      "getAddonDeploymentApproval",
      "reviewAddonDeploymentApproval",
      "listAddonVersions",
      "getAddonVersion",
      "reviewAddonVersion",
      "listMCPServers",
      "listEndpointMCPUsage",
      "getEndpointMCPPolicyIntent",
      "updateEndpointMCPPolicyIntent",
      "recordEndpointMCPEvents",
      "recordEndpointMCPHealth",
      "fetchEndpointMCPPolicy",
      "recordEndpointMCPPolicyAck",
      "listMCPRegistry",
      "putMCPRegistryEntry",
      "listMCPGatewayServers",
      "putMCPGatewayServer",
      "deleteMCPGatewayServer",
      "listIdentities",
      "getIdentity",
      "listRuntimes",
      "getRuntime",
      "getAsset",
      "listTests",
      "createTest",
      "getTest",
      "updateTest",
      "runTest",
      "getTestProbeCatalog",
      "getTestSchedule",
      "putTestSchedule",
      "listTestRuns",
      "putTicketVerification",
      "getTicketVerification",
      "getTestRun",
      "cancelTestRun",
      "listAttackLabRuns",
      "preflightAttackLabRun",
      "createAttackLabRun",
      "getAttackLabRun",
      "cancelAttackLabRun",
      "rerunAttackLabRun",
      "listPolicies",
      "createPolicy",
      "getPolicy",
      "updatePolicy",
      "deletePolicy",
      "listAgentSuggestions",
      "refreshAgentSuggestions",
      "reviewAgentSuggestion",
      "getAgentActionAnalysis",
      "putAgentActionAnalysis",
      "getAgentPurpose",
      "putAgentPurpose",
      "simulatePolicy",
      "rolloutPolicy",
      "disablePolicy",
      "listPolicyDecisions",
      "getSystemStatus",
      "listSystemComponents",
      "getSystemVersion",
      "listSessions",
      "getSession",
      "getAnalystThreads",
      "createAnalystThread",
      "getStudioRemediationAdvisory",
      "requestStudioRemediationAdvisory",
      "getAnalystThread",
      "streamAnalystThread",
      "getSessionIntent",
      "listSessionEvents",
      "getSessionEvent",
      "revokeSession",
      "listSecurityAgentTemplates",
      "listSecurityActions",
      "getSecurityAgentExecutionControls",
      "setSecurityAgentExecutionControl",
      "listCustomSecurityAgents",
      "createCustomSecurityAgent",
      "getCustomSecurityAgent",
      "updateCustomSecurityAgent",
      "listSecurityAgents",
      "createSecurityAgent",
      "getSecurityAgent",
      "updateSecurityAgent",
      "deleteSecurityAgent",
      "getSecurityAgentActivation",
      "activateSecurityAgent",
      "simulateSecurityAgent",
      "runSecurityAgent",
      "listSecurityAgentRuns",
      "getSecurityCaseVerification",
      "verifySecurityCase",
      "getSecurityAgentRun",
      "getSecurityAgentExport",
      "createSecurityAgentExportDownloadGrant",
      "downloadSecurityAgentExport",
      "listSecurityAgentActivityRuns",
      "listSecurityAgentRunActivity",
      "cancelSecurityAgentRun",
      "closeSecurityAgentRun",
      "setSecurityAgentPlannerPricing",
      "getSingleTestCleanupRecovery",
      "requestSingleTestCleanupRecovery",
      "listSecurityAgentApprovals",
      "getSecurityAgentApproval",
      "decideSecurityAgentApproval",
      "listComplianceEditions",
      "importComplianceEdition",
      "listComplianceCoverage",
      "listComplianceCoverageEvidence",
      "listComplianceControls",
      "listComplianceEvidence",
      "createCodeCloudPeriodExport",
      "getCodeCloudPeriodExport",
      "createComplianceExport",
      "getComplianceExport",
      "getComplianceEvidence",
      "createComplianceDownloadGrant",
      "downloadComplianceExport",
      "authorizeWorkloadContainment",
      "getWorkloadContainment",
      "releaseWorkloadContainment",
      "getWorkloadDelegations",
      "bindWorkloadCredential",
      "getWorkloadCredentialBinding",
      "evaluateClaudeEnterpriseHook",
      "createWorkloadActionDecision",
      "recordWorkloadActionOutcome",
      "createGuardrailDecision",
      "createCalibrationExport",
      "getCalibrationExport",
      "createCalibrationDownloadGrant",
      "downloadCalibrationExport",
      "getCalibrationMetrics",
      "submitAnalystFeedback",
      "getRuleSuppressionMode",
      "putRuleSuppressionMode",
      "getGuardrailPolicy",
      "putGuardrailPolicy",
      "getGatewayPolicy",
      "putGatewayPolicy",
      "listGatewayActivity",
      "issueRuntimeDelegation",
      "verifyRuntimeDelegation",
      "callZaspMCP",
      "callMCPGateway",
      "closeMCPGatewaySession",
      "createGatewayChatCompletion",
      "createGatewayResponse",
      "createGatewayMessage",
      "getOrganizationAIControls",
      "updateOrganizationAIControls",
      "getEnvironmentAIControls",
      "updateEnvironmentAIControls",
      "runModelQualification",
      "getModelQualificationRun",
      "listModelQualifications",
      "getDataControls",
      "updateDataControls",
      "getExternalDataFlows",
      "updateExternalDataFlows",
    ]);
    available.delete("globalSearch");
    expect(() => resolveAgainst(operationIDs, available)).toThrow();
  });

  it("documents the planned seed without claiming current API coverage", async () => {
    const readme = await readFile(resolve(repositoryRoot, "docs/internal/README-status-archive.md"), "utf8");
    const section = readme.match(/## UI-to-API map seed[\s\S]*?## Neon pooled proof/)?.[0] ?? "";
    const prose = section.replace(/\s+/g, " ");

    expect(section).toContain("`docs/product/ui-api-map.yaml`");
    expect(prose).toContain("Home");
    expect(prose).toContain("`getHomeSummary`");
    expect(prose).toContain("`globalSearch`");
    expect(prose).toContain("System Health");
    expect(prose).toContain("`getSystemStatus`");
    expect(prose).toContain("`listSystemComponents`");
    expect(prose).toContain("`getSystemVersion`");
    expect(prose).toContain("Home summary is `api_available`");
    expect(prose).toContain("global search is `available`");
    expect(prose).toContain("three System Health actions are `available`");
    expect(prose).toContain("Twelve provider, export, and external-flow mutations remain `planned`");
    expect(prose).toContain("M1-26 is Complete");
  });
});
