package apiserver

import (
	"strings"

	"github.com/zasp-ai/zasp-sec/services/platform/authorization"
)

type authorizationOperationTarget struct{ Mode, Kind, Parameter string }

// Explicit operation inventory. Unknown operations cannot borrow the current
// environment's permission. Scope entries are product control-plane operations,
// not fallbacks for a missing resource or an unrecognized target identifier.
func authorizationTargetPolicy(operation string) (authorizationOperationTarget, error) {
	for _, group := range []struct{ mode, kind, parameter, operations string }{
		{"credential", "", "", "startCLILogin exchangeCLILogin challengeManagedEndpointEnrollment exchangeManagedEndpointEnrollment startSession bootstrapSession completeSessionCallback startDiscoverySession verifyDiscoverySession getDiscoverySession completeDiscoverySession startOrganizationSwitch signOutSession listSessionScopes switchSessionScope getCurrentPrincipal"},
		{"scope", "organization_identity", "", "updateOrganization updateOrganizationAIControls importComplianceEdition listMembers listMemberInvitations inviteMember updateMemberProfile removeMember getMemberAccess listBuiltInRoles updateMemberRole listSSOConnections createSSOConnection deleteSSOConnection testSSOConnection listSCIMConnections createSCIMConnection deleteSCIMConnection"},
		{"scope", "environment", "", "getOrganizationAIControls getEnvironmentAIControls updateEnvironmentAIControls listModelQualifications listGroupMappings updateGroupMappings listAPITokens createAPIToken rotateAPIToken revokeAPIToken listAPITokenRevealGrants revealAPIToken acknowledgeAPITokenRevealGrant getAPITokenPolicy putAPITokenPolicy getDataControls updateDataControls getExternalDataFlows getSystemStatus listSystemComponents getSystemVersion listMCPRegistry putMCPRegistryEntry getSecurityAgentExecutionControls setSecurityAgentExecutionControl setSecurityAgentPlannerPricing"},
		{"scope", "organization", "", "getOrganization getOrganizationPlan"},
		{"scope", "environment", "", "getBrowserProfile registerBrowserProfile retireBrowserProfile recordBrowserOriginDays"},
		{"scope", "environment", "", "getEndpointPolicyCohort updateEndpointPolicyCohort getTicketCohort publishTicketCohort registerEndpointDevice listEndpointDevices getEndpointDevice rotateEndpointCredential retireEndpointDevice publishEndpointPolicy exchangeEndpointEnrollment recordEndpointHeartbeat recordEndpointInventory recordEndpointObservations fetchEndpointPolicy"},
		{"scope", "environment", "", "listManagedEndpointDeployments createManagedEndpointDeployment replaceManagedEndpointRoster"},
		{"scope", "environment", "", "listEndpointMCPUsage getEndpointMCPDeviceUsage getEndpointMCPPolicyIntent updateEndpointMCPPolicyIntent recordEndpointMCPEvents recordEndpointMCPHealth fetchEndpointMCPPolicy recordEndpointMCPPolicyAck"},
		{"scope", "environment", "", "createPrivateAddonUpload"},
		{"scope", "environment", "", "submitAssessmentReport submitBuildAttestation putAssessmentProducerGrant"},
		{"scope", "environment", "", "deepScanAddonVersion listCustomSecurityAgents getCustomSecurityAgent createCustomSecurityAgent updateCustomSecurityAgent getAddonDeploymentApproval reviewAddonDeploymentApproval approveCLILogin listAddonVersionInstallations getAddonScan attestAddonScan getAddonCIOrigin submitAddonScan listAddonVersions getAddonVersion reviewAddonVersion"},
		{"scope", "environment", "", "authorizeWorkloadContainment releaseWorkloadContainment getWorkloadContainment"},
		{"scope", "environment", "", "createWorkloadActionDecision recordWorkloadActionOutcome bindWorkloadCredential getWorkloadCredentialBinding getWorkloadDelegations"},
		{"scope", "environment", "", "createGuardrailDecision getGuardrailPolicy putGuardrailPolicy getCalibrationMetrics submitAnalystFeedback getRuleSuppressionMode putRuleSuppressionMode getModelQualificationRun runModelQualification createCalibrationExport getCalibrationExport createCalibrationDownloadGrant downloadCalibrationExport"},
		{"scope", "environment", "", "getGatewayPolicy putGatewayPolicy listMCPGatewayServers putMCPGatewayServer deleteMCPGatewayServer listGatewayActivity issueRuntimeDelegation verifyRuntimeDelegation callZaspMCP callMCPGateway closeMCPGatewaySession createGatewayChatCompletion createGatewayResponse createGatewayMessage"},
		{"scope", "environment", "", "listComplianceEditions listComplianceCoverage listComplianceCoverageEvidence createWorkspace createEnvironment getRecoveryIntent putRecoveryIntent startRecoveryBackup startRecoveryRestore createSensorEnrollment createPolicy createIntegration listIntegrationCatalog completeIntegrationOAuthCallback listSecurityAgentTemplates listSecurityActions createSecurityAgent createTest preflightAttackLabRun createAttackLabRun createComplianceExport createAuditExport"},
		{"collection", "workspace", "", "listWorkspaces"}, {"object", "workspace", "id", "getWorkspace updateWorkspace"},
		{"collection", "environment", "", "listEnvironments"}, {"object", "environment", "id", "getEnvironment updateEnvironment"},
		{"collection", "audit_event", "", "listAuditEvents"},
		{"collection", "session", "", "listSessions"}, {"object", "session", "id", "getAnalystThreads getAnalystThread createAnalystThread streamAnalystThread getStudioRemediationAdvisory requestStudioRemediationAdvisory getSession listSessionEvents getSessionEvent getSessionIntent revokeSession"},
		{"collection", "compliance_control", "", "listComplianceControls"}, {"collection", "compliance_evidence", "", "listComplianceEvidence"}, {"object", "compliance_evidence", "id", "getComplianceEvidence"},
		{"object", "recovery_backup", "id", "getRecoveryBackup"}, {"object", "recovery_restore", "id", "getRecoveryRestore"},
		{"object", "runtime", "workloadId", "reviewAdvisorySourceLink"},
		{"collection", "*", "", "getHomeSummary globalSearch getRelationshipGraph listApplications getApplication listAdvisoryImpact"},
		{"collection", "*", "", "createCodeCloudPeriodExport getCodeCloudPeriodExport"},
		{"collection", "finding", "", "listFindings"}, {"object", "finding", "id", "getFinding getFindingFix submitFindingFix reviewFindingFix updateFinding acceptFindingRisk createFindingTicket mutateFindingOccurrence reviewFindingOccurrence"},
		{"collection", "attack_path", "", "listAttackPaths"}, {"object", "attack_path", "id", "getAttackPath getAttackPathBreakOptions"},
		{"collection", "agent", "", "listAgents"}, {"object", "agent", "id", "verifyAgentDiscovery draftAgentPurpose getAgent getAgentPostureSummary updateAgent getAgentActionAnalysis putAgentActionAnalysis getAgentPurpose putAgentPurpose listAgentSuggestions refreshAgentSuggestions reviewAgentSuggestion getAgentCapabilities getAgentRelationships listAgentSessions getAgentAccess getAgentEvidencePack"},
		{"collection", "tool", "", "listTools listMCPServers"}, {"object", "tool", "id", "getTool"},
		{"collection", "identity", "", "listIdentities"}, {"object", "identity", "id", "getIdentity"},
		{"collection", "runtime", "", "listRuntimes"}, {"object", "runtime", "id", "getRuntime"}, {"object", "asset", "id", "getAsset"},
		{"collection", "sensor", "", "listSensors"}, {"object", "sensor", "id", "getSensor updateSensor deleteSensor rotateSensorToken getSensorCoverage"},
		{"collection", "workflow_receipt", "", "listWorkflowMutationReceipts"}, {"object", "workflow_receipt", "id", "acknowledgeWorkflowMutationReceipt"},
		{"collection", "policy", "", "listPolicies"}, {"object", "policy", "id", "getPolicy updatePolicy deletePolicy simulatePolicy rolloutPolicy disablePolicy listPolicyDecisions"},
		{"collection", "integration", "", "listIntegrations"}, {"object", "integration", "id", "getSaaSSignInAttempt getIntegration updateIntegration deleteIntegration syncIntegration listIntegrationSyncs getIntegrationSchedule putIntegrationSchedule deleteIntegrationSchedule getIntegrationFreshness getIntegrationSetupStatus getIntegrationRemediationRole putIntegrationRemediationRole testIntegrationWebhook getIntegrationWebhookStatus authorizeIntegration authorizeIntegrationReference remediateIntegrationAuthorization"},
		{"collection", "tool", "id", "listGitHubRepositories"}, {"object", "integration", "id", "requestGitHubRepositoryAssessment"},
		{"object", "discovery_sync", "syncId", "getIntegrationSync"},
		{"collection", "security_agent", "", "listSecurityAgents listWorkforceInventory"}, {"object", "security_agent", "id", "getSecurityAgent updateSecurityAgent deleteSecurityAgent activateSecurityAgent getSecurityAgentActivation simulateSecurityAgent runSecurityAgent"},
		{"collection", "security_agent_run", "", "listSecurityAgentRuns"}, {"object", "security_agent_run", "id", "getSecurityAgentRun getSecurityCaseVerification verifySecurityCase listSecurityAgentRunActivity cancelSecurityAgentRun closeSecurityAgentRun requestSingleTestCleanupRecovery getSingleTestCleanupRecovery getSecurityAgentExport createSecurityAgentExportDownloadGrant downloadSecurityAgentExport"},
		{"object", "security_agent_audit", "id", "getSecurityAgentAuditEvent"}, {"object", "activity_target", "id", "listSecurityAgentActivityRuns"},
		{"collection", "security_agent_approval", "", "listSecurityAgentApprovals"}, {"object", "security_agent_approval", "id", "getSecurityAgentApproval decideSecurityAgentApproval"},
		{"collection", "test", "", "listTests getTestProbeCatalog"}, {"object", "test", "id", "getTest updateTest runTest getTestSchedule putTestSchedule"},
		{"collection", "test_run", "", "listTestRuns"}, {"object", "test_run", "id", "getTestRun cancelTestRun getTicketVerification putTicketVerification"},
		{"collection", "attack_lab_run", "", "listAttackLabRuns"}, {"object", "attack_lab_run", "id", "getAttackLabRun cancelAttackLabRun rerunAttackLabRun"},
		{"object", "compliance_export", "id", "getComplianceExport createComplianceDownloadGrant downloadComplianceExport"},
		{"object", "audit_export", "id", "getAuditExport"},
	} {
		for _, id := range strings.Fields(group.operations) {
			if operation == id {
				return authorizationOperationTarget{group.mode, group.kind, group.parameter}, nil
			}
		}
	}
	return authorizationOperationTarget{}, authorization.ErrInvalid
}
