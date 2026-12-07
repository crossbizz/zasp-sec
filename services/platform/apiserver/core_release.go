package apiserver

import "slices"

// The core Helm release registers the product operations served by its API.
// New operations must be assigned to this release before the router mounts them.
func coreReleaseOperation(id string) bool {
	switch id {
	case "startSession", "completeSessionCallback", "bootstrapSession", "signOutSession",
		"listSessionScopes", "switchSessionScope", "getCurrentPrincipal",
		"getOrganization", "getOrganizationPlan", "updateOrganization", "listWorkspaces", "createWorkspace", "getWorkspace", "updateWorkspace",
		"listEnvironments", "createEnvironment", "getEnvironment", "updateEnvironment":
		return true
	case "listMembers", "listBuiltInRoles", "updateMemberRole", "getMemberAccess", "removeMember", "updateMemberProfile",
		"inviteMember", "listMemberInvitations", "listGroupMappings", "updateGroupMappings", "listSSOConnections",
		"createSSOConnection", "deleteSSOConnection", "testSSOConnection", "listSCIMConnections", "createSCIMConnection", "deleteSCIMConnection",
		"listAPITokens", "createAPIToken", "rotateAPIToken", "getAPITokenPolicy", "putAPITokenPolicy",
		"revokeAPIToken", "listAPITokenRevealGrants", "revealAPIToken", "acknowledgeAPITokenRevealGrant",
		"putAssessmentProducerGrant", "submitAssessmentReport", "submitBuildAttestation":
		return true
	case "listIntegrationCatalog", "listIntegrations", "createIntegration", "getIntegration", "updateIntegration", "deleteIntegration",
		"authorizeIntegration", "authorizeIntegrationReference", "remediateIntegrationAuthorization", "completeIntegrationOAuthCallback",
		"getSaaSSignInAttempt", "getIntegrationSchedule", "putIntegrationSchedule", "deleteIntegrationSchedule", "getIntegrationFreshness",
		"getIntegrationSetupStatus", "getIntegrationRemediationRole", "putIntegrationRemediationRole", "syncIntegration", "listIntegrationSyncs", "listGitHubRepositories", "requestGitHubRepositoryAssessment",
		"getIntegrationSync", "testIntegrationWebhook", "getIntegrationWebhookStatus", "listWorkflowMutationReceipts", "acknowledgeWorkflowMutationReceipt":
		return true
	case "listSensors", "createSensorEnrollment", "getSensor", "updateSensor", "deleteSensor", "rotateSensorToken", "getSensorCoverage",
		"listEndpointDevices", "registerEndpointDevice", "getEndpointDevice", "retireEndpointDevice", "rotateEndpointCredential",
		"publishEndpointPolicy", "getEndpointPolicyCohort", "updateEndpointPolicyCohort", "getTicketCohort", "publishTicketCohort",
		"exchangeEndpointEnrollment", "recordEndpointHeartbeat", "recordEndpointInventory", "recordEndpointObservations", "fetchEndpointPolicy",
		"challengeManagedEndpointEnrollment", "exchangeManagedEndpointEnrollment", "listManagedEndpointDeployments", "createManagedEndpointDeployment", "replaceManagedEndpointRoster",
		"listEndpointMCPUsage", "getEndpointMCPDeviceUsage", "getEndpointMCPPolicyIntent", "updateEndpointMCPPolicyIntent",
		"recordEndpointMCPEvents", "recordEndpointMCPHealth", "fetchEndpointMCPPolicy", "recordEndpointMCPPolicyAck":
		return true
	case "getHomeSummary", "listApplications", "getApplication", "listAgents", "getAgent", "updateAgent", "getAgentCapabilities", "getAgentRelationships", "listAgentSessions",
		"getAgentAccess", "getAgentEvidencePack", "listTools", "getTool", "listMCPServers", "listMCPRegistry", "listIdentities", "getIdentity", "listRuntimes", "getRuntime",
		"getAsset", "listWorkforceInventory", "getAgentPostureSummary", "getAgentPurpose", "listFindings", "getFinding", "updateFinding", "mutateFindingOccurrence", "reviewFindingOccurrence",
		"acceptFindingRisk", "createFindingTicket", "getFindingFix", "submitFindingFix", "reviewFindingFix", "listAttackPaths", "getAttackPath", "getAttackPathBreakOptions", "globalSearch", "getRelationshipGraph", "listAdvisoryImpact", "reviewAdvisorySourceLink":
		return true
	case "listPolicies", "getPolicy", "createPolicy", "updatePolicy", "deletePolicy", "simulatePolicy", "rolloutPolicy", "disablePolicy",
		"listPolicyDecisions", "getGuardrailPolicy", "putGuardrailPolicy", "getCalibrationMetrics", "getRuleSuppressionMode", "putRuleSuppressionMode":
		return true
	case "listComplianceControls", "listComplianceEvidence", "getComplianceEvidence", "listComplianceEditions",
		"listComplianceCoverage", "listComplianceCoverageEvidence", "importComplianceEdition",
		"createComplianceExport", "getComplianceExport", "createComplianceDownloadGrant", "downloadComplianceExport",
		"createCodeCloudPeriodExport", "getCodeCloudPeriodExport":
		return true
	case "listSessions", "getSession", "listSessionEvents", "getSessionEvent", "revokeSession", "getSessionIntent",
		"listAuditEvents", "getOrganizationAIControls", "updateOrganizationAIControls", "getEnvironmentAIControls", "updateEnvironmentAIControls",
		"listModelQualifications", "getDataControls", "updateDataControls", "getExternalDataFlows",
		"getSystemStatus", "listSystemComponents", "getSystemVersion":
		return true
	}
	return false
}

// Keep navigation and deep links aligned with the mounted API. A capability
// must first have been granted by the actor's normal authorization checks.
func coreReleaseCapabilities(granted []string) []string {
	return slices.DeleteFunc(granted, func(capability string) bool {
		switch capability {
		case "inventory.read", "inventory.write", "scope.switch", "policies.read", "policies.write", "integrations.read",
			"integrations.write", "sensors.read", "sensors.write", "findings.read", "findings.write", "attack-paths.read",
			"administration.read", "organization.plan.read", "system.read", "identity.manage", "identity.groups.manage", "identity.scopes.manage",
			"api-access.manage", "audit.read", "sessions.read", "sessions.revoke", "compliance.read", "compliance.exports", "compliance.code-cloud-period", "data-controls.manage":
			return false
		}
		return true
	})
}
