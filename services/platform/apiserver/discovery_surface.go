package apiserver

import "net/http"

// NewDiscoveryWorkflowSurface composes the public discovery lifecycle into the
// workflow route family without teaching the legacy workflow handler about
// collection execution internals.
func NewDiscoveryWorkflowSurface(workflow, discovery http.Handler) (http.Handler, error) {
	if nilInterface(workflow) || nilInterface(discovery) {
		return nil, ErrRepositoryConfiguration
	}
	return &discoveryWorkflowSurface{workflow: workflow, discovery: discovery}, nil
}

type discoveryWorkflowSurface struct {
	inventoryModels map[string]*analystChat
	evidenceDB      JSONDatabase
	analyst         *analystChat
	advisory        *analystChat
	// guardrail serves the guardrail decision API and the Environment's
	// guardrail policy. It is nil where they are not composed.
	addons    *addonReviewHandler
	actions   *workloadActionHandler
	fleet     *endpointFleetHandler
	guardrail *guardrailHTTPHandler
	// gateway serves the hosted gateway: its traffic routes and their
	// management. It is nil where it is not composed.
	gateway   *hostedGatewayHandler
	workflow  http.Handler
	discovery http.Handler
}

func (surface *discoveryWorkflowSurface) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	routed, ok := RoutedOperationFromRequest(request)
	if !ok {
		writeProductionError(writer, request, ErrRepositoryAuthentication)
		return
	}
	switch routed.OperationID {
	case "getBrowserProfile", "registerBrowserProfile", "retireBrowserProfile", "recordBrowserOriginDays":
		if surface.evidenceDB == nil {
			writeProductionError(writer, request, ErrRepositoryNotFound)
			return
		}
		serveBrowserProfile(surface.evidenceDB, writer, request, routed)
	case "getTicketVerification", "putTicketVerification":
		if surface.evidenceDB == nil {
			writeProductionError(writer, request, ErrRepositoryNotFound)
			return
		}
		serveTicketProof(surface.evidenceDB, writer, request, routed)
	case "getStudioRemediationAdvisory", "requestStudioRemediationAdvisory":
		serveStudioAdvisory(surface.evidenceDB, surface.advisory, writer, request, routed)
	case "getAnalystThreads", "getAnalystThread", "createAnalystThread", "streamAnalystThread":
		if surface.evidenceDB == nil {
			writeProductionError(writer, request, ErrRepositoryUnavailable)
			return
		}
		serveAnalystChat(surface.evidenceDB, surface.analyst, writer, request, routed)
	case "getSessionIntent", "getSecurityCaseVerification", "verifySecurityCase":
		if surface.evidenceDB == nil {
			writeProductionError(writer, request, ErrRepositoryUnavailable)
			return
		}
		if routed.OperationID == "getSessionIntent" {
			serveSessionIntent(surface.evidenceDB, writer, request, routed)
		} else {
			serveSecurityCaseVerification(surface.evidenceDB, writer, request, routed)
		}
	case "getAgentActionAnalysis", "putAgentActionAnalysis":
		if surface.evidenceDB == nil {
			writeProductionError(writer, request, ErrRepositoryNotFound)
			return
		}
		serveActionAnalysis(surface.evidenceDB, writer, request, routed)
	case "listCustomSecurityAgents", "getCustomSecurityAgent", "createCustomSecurityAgent", "updateCustomSecurityAgent":
		if surface.evidenceDB == nil {
			writeProductionError(writer, request, ErrRepositoryNotFound)
			return
		}
		serveCustomStudio(surface.evidenceDB, writer, request, routed)
	case "verifyAgentDiscovery", "draftAgentPurpose", "deepScanAddonVersion":
		if surface.evidenceDB == nil {
			writeProductionError(writer, request, ErrRepositoryNotFound)
			return
		}
		serveInventoryReview(surface.evidenceDB, surface.inventoryModels[routed.OperationID], writer, request, routed)
	case "getSaaSSignInAttempt":
		serveSaaSAttemptStatus(surface.evidenceDB, writer, request, routed)
	case "listWorkforceInventory":
		if surface.evidenceDB == nil {
			writeProductionError(writer, request, ErrRepositoryNotFound)
			return
		}
		serveWorkforceInventory(surface.evidenceDB, writer, request)
	case "getAgentPostureSummary":
		if surface.evidenceDB == nil {
			writeProductionError(writer, request, ErrRepositoryNotFound)
			return
		}
		serveAgentPosture(surface.evidenceDB, writer, request, routed)
	case "getAgentPurpose", "putAgentPurpose":
		if surface.evidenceDB == nil {
			writeProductionError(writer, request, ErrRepositoryNotFound)
			return
		}
		serveAgentPurpose(surface.evidenceDB, writer, request, routed)
	case "getTicketCohort", "publishTicketCohort":
		if surface.fleet == nil {
			writeProductionError(writer, request, ErrRepositoryNotFound)
			return
		}
		surface.fleet.cohort(writer, request, routed)
	case "getEndpointPolicyCohort", "updateEndpointPolicyCohort", "registerEndpointDevice", "listEndpointDevices", "getEndpointDevice", "rotateEndpointCredential", "retireEndpointDevice", "publishEndpointPolicy", "exchangeEndpointEnrollment", "recordEndpointHeartbeat", "recordEndpointInventory", "recordEndpointObservations", "fetchEndpointPolicy",
		"listEndpointMCPUsage", "getEndpointMCPDeviceUsage", "getEndpointMCPPolicyIntent", "updateEndpointMCPPolicyIntent", "recordEndpointMCPEvents", "recordEndpointMCPHealth", "fetchEndpointMCPPolicy", "recordEndpointMCPPolicyAck":
		if surface.fleet == nil {
			writeProductionError(writer, request, ErrRepositoryNotFound)
			return
		}
		surface.fleet.serve(writer, request, routed)
	case "getAddonDeploymentApproval", "reviewAddonDeploymentApproval":
		if surface.evidenceDB == nil {
			writeProductionError(writer, request, ErrRepositoryNotFound)
			return
		}
		serveDeploymentReview(surface.evidenceDB, writer, request, routed)
	case "listAddonVersionInstallations", "getAddonScan", "attestAddonScan", "getAddonCIOrigin", "submitAddonScan", "listAddonVersions", "getAddonVersion", "reviewAddonVersion":
		if surface.addons == nil {
			writeProductionError(writer, request, ErrRepositoryNotFound)
			return
		}
		surface.addons.ServeHTTP(writer, request, routed)
	case "submitAssessmentReport", "submitBuildAttestation", "putAssessmentProducerGrant":
		if surface.evidenceDB == nil {
			writeProductionError(writer, request, ErrRepositoryNotFound)
			return
		}
		serveAssessmentReports(surface.evidenceDB, writer, request, routed)
	case "createCodeCloudPeriodExport", "getCodeCloudPeriodExport":
		if surface.evidenceDB == nil {
			writeProductionError(writer, request, ErrRepositoryUnavailable)
			return
		}
		serveCodeCloudPeriodExport(surface.evidenceDB, writer, request, routed)
	case "authorizeWorkloadContainment", "releaseWorkloadContainment", "getWorkloadContainment":
		if surface.actions == nil {
			writeProductionError(writer, request, ErrRepositoryNotFound)
			return
		}
		surface.actions.containment(writer, request, routed)
	case "getWorkloadDelegations":
		if surface.evidenceDB == nil {
			writeProductionError(writer, request, ErrRepositoryNotFound)
			return
		}
		serveWorkloadDelegations(surface.evidenceDB, writer, request, routed)
	case "bindWorkloadCredential", "getWorkloadCredentialBinding":
		if surface.actions == nil {
			writeProductionError(writer, request, ErrRepositoryNotFound)
			return
		}
		surface.actions.binding(writer, request, routed)
	case "createWorkloadActionDecision", "recordWorkloadActionOutcome":
		if surface.actions == nil {
			writeProductionError(writer, request, ErrRepositoryNotFound)
			return
		}
		surface.actions.serve(writer, request, routed)
	case "getModelQualificationRun", "runModelQualification":
		if surface.evidenceDB == nil {
			writeProductionError(writer, request, ErrRepositoryUnavailable)
			return
		}
		serveQualificationRun(surface.evidenceDB, writer, request, routed)
	case "getCalibrationMetrics", "submitAnalystFeedback", "getRuleSuppressionMode", "putRuleSuppressionMode":
		if surface.evidenceDB == nil {
			writeProductionError(writer, request, ErrRepositoryUnavailable)
			return
		}
		serveCalibration(surface.evidenceDB, writer, request, routed)
	case "createGuardrailDecision", "getGuardrailPolicy", "putGuardrailPolicy":
		if surface.guardrail == nil {
			writeProductionError(writer, request, ErrRepositoryNotFound)
			return
		}
		surface.guardrail.ServeHTTP(writer, request, routed.OperationID)
	case "issueRuntimeDelegation", "verifyRuntimeDelegation", "callMCPGateway", "closeMCPGatewaySession", "createGatewayChatCompletion", "createGatewayResponse", "createGatewayMessage",
		"getGatewayPolicy", "putGatewayPolicy", "listMCPGatewayServers", "putMCPGatewayServer", "deleteMCPGatewayServer", "listGatewayActivity":
		if surface.gateway == nil {
			writeProductionError(writer, request, ErrRepositoryNotFound)
			return
		}
		surface.gateway.ServeHTTP(writer, request, routed)
	case "syncIntegration", "listIntegrationSyncs", "getIntegrationSync", "getIntegrationSchedule", "putIntegrationSchedule", "deleteIntegrationSchedule", "getIntegrationFreshness", "getIntegrationSetupStatus", "getIntegrationRemediationRole", "putIntegrationRemediationRole", "listGitHubRepositories", "requestGitHubRepositoryAssessment":
		surface.discovery.ServeHTTP(writer, request)
	default:
		surface.workflow.ServeHTTP(writer, request)
	}
}
