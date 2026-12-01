package inventoryprojection

import (
	"crypto/sha256"
	"encoding/json"
	"time"
)

type Rule struct {
	Provider              string
	SourceKind            string
	Namespace             string
	ProductKind           Kind
	Version               int
	Priority              int
	ConfidenceBasisPoints int
	Freshness             time.Duration
}

// The catalog must equal the installed zasp_inventory_identity_rules rows: the
// snapshot writer refuses an entity whose rule fields differ. An IAM role is
// an identity (rule version 2); the baseline completion script makes the same
// change to the table. The agent kinds found without a declaration
// (aws_inferred_agent, github_agent_project, kubernetes_inferred_agent,
// okta_ai_application) carry a lower confidence than the kinds a provider's
// own control plane names as agents.
var ruleCatalog = []Rule{
	{Provider: "aws", SourceKind: "aws_account", Namespace: "aws_account", ProductKind: KindAsset, Version: 1, Priority: 100, ConfidenceBasisPoints: 9000, Freshness: 24 * time.Hour},
	{Provider: "aws", SourceKind: "aws_agentcore_gateway", Namespace: "aws_agentcore_gateway", ProductKind: KindTool, Version: 1, Priority: 100, ConfidenceBasisPoints: 9000, Freshness: 24 * time.Hour},
	{Provider: "aws", SourceKind: "aws_agentcore_runtime", Namespace: "aws_agentcore_runtime", ProductKind: KindAgent, Version: 1, Priority: 100, ConfidenceBasisPoints: 9500, Freshness: 24 * time.Hour},
	{Provider: "aws", SourceKind: "aws_bedrock_agent", Namespace: "aws_bedrock_agent", ProductKind: KindAgent, Version: 1, Priority: 100, ConfidenceBasisPoints: 9500, Freshness: 24 * time.Hour},
	{Provider: "aws", SourceKind: "aws_data_store", Namespace: "aws_data_store", ProductKind: KindAsset, Version: 1, Priority: 100, ConfidenceBasisPoints: 9000, Freshness: 24 * time.Hour},
	{Provider: "aws", SourceKind: "aws_inferred_agent", Namespace: "aws_inferred_agent", ProductKind: KindAgent, Version: 1, Priority: 100, ConfidenceBasisPoints: 6000, Freshness: 24 * time.Hour},
	{Provider: "aws", SourceKind: "aws_mcp_server", Namespace: "aws_mcp_server", ProductKind: KindTool, Version: 1, Priority: 100, ConfidenceBasisPoints: 9000, Freshness: 24 * time.Hour},
	{Provider: "aws", SourceKind: "aws_mcp_tool", Namespace: "aws_mcp_tool", ProductKind: KindTool, Version: 1, Priority: 100, ConfidenceBasisPoints: 9000, Freshness: 24 * time.Hour},
	{Provider: "aws", SourceKind: "aws_policy", Namespace: "aws_policy", ProductKind: KindAsset, Version: 1, Priority: 100, ConfidenceBasisPoints: 9000, Freshness: 24 * time.Hour},
	{Provider: "aws", SourceKind: "aws_resource", Namespace: "aws_resource", ProductKind: KindAsset, Version: 1, Priority: 100, ConfidenceBasisPoints: 9000, Freshness: 24 * time.Hour},
	{Provider: "aws", SourceKind: "aws_role", Namespace: "aws_role", ProductKind: KindIdentity, Version: 2, Priority: 100, ConfidenceBasisPoints: 9000, Freshness: 24 * time.Hour},
	{Provider: "aws", SourceKind: "aws_service", Namespace: "aws_service", ProductKind: KindAsset, Version: 1, Priority: 100, ConfidenceBasisPoints: 9000, Freshness: 24 * time.Hour},
	{Provider: "github", SourceKind: "github_agent_project", Namespace: "github_agent_project", ProductKind: KindAgent, Version: 1, Priority: 120, ConfidenceBasisPoints: 6000, Freshness: 24 * time.Hour},
	{Provider: "github", SourceKind: "github_agent_skill", Namespace: "github_agent_skill", ProductKind: KindAsset, Version: 1, Priority: 120, ConfidenceBasisPoints: 9000, Freshness: 24 * time.Hour},
	{Provider: "github", SourceKind: "github_app", Namespace: "github_app", ProductKind: KindTool, Version: 1, Priority: 120, ConfidenceBasisPoints: 9000, Freshness: 24 * time.Hour},
	{Provider: "github", SourceKind: "github_environment", Namespace: "github_environment", ProductKind: KindAsset, Version: 1, Priority: 120, ConfidenceBasisPoints: 9000, Freshness: 24 * time.Hour},
	{Provider: "github", SourceKind: "github_installation", Namespace: "github_installation", ProductKind: KindAsset, Version: 1, Priority: 120, ConfidenceBasisPoints: 9000, Freshness: 24 * time.Hour},
	{Provider: "github", SourceKind: "github_mcp_server", Namespace: "github_mcp_server", ProductKind: KindTool, Version: 1, Priority: 120, ConfidenceBasisPoints: 9000, Freshness: 24 * time.Hour},
	{Provider: "github", SourceKind: "github_mcp_tool", Namespace: "github_mcp_tool", ProductKind: KindTool, Version: 1, Priority: 120, ConfidenceBasisPoints: 9000, Freshness: 24 * time.Hour},
	{Provider: "github", SourceKind: "github_organization", Namespace: "github_organization", ProductKind: KindAsset, Version: 1, Priority: 120, ConfidenceBasisPoints: 9000, Freshness: 24 * time.Hour},
	{Provider: "github", SourceKind: "github_permission", Namespace: "github_permission", ProductKind: KindAsset, Version: 1, Priority: 120, ConfidenceBasisPoints: 9000, Freshness: 24 * time.Hour},
	{Provider: "github", SourceKind: "github_repository", Namespace: "github_repository", ProductKind: KindTool, Version: 1, Priority: 120, ConfidenceBasisPoints: 9000, Freshness: 24 * time.Hour},
	{Provider: "github", SourceKind: "github_workflow", Namespace: "github_workflow", ProductKind: KindTool, Version: 1, Priority: 120, ConfidenceBasisPoints: 9000, Freshness: 24 * time.Hour},
	{Provider: "kubernetes", SourceKind: "kubernetes_agent", Namespace: "kubernetes_agent", ProductKind: KindAgent, Version: 1, Priority: 80, ConfidenceBasisPoints: 9500, Freshness: 15 * time.Minute},
	{Provider: "kubernetes", SourceKind: "kubernetes_cluster", Namespace: "kubernetes_cluster", ProductKind: KindAsset, Version: 1, Priority: 80, ConfidenceBasisPoints: 9500, Freshness: 15 * time.Minute},
	{Provider: "kubernetes", SourceKind: "kubernetes_cluster_role", Namespace: "kubernetes_cluster_role", ProductKind: KindAsset, Version: 1, Priority: 80, ConfidenceBasisPoints: 9500, Freshness: 15 * time.Minute},
	{Provider: "kubernetes", SourceKind: "kubernetes_cluster_role_binding", Namespace: "kubernetes_cluster_role_binding", ProductKind: KindAsset, Version: 1, Priority: 80, ConfidenceBasisPoints: 9500, Freshness: 15 * time.Minute},
	{Provider: "kubernetes", SourceKind: "kubernetes_group", Namespace: "kubernetes_group", ProductKind: KindIdentity, Version: 1, Priority: 80, ConfidenceBasisPoints: 9500, Freshness: 15 * time.Minute},
	{Provider: "kubernetes", SourceKind: "kubernetes_inferred_agent", Namespace: "kubernetes_inferred_agent", ProductKind: KindAgent, Version: 1, Priority: 80, ConfidenceBasisPoints: 6000, Freshness: 15 * time.Minute},
	{Provider: "kubernetes", SourceKind: "kubernetes_mcp_server", Namespace: "kubernetes_mcp_server", ProductKind: KindTool, Version: 1, Priority: 80, ConfidenceBasisPoints: 6000, Freshness: 15 * time.Minute},
	{Provider: "kubernetes", SourceKind: "kubernetes_namespace", Namespace: "kubernetes_namespace", ProductKind: KindAsset, Version: 1, Priority: 80, ConfidenceBasisPoints: 9500, Freshness: 15 * time.Minute},
	{Provider: "kubernetes", SourceKind: "kubernetes_resource", Namespace: "kubernetes_resource", ProductKind: KindAsset, Version: 1, Priority: 80, ConfidenceBasisPoints: 9500, Freshness: 15 * time.Minute},
	{Provider: "kubernetes", SourceKind: "kubernetes_role", Namespace: "kubernetes_role", ProductKind: KindAsset, Version: 1, Priority: 80, ConfidenceBasisPoints: 9500, Freshness: 15 * time.Minute},
	{Provider: "kubernetes", SourceKind: "kubernetes_role_binding", Namespace: "kubernetes_role_binding", ProductKind: KindAsset, Version: 1, Priority: 80, ConfidenceBasisPoints: 9500, Freshness: 15 * time.Minute},
	{Provider: "kubernetes", SourceKind: "kubernetes_service_account", Namespace: "kubernetes_service_account", ProductKind: KindIdentity, Version: 1, Priority: 80, ConfidenceBasisPoints: 9500, Freshness: 15 * time.Minute},
	{Provider: "kubernetes", SourceKind: "kubernetes_user", Namespace: "kubernetes_user", ProductKind: KindIdentity, Version: 1, Priority: 80, ConfidenceBasisPoints: 9500, Freshness: 15 * time.Minute},
	{Provider: "kubernetes", SourceKind: "kubernetes_workload", Namespace: "kubernetes_workload", ProductKind: KindRuntime, Version: 1, Priority: 80, ConfidenceBasisPoints: 9500, Freshness: 15 * time.Minute},
	{Provider: "microsoft", SourceKind: "microsoft_app_role_resource", Namespace: "microsoft_app_role_resource", ProductKind: KindAsset, Version: 1, Priority: 130, ConfidenceBasisPoints: 9500, Freshness: 24 * time.Hour},
	{Provider: "microsoft", SourceKind: "microsoft_agent_identity", Namespace: "microsoft_agent_identity", ProductKind: KindAgent, Version: 1, Priority: 130, ConfidenceBasisPoints: 9500, Freshness: 24 * time.Hour},
	{Provider: "microsoft", SourceKind: "microsoft_ai_application", Namespace: "microsoft_ai_application", ProductKind: KindAgent, Version: 1, Priority: 130, ConfidenceBasisPoints: 7000, Freshness: 24 * time.Hour},
	{Provider: "microsoft", SourceKind: "microsoft_ai_deployment", Namespace: "microsoft_ai_deployment", ProductKind: KindAsset, Version: 1, Priority: 130, ConfidenceBasisPoints: 9500, Freshness: 24 * time.Hour},
	{Provider: "microsoft", SourceKind: "microsoft_ai_resource", Namespace: "microsoft_ai_resource", ProductKind: KindAsset, Version: 1, Priority: 130, ConfidenceBasisPoints: 9500, Freshness: 24 * time.Hour},
	{Provider: "microsoft", SourceKind: "microsoft_copilot_agent", Namespace: "microsoft_copilot_agent", ProductKind: KindAgent, Version: 1, Priority: 130, ConfidenceBasisPoints: 9500, Freshness: 24 * time.Hour},
	{Provider: "microsoft", SourceKind: "microsoft_tenant", Namespace: "microsoft_tenant", ProductKind: KindAsset, Version: 1, Priority: 130, ConfidenceBasisPoints: 9500, Freshness: 24 * time.Hour},
	{Provider: "okta", SourceKind: "okta_ai_application", Namespace: "okta_ai_application", ProductKind: KindAgent, Version: 1, Priority: 110, ConfidenceBasisPoints: 7000, Freshness: 24 * time.Hour},
	{Provider: "okta", SourceKind: "okta_application", Namespace: "okta_application", ProductKind: KindTool, Version: 1, Priority: 110, ConfidenceBasisPoints: 9500, Freshness: 24 * time.Hour},
	{Provider: "okta", SourceKind: "okta_group", Namespace: "okta_group", ProductKind: KindIdentity, Version: 1, Priority: 110, ConfidenceBasisPoints: 9500, Freshness: 24 * time.Hour},
	{Provider: "okta", SourceKind: "okta_role", Namespace: "okta_role", ProductKind: KindAsset, Version: 1, Priority: 110, ConfidenceBasisPoints: 9500, Freshness: 24 * time.Hour},
	{Provider: "okta", SourceKind: "okta_service_principal", Namespace: "okta_service_principal", ProductKind: KindIdentity, Version: 1, Priority: 110, ConfidenceBasisPoints: 9500, Freshness: 24 * time.Hour},
	{Provider: "okta", SourceKind: "okta_tenant", Namespace: "okta_tenant", ProductKind: KindAsset, Version: 1, Priority: 110, ConfidenceBasisPoints: 9500, Freshness: 24 * time.Hour},
	{Provider: "okta", SourceKind: "okta_user", Namespace: "okta_user", ProductKind: KindIdentity, Version: 1, Priority: 110, ConfidenceBasisPoints: 9500, Freshness: 24 * time.Hour},
	{Provider: "salesforce", SourceKind: "salesforce_agent", Namespace: "salesforce_agent", ProductKind: KindAgent, Version: 1, Priority: 140, ConfidenceBasisPoints: 9500, Freshness: 24 * time.Hour},
	{Provider: "salesforce", SourceKind: "salesforce_agent_tool", Namespace: "salesforce_agent_tool", ProductKind: KindTool, Version: 1, Priority: 140, ConfidenceBasisPoints: 9500, Freshness: 24 * time.Hour},
	{Provider: "salesforce", SourceKind: "salesforce_org", Namespace: "salesforce_org", ProductKind: KindAsset, Version: 1, Priority: 140, ConfidenceBasisPoints: 9500, Freshness: 24 * time.Hour},
	// The generic saas provider: every SaaS platform read through the Nango
	// proxy. The platform is a stable field of the entity, not a rule.
	{Provider: "saas", SourceKind: "saas_agent", Namespace: "saas_agent", ProductKind: KindAgent, Version: 1, Priority: 150, ConfidenceBasisPoints: 9500, Freshness: 24 * time.Hour},
	{Provider: "saas", SourceKind: "saas_ai_application", Namespace: "saas_ai_application", ProductKind: KindAgent, Version: 1, Priority: 150, ConfidenceBasisPoints: 7000, Freshness: 24 * time.Hour},
	{Provider: "saas", SourceKind: "saas_mcp_server", Namespace: "saas_mcp_server", ProductKind: KindTool, Version: 1, Priority: 150, ConfidenceBasisPoints: 9500, Freshness: 24 * time.Hour},
	{Provider: "saas", SourceKind: "saas_tenant", Namespace: "saas_tenant", ProductKind: KindAsset, Version: 1, Priority: 150, ConfidenceBasisPoints: 9500, Freshness: 24 * time.Hour},
	// Google Cloud: agents its control plane names, workloads and service
	// accounts inferred to be agents, and the projects, model endpoints and
	// service accounts around them.
	{Provider: "gcp", SourceKind: "gcp_cloud_run_revision", Namespace: "gcp_cloud_run_revision", ProductKind: KindAsset, Version: 1, Priority: 160, ConfidenceBasisPoints: 9500, Freshness: 24 * time.Hour},
	{Provider: "gcp", SourceKind: "gcp_agent_engine", Namespace: "gcp_agent_engine", ProductKind: KindAgent, Version: 1, Priority: 160, ConfidenceBasisPoints: 9500, Freshness: 24 * time.Hour},
	{Provider: "gcp", SourceKind: "gcp_conversational_agent", Namespace: "gcp_conversational_agent", ProductKind: KindAgent, Version: 1, Priority: 160, ConfidenceBasisPoints: 9500, Freshness: 24 * time.Hour},
	{Provider: "gcp", SourceKind: "gcp_deployed_model", Namespace: "gcp_deployed_model", ProductKind: KindAsset, Version: 1, Priority: 160, ConfidenceBasisPoints: 9500, Freshness: 24 * time.Hour},
	{Provider: "gcp", SourceKind: "gcp_gemini_enterprise_agent", Namespace: "gcp_gemini_enterprise_agent", ProductKind: KindAgent, Version: 1, Priority: 160, ConfidenceBasisPoints: 9500, Freshness: 24 * time.Hour},
	{Provider: "gcp", SourceKind: "gcp_inferred_agent", Namespace: "gcp_inferred_agent", ProductKind: KindAgent, Version: 1, Priority: 160, ConfidenceBasisPoints: 7000, Freshness: 24 * time.Hour},
	{Provider: "gcp", SourceKind: "gcp_model_endpoint", Namespace: "gcp_model_endpoint", ProductKind: KindAsset, Version: 1, Priority: 160, ConfidenceBasisPoints: 9500, Freshness: 24 * time.Hour},
	{Provider: "gcp", SourceKind: "gcp_project", Namespace: "gcp_project", ProductKind: KindAsset, Version: 1, Priority: 160, ConfidenceBasisPoints: 9500, Freshness: 24 * time.Hour},
	{Provider: "gcp", SourceKind: "gcp_scope", Namespace: "gcp_scope", ProductKind: KindAsset, Version: 1, Priority: 160, ConfidenceBasisPoints: 9500, Freshness: 24 * time.Hour},
	{Provider: "gcp", SourceKind: "gcp_service", Namespace: "gcp_service", ProductKind: KindAsset, Version: 1, Priority: 160, ConfidenceBasisPoints: 9500, Freshness: 24 * time.Hour},
	{Provider: "gcp", SourceKind: "gcp_service_account", Namespace: "gcp_service_account", ProductKind: KindIdentity, Version: 1, Priority: 160, ConfidenceBasisPoints: 9500, Freshness: 24 * time.Hour},
	{Provider: "gcp", SourceKind: "gcp_agent_tool", Namespace: "gcp_agent_tool", ProductKind: KindTool, Version: 1, Priority: 160, ConfidenceBasisPoints: 9500, Freshness: 24 * time.Hour},
	{Provider: "gcp", SourceKind: "gcp_mcp_server", Namespace: "gcp_mcp_server", ProductKind: KindTool, Version: 1, Priority: 160, ConfidenceBasisPoints: 9000, Freshness: 24 * time.Hour},
}

func RuleCatalog() []Rule {
	return append([]Rule(nil), ruleCatalog...)
}

func LookupRule(provider, sourceKind string) (Rule, bool) {
	for _, rule := range ruleCatalog {
		if rule.Provider == provider && rule.SourceKind == sourceKind {
			return rule, true
		}
	}
	return Rule{}, false
}

func RuleCatalogDigest() [sha256.Size]byte {
	type canonicalRule struct {
		Provider              string `json:"provider"`
		SourceKind            string `json:"source_kind"`
		Namespace             string `json:"namespace"`
		ProductKind           Kind   `json:"product_kind"`
		Version               int    `json:"version"`
		Priority              int    `json:"priority"`
		ConfidenceBasisPoints int    `json:"confidence_basis_points"`
		FreshnessSeconds      int64  `json:"freshness_seconds"`
	}
	values := make([]canonicalRule, 0, len(ruleCatalog))
	for _, rule := range ruleCatalog {
		values = append(values, canonicalRule{
			Provider: rule.Provider, SourceKind: rule.SourceKind, Namespace: rule.Namespace, ProductKind: rule.ProductKind,
			Version: rule.Version, Priority: rule.Priority, ConfidenceBasisPoints: rule.ConfidenceBasisPoints, FreshnessSeconds: int64(rule.Freshness / time.Second),
		})
	}
	encoded, _ := json.Marshal(values)
	return sha256.Sum256(encoded)
}
