variable "region" {
  description = "AWS region for the shared non-production staging environment."
  type        = string
  default     = "us-west-2"

  validation {
    condition     = can(regex("^[a-z]{2}(?:-[a-z0-9]+)+-[0-9]+$", var.region))
    error_message = "region must be one canonical AWS region."
  }
}

variable "cluster_name" {
  description = "Product-owned staging EKS cluster name."
  type        = string
  default     = "zasp-staging"

  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{2,39}$", var.cluster_name))
    error_message = "cluster_name must be a bounded DNS label."
  }
}

variable "vpc_cidr" {
  description = "Private staging VPC CIDR."
  type        = string
  default     = "10.64.0.0/16"
}

variable "private_subnet_cidrs" {
  description = "Two private staging subnet CIDRs."
  type        = list(string)
  default     = ["10.64.0.0/20", "10.64.16.0/20"]

  validation {
    condition     = length(var.private_subnet_cidrs) == 2 && length(distinct(var.private_subnet_cidrs)) == 2
    error_message = "exactly two distinct private subnets are required."
  }
}

variable "tags" {
  description = "Additional non-sensitive resource tags."
  type        = map(string)
  default     = {}
}

variable "attack_lab_subnet_cidrs" {
  description = "Optional two isolated IPv4 subnet CIDRs. Defaults to VPC /20-sized slots 2 and 3 for a /16 VPC; overlap is rejected."
  type        = list(string)
  default     = null
  validation {
    condition = var.attack_lab_subnet_cidrs == null ? true : (
      length(var.attack_lab_subnet_cidrs) == 2 &&
      length(distinct(var.attack_lab_subnet_cidrs)) == 2 &&
      alltrue([for cidr in var.attack_lab_subnet_cidrs : can(cidrnetmask(cidr))])
    )
    error_message = "Supply exactly two distinct IPv4 subnet CIDRs, or null for derived isolated subnets."
  }
}

variable "account_id" {
  description = "Twelve-digit staging account ID used to bind global resource names and policies."
  type        = string

  validation {
    condition     = can(regex("^[0-9]{12}$", var.account_id))
    error_message = "account_id must be exactly twelve digits."
  }
}

variable "availability_zones" {
  description = "Two availability zones in the selected region."
  type        = list(string)
  default     = ["us-west-2a", "us-west-2b"]

  validation {
    condition     = length(var.availability_zones) == 2 && length(distinct(var.availability_zones)) == 2 && alltrue([for zone in var.availability_zones : startswith(zone, var.region)])
    error_message = "availability_zones must contain two distinct zones in region."
  }
}

variable "offline_validation" {
  description = "Disable provider account calls only for the committed offline plan verification."
  type        = bool
  default     = false
}

variable "environment" {
  description = "Deployment environment for the shared staging/release root."
  type        = string
  default     = "staging"
  validation {
    condition     = contains(["staging", "production"], var.environment)
    error_message = "environment must be staging or production."
  }
}

variable "database_principals" {
  description = "Historical migration chain only (schema_install = chain): stable PostgreSQL login names provisioned outside Terraform. Ignored on the baseline schema, whose names are fixed (zasp_operator, zasp_svc_*)."
  type = object({
    migration                    = string
    api                          = string
    security_agent_api           = string
    security_agent_worker        = string
    security_agent_action_worker = string
    policy_deployment_worker     = string
    discovery_worker             = string
    runtime_ingest               = string
    runtime_worker               = string
    outbox_worker                = string
    recovery_outbox_worker       = string
    recovery_worker              = string
    red_team_outbox_worker       = string
    red_team_worker              = string
    red_team_adapter             = string
    attack_lab_controller        = string
    attack_lab_outbox            = string
    attack_lab_proxy             = string
    runtime_gateway              = string
    discovery_scheduler          = string
    projection_risk              = string
    projection_graph             = string
    projection_search            = string
    runtime_coordinator          = string
    runtime_archive              = string
    runtime_index                = string
    runtime_correlation          = string
    runtime_projection           = string
    gateway_control              = string
  })
  default = {
    migration                    = "zasp_migration"
    api                          = "zasp_api_runtime"
    security_agent_api           = "zasp_security_agent_api_runtime"
    security_agent_worker        = "zasp_security_agent_worker_runtime"
    security_agent_action_worker = "zasp_security_agent_action_worker_runtime"
    policy_deployment_worker     = "zasp_policy_deployment_worker_runtime"
    discovery_worker             = "zasp_discovery_runtime"
    runtime_ingest               = "zasp_ingest_runtime"
    runtime_worker               = "zasp_runtime_worker_runtime"
    outbox_worker                = "zasp_outbox_runtime"
    recovery_outbox_worker       = "zasp_recovery_outbox_runtime"
    recovery_worker              = "zasp_recovery_runtime"
    red_team_outbox_worker       = "zasp_red_team_outbox_runtime"
    red_team_worker              = "zasp_red_team_worker_runtime"
    red_team_adapter             = "zasp_red_team_adapter_runtime"
    attack_lab_controller        = "zasp_attack_lab_controller_runtime"
    attack_lab_outbox            = "zasp_attack_lab_outbox_runtime"
    attack_lab_proxy             = "zasp_attack_lab_proxy_runtime"
    runtime_gateway              = "zasp_gateway_runtime"
    discovery_scheduler          = "zasp_scheduler_runtime"
    projection_risk              = "zasp_projection_risk_runtime"
    projection_graph             = "zasp_projection_graph_runtime"
    projection_search            = "zasp_projection_search_runtime"
    runtime_coordinator          = "zasp_runtime_coordinator_runtime"
    runtime_archive              = "zasp_runtime_archive_runtime"
    runtime_index                = "zasp_runtime_index_runtime"
    runtime_correlation          = "zasp_runtime_correlation_runtime"
    runtime_projection           = "zasp_runtime_projection_runtime"
    gateway_control              = "zasp_gateway_control_runtime"
  }

  validation {
    condition = length(distinct(values(var.database_principals))) == 29 && alltrue([
      for principal in values(var.database_principals) : can(regex("^[a-z][a-z0-9_]{2,62}$", principal))
    ])
    error_message = "database_principals must contain twenty-nine distinct bounded PostgreSQL login names."
  }
}

variable "eks_kubernetes_version" {
  description = "Exact reviewed EKS Kubernetes minor used by the production cluster."
  type        = string
  default     = "1.34"
  validation {
    condition     = var.eks_kubernetes_version == "1.34"
    error_message = "eks_kubernetes_version must remain on the reviewed 1.34 production minor."
  }
}

variable "vpc_cni_addon_version" {
  description = "Exact reviewed VPC CNI build required for strict security groups for pods."
  type        = string
  default     = "v1.22.4-eksbuild.3"
  validation {
    condition     = can(regex("^v[0-9]+\\.[0-9]+\\.[0-9]+-eksbuild\\.[0-9]+$", var.vpc_cni_addon_version))
    error_message = "vpc_cni_addon_version must be one exact EKS build."
  }
}

variable "attack_lab_target_egress_cidrs" {
  description = "Canonical public CIDR snapshots for approved Attack Lab target adapters."
  type        = set(string)
  default     = ["203.0.113.0/28"]
  validation {
    condition = length(var.attack_lab_target_egress_cidrs) >= 1 && length(var.attack_lab_target_egress_cidrs) <= 16 && alltrue([
      for cidr in var.attack_lab_target_egress_cidrs : can(cidrhost(cidr, 0)) && "${cidrhost(cidr, 0)}/${split("/", cidr)[1]}" == cidr && tonumber(split("/", cidr)[1]) >= 16 && !can(regex("^(?:0|10|127|169\\.254|172\\.(?:1[6-9]|2[0-9]|3[01])|192\\.168|22[4-9]|23[0-9]|24[0-9]|25[0-5])\\.", cidr))
    ])
    error_message = "attack_lab_target_egress_cidrs must contain one to 16 canonical public IPv4 CIDRs at /16 or narrower."
  }
}

variable "attack_lab_database_egress_cidrs" {
  description = "Canonical private CIDR snapshots for the Attack Lab proxy database authority."
  type        = set(string)
  default     = ["10.30.0.0/24"]
  validation {
    condition = length(var.attack_lab_database_egress_cidrs) >= 1 && length(var.attack_lab_database_egress_cidrs) <= 8 && alltrue([
      for cidr in var.attack_lab_database_egress_cidrs : can(cidrhost(cidr, 0)) && "${cidrhost(cidr, 0)}/${split("/", cidr)[1]}" == cidr && tonumber(split("/", cidr)[1]) >= 24 && can(regex("^(?:10|172\\.(?:1[6-9]|2[0-9]|3[01])|192\\.168)\\.", cidr))
    ])
    error_message = "attack_lab_database_egress_cidrs must contain one to eight canonical private IPv4 CIDRs at /24 or narrower."
  }
}

variable "connector_client_ids" {
  description = "Non-secret first-party OAuth client identifiers; client credentials are populated out of band in the connector secret namespace."
  type = object({
    github = string
    okta   = string
  })
  default = {
    github = "Iv1.0000000000000000"
    okta   = "0oa0000000000000000"
  }

  validation {
    condition     = can(regex("^Iv1\\.[A-Za-z0-9]{16}$", var.connector_client_ids.github)) && can(regex("^0oa[A-Za-z0-9]{16}$", var.connector_client_ids.okta))
    error_message = "connector_client_ids must contain canonical non-secret GitHub and Okta client identifiers."
  }
}

variable "github_app_id" {
  description = "Non-secret numeric GitHub App identifier used to mint bounded App JWTs."
  type        = string
  default     = "123456"
  validation {
    condition     = can(regex("^[1-9][0-9]{0,15}$", var.github_app_id))
    error_message = "github_app_id must be a canonical positive numeric GitHub App identifier."
  }
}

variable "discovery_implementation_versions" {
  description = "Immutable production implementation identities fenced against every hydrated discovery job."
  type = object({
    parser               = string
    tool                 = string
    aws_collector        = string
    kubernetes_collector = string
    github_collector     = string
    okta_collector       = string
  })
  default = {
    parser               = "inventory-parser-2026.08.20"
    tool                 = "collector-tool-2026.08.20"
    aws_collector        = "aws-collector-2026.08.20"
    kubernetes_collector = "kubernetes-collector-2026.08.20"
    github_collector     = "github-collector-2026.08.20"
    okta_collector       = "okta-collector-2026.08.20"
  }
  validation {
    condition = alltrue([
      for version in values(var.discovery_implementation_versions) : can(regex("^[a-z][a-z0-9_.-]{1,63}$", version)) && !contains(["parser-v1", "tool-v1"], version)
    ])
    error_message = "discovery_implementation_versions must contain six exact bounded release identities."
  }
}

variable "neo4j_endpoint" {
  description = "Verified-TLS production Neo4j endpoint; credentials are resolved by reference at runtime."
  type        = string
  default     = "neo4j+s://neo4j.internal.example:7687"
  validation {
    condition     = can(regex("^neo4j\\+s://[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9]):7687$", var.neo4j_endpoint))
    error_message = "neo4j_endpoint must be one canonical neo4j+s DNS endpoint on port 7687."
  }
}

variable "neo4j_endpoint_cidr" {
  description = "Canonical private CIDR containing every resolved Neo4j endpoint address."
  type        = string
  default     = "10.55.0.0/24"
  validation {
    condition     = can(cidrhost(var.neo4j_endpoint_cidr, 0)) && "${cidrhost(var.neo4j_endpoint_cidr, 0)}/${split("/", var.neo4j_endpoint_cidr)[1]}" == var.neo4j_endpoint_cidr && var.neo4j_endpoint_cidr != "0.0.0.0/0" && var.neo4j_endpoint_cidr != "::/0"
    error_message = "neo4j_endpoint_cidr must be one canonical non-global CIDR."
  }
}

variable "aws_reference_role_prefixes" {
  description = "Canonical customer role path prefixes accepted by the AWS reference authorization runtime across configured accounts."
  type        = set(string)
  default     = ["arn:aws:iam::111111111111:role/zasp-reference/"]
  validation {
    condition = length(var.aws_reference_role_prefixes) >= 1 && length(var.aws_reference_role_prefixes) <= 64 && alltrue([
      for prefix in var.aws_reference_role_prefixes : can(regex("^arn:aws:iam::[0-9]{12}:role/[A-Za-z0-9+=,.@_/-]{1,120}/$", prefix)) && !strcontains(prefix, "*")
    ])
    error_message = "aws_reference_role_prefixes must contain one to 64 exact wildcard-free customer role path prefixes."
  }
}

variable "aws_reference_role_arns" {
  description = "Exact customer roles the connector runtime may assume for read-only reference authorization."
  type        = set(string)
  default     = ["arn:aws:iam::111111111111:role/zasp-reference/customer-0001"]
  validation {
    condition = length(var.aws_reference_role_arns) >= 1 && length(var.aws_reference_role_arns) <= 64 && alltrue([
      for role in var.aws_reference_role_arns : anytrue([for prefix in var.aws_reference_role_prefixes : startswith(role, prefix) && role != prefix]) && !strcontains(role, "*") && can(regex("^arn:aws:iam::[0-9]{12}:role/[A-Za-z0-9+=,.@_/-]{1,128}$", role))
    ])
    error_message = "aws_reference_role_arns must contain one to 64 exact wildcard-free roles beneath the configured customer prefixes."
  }
}

variable "connector_reference_ids" {
  description = "Opaque identifiers for pre-provisioned reference-only AWS and Kubernetes secret metadata."
  type = object({
    aws_external_id       = string
    kubernetes_connection = string
    kubernetes_ca         = string
    kubernetes_credential = string
  })
  default = {
    aws_external_id       = "customer-0001"
    kubernetes_connection = "customer-0001"
    kubernetes_ca         = "customer-0001"
    kubernetes_credential = "customer-0001"
  }
  validation {
    condition     = alltrue([for identifier in values(var.connector_reference_ids) : can(regex("^[A-Za-z0-9][A-Za-z0-9._-]{7,127}$", identifier))])
    error_message = "connector_reference_ids must contain four bounded opaque identifiers."
  }
}

variable "security_agent_remediation" {
  description = "Optional, off by default. Lets the Security Agent action worker perform approved provider remediations (attach a Bedrock guardrail, detach an administrator policy from an agent's role) in customer AWS accounts. customer_role_arns are the customers' remediation roles the worker may assume: exact roles, never a role discovery reads with (aws_reference_role_arns)."
  type = object({
    enabled            = optional(bool, false)
    customer_role_arns = optional(set(string), [])
  })
  default = {}
  validation {
    condition     = var.security_agent_remediation.enabled == (length(var.security_agent_remediation.customer_role_arns) > 0) && length(var.security_agent_remediation.customer_role_arns) <= 64
    error_message = "security_agent_remediation names one to 64 customer remediation roles when it is enabled and none when it is not."
  }
  validation {
    condition = alltrue([
      for role in var.security_agent_remediation.customer_role_arns : can(regex("^arn:aws:iam::[0-9]{12}:role/[A-Za-z0-9+=,.@_/-]{1,128}$", role)) && !strcontains(role, "*") && !contains(var.aws_reference_role_arns, role)
    ])
    error_message = "security_agent_remediation.customer_role_arns are exact wildcard-free IAM roles, none of which is a role discovery reads with."
  }
}

variable "hosted_gateway" {
  description = "Optional, off by default. Serves the hosted gateway from the API: the MCP gateway and the model proxy an agent reaches by changing a URL, with nothing installed at the customer (docs/operations/hosted-gateway.md). egress_cidrs are the addresses the API pods may reach on port 443 for it: the model providers and the customers' remote MCP servers, usually 0.0.0.0/0, from which the chart carves out the non-public ranges. timeout_seconds bounds one exchange, a stream included. decision_retention_days is how long the gateway's decision records are kept before the scheduler deletes them."
  type = object({
    enabled                 = optional(bool, false)
    timeout_seconds         = optional(number, 300)
    egress_cidrs            = optional(list(string), [])
    decision_retention_days = optional(number, 90)
  })
  default = {}
  validation {
    condition     = var.hosted_gateway.decision_retention_days >= 1 && var.hosted_gateway.decision_retention_days <= 3650 && floor(var.hosted_gateway.decision_retention_days) == var.hosted_gateway.decision_retention_days
    error_message = "hosted_gateway.decision_retention_days is a whole number of days from 1 to 3650."
  }
  validation {
    condition     = var.hosted_gateway.enabled == (length(var.hosted_gateway.egress_cidrs) > 0) && length(var.hosted_gateway.egress_cidrs) <= 64
    error_message = "hosted_gateway names one to 64 egress CIDRs when it is enabled and none when it is not."
  }
  validation {
    condition     = alltrue([for cidr in var.hosted_gateway.egress_cidrs : can(cidrhost(cidr, 0))]) && var.hosted_gateway.timeout_seconds >= 10 && var.hosted_gateway.timeout_seconds <= 1800 && floor(var.hosted_gateway.timeout_seconds) == var.hosted_gateway.timeout_seconds
    error_message = "hosted_gateway.egress_cidrs are CIDR blocks and timeout_seconds is a whole number from 10 to 1800."
  }
}

variable "discovery_optional_providers" {
  description = "Optional discovery providers: Microsoft (Entra and Copilot Studio), Salesforce (Agentforce) and the generic saas provider (every SaaS platform read through Nango; saas_collector alone enables it, and the platforms are reached by Nango, whose provider addresses are nango_provider_egress_cidrs). All are disabled by default. A provider is enabled by its collector version, which must be the version the installed schema hands a discovery run (collector_v1), together with the identifier of its pre-provisioned client-secret reference and a snapshot of the provider addresses the API and the discovery worker may reach."
  type = object({
    microsoft_collector         = optional(string, "")
    microsoft_client_secret_id  = optional(string, "")
    microsoft_egress_cidrs      = optional(list(string), [])
    microsoft_azure             = optional(bool, false)
    azure_egress_cidrs          = optional(list(string), [])
    azure_foundry_egress_cidrs  = optional(list(string), [])
    salesforce_collector        = optional(string, "")
    salesforce_client_secret_id = optional(string, "")
    salesforce_egress_cidrs     = optional(list(string), [])
    saas_collector              = optional(string, "")
    # Google Cloud. gcp_collector enables it and needs gcp_egress_cidrs (the
    # published address ranges of the Google APIs). With workload identity
    # federation nothing is stored and gcp_service_account_key_id stays
    # empty; it names the stored key of a customer that cannot federate.
    gcp_collector              = optional(string, "")
    gcp_egress_cidrs           = optional(list(string), [])
    gcp_service_account_key_id = optional(string, "")
  })
  default = {}
  validation {
    condition = (
      var.discovery_optional_providers.gcp_collector == "" ?
      length(var.discovery_optional_providers.gcp_egress_cidrs) == 0 && var.discovery_optional_providers.gcp_service_account_key_id == "" :
      can(regex("^[a-z][a-z0-9_.-]{1,63}$", var.discovery_optional_providers.gcp_collector)) &&
      (var.discovery_optional_providers.gcp_service_account_key_id == "" || can(regex("^[a-z0-9][a-z0-9._-]{7,127}$", var.discovery_optional_providers.gcp_service_account_key_id))) &&
      length(var.discovery_optional_providers.gcp_egress_cidrs) >= 1 && length(var.discovery_optional_providers.gcp_egress_cidrs) <= 64 && length(distinct(var.discovery_optional_providers.gcp_egress_cidrs)) == length(var.discovery_optional_providers.gcp_egress_cidrs) && alltrue([
        for cidr in var.discovery_optional_providers.gcp_egress_cidrs : can(cidrhost(cidr, 0)) && "${cidrhost(cidr, 0)}/${split("/", cidr)[1]}" == cidr && cidr != "0.0.0.0/0" && cidr != "::/0"
      ])
    )
    error_message = "Disabled, Google Cloud sets nothing. Enabled, it needs a bounded collector version, one to 64 distinct canonical non-global gcp_egress_cidrs and, only for a customer that cannot federate, a lower-case service account key identifier."
  }
  validation {
    condition     = var.discovery_optional_providers.saas_collector == "" || can(regex("^[a-z][a-z0-9_.-]{1,63}$", var.discovery_optional_providers.saas_collector))
    error_message = "saas_collector is empty or a bounded collector version."
  }
  validation {
    condition = alltrue([
      for provider in [
        { collector = var.discovery_optional_providers.microsoft_collector, secret = var.discovery_optional_providers.microsoft_client_secret_id, cidrs = var.discovery_optional_providers.microsoft_egress_cidrs },
        { collector = var.discovery_optional_providers.salesforce_collector, secret = var.discovery_optional_providers.salesforce_client_secret_id, cidrs = var.discovery_optional_providers.salesforce_egress_cidrs },
        ] : (
        provider.collector == "" ? provider.secret == "" && length(provider.cidrs) == 0 :
        can(regex("^[a-z][a-z0-9_.-]{1,63}$", provider.collector)) && can(regex("^[a-z0-9][a-z0-9._-]{7,127}$", provider.secret)) &&
        length(provider.cidrs) >= 1 && length(provider.cidrs) <= 16 && length(distinct(provider.cidrs)) == length(provider.cidrs) && alltrue([
          for cidr in provider.cidrs : can(cidrhost(cidr, 0)) && "${cidrhost(cidr, 0)}/${split("/", cidr)[1]}" == cidr && cidr != "0.0.0.0/0" && cidr != "::/0"
        ])
      )
    ])
    error_message = "A disabled optional provider sets nothing. An enabled one needs a bounded collector version, a lower-case client-secret reference identifier and one to 16 distinct canonical non-global egress CIDRs."
  }
  # Azure OpenAI and Azure AI Foundry are read by the Microsoft collector from
  # Azure Resource Manager (management.azure.com). microsoft_azure is valid
  # only with microsoft_collector and then needs the addresses of Resource
  # Manager, which only the discovery worker may reach.
  validation {
    condition = (
      var.discovery_optional_providers.microsoft_azure ?
      var.discovery_optional_providers.microsoft_collector != "" &&
      length(var.discovery_optional_providers.azure_egress_cidrs) >= 1 && length(var.discovery_optional_providers.azure_egress_cidrs) <= 16 && length(distinct(var.discovery_optional_providers.azure_egress_cidrs)) == length(var.discovery_optional_providers.azure_egress_cidrs) && alltrue([
        for cidr in var.discovery_optional_providers.azure_egress_cidrs : can(cidrhost(cidr, 0)) && "${cidrhost(cidr, 0)}/${split("/", cidr)[1]}" == cidr && cidr != "0.0.0.0/0" && cidr != "::/0"
      ]) :
      length(var.discovery_optional_providers.azure_egress_cidrs) == 0
    )
    error_message = "microsoft_azure needs microsoft_collector and one to 16 distinct canonical non-global azure_egress_cidrs; without it azure_egress_cidrs is empty."
  }
  # The agents of an Azure AI Foundry project are listed on the project's own
  # endpoint (<account>.services.ai.azure.com), which is not Resource Manager.
  # Its addresses are optional, valid only with microsoft_azure, and admitted
  # for the discovery worker only. Without them the collector records the
  # agents of an account as not listed.
  validation {
    condition = (
      length(var.discovery_optional_providers.azure_foundry_egress_cidrs) == 0 ||
      var.discovery_optional_providers.microsoft_azure &&
      length(var.discovery_optional_providers.azure_foundry_egress_cidrs) <= 16 && length(distinct(var.discovery_optional_providers.azure_foundry_egress_cidrs)) == length(var.discovery_optional_providers.azure_foundry_egress_cidrs) && alltrue([
        for cidr in var.discovery_optional_providers.azure_foundry_egress_cidrs : can(cidrhost(cidr, 0)) && "${cidrhost(cidr, 0)}/${split("/", cidr)[1]}" == cidr && cidr != "0.0.0.0/0" && cidr != "::/0"
      ])
    )
    error_message = "azure_foundry_egress_cidrs needs microsoft_azure and holds at most 16 distinct canonical non-global ranges."
  }
}

variable "kubernetes_connector_egress_cidrs" {
  description = "Exact canonical customer Kubernetes API CIDRs admitted by both the runtime dialer and NetworkPolicy."
  type        = list(string)
  default     = ["203.0.113.0/28"]
  validation {
    condition = length(var.kubernetes_connector_egress_cidrs) >= 1 && length(var.kubernetes_connector_egress_cidrs) <= 16 && length(distinct(var.kubernetes_connector_egress_cidrs)) == length(var.kubernetes_connector_egress_cidrs) && alltrue([
      for cidr in var.kubernetes_connector_egress_cidrs : can(cidrhost(cidr, 0)) && "${cidrhost(cidr, 0)}/${split("/", cidr)[1]}" == cidr && cidr != "0.0.0.0/0" && cidr != "::/0"
    ])
    error_message = "kubernetes_connector_egress_cidrs must contain one to 16 distinct canonical non-global CIDRs."
  }
}

variable "finding_ticket_egress_cidrs" {
  description = "Exact canonical public webhook CIDRs admitted by both the ticket dialer and API NetworkPolicy."
  type        = list(string)
  default     = ["192.0.2.64/28"]
  validation {
    condition = length(var.finding_ticket_egress_cidrs) >= 1 && length(var.finding_ticket_egress_cidrs) <= 16 && length(distinct(var.finding_ticket_egress_cidrs)) == length(var.finding_ticket_egress_cidrs) && alltrue([
      for cidr in var.finding_ticket_egress_cidrs : can(cidrhost(cidr, 0)) && "${cidrhost(cidr, 0)}/${split("/", cidr)[1]}" == cidr && tonumber(split("/", cidr)[1]) >= 16 && !can(regex("^(?:0|10|127|169\\.254|172\\.(?:1[6-9]|2[0-9]|3[01])|192\\.168|22[4-9]|23[0-9]|24[0-9]|25[0-5])\\.", cidr))
    ])
    error_message = "finding_ticket_egress_cidrs must contain one to 16 distinct canonical public IPv4 CIDRs at /16 or narrower."
  }
}

variable "endpoint_public_access" {
  description = "Whether the EKS API has a public endpoint; production must remain false."
  type        = bool
  default     = false
  validation {
    condition     = var.environment != "production" || !var.endpoint_public_access
    error_message = "production EKS API access must remain private."
  }
}

variable "node_desired_size" {
  type    = number
  default = 1
}
variable "node_min_size" {
  type    = number
  default = 1
}
variable "node_max_size" {
  type    = number
  default = 2
}
variable "node_instance_types" {
  type    = list(string)
  default = ["m7i.large"]
}
variable "opensearch_instance_type" {
  type    = string
  default = "t3.small.search"
}
variable "opensearch_instance_count" {
  type    = number
  default = 2
}
variable "opensearch_volume_size" {
  type    = number
  default = 20
}
variable "evidence_retention_days" {
  type    = number
  default = 90
}
variable "attack_lab_namespace" {
  type    = string
  default = "zasp-attack-lab"
  validation {
    condition     = var.attack_lab_namespace == "zasp-attack-lab"
    error_message = "Attack Lab identity and scheduling require the isolated zasp-attack-lab namespace."
  }
}

variable "evidence_encryption" {
  description = "Encryption for new writes to evidence, telemetry, tests and exports. Keep the historical KMS key for pinned reads."
  type        = string
  default     = "provider-managed"
  nullable    = false
  validation {
    condition     = contains(["aws-kms", "provider-managed"], var.evidence_encryption)
    error_message = "evidence_encryption must be aws-kms or provider-managed."
  }
}

variable "queue_encryption" {
  description = "Encryption for all new job messages, including their dead-letter queues."
  type        = string
  default     = "provider-managed"
  nullable    = false
  validation {
    condition     = contains(["aws-kms", "provider-managed"], var.queue_encryption)
    error_message = "queue_encryption must be aws-kms or provider-managed."
  }
}

variable "runtime_cache_kms_key_arn" {
  description = "Optional dedicated key for runtime cache envelope encryption instead of OpenBao Transit."
  type        = string
  default     = ""
  nullable    = false
  validation {
    condition     = var.runtime_cache_kms_key_arn == "" || can(regex("^arn:aws:kms:${var.region}:${var.account_id}:key/[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$", var.runtime_cache_kms_key_arn))
    error_message = "Select a regional, same-account KMS key ARN for the runtime cache."
  }
}
