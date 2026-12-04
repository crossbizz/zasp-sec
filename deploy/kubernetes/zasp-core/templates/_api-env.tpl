{{- define "core.apiEnv" -}}
{{ include "core.databaseProviderEnv" . }}
- { name: ZASP_ENVIRONMENT, value: production }
- { name: ZASP_DEPLOYMENT_MODE, value: saas }
- { name: ZASP_PUBLIC_ORIGIN, value: {{ .Values.publicOrigin | quote }} }
- { name: ZASP_PRODUCT_LISTEN_ADDRESS, value: ":8080" }
- { name: ZASP_INTERNAL_LISTEN_ADDRESS, value: ":8081" }
- { name: ZASP_COOKIE_SECURE, value: "true" }
- { name: ZASP_PROVIDER_TIMEOUT, value: 5s }
- { name: ZASP_SHUTDOWN_TIMEOUT, value: 15s }
- { name: ZASP_READINESS_INTERVAL, value: 5s }
- { name: ZASP_READINESS_MAX_INTERVAL, value: 1m }
- { name: ZASP_REQUEST_RATE_PER_SECOND, value: "100" }
- { name: ZASP_REQUEST_BURST, value: "200" }
- { name: ZASP_REQUEST_TIMEOUT, value: 10s }
- { name: ZASP_DISCOVERY_SAAS_COLLECTOR_VERSION, value: collector_v1 }
- { name: ZASP_STYTCH_BASE_URL, value: "https://api.stytch.com" }
- { name: ZASP_STYTCH_AUTHORIZE_URL, value: "https://api.stytch.com/v1/b2b/public/oauth/google/start" }
- { name: ZASP_CONNECTOR_WEB_IDENTITY_TOKEN_FILE, value: /var/run/secrets/eks.amazonaws.com/serviceaccount/token }
- { name: ZASP_NANGO_BASE_URL, value: "https://nango.connectors.svc.cluster.local:8443" }
- { name: ZASP_NANGO_SERVICE_SECRET_REFERENCE, value: "ref:nango/service-key-0001" }
- { name: ZASP_NANGO_ENVIRONMENT, value: prod }
- { name: SSL_CERT_DIR, value: "/etc/ssl/certs:/var/run/secrets/zasp-nango/ca:/var/run/secrets/zasp-db" }
- { name: PGSSLROOTCERT, value: /var/run/secrets/zasp-db/ca.crt }
- { name: ZASP_POLICY_HISTORY_ENDPOINT, value: "https://opensearch.opensearch.svc.cluster.local:9200" }
- { name: ZASP_POLICY_HISTORY_INDEX, value: zasp-runtime-events-v1 }
- { name: ZASP_RUNTIME_SESSION_INDEX, value: zasp-runtime-sessions-v2 }
- { name: ZASP_OPENSEARCH_AUTH_MODE, value: mtls }
- { name: ZASP_RUNTIME_SERVICES_ENABLED, value: "true" }
- { name: ZASP_RUNTIME_SERVICES_TIMEOUT, value: 10s }
- { name: ZASP_TEMPORAL_TLS_CA_FILE, value: /var/run/secrets/runtime-services/temporal-ca.crt }
- { name: ZASP_TEMPORAL_TLS_CERT_FILE, value: /var/run/secrets/runtime-services/temporal-client.crt }
- { name: ZASP_TEMPORAL_TLS_KEY_FILE, value: /var/run/secrets/runtime-services/temporal-client.key }
- { name: ZASP_OPENFGA_TLS_CA_FILE, value: /var/run/secrets/runtime-services/openfga-ca.crt }
- { name: ZASP_OPENFGA_TOKEN_FILE, value: /var/run/secrets/runtime-services/openfga-token }
- { name: ZASP_APPROVAL_MAINTENANCE_KEY_FILE, value: /var/run/zasp-approval-maintenance/delivery.key }
- { name: ZASP_DEPLOYMENT_ADMIN_ID, value: {{ .Values.installationID | quote }} }
- { name: ZASP_DEPLOYMENT_ADMIN_PASSWORD_FILE, value: /var/run/secrets/zasp-deployment-admin/password }
- { name: ZASP_DEPLOYMENT_ADMIN_DSN_FILE, value: /var/run/secrets/zasp-deployment-admin/database-url }
- name: ZASP_DEPLOYMENT_ADMIN_INITIAL_POINTERS
  value: '{"nango":{"api_url":"https://nango.connectors.svc.cluster.local:8443","dashboard_url":"https://nango.connectors.svc.cluster.local:18443"},"opensearch":{"api_url":"https://opensearch.opensearch.svc.cluster.local:9200"}}'
{{- range $key := list
    "ZASP_POSTGRES_DSN" "ZASP_SECURITY_AGENT_POSTGRES_DSN" "ZASP_STYTCH_PROJECT_ID" "ZASP_STYTCH_SECRET"
    "ZASP_STYTCH_WEBHOOK_SECRET" "ZASP_STYTCH_PUBLIC_TOKEN" "ZASP_STYTCH_ORGANIZATION_ID" "ZASP_WORKFLOW_SIGNING_KEY"
    "ZASP_TOKEN_REVEAL_KEY" "ZASP_TRUSTED_PROXY_CIDRS" "ZASP_CONNECTOR_AWS_REGION" "ZASP_CONNECTOR_ROLE_ARN"
    "ZASP_CONNECTOR_KMS_KEY_ARN" "ZASP_CONNECTOR_SECRET_PREFIX" "ZASP_AWS_CUSTOMER_ROLE_PREFIXES" "ZASP_AWS_CUSTOMER_ROLE_ARNS"
    "ZASP_GITHUB_CLIENT_ID" "ZASP_GITHUB_CLIENT_SECRET_REFERENCE" "ZASP_GITHUB_APP_ID" "ZASP_GITHUB_PRIVATE_KEY_REFERENCE"
    "ZASP_OKTA_CLIENT_ID" "ZASP_OKTA_CLIENT_SECRET_REFERENCE" "ZASP_DISCOVERY_PARSER_VERSION" "ZASP_DISCOVERY_TOOL_VERSION"
    "ZASP_FINDING_TICKET_EGRESS_CIDRS" "ZASP_KUBERNETES_EGRESS_CIDRS"
    "ZASP_TEMPORAL_ADDRESS" "ZASP_TEMPORAL_NAMESPACE" "ZASP_TEMPORAL_TASK_QUEUE" "ZASP_TEMPORAL_DISCOVERY_TASK_QUEUE"
    "ZASP_OPENFGA_URL" "ZASP_OPENFGA_STORE_ID" "ZASP_OPENFGA_MODEL_ID"
    "ZASP_APPROVAL_MAINTENANCE_PROFILE_CHECKSUM" "ZASP_APPROVAL_MAINTENANCE_POSTGRES_DSN" }}
- name: {{ $key }}
  valueFrom: { secretKeyRef: { name: zasp-core-api-runtime, key: {{ $key }} } }
{{- end }}
{{- end -}}
