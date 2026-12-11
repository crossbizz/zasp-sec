{{- define "zasp.name" -}}
{{- .Release.Name | trunc 52 | trimSuffix "-" -}}
{{- end -}}

{{- define "zasp.labels" -}}
app.kubernetes.io/name: zasp
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version }}
{{- end -}}

{{- define "zasp.selector" -}}
app.kubernetes.io/name: zasp
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{/* On --reuse-values, Helm can supply the previous chart's defaults. */}}
{{- define "zasp.searchDataEnabled" -}}
{{- $node := (.Values.opensearch | default dict).dataNode | default dict -}}
{{- if and (hasKey $node "enabled") (not (kindIs "bool" $node.enabled)) -}}
{{- fail "opensearch.dataNode.enabled must be a boolean" -}}
{{- end -}}
{{- if $node.enabled }}true{{ end -}}
{{- end -}}

{{- define "zasp.searchMode" -}}
{{- $search := .Values.opensearch | default dict -}}
{{- $mode := $search.mode | default "embedded" -}}
{{- if not (has $mode (list "embedded" "prepare" "dedicated")) -}}
{{- fail "opensearch.mode must be embedded, prepare or dedicated" -}}
{{- end -}}
{{- if and (ne $mode "embedded") (not (include "zasp.searchDataEnabled" .)) -}}
{{- fail "dedicated OpenSearch requires opensearch.dataNode.enabled and its existing PVC-backed peer" -}}
{{- end -}}
{{- $mode -}}
{{- end -}}

{{- define "zasp.searchNodeSelector" -}}
{{- $host := required "opensearch.dataNode.nodeHostname must identify the primary's node" .Values.opensearch.dataNode.nodeHostname -}}
{{- if not (regexMatch "^[a-z0-9]([-a-z0-9.]{0,61}[a-z0-9])?$" $host) -}}
{{- fail "opensearch.dataNode.nodeHostname must be a valid Kubernetes hostname label" -}}
{{- end -}}
{{- $selector := deepCopy (.Values.nodeSelector | default dict) -}}
{{- if and (hasKey $selector "kubernetes.io/hostname") (ne (get $selector "kubernetes.io/hostname") $host) -}}
{{- fail "opensearch.dataNode.nodeHostname conflicts with the application's nodeSelector" -}}
{{- end -}}
{{- $_ := set $selector "kubernetes.io/hostname" $host -}}
{{- toYaml $selector -}}
{{- end -}}

{{/* The public origin, validated the way the product validates it. */}}
{{- define "zasp.origin" -}}
{{- $origin := required "publicOrigin is required, for example https://zasp.example.test:8443" .Values.publicOrigin -}}
{{- if not (regexMatch "^https://[a-z0-9]([a-z0-9.-]*[a-z0-9])?(:[0-9]{1,5})?$" $origin) -}}
{{- fail "publicOrigin must be https://<host>[:port], lower case, with no path" -}}
{{- end -}}
{{- $host := include "zasp.host" . -}}
{{- if or (eq $host "localhost") (hasSuffix ".localhost" $host) (hasSuffix ".local" $host) (regexMatch "^[0-9.]+$" $host) -}}
{{- fail "publicOrigin must not be localhost, *.localhost, *.local or an IP address: the connector sign-in callbacks refuse those hosts" -}}
{{- end -}}
{{- $origin -}}
{{- end -}}

{{- define "zasp.host" -}}
{{- regexReplaceAll ":[0-9]+$" (trimPrefix "https://" (.Values.publicOrigin | default "")) "" -}}
{{- end -}}

{{- define "zasp.secretName" -}}
{{- .Values.secrets.existingSecret | default (printf "%s-secrets" (include "zasp.name" .)) -}}
{{- end -}}

{{- define "zasp.databaseProvider" -}}
{{- $provider := .Values.database.provider -}}
{{- if and (not $provider) (kindIs "bool" .Values.database.external.enabled) -}}
{{- $provider = "postgres" -}}
{{- end -}}
{{- $provider = default "supabase" $provider -}}
{{- if not (has $provider (list "supabase" "neon" "postgres")) -}}
{{- fail "database.provider must be supabase, neon or postgres" -}}
{{- end -}}
{{- $provider -}}
{{- end -}}

{{- define "zasp.databaseMode" -}}
{{- if and (not .Values.database.provider) (kindIs "bool" .Values.database.external.enabled) -}}
{{- ternary "external" "pod" .Values.database.external.enabled -}}
{{- else if or (ne (include "zasp.databaseProvider" .) "postgres") .Values.database.external.enabled .Values.database.external.host -}}
external
{{- else -}}
pod
{{- end -}}
{{- end -}}

{{- define "zasp.consoleSecret" -}}{{ .Values.deploymentAdmin.existingSecret | default (printf "%s-deployment-admin" (include "zasp.name" .)) }}{{- end -}}

{{- define "zasp.nangoName" -}}{{ printf "%s-nango" (include "zasp.name" .) }}{{- end -}}
{{- define "zasp.nangoSecret" -}}{{ .Values.nango.existingSecret | default (include "zasp.nangoName" .) }}{{- end -}}
{{- define "zasp.nangoURL" -}}{{ printf "http://%s.%s.svc.cluster.local:3003" (include "zasp.nangoName" .) .Release.Namespace }}{{- end -}}

{{- define "zasp.nangoAWSRoles" -}}
{{- $aws := .Values.nango.aws | default dict -}}
{{- $roles := list "arn:aws:iam::000000000000:role/zasp-reference/customer-read" -}}
{{- $prefixes := list "arn:aws:iam::000000000000:role/zasp-reference/" -}}
{{- range $role := $aws.roleARNs -}}
{{- $prefix := regexReplaceAll "[^/]+$" (toString $role) "" -}}
{{- if not (and (kindIs "string" $role) (regexMatch "^arn:aws:iam::[0-9]{12}:role/[A-Za-z0-9+=,.@_/-]{1,128}$" (toString $role)) (regexMatch "^arn:aws:iam::[0-9]{12}:role/[A-Za-z0-9+=,.@_/-]{1,120}/$" $prefix) (ne $prefix $role)) -}}
{{- fail "nango.aws.roleARNs must contain IAM role ARNs with a named role path" -}}
{{- end -}}
{{- $roles = append $roles $role -}}
{{- $prefixes = append $prefixes $prefix -}}
{{- end -}}
{{- if gt (len $roles) 64 -}}
{{- fail "nango.aws.roleARNs can contain at most 63 additional roles" -}}
{{- end -}}
- { name: ZASP_AWS_CUSTOMER_ROLE_ARNS, value: {{ uniq $roles | toJson | quote }} }
- { name: ZASP_AWS_CUSTOMER_ROLE_PREFIXES, value: {{ uniq $prefixes | toJson | quote }} }
{{- end -}}

{{/*
One container that runs a process of files/entrypoint.sh.
Arguments: root, name, image, args (list).
*/}}
{{- define "zasp.process" -}}
- name: {{ .name }}
  image: {{ .image | quote }}
  imagePullPolicy: {{ .root.Values.images.pullPolicy }}
  command: ["/bin/sh", "/zasp/config/entrypoint.sh"]
  args: {{ toJson .args }}
  envFrom:
    - configMapRef: { name: {{ include "zasp.name" .root }}-settings }
  {{- $nangoClient := and .root.Values.nango.enabled (has .name (list "api" "worker-discovery")) }}
  {{- $console := and (eq .name "api") .root.Values.deploymentAdmin.enabled }}
  {{- $posthog := and (eq .name "api") .root.Values.posthog.enabled }}
  {{- $github := .root.Values.githubDiscovery | default dict }}
  {{- $githubClient := and $github.appSlug (has .name (list "api" "worker-discovery")) }}
  {{- $githubWebhook := and $githubClient (eq .name "api") $github.installationWebhookSecret }}
  {{- if or $nangoClient $console $posthog $githubClient }}
  env:
    {{- if $githubClient }}
    - { name: ZASP_GITHUB_APP_ID, value: {{ $github.appID | quote }} }
    - { name: ZASP_GITHUB_PRIVATE_KEY_FILE, value: /var/run/secrets/zasp-github-discovery/app-private-key }
    {{- if eq .name "api" }}
    - { name: ZASP_GITHUB_CLIENT_ID, value: {{ $github.clientID | quote }} }
    - { name: ZASP_GITHUB_CLIENT_SECRET_FILE, value: /var/run/secrets/zasp-github-discovery/client-secret }
    - { name: ZASP_GITHUB_NANGO_APP_SLUG, value: {{ $github.appSlug | quote }} }
    {{- if $githubWebhook }}
    - { name: ZASP_GITHUB_WEBHOOK_SECRET_FILE, value: /var/run/secrets/zasp-github-webhook/webhook-secret }
    {{- end }}
    {{- end }}
    {{- end }}
    {{- if $posthog }}
    - { name: ZASP_POSTHOG_HOST, value: {{ required "posthog.host is required" .root.Values.posthog.host | quote }} }
    - name: ZASP_POSTHOG_PROJECT_KEY
      valueFrom: { secretKeyRef: { name: {{ required "posthog.existingSecret is required" .root.Values.posthog.existingSecret | quote }}, key: project-key } }
    - { name: ZASP_POSTHOG_ERROR_TRACKING, value: {{ .root.Values.posthog.errorTracking | quote }} }
    {{- if eq (toString .root.Values.posthog.browserEnabled) "true" }}
    - { name: ZASP_POSTHOG_BROWSER_ENABLED, value: "true" }
    - { name: ZASP_POSTHOG_REPLAY_SAMPLE_RATE, value: {{ .root.Values.posthog.replaySampleRate | quote }} }
    - { name: ZASP_POSTHOG_FEATURE_FLAGS, value: {{ .root.Values.posthog.featureFlags | quote }} }
    {{- end }}
    {{- end }}
    {{- if $console }}
    - { name: ZASP_DEPLOYMENT_ADMIN_ID, value: {{ .root.Values.deploymentAdmin.id | default (include "zasp.host" .root) | quote }} }
    - { name: ZASP_DEPLOYMENT_ADMIN_PASSWORD_FILE, value: "/var/run/secrets/zasp-deployment-admin/password" }
    - { name: ZASP_DEPLOYMENT_ADMIN_DSN, value: "postgres://zasp_console@127.0.0.1:5432/zasp_console?sslmode=disable" }
    {{- $nango := dict }}
    {{- if .root.Values.nango.enabled }}
    {{- $nango = dict "api_url" (include "zasp.nangoURL" .root) "dashboard_url" "http://127.0.0.1:3003" }}
    {{- end }}
    - { name: ZASP_DEPLOYMENT_ADMIN_INITIAL_POINTERS, value: {{ dict "nango" $nango "opensearch" (dict "api_url" "http://127.0.0.1:9200") | toJson | quote }} }
    {{- end }}
    {{- if $nangoClient }}
    - { name: ZASP_DISCOVERY_SAAS_COLLECTOR_VERSION, value: "collector_v1" }
    - { name: ZASP_NANGO_BASE_URL, value: {{ include "zasp.nangoURL" .root | quote }} }
    - { name: ZASP_NANGO_ENVIRONMENT, value: "prod" }
    - { name: ZASP_NANGO_SERVICE_SECRET_REFERENCE, value: "ref:nango/service-key-0001" }
    {{- if eq .name "api" }}
    {{- include "zasp.nangoAWSRoles" .root | nindent 4 }}
    {{- end }}
    {{- end }}
  {{- end }}
  securityContext:
    allowPrivilegeEscalation: false
    capabilities: { drop: [ALL] }
  {{- with (index .root.Values.resources .name) }}
  resources: {{ toJson . }}
  {{- end }}
  volumeMounts:
    {{- if $githubClient }}
    - { name: {{ ternary "github-discovery-api-credentials" "github-discovery-worker-credentials" (eq .name "api") }}, mountPath: /var/run/secrets/zasp-github-discovery/app-private-key, subPath: app-private-key, readOnly: true }
    {{- if eq .name "api" }}
    - { name: github-discovery-api-credentials, mountPath: /var/run/secrets/zasp-github-discovery/client-secret, subPath: client-secret, readOnly: true }
    {{- end }}
    {{- end }}
    {{- if $githubWebhook }}
    - { name: github-installation-webhook, mountPath: /var/run/secrets/zasp-github-webhook, readOnly: true }
    {{- end }}
    {{- if $console }}
    - { name: deployment-admin, mountPath: /var/run/secrets/zasp-deployment-admin, readOnly: true }
    {{- end }}
    {{- if $nangoClient }}
    - { name: nango-client, mountPath: /var/run/secrets/zasp-nango, readOnly: true }
    {{- end }}
    - { name: config, mountPath: /zasp/config, readOnly: true }
    - { name: run, mountPath: /run/zasp }
    - { name: data, mountPath: /var/lib/zasp, subPath: state }
    - { name: identity-token, mountPath: /var/run/secrets/eks.amazonaws.com/serviceaccount, readOnly: true }
    - { name: security-agent, mountPath: /var/run/secrets/zasp-security-agent }
    - { name: security-agent-action, mountPath: /var/run/secrets/zasp-security-agent-action }
    - { name: policy-verifier, mountPath: /var/run/zasp-policy-verifier }
    - { name: neo4j-tls, mountPath: /zasp/neo4j-tls, readOnly: true }
{{- end -}}
