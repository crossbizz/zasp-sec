{{- define "core.ingestEnv" -}}
{{ include "core.databaseProviderEnv" . }}
{{- if .Values.ingress.enabled }}
- name: ZASP_EVENT_INGEST_PROXY_CIDRS
  valueFrom: { secretKeyRef: { name: zasp-core-api-runtime, key: ZASP_TRUSTED_PROXY_CIDRS } }
{{- end }}
- { name: ZASP_RUNTIME_DATABASE_PROFILE, value: canonical61-temporal78-authorization79-80-runtime-v1 }
- { name: ZASP_RUNTIME_INGEST_SCHEMA, value: runtime-event-v2 }
- { name: PGSSLROOTCERT, value: /var/run/secrets/zasp-db/ca.crt }
- { name: ZASP_EVENT_INGEST_WEB_IDENTITY_TOKEN_FILE, value: /var/run/secrets/eks.amazonaws.com/serviceaccount/token }
- { name: ZASP_EVENT_INGEST_MAX_BYTES, value: "67108864" }
- { name: ZASP_EVENT_INGEST_OPERATION_TIMEOUT, value: 10s }
- { name: ZASP_EVENT_INGEST_SHUTDOWN_TIMEOUT, value: 15s }
- { name: ZASP_EVENT_INGEST_RECONCILIATION_INTERVAL, value: 1s }
- name: ZASP_EVENT_INGEST_RECONCILER_ID
  valueFrom: { fieldRef: { fieldPath: metadata.name } }
{{- range $key := list "ZASP_DATABASE_URL" "ZASP_AWS_REGION" "ZASP_EVENT_INGEST_ROLE_ARN" "ZASP_RUNTIME_RAW_BUCKET" "ZASP_RUNTIME_RAW_BUCKET_OWNER" }}
- name: {{ $key }}
  valueFrom: { secretKeyRef: { name: zasp-core-event-ingest-runtime, key: {{ $key }} } }
{{- end }}
{{- range $key := list "ZASP_EVIDENCE_ENCRYPTION" "ZASP_RUNTIME_RAW_KMS_KEY_ARN" }}
- name: {{ $key }}
  valueFrom: { secretKeyRef: { name: zasp-core-event-ingest-runtime, key: {{ $key }}, optional: true } }
{{- end }}
{{- end -}}
