{{- define "zasp.queueEncryption" -}}
{{- if not (has .Values.global.queueEncryption (list "provider-managed" "aws-kms")) -}}{{ fail "invalid global.queueEncryption" }}{{- end -}}
- { name: ZASP_QUEUE_ENCRYPTION, value: {{ .Values.global.queueEncryption | quote }} }
{{- end -}}

{{- define "zasp.storageEncryption" -}}
{{- if not (has .mode (list "provider-managed" "aws-kms")) -}}{{ fail "invalid storage encryption" }}{{- end -}}
{{- if and (eq .mode "aws-kms") (not .key) -}}{{ fail "KMS encryption requires a key ARN" }}{{- end -}}
- { name: ZASP_EVIDENCE_ENCRYPTION, value: {{ .mode | quote }} }
- { name: {{ .name | default "ZASP_EVIDENCE_KMS_KEY_ARN" }}, value: {{ .key | quote }} }
{{- end -}}
