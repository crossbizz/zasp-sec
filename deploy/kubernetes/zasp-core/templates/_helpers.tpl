{{- define "core.selectors" -}}
app.kubernetes.io/instance: zasp-core
app.kubernetes.io/component: {{ . }}
{{- end -}}

{{- define "core.labels" -}}
{{ include "core.selectors" . }}
app.kubernetes.io/name: zasp-core-{{ . }}
app.kubernetes.io/managed-by: Helm
{{- end -}}

{{- define "core.security" -}}
allowPrivilegeEscalation: false
readOnlyRootFilesystem: true
runAsNonRoot: true
capabilities: { drop: [ALL] }
{{- end -}}

{{- define "core.limits" -}}
requests: { cpu: 100m, memory: 128Mi, ephemeral-storage: 16Mi }
limits: { cpu: "1", memory: 768Mi, ephemeral-storage: 128Mi }
{{- end -}}
