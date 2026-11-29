{{/* Hash only this relay's configuration, independently of application image and chart labels. */}}
{{- define "zasp.searchProxyChecksum" -}}
{{- $config := include (print .root.Template.BasePath "/opensearch-proxy.yaml") .root | fromYaml -}}
{{- index $config.data .key | sha256sum -}}
{{- end -}}

{{- define "zasp.searchProxyVolumes" -}}
- name: search-proxy
  configMap:
    name: {{ .root.Release.Name }}-opensearch-proxy
    items: [{key: {{ ternary "client.cfg" "server.cfg" .client }}, path: {{ ternary "client.cfg" "server.cfg" .client }}}]
- name: search-tls
  secret:
    secretName: {{ .root.Release.Name }}-opensearch-{{ ternary "client" "server" .client }}-tls
    defaultMode: 0440
    items: [{key: ca.crt, path: ca.crt}, {key: tls.pem, path: tls.pem}]
{{- end -}}

{{- define "zasp.searchProxy" -}}
- name: {{ ternary "search-client" "search-tls" .client }}
  image: docker.io/library/haproxy:3.2.27-alpine@sha256:7816a9801a6846b912bc37e48529808e2fa87c3c47992441940f68e393ebcfeb
  imagePullPolicy: {{ .root.Values.images.pullPolicy }}
  command: [haproxy, -W, -db, -f, {{ ternary "/proxy/client.cfg" "/proxy/server.cfg" .client | quote }}]
  {{- if .client }}
  restartPolicy: Always
  startupProbe:
    exec:
      command: [sh, -ec, 'wget -q -T 4 -O - "http://127.0.0.1:9200/_cluster/health?wait_for_status=yellow&timeout=2s" | grep -Eq ''"status":"(yellow|green)"''']
    timeoutSeconds: 6
    periodSeconds: 5
    failureThreshold: 60
  {{- else }}
  ports: [{name: search-tls, protocol: TCP, containerPort: 9443}]
  readinessProbe:
    tcpSocket: {port: search-tls}
    timeoutSeconds: 3
    periodSeconds: 5
  {{- end }}
  securityContext:
    runAsNonRoot: true
    runAsUser: 1000
    runAsGroup: 1000
    readOnlyRootFilesystem: true
    allowPrivilegeEscalation: false
    capabilities: {drop: [ALL]}
    seccompProfile: {type: RuntimeDefault}
    {{- with .root.Values.opensearch.dataNode.appArmorProfile }}
    appArmorProfile: {{- toYaml . | nindent 6 }}
    {{- end }}
  resources:
    requests: {cpu: 10m, memory: 16Mi}
    limits: {cpu: 200m, memory: 64Mi}
  volumeMounts:
    - {name: search-proxy, mountPath: /proxy, readOnly: true}
    - {name: search-tls, mountPath: /tls, readOnly: true}
{{- end -}}
