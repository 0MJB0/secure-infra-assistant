{{- define "sia.labels" -}}
app.kubernetes.io/name: {{ .name }}
app.kubernetes.io/part-of: secure-infra-assistant
{{- end -}}

{{- define "sia.selector" -}}
app.kubernetes.io/name: {{ .name }}
{{- end -}}

{{/* Restricted pod-security baseline for every container. */}}
{{- define "sia.containerSecurity" -}}
securityContext:
  allowPrivilegeEscalation: false
  capabilities: {drop: [ALL]}
  runAsNonRoot: true
  seccompProfile: {type: RuntimeDefault}
{{- end -}}
