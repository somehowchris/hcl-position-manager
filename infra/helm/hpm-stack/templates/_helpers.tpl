{{/*
Common Helm template helpers for HCL Position Manager (hpm-stack).
Enforces Kubernetes PodSecurity `restricted`, UID 65532, read-only rootfs, and zero privilege escalation.
*/}}

{{- define "hpm-stack.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "hpm-stack.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "hpm-stack.labels" -}}
helm.sh/chart: {{ include "hpm-stack.chart" . }}
app.kubernetes.io/part-of: hpm-stack
app.kubernetes.io/managed-by: {{ .Release.Service }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- if .Chart.AppVersion }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end }}
{{- end -}}

{{- define "hpm-stack.componentLabels" -}}
app.kubernetes.io/name: {{ .component }}
app.kubernetes.io/component: {{ .component }}
app.kubernetes.io/instance: {{ .root.Release.Name }}
app.kubernetes.io/part-of: hpm-stack
app.kubernetes.io/managed-by: {{ .root.Release.Service }}
helm.sh/chart: {{ include "hpm-stack.chart" .root }}
{{- if .root.Chart.AppVersion }}
app.kubernetes.io/version: {{ .root.Chart.AppVersion | quote }}
{{- end }}
{{- end -}}

{{- define "hpm-stack.selectorLabels" -}}
app.kubernetes.io/name: {{ .component }}
app.kubernetes.io/instance: {{ .root.Release.Name }}
{{- end -}}

{{- define "hpm-stack.sessionSecretName" -}}
{{- if .Values.auth.existingSecret -}}
{{ .Values.auth.existingSecret }}
{{- else -}}
hpm-session
{{- end -}}
{{- end -}}

{{/*
Optional per-upstream method override for eRPC. `excludeMethods` (values.yaml) only removes entries from
the shared allowlist, so an upstream can never allow more than upstreamDefaults does.
*/}}
{{- define "hpm-stack.erpcUpstreamMethods" -}}
{{- $exclude := .exclude -}}
allowMethods:
{{- range .allow }}
{{- if not (has . $exclude) }}
  - {{ . | quote }}
{{- end }}
{{- end }}
ignoreMethods:
{{- range .ignore }}
  - {{ . | quote }}
{{- end }}
{{- end -}}

{{- define "hpm-stack.podSecurityContext" -}}
runAsNonRoot: true
runAsUser: 65532
runAsGroup: 65532
fsGroup: 65532
fsGroupChangePolicy: OnRootMismatch
seccompProfile:
  type: RuntimeDefault
{{- end -}}

{{- define "hpm-stack.containerSecurityContext" -}}
allowPrivilegeEscalation: false
readOnlyRootFilesystem: true
runAsNonRoot: true
runAsUser: 65532
runAsGroup: 65532
capabilities:
  drop:
    - ALL
seccompProfile:
  type: RuntimeDefault
{{- end -}}
