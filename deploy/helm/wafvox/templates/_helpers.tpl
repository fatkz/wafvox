{{- define "wafvox.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 40 | trimSuffix "-" -}}
{{- end -}}

{{- define "wafvox.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 40 | trimSuffix "-" -}}
{{- else -}}
{{- $name := default .Chart.Name .Values.nameOverride -}}
{{- if contains $name .Release.Name -}}
{{- .Release.Name | trunc 40 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name $name | trunc 40 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "wafvox.component" -}}
{{- $override := get .root.Values.serviceNames .name | default "" -}}
{{- if $override -}}
{{- $override -}}
{{- else -}}
{{- printf "%s-%s" (include "wafvox.fullname" .root) .name -}}
{{- end -}}
{{- end -}}

{{- define "wafvox.selector" -}}
app.kubernetes.io/name: {{ include "wafvox.name" .root }}
app.kubernetes.io/instance: {{ .root.Release.Name }}
app.kubernetes.io/component: {{ .name }}
{{- end -}}

{{- define "wafvox.labels" -}}
helm.sh/chart: {{ printf "%s-%s" .root.Chart.Name .root.Chart.Version | replace "+" "_" }}
app.kubernetes.io/managed-by: {{ .root.Release.Service }}
app.kubernetes.io/version: {{ .root.Chart.AppVersion | quote }}
app.kubernetes.io/part-of: {{ include "wafvox.name" .root }}
{{ include "wafvox.selector" . }}
{{- with .root.Values.commonLabels }}
{{ toYaml . }}
{{- end }}
{{- end -}}

{{- define "wafvox.image" -}}
{{- $tag := .tag | default "" | toString -}}
{{- $digest := .digest | default "" -}}
{{- if and (not $tag) (not $digest) -}}
{{- fail (printf "image %s needs a tag or a digest" .repository) -}}
{{- end -}}
{{- if eq $tag "latest" -}}
{{- fail (printf "image %s must not use the latest tag" .repository) -}}
{{- end -}}
{{- .repository -}}
{{- if $tag -}}:{{ $tag }}{{- end -}}
{{- if $digest -}}@{{ $digest }}{{- end -}}
{{- end -}}

{{- define "wafvox.secretName" -}}
{{- if .value -}}
{{- .value -}}
{{- else -}}
{{- printf "%s-%s" (include "wafvox.fullname" .root) .suffix -}}
{{- end -}}
{{- end -}}

{{- define "wafvox.podSecurity" -}}
runAsNonRoot: true
runAsUser: {{ .uid }}
runAsGroup: {{ .gid }}
fsGroup: {{ .gid }}
fsGroupChangePolicy: OnRootMismatch
seccompProfile:
  type: RuntimeDefault
{{- end -}}

{{- define "wafvox.containerSecurity" -}}
allowPrivilegeEscalation: false
privileged: false
readOnlyRootFilesystem: true
capabilities:
  drop:
    - ALL
{{- end -}}

{{- define "wafvox.podMeta" -}}
labels:
  {{- include "wafvox.selector" .ctx | nindent 2 }}
  {{- with .ctx.root.Values.commonLabels }}
  {{- toYaml . | nindent 2 }}
  {{- end }}
  {{- with .settings.podLabels }}
  {{- toYaml . | nindent 2 }}
  {{- end }}
{{- $annotations := dict -}}
{{- if .ctx.root.Values.rolloutToken -}}
{{- $_ := set $annotations "rollout/token" (.ctx.root.Values.rolloutToken | toString) -}}
{{- end -}}
{{- $annotations = merge $annotations (.settings.podAnnotations | default dict) -}}
{{- with $annotations }}
annotations:
  {{- toYaml . | nindent 2 }}
{{- end }}
{{- end -}}

{{- define "wafvox.scheduling" -}}
{{- with .root.Values.imagePullSecrets }}
imagePullSecrets:
  {{- toYaml . | nindent 2 }}
{{- end }}
{{- with .settings.priorityClassName }}
priorityClassName: {{ . }}
{{- end }}
{{- with .settings.nodeSelector }}
nodeSelector:
  {{- toYaml . | nindent 2 }}
{{- end }}
{{- with .settings.tolerations }}
tolerations:
  {{- toYaml . | nindent 2 }}
{{- end }}
{{- end -}}

{{- define "wafvox.probes" -}}
startupProbe:
  httpGet:
    path: {{ .startPath }}
    port: {{ .port }}
    scheme: {{ .scheme }}
  periodSeconds: {{ .probes.startup.periodSeconds }}
  timeoutSeconds: {{ .probes.startup.timeoutSeconds }}
  failureThreshold: {{ .probes.startup.failureThreshold }}
readinessProbe:
  httpGet:
    path: {{ .readyPath }}
    port: {{ .port }}
    scheme: {{ .scheme }}
  periodSeconds: {{ .probes.readiness.periodSeconds }}
  timeoutSeconds: {{ .probes.readiness.timeoutSeconds }}
  failureThreshold: {{ .probes.readiness.failureThreshold }}
  successThreshold: 1
livenessProbe:
  httpGet:
    path: {{ .livePath }}
    port: {{ .port }}
    scheme: {{ .scheme }}
  periodSeconds: {{ .probes.liveness.periodSeconds }}
  timeoutSeconds: {{ .probes.liveness.timeoutSeconds }}
  failureThreshold: {{ .probes.liveness.failureThreshold }}
{{- end -}}

{{- define "wafvox.postgresHost" -}}
{{- if .Values.postgres.demo.enabled -}}
{{- include "wafvox.component" (dict "root" . "name" "postgres") -}}
{{- else -}}
{{- .Values.postgres.external.host -}}
{{- end -}}
{{- end -}}

{{- define "wafvox.valkeyAddr" -}}
{{- if .Values.valkey.demo.enabled -}}
{{- printf "%s:6379" (include "wafvox.component" (dict "root" . "name" "valkey")) -}}
{{- else -}}
{{- printf "%s:%d" .Values.valkey.external.host (int .Values.valkey.external.port) -}}
{{- end -}}
{{- end -}}

{{- define "wafvox.controlAgentUrl" -}}
{{- if .Values.agents.control.url -}}
{{- .Values.agents.control.url -}}
{{- else if .Values.controlPlane.enabled -}}
{{- printf "https://%s:%d" (include "wafvox.component" (dict "root" . "name" "control")) (int .Values.controlPlane.service.agentPort) -}}
{{- end -}}
{{- end -}}

{{- define "wafvox.controlApiUrl" -}}
{{- if .Values.web.controlUrl -}}
{{- .Values.web.controlUrl -}}
{{- else if .Values.controlPlane.enabled -}}
{{- printf "https://%s:%d" (include "wafvox.component" (dict "root" . "name" "control")) (int .Values.controlPlane.service.port) -}}
{{- end -}}
{{- end -}}

{{- define "wafvox.peer" -}}
podSelector:
  matchLabels:
    {{- include "wafvox.selector" . | nindent 4 }}
{{- end -}}

{{- define "wafvox.dnsEgress" -}}
{{- with .Values.networkPolicy.dns.to }}
- to:
    {{- toYaml . | nindent 4 }}
  ports:
    - protocol: UDP
      port: 53
    - protocol: TCP
      port: 53
{{- end }}
{{- end -}}

{{- define "wafvox.valkeyEgress" -}}
{{- if .Values.valkey.demo.enabled }}
- to:
    - {{- include "wafvox.peer" (dict "root" . "name" "valkey") | nindent 6 }}
  ports:
    - protocol: TCP
      port: 6379
{{- else if .Values.valkey.external.egress.to }}
- to:
    {{- toYaml .Values.valkey.external.egress.to | nindent 4 }}
  ports:
    - protocol: TCP
      port: {{ .Values.valkey.external.port }}
{{- end }}
{{- end -}}

{{- define "wafvox.postgresEgress" -}}
{{- if .Values.postgres.demo.enabled }}
- to:
    - {{- include "wafvox.peer" (dict "root" . "name" "postgres") | nindent 6 }}
  ports:
    - protocol: TCP
      port: 5432
{{- else if .Values.postgres.external.egress.to }}
- to:
    {{- toYaml .Values.postgres.external.egress.to | nindent 4 }}
  ports:
    - protocol: TCP
      port: {{ .Values.postgres.external.port }}
{{- end }}
{{- end -}}

{{- define "wafvox.ingress" -}}
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: {{ include "wafvox.component" .ctx }}
  namespace: {{ .ctx.root.Release.Namespace }}
  labels:
    {{- include "wafvox.labels" .ctx | nindent 4 }}
  {{- with .ingress.annotations }}
  annotations:
    {{- toYaml . | nindent 4 }}
  {{- end }}
spec:
  {{- with .ingress.className }}
  ingressClassName: {{ . }}
  {{- end }}
  {{- with .ingress.tls }}
  tls:
    {{- toYaml . | nindent 4 }}
  {{- end }}
  rules:
    {{- range .ingress.hosts }}
    - host: {{ .host | quote }}
      http:
        paths:
          {{- range (.paths | default (list "/")) }}
          - path: {{ . | quote }}
            pathType: Prefix
            backend:
              service:
                name: {{ $.service }}
                port:
                  name: {{ $.portName }}
          {{- end }}
    {{- end }}
{{- end -}}
