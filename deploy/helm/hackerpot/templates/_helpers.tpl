{{/* Chart name. */}}
{{- define "hackerpot.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/* Fully qualified app name. */}}
{{- define "hackerpot.fullname" -}}
{{- if .Values.fullnameOverride }}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- $name := default .Chart.Name .Values.nameOverride }}
{{- if contains $name .Release.Name }}
{{- .Release.Name | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- end }}
{{- end }}

{{- define "hackerpot.selectorLabels" -}}
app.kubernetes.io/name: {{ include "hackerpot.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{- define "hackerpot.labels" -}}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{ include "hackerpot.selectorLabels" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{- define "hackerpot.serviceAccountName" -}}
{{- if .Values.serviceAccount.create }}
{{- default (include "hackerpot.fullname" .) .Values.serviceAccount.name }}
{{- else }}
{{- default "default" .Values.serviceAccount.name }}
{{- end }}
{{- end }}

{{/* repository@digest when a digest is given, else repository:tag. */}}
{{- define "hackerpot.image" -}}
{{- if .Values.image.digest }}
{{- printf "%s@%s" .Values.image.repository .Values.image.digest }}
{{- else }}
{{- printf "%s:%s" .Values.image.repository (default .Chart.AppVersion .Values.image.tag) }}
{{- end }}
{{- end }}

{{- define "hackerpot.secretName" -}}
{{- default (include "hackerpot.fullname" .) .Values.secrets.existingSecret }}
{{- end }}

{{/* True when anything reads the Secret. */}}
{{- define "hackerpot.needsSecret" -}}
{{- if or .Values.management.enabled .Values.dashboard.enabled .Values.redis.enabled }}true{{ end }}
{{- end }}

{{/* The protocol honeypots, in a fixed order, as name → values. */}}
{{- define "hackerpot.protocols" -}}
{{- $h := .Values.honeypot -}}
ssh: {{ $h.ssh | toJson }}
ftp: {{ $h.ftp | toJson }}
telnet: {{ $h.telnet | toJson }}
smtp: {{ $h.smtp | toJson }}
{{- end }}

{{/*
The rendered hackerpot.toml: the operator's `config`, then the sections the chart owns,
written from the same values as the ports, Services and NetworkPolicy.
*/}}
{{- define "hackerpot.config" -}}
{{- $config := .Values.config | default "" -}}
{{- range $section := list "metrics" "ssh" "ftp" "telnet" "smtp" }}
{{- if regexMatch (printf "(?m)^\\s*\\[%s\\]" $section) $config }}
{{- fail (printf "config: remove the [%s] table; the chart writes it from the %s values, and a table written twice will not parse" $section (ternary "metrics" (printf "honeypot.%s" $section) (eq $section "metrics"))) }}
{{- end }}
{{- end }}
{{ $config | trim }}

# --- written by the chart from its values; edit the values, not these -------------
[metrics]
enabled = {{ .Values.metrics.enabled }}
host = "0.0.0.0"
port = {{ .Values.metrics.port }}
{{- with .Values.metrics.extraConfig }}
{{ . }}
{{- end }}
{{- range $name, $p := (include "hackerpot.protocols" . | fromYaml) }}

[{{ $name }}]
enabled = {{ $p.enabled }}
host = "0.0.0.0"
port = {{ $p.port | int }}
{{- with $p.extraConfig }}
{{ . }}
{{- end }}
{{- end }}
{{- end }}

{{/* Refuse combinations that would deploy something that does not work. */}}
{{- define "hackerpot.validate" -}}
{{- $redisInConfig := regexMatch "(?s)\\[store\\.redis\\][^\\[]*enabled\\s*=\\s*true" (.Values.config | default "") -}}
{{- if and (gt (int .Values.replicaCount) 1) (not (or .Values.redis.enabled $redisInConfig)) }}
{{- fail "replicaCount > 1 needs a shared store: set redis.enabled=true (with secrets.redisUrl or redis-url in an existing Secret) or enable [store.redis] in config. Without it every replica keeps its own scores and blocks, and an attacker spread across them is never blocked." }}
{{- end }}
{{- if not .Values.secrets.existingSecret }}
{{- if and .Values.management.enabled (not .Values.secrets.managementApiKeys) }}
{{- fail "management.enabled needs secrets.managementApiKeys (or secrets.existingSecret with management-api-keys)" }}
{{- end }}
{{- if and .Values.dashboard.enabled (not .Values.secrets.dashboardPassword) }}
{{- fail "dashboard.enabled needs secrets.dashboardPassword (or secrets.existingSecret with dashboard-username and dashboard-password)" }}
{{- end }}
{{- if and .Values.redis.enabled (not .Values.secrets.redisUrl) }}
{{- fail "redis.enabled needs secrets.redisUrl (or secrets.existingSecret with redis-url)" }}
{{- end }}
{{- end }}
{{- if and (eq .Values.probes.target "management") (not .Values.management.enabled) }}
{{- fail "probes.target=management needs management.enabled" }}
{{- end }}
{{- if not (has .Values.probes.target (list "metrics" "management")) }}
{{- fail "probes.target must be metrics or management" }}
{{- end }}
{{- if not (has .Values.persistence.type (list "emptyDir" "pvc")) }}
{{- fail "persistence.type must be emptyDir or pvc" }}
{{- end }}
{{- if and .Values.serviceMonitor.enabled (not .Values.metrics.enabled) }}
{{- fail "serviceMonitor.enabled needs metrics.enabled" }}
{{- end }}
{{- end }}

{{/* The probe target port name, or empty for the TCP fallback. */}}
{{- define "hackerpot.probePort" -}}
{{- if and (eq .Values.probes.target "management") .Values.management.enabled }}management
{{- else if .Values.metrics.enabled }}metrics
{{- else if .Values.management.enabled }}management
{{- end }}
{{- end }}

{{/*
The lowest enabled listener port when it is below 1024, else empty. The image never needs one (put
the Service port on 22 and the container port on 2222, as the defaults do). When a value asks for
one anyway, two things are added, and only then:

- the pod sysctl net.ipv4.ip_unprivileged_port_start, lowered to exactly that port. This is what
  lets the unprivileged process bind it: Kubernetes grants an added capability to a non-root
  container's bounding set but not its effective set, so the capability alone does nothing.
  It is a namespaced, "safe" sysctl (allowed by the restricted Pod Security Standard).
- NET_BIND_SERVICE, for runtimes configured to pass added capabilities on as ambient ones.
*/}}
{{- define "hackerpot.lowestPort" -}}
{{- $ports := list (int .Values.honeypot.http.port) -}}
{{- range $name, $p := (include "hackerpot.protocols" . | fromYaml) }}
{{- if $p.enabled }}{{ $ports = append $ports (int $p.port) }}{{ end }}
{{- end }}
{{- if .Values.metrics.enabled }}{{ $ports = append $ports (int .Values.metrics.port) }}{{ end }}
{{- if .Values.management.enabled }}{{ $ports = append $ports (int .Values.management.port) }}{{ end }}
{{- if .Values.dashboard.enabled }}{{ $ports = append $ports (int .Values.dashboard.port) }}{{ end }}
{{- $low := 1024 -}}
{{- range $ports }}{{ if lt . $low }}{{ $low = . }}{{ end }}{{ end }}
{{- if lt $low 1024 }}{{ $low }}{{ end }}
{{- end }}

{{/* The container securityContext: the values, plus NET_BIND_SERVICE for a port below 1024. */}}
{{- define "hackerpot.containerSecurityContext" -}}
{{- $sc := deepCopy (.Values.securityContext | default dict) -}}
{{- if include "hackerpot.lowestPort" . }}
{{- $caps := deepCopy (get $sc "capabilities" | default dict) -}}
{{- $_ := set $caps "add" (append (get $caps "add" | default list) "NET_BIND_SERVICE" | uniq) -}}
{{- $_ := set $sc "capabilities" $caps -}}
{{- end }}
{{- toYaml $sc }}
{{- end }}

{{/* The pod securityContext: the values, plus the unprivileged-port sysctl for a port below 1024. */}}
{{- define "hackerpot.podSecurityContext" -}}
{{- $sc := deepCopy (.Values.podSecurityContext | default dict) -}}
{{- with include "hackerpot.lowestPort" . }}
{{- $sysctls := list -}}
{{- range (get $sc "sysctls" | default list) }}
{{- if ne .name "net.ipv4.ip_unprivileged_port_start" }}{{ $sysctls = append $sysctls . }}{{ end }}
{{- end }}
{{- $sysctls = append $sysctls (dict "name" "net.ipv4.ip_unprivileged_port_start" "value" (toString .)) -}}
{{- $_ := set $sc "sysctls" $sysctls -}}
{{- end }}
{{- toYaml $sc }}
{{- end }}
