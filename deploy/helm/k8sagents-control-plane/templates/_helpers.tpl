{{- define "k8sagents-control-plane.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "k8sagents-control-plane.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- $name := default .Chart.Name .Values.nameOverride -}}
{{- if contains $name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "k8sagents-control-plane.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "k8sagents-control-plane.labels" -}}
helm.sh/chart: {{ include "k8sagents-control-plane.chart" . }}
{{ include "k8sagents-control-plane.selectorLabels" . }}
{{- if .Chart.AppVersion }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{- define "k8sagents-control-plane.selectorLabels" -}}
app.kubernetes.io/name: {{ include "k8sagents-control-plane.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/component: control-plane
{{- end -}}

{{- define "k8sagents-control-plane.migratorSelectorLabels" -}}
app.kubernetes.io/name: {{ include "k8sagents-control-plane.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/component: control-plane-migrator
{{- end -}}

{{- define "k8sagents-control-plane.migratorLabels" -}}
helm.sh/chart: {{ include "k8sagents-control-plane.chart" . }}
{{ include "k8sagents-control-plane.migratorSelectorLabels" . }}
{{- if .Chart.AppVersion }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{- define "k8sagents-control-plane.serviceAccountName" -}}
{{- if .Values.serviceAccount.create -}}
{{- default (include "k8sagents-control-plane.fullname" .) .Values.serviceAccount.name -}}
{{- else -}}
{{- default "default" .Values.serviceAccount.name -}}
{{- end -}}
{{- end -}}

{{- define "k8sagents-control-plane.migratorServiceAccountName" -}}
{{- if .Values.migratorServiceAccount.create -}}
{{- default (printf "%s-migrator" (include "k8sagents-control-plane.fullname" .)) .Values.migratorServiceAccount.name -}}
{{- else -}}
{{- default (include "k8sagents-control-plane.serviceAccountName" .) .Values.migratorServiceAccount.name -}}
{{- end -}}
{{- end -}}

{{- define "k8sagents-control-plane.roleArn" -}}
{{- if .Values.serviceAccount.roleArn -}}
{{- .Values.serviceAccount.roleArn -}}
{{- else if and .Values.serviceAccount.annotations (index .Values.serviceAccount.annotations "eks.amazonaws.com/role-arn") -}}
{{- index .Values.serviceAccount.annotations "eks.amazonaws.com/role-arn" -}}
{{- end -}}
{{- end -}}

{{- define "k8sagents-control-plane.migratorRoleArn" -}}
{{- if .Values.migratorServiceAccount.roleArn -}}
{{- .Values.migratorServiceAccount.roleArn -}}
{{- else if and .Values.migratorServiceAccount.annotations (index .Values.migratorServiceAccount.annotations "eks.amazonaws.com/role-arn") -}}
{{- index .Values.migratorServiceAccount.annotations "eks.amazonaws.com/role-arn" -}}
{{- end -}}
{{- end -}}

{{- define "k8sagents-control-plane.image" -}}
{{- $repo := .Values.image.repository | default "k8sagents-control-plane" -}}
{{- if .Values.image.digest -}}
{{- printf "%s@%s" $repo .Values.image.digest -}}
{{- else -}}
{{- printf "%s:%s" $repo (.Values.image.tag | default .Chart.AppVersion) -}}
{{- end -}}
{{- end -}}

{{- define "k8sagents-control-plane.migratorEnv" -}}
{{- $migRoleArn := include "k8sagents-control-plane.migratorRoleArn" . -}}
- name: MIGRATOR_DATABASE_URL
  valueFrom:
    secretKeyRef:
      name: {{ .Values.secrets.migratorSecretName }}
      key: MIGRATOR_DATABASE_URL
- name: RDS_CA_BUNDLE_PATH
  value: {{ .Values.config.rdsCaBundlePath | quote }}
- name: RDS_AUTH_MODE
  value: {{ .Values.config.rdsAuthMode | quote }}
{{- if .Values.config.awsRegion }}
- name: AWS_REGION
  value: {{ .Values.config.awsRegion | quote }}
{{- end }}
- name: AWS_EC2_METADATA_DISABLED
  value: {{ .Values.config.awsEc2MetadataDisabled | quote }}
- name: AWS_WEB_IDENTITY_TOKEN_FILE
  value: "/var/run/secrets/eks.amazonaws.com/serviceaccount/token"
{{- if $migRoleArn }}
- name: AWS_ROLE_ARN
  value: {{ $migRoleArn | quote }}
{{- end }}
- name: LOG_FORMAT
  value: {{ .Values.config.logFormat | quote }}
- name: RUST_LOG
  value: {{ .Values.config.rustLog | quote }}
- name: DB_MIGRATOR_MAX_CONNECTIONS
  value: {{ .Values.config.dbMigratorMaxConnections | quote }}
- name: METRICS_RAW_RETENTION_DAYS
  value: {{ .Values.config.metricsRawRetentionDays | quote }}
- name: METRICS_1M_RETENTION_DAYS
  value: {{ .Values.config.metrics1mRetentionDays | quote }}
- name: AUDIT_RETENTION_DAYS
  value: {{ .Values.config.auditRetentionDays | quote }}
- name: OTEL_SPAN_RETENTION_DAYS
  value: {{ .Values.config.otelSpanRetentionDays | quote }}
- name: PARTITION_RAW_UPCOMING_DAYS
  value: {{ .Values.config.partitionRawUpcomingDays | quote }}
- name: PARTITION_MONTHLY_UPCOMING_MONTHS
  value: {{ .Values.config.partitionMonthlyUpcomingMonths | quote }}
{{- end -}}
