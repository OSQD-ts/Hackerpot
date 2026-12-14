export { HoneypotEngine } from "./core.js";
export type { BypassReason, ChangeContext, ChangeEvent, EvaluateOptions, EvaluationResult, HoneypotEngineEvents, Notice } from "./core.js";
export { createMiddleware, dispatch, honeytokenGuard, trapFormGuard } from "./adapters/node.js";
export type { HoneypotMiddleware, MiddlewareOptions, NextFn } from "./adapters/node.js";
export { koaHoneypot } from "./adapters/koa.js";
export type { KoaHoneypotMiddleware, KoaLikeContext } from "./adapters/koa.js";
export { fastifyHoneypot } from "./adapters/fastify.js";
export type { FastifyHoneypotHook, FastifyLikeReply, FastifyLikeRequest } from "./adapters/fastify.js";
export { fetchHoneypot, withFetchHoneypot } from "./adapters/fetch.js";
export { formatReplaySummary, parseLogLine, readLogLines, replayLog } from "./replay.js";
export { explainRequest, formatExplanation, parseRequest, parseRequestText } from "./explain.js";
export type { ExplainOverrides } from "./explain.js";
// Where incidents leave the process: one fan-out, with or without the management API.
export { NotificationHub, consoleNotifier, notifyJsSink, syslogNotifySink, webhookNotifySink } from "./notify/index.js";
export type { ConsoleNotifierOptions, NotifyJsSinkOptions, NotificationHubOptions, NotifyEvent, NotifyEventType, NotifyFilter, NotifySink, NotifySinkOptions } from "./notify/index.js";
// Evidence strength, alongside scores: how strong a finding is, not how much it adds up to.
// The same vocabulary as bothandlerjs; the old names stay exported, deprecated, for a release.
export { CERTAINTY_WEIGHT, SUSPICION_CEILING, TIER_WEIGHT, certaintyOf, certaintyOfConfidence, confidenceOf, tierOf, tierOfConfidence } from "./evidence.js";
export type { Certainty, EvidenceTier } from "./evidence.js";
export { MIN_MARKER_SECRET_LENGTH, MarkerCookie } from "./marker.js";
export type { MarkerCookieOptions } from "./marker.js";
export { ActorLabels } from "./labels.js";
export type { ActorLabel, ActorLabelMatch, ActorLabelsOptions, LabelSubject, LabelledActor } from "./labels.js";
export { DEFAULT_MIN_OBSERVATIONS, DEFAULT_MIN_SERVED_PATHS, SiteBaseline, SiteProfile } from "./site/index.js";
export type { BaselineSnapshot, PathStat, RequestOutcome, SiteBaselineOptions, SiteProfileOptions, SiteProfileSnapshot } from "./site/index.js";
export { DEFAULT_AUDIT_CHECKS, TrafficAudit } from "./audit.js";
export type { AnomalySeverity, AuditCheck, AuditContext, AuditRecord, AuditWindow, TrafficAnomaly, TrafficAuditOptions } from "./audit.js";
// The operator log: who changed what, hash-chained. Public so a feature acting for an operator
// records through the same interface, and so a chain can be verified outside the service.
export { AuthFailureRecorder, FileOperatorLog, GENESIS_HASH, MAX_OPLOG_DETAIL_BYTES, MAX_OPLOG_QUERY, NO_OPERATOR_LOG, formatOperatorEntry, hashOperatorEntry, rotatedOperatorLogs, verifyOperatorLog } from "./oplog.js";
export type { FileOperatorLogOptions, OperatorAction, OperatorLog, OperatorLogEntry, OperatorLogQuery, OperatorLogVerification, OperatorOutcome } from "./oplog.js";
// Time-stamp anchors for the operator log (RFC 3161).
export {
  OperatorLogAnchor,
  anchorsPathFor,
  appendAnchor,
  buildTimeStampRequest,
  parseTimeStampResponse,
  readAnchors,
  requestTimestamp,
  verifyAnchors,
  verifyTimeStampToken,
} from "./oplog-anchor.js";
export type { AnchorVerification, OperatorLogAnchorOptions, OperatorLogAnchorRecord, TimeStampResponse, TimeStampVerification, VerifiedTimeStamp } from "./oplog-anchor.js";
export { DEFAULT_SERVICE_TOKEN_HEADER, MIN_SERVICE_TOKEN_LENGTH, ServiceTokens } from "./service-tokens.js";
export type { ServiceTokenOptions } from "./service-tokens.js";
export { CrawlerRanges, PUBLISHED_CRAWLER_RANGES, fetchCrawlerRanges, refreshCrawlerRanges, startCrawlerRangeRefresh, validateRanges } from "./crawler-ranges.js";
export type { FetchRangesOptions, PublishedRangeSource, RefreshOptions, RefreshResult, ScheduleOptions } from "./crawler-ranges.js";
export type { LogRequest, ReplayOptions, ReplaySummary } from "./replay.js";
export type { FetchHandler, FetchHoneypot, FetchHoneypotContext } from "./adapters/fetch.js";
export { HoneypotServer } from "./adapters/server.js";
// The operator dashboard: its own listener, a handler to mount, and the data sources behind
// either. The embeddable element is `@osqd/hackerpot/element`.
export * from "./dashboard/index.js";
export * from "./stores/index.js";
// Pseudonymisation and data-subject requests. See docs/operations/privacy.md.
export * from "./privacy/index.js";
// Incident triage: statuses, owners, comments and suppressions, with the stores they live in.
// Public so a deployment wiring its own server can share one service between the management
// API and the dashboard, and so the caps are importable for a config that wants to check one.
// See docs/operations/triage.md.
export {
  FileTriageStore,
  MemoryTriageStore,
  OPEN_TRIAGE_STATUSES,
  RedisTriageStore,
  SuppressionSet,
  TRIAGE_LIMITS,
  TRIAGE_STATUSES,
  TriageError,
  TriageService,
  caseSubject,
  caseTenant,
  globMatch,
  incidentSubject,
  isTriageStatus,
  withSuppressions,
  // Explicit cases, response-time targets, escalation and assignment rules. See docs/operations/cases.md.
  CASE_LIMITS,
  CASE_SEVERITIES,
  CaseService,
  WebhookEscalation,
  caseSlaState,
  isCaseSeverity,
  pagingEscalation,
  withCaseRules,
  // Two-way ticket sync with Jira and ServiceNow. See docs/operations/cases.md#ticket-sync.
  TICKET_SYSTEMS,
  CaseTicketSync,
  TicketSyncError,
  redisWebhookNonces,
  JiraTicketConnector,
  ServiceNowTicketConnector,
} from "./triage/index.js";
export type {
  FileTriageStoreOptions,
  MemoryTriageStoreOptions,
  RedisTriageStoreOptions,
  Suppression,
  SuppressionInput,
  SuppressionMarker,
  TriageComment,
  TriagePatch,
  TriageQuery,
  TriageRecord,
  TriageRedisClient,
  TriageScope,
  TriageServiceOptions,
  TriageStatus,
  TriageStore,
  TriageSubject,
  TriageSummary,
  CaseBreach,
  CaseBreachEntry,
  CaseBreachNotice,
  CaseEscalationTarget,
  CaseEvent,
  CaseFile,
  CaseIncidentRef,
  CaseInput,
  CaseListing,
  CaseMembers,
  CasePatch,
  CaseQuery,
  CaseRule,
  CaseServiceOptions,
  CaseSeverity,
  CaseSlaState,
  CaseSlaTarget,
  CaseSummary,
  WebhookEscalationOptions,
  CaseTicket,
  CaseChange,
  CaseSyncState,
  CaseTicketSyncOptions,
  JiraSyncOptions,
  RemoteApplyResult,
  RemoteCaseChange,
  RemoteSnapshot,
  ServiceNowSyncOptions,
  TicketConnector,
  TicketRef,
  TicketSystem,
  WebhookNonceRedisClient,
  WebhookNonceStore,
} from "./triage/index.js";
export * from "./secrets/index.js";
export { BACKUP_FORMAT, MAX_BACKUP_REDIS_BYTES, MAX_BACKUP_REDIS_KEYS, MAX_BACKUP_STATE_BYTES, createBackup, readBackupHeader, restoreBackup } from "./backup.js";
export type { BackupHeader, BackupManifest, BackupOptions, BackupPart, BackupPartSummary, BackupRedis, BackupResult, BackupStatePart, RestoreOptions, RestoreReport } from "./backup.js";
export { BackupDrillScheduler, DRILL_SCRUBBED_ENV, defaultDrillLauncher, drillConfigTables, drillEntry, drillEnvironment, drillLayout, latestBackup, runBackupDrill } from "./backup-drill.js";
export type { BackupDrillCounters, BackupDrillSchedulerOptions, DrillCheck, DrillLauncher, DrillLayout, DrillOptions, DrillProcess, DrillResult } from "./backup-drill.js";
export { RESIDENCY_SECTIONS, classifyHost, defaultResidencyConfig, enforceResidency, residencyReport } from "./residency.js";
export type { ResidencyConfig, ResidencyEndpoint, ResidencyReport } from "./residency.js";
// The caps are public so a threshold above one can be refused rather than silently ignored.
export { ActivityRegistry, DEFAULT_MAX_EVENTS, FingerprintRegistry, IpTracker, MAX_IPS_PER_FINGERPRINT, MAX_PATH_CHARS } from "./state.js";
export type { RequestEvent } from "./state.js";
export { IpAllowlist } from "./allowlist.js";
export { MemoryBlocklist, RedisBlocklist, CompositeBlocklist } from "./blocklist.js";
export type { Blocklist, MemoryBlocklistOptions, RedisBlocklistOptions } from "./blocklist.js";
export * from "./intel/index.js";
export { EnforcingBlocklist, commandEnforcer, webhookEnforcer } from "./firewall.js";
export type { BlockEnforcer, CommandEnforcerOptions, WebhookEnforcerOptions } from "./firewall.js";
export { hardenHttpServer } from "./internal/http-hardening.js";
export { generateRobotsTxt } from "./robots.js";
export type { RobotsTxtOptions } from "./robots.js";
export { cefFormat, syslogLine } from "./notify/formats.js";
export type { SyslogOptions } from "./notify/formats.js";
// Syslog forwarding, deliberately outside the management API: shipping to a SIEM
// should not require standing up a REST service over the captured data too.
export { SyslogSink, truncateBytes } from "./notify/syslog.js";
export type { SyslogMessageFormat, SyslogSinkOptions, SyslogTlsOptions } from "./notify/syslog.js";
// The SIEM shapes beyond CEF, as pure formatters, so a custom `onHit` or a file a SIEM tails
// gets the same escaping and the same field mapping the sinks use.
export { ECS_VERSION, OCSF_VERSION, ecsDocument, ecsFormat, hitFromEcs, leefFormat, ocsfEvent, ocsfFormat } from "./notify/siem.js";
export type { SiemFormatOptions, SiemRecordFormat } from "./notify/siem.js";
// The SIEM sinks: each a NotifySink with its own bounded queue, for `NotificationHub.add()`.
export { SplunkHecSink } from "./notify/splunk.js";
export type { SplunkHecSinkOptions } from "./notify/splunk.js";
// The error is public so an embedding can tell "kafkajs is not installed" from a broker failure.
export { KafkaClientMissingError, KafkaSink } from "./notify/kafka.js";
export type { KafkaProducerLike, KafkaSaslOptions, KafkaSinkOptions } from "./notify/kafka.js";
export { SENTINEL_API_VERSION, SentinelSink, sentinelOperatorRow, sentinelRow } from "./notify/sentinel.js";
export type { SentinelSinkOptions } from "./notify/sentinel.js";
export { CHRONICLE_REGIONS, ChronicleSink, chronicleEndpoint, chronicleOperatorEvent, chronicleUdmEvent } from "./notify/chronicle.js";
export type { ChronicleMode, ChronicleSinkOptions } from "./notify/chronicle.js";
export { EntraTokenSource, GoogleServiceAccountTokenSource, parseGoogleServiceAccount } from "./notify/cloud-auth.js";
export type { EntraTokenOptions, GoogleServiceAccount, GoogleTokenOptions, TokenSource } from "./notify/cloud-auth.js";
export { OtlpExporter } from "./notify/otel.js";
export type { OtlpExporterOptions } from "./notify/otel.js";
export type { SinkStats } from "./notify/batch.js";
export type { SinkCounters } from "./management/metrics.js";
// Paging and ticketing: each a NotifySink that folds incidents into groups, so a burst opens one
// alert, with its own hourly cap and a bounded request queue. `PagingSink` takes any adapter.
export { PagingSink, adfDocument, alertSuppressed, dashboardLink, groupKey, jiraWikiText, pagingContent, pagingLevel, serviceNowText } from "./notify/paging.js";
export type { PagingAdapter, PagingContent, PagingGroupBy, PagingGroupRef, PagingLevel, PagingResolution, PagingSinkOptions, PagingSinkStats } from "./notify/paging.js";
export { PAGERDUTY_EVENTS_URL, PagerDutyAdapter, PagerDutySink } from "./notify/pagerduty.js";
export type { PagerDutySeverity, PagerDutySinkOptions } from "./notify/pagerduty.js";
export { OPSGENIE_URLS, OpsgenieAdapter, OpsgenieSink, parseOpsgenieResponder } from "./notify/opsgenie.js";
export type { OpsgeniePriority, OpsgenieRegion, OpsgenieResponder, OpsgenieSinkOptions } from "./notify/opsgenie.js";
export { ServiceNowAdapter, ServiceNowSink, serviceNowBaseUrl } from "./notify/servicenow.js";
export type { ServiceNowLevel, ServiceNowSinkOptions } from "./notify/servicenow.js";
export { JiraAdapter, JiraSink } from "./notify/jira.js";
export type { JiraDeployment, JiraSinkOptions } from "./notify/jira.js";
// Traces without the SDK: the recorder the engine, the management API, the protocol listeners and
// the sinks share, and the `traceparent` reader, public so an embedding can build one tracer and
// hand it to each (`OtlpExporter.exportSpans` is where kept spans go). The cap is public so a
// caller can see how many spans one trace keeps rather than learn it from a dropped span.
export { MAX_SPANS_PER_TRACE, SpanKind, Tracer, formatTraceparent, parseTraceparent } from "./notify/trace.js";
export type { FinishedSpan, SpanAttributeValue, SpanKindValue, TraceContext, TraceRecording, TracerOptions, TracerStats } from "./notify/trace.js";
export type { DeliveryAttempt, DeliveryObserver } from "./notify/batch.js";
export type { BuildInfo, KeyExpiry, OperationalCounters, StoreWriteCounters } from "./management/metrics.js";
// The scripted shell the interactive SSH and Telnet honeypots present. Nothing here
// executes anything — see the module for why it is shared between the two.
export { FAKE_MOTD, fakeShellOutput } from "./protocols/shell.js";
export type { FakeShellOptions } from "./protocols/shell.js";
// Log rendering, so a custom `onHit` can emit the same injection-safe text lines the
// standalone service does rather than re-deriving the escaping rules.
export { formatTextLine, formatValue } from "./internal/logfmt.js";
// Request parsing, for mounting the engine behind a front end that is neither the
// bundled server nor Connect-style middleware. These enforce the body cap and the
// null-prototype query bag the built-in entrypoints rely on.
export { MAX_BODY_BYTES, mayHaveBody, parseQuery, pathOf, readBody } from "./internal/http.js";
// Delay helpers, for custom response actions that want the built-in `[min, max]` shape.
export { randomBetween, resolveDelay, sleep } from "./internal/delay.js";
// Time, injectable. Everything with a window reads a `Clock`, so a test can move time
// rather than wait for it; `ManualClock` is exported for your own detectors and actions.
export { ManualClock, systemClock } from "./internal/clock.js";
export type { Clock } from "./internal/clock.js";
export { VERSION } from "./version.js";
// Which sensor recorded a hit, and what one sensor says about itself, for running several.
export {
  MAX_SENSOR_ID_CHARS,
  MAX_SENSOR_TAGS,
  MAX_SENSOR_TAG_CHARS,
  SENSOR_NAME_PATTERN,
  SensorStatus,
  canonicalConfig,
  configHash,
  defaultSensorId,
  describeSensor,
  sensorNameProblem,
  sensorStamp,
  sensorTagsProblem,
} from "./sensor.js";
export type { SensorListener, SensorReload, SensorStamp, SensorStatusOptions, SensorSummary } from "./sensor.js";
// Several customers on one installation: the tenant stamp and the filter that keeps them apart.
export {
  MAX_COUNTED_TENANTS,
  MAX_TENANTS_PER_BINDING,
  TenantStoreView,
  effectiveTenants,
  expandTenantTemplate,
  inTenantScope,
  parseTenantParam,
  tenantListProblem,
  tenantNameProblem,
  tenantOf,
  tenantView,
} from "./tenancy.js";
export { splunkIndexFor } from "./notify/splunk.js";
export { computeFingerprint, headerOrder, uaClass } from "./fingerprint.js";
export { defaultIpEnricher } from "./enrichment.js";
export type { IpEnricher, IpEnrichment } from "./enrichment.js";
export type { HitQuery, HitStore, HoneypotConfig, HoneypotHit, ProxyConfig, ShadowEvent } from "./types.js";
export type { SubjectErasure, SubjectExport } from "./types.js";
export type { HitAnnotation, ReputationLookup } from "./types.js";
export type { HitSummary, HitSummaryScope } from "./types.js";
// Honeytokens the operator plants in their own systems: the registry, the generators and the
// matcher the detector runs. Material never leaves the registry beyond a fingerprint.
export * from "./honeytokens/index.js";
// Read-only reputation lookups, off the request path: a verdict attached to later incidents.
export {
  MAX_REPUTATION_CACHE,
  MAX_REPUTATION_SCORE_BUMP,
  ReputationQuotaError,
  ReputationService,
  abuseIpdbProvider,
  describeReputation,
  greyNoiseProvider,
} from "./reputation/index.js";
export type {
  AbuseIpdbOptions,
  GreyNoiseOptions,
  ProviderLimits,
  ReputationClass,
  ReputationProvider,
  ReputationProviderId,
  ReputationServiceOptions,
  ReputationSource,
  ReputationStats,
  ReputationVerdict,
} from "./reputation/index.js";

export * from "./detectors/index.js";
export * from "./actions/index.js";
export * from "./policy/index.js";
export * from "./management/index.js";
export * from "./protocols/smtp/index.js";
export * from "./protocols/ssh/index.js";
export * from "./protocols/ftp/index.js";
export * from "./protocols/telnet/index.js";
export * from "./config/index.js";
// FIPS mode and the compliance evidence pack, both experimental until they have run in a
// regulated deployment. See docs/operations/fips.md and docs/operations/compliance.md.
export {
  FIPS_ECDH_CURVES,
  FIPS_ID_TOKEN_ALGORITHMS,
  FIPS_MIN_TLS_VERSION,
  FIPS_SSH_ALGORITHMS,
  FIPS_TLS13_CIPHERSUITES,
  FIPS_TLS_CIPHERS,
  FipsUnavailableError,
  enableFipsMode,
  fipsMode,
} from "./internal/fips.js";
export type { EnableFipsOptions } from "./internal/fips.js";
export { COMPLIANCE_NOTICE, buildComplianceReport, renderComplianceHtml, renderComplianceMarkdown } from "./compliance.js";
export type {
  AtRestEvidence,
  ChannelEvidence,
  ComplianceControl,
  ComplianceReport,
  ComplianceReportOptions,
  ControlReference,
  KeyEvidence,
  LiveEvidence,
  PrivacyRequestEvidence,
  RetentionEvidence,
  SweepEvidence,
} from "./compliance.js";
// The signed auditor evidence bundle, and the registry other features add sections and checks to.
export {
  EVIDENCE_FORMAT,
  EVIDENCE_FRAMEWORKS,
  MAX_EVIDENCE_OPLOG_ENTRIES,
  RETENTION_GRACE_SECONDS,
  buildEvidenceBundle,
  configSecretValues,
  configuredEvidenceSigner,
  evidencePeriod,
  evidenceRegistry,
  registerEvidenceCheck,
  registerEvidenceSection,
  verifyEvidenceBundle,
} from "./compliance-bundle.js";
export type {
  EvidenceAlgorithm,
  EvidenceBundle,
  EvidenceBundleOptions,
  EvidenceCheck,
  EvidenceCheckResult,
  EvidenceContext,
  EvidenceControlRow,
  EvidenceFramework,
  EvidenceIndex,
  EvidenceOperatorLog,
  EvidenceSection,
  EvidenceSigner,
  EvidenceStatus,
  EvidenceVerification,
  EvidenceVerifyOptions,
  OldestRecord,
  ScimGroupView,
  ScimUserView,
} from "./compliance-bundle.js";
export { MIN_EVIDENCE_HMAC_CHARS, defaultComplianceConfig } from "./config/compliance.js";
export type { ComplianceConfig } from "./config/compliance.js";
export { EvidenceRoute } from "./management/evidence-route.js";
export type { EvidenceAnswer, EvidenceProvider, EvidenceRequest } from "./management/evidence-route.js";
// Several replicas sharing [store.redis]: the leader lease once-only jobs run under. See docs/operations/high-availability.md.
export {
  LEASE_LIMITS,
  LEASE_RELEASE_SCRIPT,
  LEASE_RENEW_SCRIPT,
  MAX_REPLICA_ID_CHARS,
  RedisLeaseCoordinator,
  SingleReplicaCoordinator,
  defaultReplicaId,
  leaseTimingProblem,
  replicaIdProblem,
} from "./cluster/coordinator.js";
export type { ClusterCoordinator, ClusterStats, ExclusiveRunner, LeaseGrant, LeaseRedisClient, RedisLeaseCoordinatorOptions } from "./cluster/coordinator.js";
export type { ClusterCounters } from "./management/metrics.js";
export type { PagingRedisClient, PagingSharedOptions } from "./notify/paging.js";
// Pushing proven attackers to the operator's own defences, and detection rules as code. Both
// experimental. See docs/responses/block-push.md and docs/detection/rules-as-code.md.
export {
  BLOCK_PUSH_SPECIAL_RANGES,
  BlockPushError,
  BlockPushService,
  MAX_BLOCK_PUSH_ENTRIES,
  MAX_BLOCK_PUSH_PENDING,
  awsWafConnector,
  azureWafConnector,
  cloudflareConnector,
  edlConnector,
  handleBlockPushRoute,
  ipv6Slash64,
  isBlockPushRoute,
  valueKey,
} from "./blockpush/index.js";
export type {
  AwsIpSetRef,
  AwsWafConnectorOptions,
  AzureWafConnectorOptions,
  BlockConnector,
  BlockPushConnectorSetup,
  BlockPushConnectorView,
  BlockPushEntry,
  BlockPushEntryView,
  BlockPushOptions,
  BlockPushPolicy,
  BlockPushRouteAnswer,
  BlockPushRouteRequest,
  CloudflareConnectorOptions,
  ConnectorStats,
  EdlConnector,
  EdlConnectorOptions,
  EdlFeed,
  PendingBlock,
  PendingBlockView,
} from "./blockpush/index.js";
export {
  HOLDS_FILE_FORMAT,
  HoldError,
  HoldService,
  MAX_HOLDS,
  MAX_HOLD_MEMBERS,
  NO_HOLDS,
  describeSelector,
  matchesHold,
} from "./holds/index.js";
export type { ActiveHold, HoldCaseMembers, HoldCheck, HoldQuery, HoldSelector, HoldServiceOptions, HoldState, HoldView, LegalHold, SetHoldRequest } from "./holds/index.js";
export { handleHoldRoute, isHoldRoute } from "./holds/routes.js";
export type { HoldRouteAnswer, HoldRouteRequest } from "./holds/routes.js";
export {
  ARCHIVE_GENESIS,
  ARCHIVE_MANIFEST_FORMAT,
  MAX_ARCHIVE_INDEX,
  addressTag,
  archiveSigner,
  archiveVerifier,
  checkManifest,
  indexKeyFor,
  openObject,
  sealObject,
  signManifest,
} from "./archive/format.js";
export type { ArchiveEncryption, ArchiveManifest, ArchiveSignatureAlgorithm, ArchiveSigner, ArchiveVerifier, ManifestCheck } from "./archive/format.js";
export { ARCHIVE_STATE_FORMAT, ArchiveService, MAX_ARCHIVE_MANIFESTS, archiveKeyring, manifestKey, objectMayBeHeld, sensorPrefix } from "./archive/service.js";
export type { ArchiveKeyring, ArchiveKeyringOptions, ArchiveServiceOptions, ArchiveStats } from "./archive/service.js";
export { AZURE_STORAGE_VERSION, azureBlobTarget, azureStringToSign, gcsTarget, s3Target } from "./archive/targets.js";
export type { AzureBlobTargetOptions, GcsTargetOptions, ObjectRetention, ObjectTarget, PutObjectOptions, S3TargetOptions, TargetTransport } from "./archive/targets.js";
export { readChain, readRecords, selectSeqs } from "./archive/reader.js";
export type { ArchiveChain, ArchiveEntry, ArchivedRecords } from "./archive/reader.js";
export { objectRequest, storeRefusal } from "./archive/http.js";
export type { ObjectHttpRequest, ObjectHttpResponse } from "./archive/http.js";
export {
  RULE_LIMITS,
  RuleError,
  SIGMA_FIELD_MAPPING,
  exportSigma,
  keyIdOf,
  loadRulePack,
  loadRulePacks,
  loadSigners,
  packDetectors,
  parseDetectorRules,
  parsePack,
  parseRuleTests,
  readPackSource,
  readTar,
  regexProblem,
  ruleDetector,
  runPackTests,
  signPack,
  signerFromPem,
  verifyPack,
  writeTar,
} from "./rules/index.js";
export type {
  DetectorRule,
  PackAlgorithm,
  PackManifest,
  PackSignature,
  PackSigner,
  PackSource,
  PackTestReport,
  RuleCondition,
  RuleField,
  RuleOp,
  RulePack,
  RuleTest,
  RuleTestRequest,
  RuleTestResult,
  RulesConfig,
  SigmaExportOptions,
  SigmaFile,
  TarLimits,
  VerifyPackOptions,
} from "./rules/index.js";
// Response playbooks: ordered steps started by incidents, run off the request path. Experimental.
// See docs/responses/playbooks.md.
export {
  PLAYBOOK_LIMITS,
  PLAYBOOK_PLACEHOLDERS,
  PLAYBOOK_RUN_OUTCOMES,
  PLAYBOOK_STEP_KINDS,
  PlaybookError,
  PlaybookRunError,
  PlaybookService,
  dryRunPlaybook,
  evaluatePlaybookCondition,
  filePlaybookState,
  handlePlaybookRoute,
  isPlaybookRoute,
  loadPlaybookFiles,
  parsePlaybookFile,
  parsePlaybooks,
  redactPlaybookValue,
  redisPlaybookShared,
  triggerHitOf,
  triggerMatches,
} from "./playbooks/index.js";
export type {
  Playbook,
  PlaybookCondition,
  PlaybookDryRun,
  PlaybookDryRunStep,
  PlaybookEffects,
  PlaybookOnFailure,
  PlaybookRedisClient,
  PlaybookRouteAnswer,
  PlaybookRouteRequest,
  PlaybookRunStatus,
  PlaybookRunView,
  PlaybookServiceOptions,
  PlaybookSharedQueue,
  PlaybookStateBackend,
  PlaybookStep,
  PlaybookStepKind,
  PlaybookStepStatus,
  PlaybookStepView,
  PlaybookTrigger,
  PlaybookTriggerHit,
  PlaybookView,
} from "./playbooks/index.js";
export { createPlaybooks, inlinePlaybookSecrets, playbookEffects, playbookProblems, PlaybookSecrets } from "./config/playbooks.js";
export type { PlaybookDependencies, PlaybooksConfig } from "./config/playbooks.js";
// Four-eyes approval for protected configuration areas, time-limited elevation on the management
// API, and the live configuration diff. Experimental. See docs/operations/change-control.md.
export {
  AccessGrants,
  parseGrantDuration,
} from "./change-control/access.js";
export type { AccessGrant, AccessGrantsOptions, GrantStatus } from "./change-control/access.js";
export {
  CHANGE_AREAS,
  CHANGE_AREA_DEFINITIONS,
  ChangeControl,
  ChangeControlError,
  MAX_DIFF_ENTRIES,
  approvedChangeControl,
  areaOfParsedPath,
  canonicalJson,
  classifyConfigDiff,
  diffConfigTrees,
  formatClassifiedDiff,
  protectedAreas,
} from "./change-control/index.js";
export type {
  ChangeActor,
  ChangeApproval,
  ChangeArea,
  ChangeAreaDefinition,
  ChangeControlOptions,
  ChangeDecision,
  ChangePlan,
  ChangeProposer,
  ChangeStatus,
  ChangeView,
  ClassifiedDiffEntry,
  ConfigDiffEntry,
  DiffClass,
} from "./change-control/index.js";
export { handleChangeRoute, isChangeRoute } from "./management/change-routes.js";
export type { ChangeRouteAnswer, ChangeRouteDependencies, ChangeRouteRequest, EffectiveConfigView } from "./management/change-routes.js";
export { reloadClassOf } from "./config/reload.js";
export { redactConfigValue } from "./config/load.js";
export type { RawConfigTransform } from "./config/load.js";
export type { AccessConfig, ChangeControlConfig } from "./config/change-control.js";
export { PACK_LIMITS, contentFiles, signBundle, verifyBundle } from "./rules/index.js";
export type { BundleKind } from "./rules/index.js";
export {
  DeceptionKits,
  EMPTY_LAYER,
  KIT_CONTENT_TYPES,
  KIT_LIMITS,
  KIT_PLACEHOLDERS,
  KitError,
  KitStore,
  activeSetProblem,
  buildLayer,
  byPrecedence,
  diffKits,
  fillPlaceholders,
  handleKitRoute,
  isKitRoute,
  kitMeta,
  kitTokenRecord,
  loadKit,
  loadKitSource,
  parseKit,
  parseKitRef,
  readKitSource,
} from "./kits/index.js";
export type {
  DeceptionKit,
  DeceptionKitsOptions,
  DeceptionLayer,
  KitBanners,
  KitCounters,
  KitDiff,
  KitHoneytoken,
  KitListing,
  KitRecord,
  KitReloadReport,
  KitRoute,
  KitRouteAnswer,
  KitRouteRequest,
  KitShellFile,
  KitStoreState,
  KitVerifyOptions,
  KitVersionRecord,
  PlaceholderValues,
} from "./kits/index.js";
export type { ProtocolOverlay } from "./protocols/overlay.js";
