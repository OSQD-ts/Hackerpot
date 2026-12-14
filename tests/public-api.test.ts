import { describe, expect, it } from "vitest";
import * as api from "../src/index.js";

/**
 * The package's runtime export surface, pinned.
 *
 * Every module here imports its neighbours by path, so nothing else notices when a name
 * disappears from the entry point (a dropped re-export, a renamed module) or appears
 * without anybody deciding it should. This list is what consumers of `@osqd/hackerpot` can
 * import: adding a name is a feature, removing one is a breaking change, and either way it
 * should be a deliberate edit here. Adapted from bothandlerjs.
 */
const EXPORTS = [
  "ActivityRegistry", "CONFIG_PATH_ENV", "CONFIG_SEARCH_PATHS", "CompositeBlocklist", "CompositeStore", "ConfigError",
  "ElasticStore", "EnforcingBlocklist", "FAKE_MOTD", "FileStore", "FingerprintRegistry", "FtpHoneypot", "HoneypotEngine",
  "HoneypotServer", "IncidentBroker", "IncidentCounters", "IpAllowlist", "IpTracker", "MAX_BODY_BYTES", "ManagementServer",
  "MemoryBlocklist", "MemoryStore", "PortScanSentinel", "REDACTED", "RedisBlocklist", "RedisStore", "RotatingJsonlWriter",
  "SYSTEM_CONFIG_PATH", "ScoreLedger", "Section", "SmtpHoneypot", "SshHoneypot", "SyslogSink", "TelnetCodec",
  "TelnetHoneypot", "VERSION", "WebhookDispatcher", "applyEnvOverrides", "applyIocEntries", "applyQuery",
  "attackToolUserAgentPatterns", "blockAction", "buildDetectors", "buildHoneypotConfig", "buildPolicy",
  "buildResponseActions", "cachingResolver", "cefFormat", "chaosAction", "checkResponseActions", "clientAnomalyDetector",
  "commandEnforcer", "computeActors", "computeFingerprint", "computeIoc", "computeSessions", "computeStats",
  "crawlerVerificationDetector", "createBlocklist", "createFtpHoneypot", "createManagementServer", "createMiddleware",
  "createPortScanSentinel", "createSmtpHoneypot", "createSshHoneypot", "createStore", "createSyslogSink",
  "createTelnetHoneypot", "credentialBruteforceDetector", "crlfInjectionDetector", "decoyContentAction",
  "decoyPathDetector", "defaultConfig", "defaultDecoyPaths", "defaultDetectors", "defaultIpEnricher",
  "defaultResponseActions", "defaultResponsePolicy", "defaultSuspiciousMethods", "describeConfig", "discoverConfigPath",
  "dispatch", "dripFeedAction", "escapeDiscord", "escapeSlack", "extractApiKey", "fakeDataAction", "fakeShellOutput",
  "fakeSuccessAction", "fastifyHoneypot", "fetchHoneypot", "fetchIocFeed", "formatTextLine", "formatValue",
  "forwardConfirmedReverseDns", "generateRobotsTxt", "getIncident", "graphqlAbuseDetector", "gzipBombAction",
  "hardenHttpServer", "headerAnomalyDetector", "headerIntegrityDetector", "headerOrder", "honeytokenDetector",
  "hostHeaderInjectionDetector", "injectionSignatures", "insecureDeserializationDetector", "isAuthorized",
  "isSecretHeader", "jwtWeaknessDetector", "koaHoneypot", "largePayloadAction", "listIncidents", "loadConfig",
  "loadConfigFile", "matchesQuery", "mayHaveBody", "nodeDnsResolver", "nosqlInjectionDetector", "notFoundAction",
  "openRedirectDetector", "PASS_ACTION", "passAction", "parseConfig", "parseConfigText", "parseIps", "parseQuery", "pathBruteforceDetector", "pathOf",
  "payloadInjectionDetector", "planReload", "prototypePollutionDetector", "queryHits", "randomBetween",
  "rateLimitAction", "rateSpikeDetector", "readBody", "redactIncident", "redirectAction", "renderAlert", "renderMetrics",
  "repeatActorDetector", "resolveDelay", "scannerSignatureDetector", "scannerUserAgentPatterns",
  "scriptingClientUserAgentPatterns", "sensitiveFileDetector", "sensitiveFilePatterns", "sleep", "ssrfProbeDetector",
  "suspiciousMethodDetector", "syslogLine", "takeLatest", "targetIntegrityDetector", "tarpitAction", "toRegExp",
  "truncateBytes", "uaClass", "verifiableCrawlers", "webShellDetector", "webShellPatterns", "webhookEnforcer",
  "withFetchHoneypot", "formatReplaySummary", "parseLogLine", "readLogLines", "replayLog",
  "trapFormGuard", "explainRequest", "formatExplanation", "parseRequest", "parseRequestText", "DEFAULT_AUDIT_CHECKS", "TrafficAudit",
  "DEFAULT_SERVICE_TOKEN_HEADER", "MIN_SERVICE_TOKEN_LENGTH", "ServiceTokens", "CrawlerRanges", "PUBLISHED_CRAWLER_RANGES",
  "fetchCrawlerRanges", "refreshCrawlerRanges", "startCrawlerRangeRefresh", "validateRanges", "DEFAULT_TRAP_PATHS",
  "renderTrapField", "renderTrapLink", "trapDetector", "trapRobotsEntries", "renderAnomaly", "buildAudit",
  "buildDashboardOptions", "buildDashboardSource", "DashboardConfigError", "createDashboardHandler", "maskIp", "startDashboard",
  "dashboardAccessLine",
  "brokerSource", "engineSource", "managementApiSource", "managementServerSource", "storeSource", "toDashboardSource",
  "DASHBOARD_CSS", "DASHBOARD_MARKUP", "renderDashboardPage", "ManualClock", "systemClock",
  "candidatePolicy", "parseRules", "previewPolicy", "FeedCounts",
  "SCORE_BUCKETS", "DURATION_BUCKETS_MS",
  "compileMatch", "rulePolicy", "ladderPolicy",
  "SiteProfile", "SiteBaseline", "DEFAULT_MIN_OBSERVATIONS", "DEFAULT_MIN_SERVED_PATHS", "pathNoveltyDetector",
  "ActorLabels", "buildActorLabels", "buildMarkerCookie",
  "MarkerCookie", "MIN_MARKER_SECRET_LENGTH", "markerDriftDetector",
  "confidenceOf", "certaintyOf", "certaintyOfConfidence", "CERTAINTY_WEIGHT", "tierOf", "tierOfConfidence", "TIER_WEIGHT", "SUSPICION_CEILING",
  "MAX_PATH_CHARS", "MAX_IPS_PER_FINGERPRINT", "DEFAULT_MAX_EVENTS",
  "NotificationHub", "consoleNotifier", "notifyJsSink", "syslogNotifySink", "webhookNotifySink", "PRESETS", "PRESET_NAMES", "observe", "protectApp", "standalone",
  "PRESET_THRESHOLDS", "policyNotices", "configuredDecoys", "DEFAULT_DECOY_SEED", "decoyHoneytokens", "decoyPathsFor", "decoySecrets",
  "MetricsListener", "honeytokenGuard", "surveyScannerUserAgentPatterns", "uaRotationDetector",
  "createOperatorLog", "AuthFailureRecorder", "FileOperatorLog", "GENESIS_HASH", "MAX_OPLOG_DETAIL_BYTES", "MAX_OPLOG_QUERY",
  "NO_OPERATOR_LOG", "formatOperatorEntry", "hashOperatorEntry", "rotatedOperatorLogs", "verifyOperatorLog",
  "DEFAULT_ROUTE_SCOPES", "KeyRing", "MANAGEMENT_SCOPES", "RouteScopes", "hasScope", "renderOperatorEntry",
  "MANAGEMENT_API_PREFIX", "unversionedPath", "MANAGEMENT_API_VERSION", "MANAGEMENT_OPERATIONS", "MANAGEMENT_SCHEMAS", "buildOpenApiDocument", "operationAccess",
  "Readiness", "STORE_CHECK_CACHE_MS", "readinessStatus", "storeReadinessCheck",
  "DEFAULT_INDICATOR_TTL_SECONDS", "DEFAULT_TO_IDS_SCORE", "MAX_EXPORT_SOURCES", "MAX_INDICATOR_TTL_SECONDS", "TLP_LEVELS",
  "collectObservations", "resolveIntelExportOptions", "TLP_MARKING_IDS", "buildStixBundle", "buildStixObjects", "stixConfidence",
  "buildMispEvent", "buildMispFeed", "DETECTOR_ATTACK_TECHNIQUES",
  "INTEL_EXPORT_SCOPE", "STIX_MEDIA_TYPE", "TAXII_MAX_LIMIT", "TAXII_MEDIA_TYPE", "handleTaxii",
  "ECS_VERSION", "OCSF_VERSION", "ecsDocument", "ecsFormat", "hitFromEcs", "leefFormat", "ocsfEvent", "ocsfFormat",
  "SplunkHecSink", "KafkaSink", "KafkaClientMissingError", "OtlpExporter", "MAX_SPANS_PER_TRACE", "SpanKind", "Tracer", "formatTraceparent", "parseTraceparent", "ECS_INDEX_MAPPINGS", "ecsIndexTemplate",
  "createSplunkSink", "createKafkaSink", "createOtelExporter", "createTracer", "deliverySpans", "SYSLOG_MIN_JSON_BYTES",
  "PagingSink", "adfDocument", "alertSuppressed", "dashboardLink", "groupKey", "jiraWikiText", "pagingContent", "pagingLevel", "serviceNowText",
  "PAGERDUTY_EVENTS_URL", "PagerDutyAdapter", "PagerDutySink", "OPSGENIE_URLS", "OpsgenieAdapter", "OpsgenieSink", "parseOpsgenieResponder",
  "ServiceNowAdapter", "ServiceNowSink", "serviceNowBaseUrl", "JiraAdapter", "JiraSink",
  "createPagerDutySink", "createOpsgenieSink", "createServiceNowSink", "createJiraSink", "createPagingSinks",
  "ADMIN_ROUTES", "DEFAULT_SWEEP_INTERVAL_MS", "ENCRYPTED_LINE_PREFIX", "MAX_REVEALABLE", "MAX_SUBJECT_EXPORT",
  "MIN_PSEUDONYM_KEY_LENGTH", "PSEUDONYM_PREFIX", "Pseudonymizer", "PseudonymizingStore", "RecordCipher", "SubjectError", "SubjectScopeError",
  "SubjectRequests", "buildPseudonymizer", "canonicalAddress", "checkSharedKeyId", "fileEncryption", "fileKeyId",
  "isPseudonym", "parseDuration", "parseFileKey", "pseudonymizingSink",
  "MAX_SENSOR_ID_CHARS", "MAX_SENSOR_TAGS", "MAX_SENSOR_TAG_CHARS", "SENSOR_NAME_PATTERN", "SensorStatus", "canonicalConfig", "configHash",
  "defaultSensorId", "describeSensor", "sensorNameProblem", "sensorStamp", "sensorTagsProblem",
  "MAX_COUNTED_TENANTS", "MAX_TENANTS_PER_BINDING", "TenantStoreView", "effectiveTenants", "expandTenantTemplate", "inTenantScope",
  "parseTenantParam", "tenantListProblem", "tenantNameProblem", "tenantOf", "tenantView", "splunkIndexFor", "emptySource", "mapTenants",
  "DOWN_AFTER_MS", "MAX_MERGED_ROWS", "MAX_MERGED_TIMELINE", "detectDrift", "mergeActors", "mergeExpositions", "mergeIoc", "mergeSessions",
  "mergeStats", "mergedSource", "MAX_DASHBOARD_SOURCES", "buildSensorStamp", "dashboardSourceKeyEnv", "isFiltered",
  "DEPRECATED_CONFIG_KEYS", "applyConfigDeprecations", "FIPS_MIN_HMAC_KEY_BYTES", "applySecurityConfig", "fipsConfigProblems",
  "FIPS_ECDH_CURVES", "FIPS_ID_TOKEN_ALGORITHMS", "FIPS_MIN_TLS_VERSION", "FIPS_SSH_ALGORITHMS", "FIPS_TLS13_CIPHERSUITES", "FIPS_TLS_CIPHERS",
  "FipsUnavailableError", "enableFipsMode", "fipsMode",
  "COMPLIANCE_NOTICE", "buildComplianceReport", "renderComplianceHtml", "renderComplianceMarkdown",
  "FileTriageStore", "MemoryTriageStore", "OPEN_TRIAGE_STATUSES", "RedisTriageStore", "SuppressionSet", "TRIAGE_LIMITS",
  "TRIAGE_STATUSES", "TriageError", "TriageService", "caseSubject", "caseTenant", "createTriageService", "globMatch", "incidentSubject",
  "isTriageStatus", "withSuppressions",
  "CASE_LIMITS", "CASE_SEVERITIES", "CaseService", "WebhookEscalation", "caseSlaState", "isCaseSeverity", "pagingEscalation", "withCaseRules",
  "createCaseService",
  "DEFAULT_PROPOSAL_TTL_MS", "PolicyChangeError", "PolicyChanges", "DEFAULT_MAX_VERSIONS", "FilePolicyHistory", "MAX_APPROVERS",
  "MAX_KEPT_PROPOSALS", "MAX_PENDING_PROPOSALS", "MAX_POLICY_VERSIONS", "MemoryPolicyHistory", "RedisPolicyHistory",
  "MAX_SHADOW_QUEUE", "MAX_SHADOW_SAMPLES", "MAX_SHADOW_SECONDS", "PolicyShadow", "DRAFT_DEFAULTS", "diffPolicies", "draftRules",
  "draftSpec", "formatPolicyDiff", "normalizeSpec", "policyHash", "policyFromSpec", "createPolicyChanges", "policyApprovalNotices",
  "replayDecision",
  "LITERAL_PREFIX", "MAX_REFERENCE_CHARS", "MAX_SECRET_BYTES", "MAX_SECRET_REFERENCES", "SECRET_SCHEMES", "SecretReferenceError",
  "SecretResolver", "checkSecretReferences", "isSecretReference", "loadResolvedConfig", "parseSecretReference",
  "resolveConfigSecrets", "MAX_PREVIOUS_PSEUDONYM_KEYS",
  "HONEYTOKEN_KINDS", "honeytokenInScope", "honeytokenView", "isWatched", "HoneytokenMatcher", "MAX_SCAN_CHARS", "MIN_SUBSTRING_TOKEN_CHARS",
  "tokenFingerprint", "FileHoneytokenRegistry", "HoneytokenRegistryError", "MAX_HONEYTOKENS", "MAX_HONEYTOKEN_FIELD_CHARS",
  "MemoryHoneytokenRegistry", "RedisHoneytokenRegistry", "mergeHoneytoken", "sanitizeHoneytoken", "FAKE_AWS_ACCOUNT_ID",
  "HoneytokenGenerateError", "generateHoneytoken", "buildDocx", "buildHtmlDocument", "applyRegisteredToken",
  "honeytokenAwareStore", "HoneytokenScopeError", "createHoneytoken", "parseCreateRequest", "retireHoneytoken", "honeytokenHitInfo",
  "MAX_REPUTATION_CACHE", "MAX_REPUTATION_SCORE_BUMP", "ReputationQuotaError", "ReputationService", "abuseIpdbProvider",
  "describeReputation", "greyNoiseProvider", "buildReputationService", "createHoneytokenRegistry", "honeytokenDefaults",
  "LEASE_LIMITS", "LEASE_RELEASE_SCRIPT", "LEASE_RENEW_SCRIPT", "MAX_REPLICA_ID_CHARS", "RedisLeaseCoordinator", "SingleReplicaCoordinator",
  "defaultReplicaId", "leaseTimingProblem", "replicaIdProblem", "createClusterCoordinator",
  "KMS_SCHEMES", "KeyService", "parseKmsReference", "DATA_KEY_FILE_FORMAT", "MAX_DATA_KEYS", "applyDataKeys", "dataKeyFilePath",
  "pruneRetiredDataKeys", "readDataKeyFile", "rotateDataKey", "BACKUP_FORMAT", "MAX_BACKUP_REDIS_BYTES", "MAX_BACKUP_REDIS_KEYS",
  "createBackup", "restoreBackup", "RESIDENCY_SECTIONS", "classifyHost", "defaultResidencyConfig", "enforceResidency",
  "residencyReport",
  "DEFAULT_MANAGEMENT_JWT_ALGORITHMS", "MANAGEMENT_JWT_ALGORITHMS", "ManagementJwtVerifier", "jwtActorName", "looksLikeJwt",
  "managementJwtProblem", "MAX_RATE_BUCKETS", "ManagementRateLimiter", "OperatorLogAnchor", "anchorsPathFor", "appendAnchor",
  "buildTimeStampRequest", "parseTimeStampResponse", "readAnchors", "requestTimestamp", "verifyAnchors", "verifyTimeStampToken",
  "FileScimStore", "MemoryScimStore", "RedisScimStore",
  "BLOCK_PUSH_SPECIAL_RANGES", "BlockPushError", "BlockPushService", "MAX_BLOCK_PUSH_ENTRIES", "MAX_BLOCK_PUSH_PENDING",
  "awsWafConnector", "azureWafConnector", "cloudflareConnector", "edlConnector", "handleBlockPushRoute", "ipv6Slash64",
  "isBlockPushRoute", "valueKey", "createBlockPush", "RULE_LIMITS", "RuleError", "SIGMA_FIELD_MAPPING", "exportSigma",
  "keyIdOf", "loadRulePack", "loadRulePacks", "loadSigners", "packDetectors", "parseDetectorRules", "parsePack",
  "parseRuleTests", "readPackSource", "readTar", "regexProblem", "ruleDetector", "runPackTests", "signPack",
  "signerFromPem", "verifyPack", "writeTar", "configuredRulePacks",
];

describe("the public API", () => {
  it("exports exactly the pinned names", () => {
    const actual = Object.keys(api).sort();
    const missing = EXPORTS.filter((name) => !actual.includes(name));
    const unexpected = actual.filter((name) => !EXPORTS.includes(name));
    expect({ missing, unexpected }).toEqual({ missing: [], unexpected: [] });
  });

  it("every pinned name is defined, not just declared", () => {
    const undefinedNames = EXPORTS.filter((name) => (api as Record<string, unknown>)[name] === undefined);
    expect(undefinedNames).toEqual([]);
  });
});
