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
  "Readiness", "STORE_CHECK_CACHE_MS", "readinessStatus", "storeReadinessCheck",
  "DEFAULT_INDICATOR_TTL_SECONDS", "DEFAULT_TO_IDS_SCORE", "MAX_EXPORT_SOURCES", "MAX_INDICATOR_TTL_SECONDS", "TLP_LEVELS",
  "collectObservations", "resolveIntelExportOptions", "TLP_MARKING_IDS", "buildStixBundle", "buildStixObjects", "stixConfidence",
  "buildMispEvent", "buildMispFeed", "DETECTOR_ATTACK_TECHNIQUES",
  "INTEL_EXPORT_SCOPE", "STIX_MEDIA_TYPE", "TAXII_MAX_LIMIT", "TAXII_MEDIA_TYPE", "handleTaxii",
  "ECS_VERSION", "OCSF_VERSION", "ecsDocument", "ecsFormat", "hitFromEcs", "leefFormat", "ocsfEvent", "ocsfFormat",
  "SplunkHecSink", "KafkaSink", "KafkaClientMissingError", "OtlpExporter", "ECS_INDEX_MAPPINGS", "ecsIndexTemplate",
  "createSplunkSink", "createKafkaSink", "createOtelExporter", "SYSLOG_MIN_JSON_BYTES",
  "ADMIN_ROUTES", "DEFAULT_SWEEP_INTERVAL_MS", "ENCRYPTED_LINE_PREFIX", "MAX_REVEALABLE", "MAX_SUBJECT_EXPORT",
  "MIN_PSEUDONYM_KEY_LENGTH", "PSEUDONYM_PREFIX", "Pseudonymizer", "PseudonymizingStore", "RecordCipher", "SubjectError",
  "SubjectRequests", "buildPseudonymizer", "canonicalAddress", "checkSharedKeyId", "fileEncryption", "fileKeyId",
  "isPseudonym", "parseDuration", "parseFileKey", "pseudonymizingSink",
  "MAX_SENSOR_ID_CHARS", "MAX_SENSOR_TAGS", "MAX_SENSOR_TAG_CHARS", "SENSOR_NAME_PATTERN", "SensorStatus", "canonicalConfig", "configHash",
  "defaultSensorId", "describeSensor", "sensorNameProblem", "sensorStamp", "sensorTagsProblem",
  "DOWN_AFTER_MS", "MAX_MERGED_ROWS", "MAX_MERGED_TIMELINE", "detectDrift", "mergeActors", "mergeExpositions", "mergeIoc", "mergeSessions",
  "mergeStats", "mergedSource", "MAX_DASHBOARD_SOURCES", "buildSensorStamp", "dashboardSourceKeyEnv", "isFiltered",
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
