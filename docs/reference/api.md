# API reference

Every export, grouped by what it is for, and the package subpaths.

← [Documentation](../index.md)

---

The runtime export list is pinned by `tests/public-api.test.ts`: adding a name is a feature, removing one
is a breaking change, and either is a deliberate edit there. Types are exported beside each value.

## Import paths

| Path | Holds |
| --- | --- |
| `@osqd/hackerpot` | everything below |
| `@osqd/hackerpot/adapters` | `createMiddleware`, `dispatch`, `trapFormGuard`, `honeytokenGuard`, `koaHoneypot`, `fastifyHoneypot`, `fetchHoneypot`, `withFetchHoneypot`, `createDashboardHandler`, and their types. Also exported from the root |
| `@osqd/hackerpot/cli` | `main(argv): Promise<number>`, `readStdin()` |
| `@osqd/hackerpot/corpus` | the labelled traffic corpus and the harness that runs it against a configuration. See [the corpus](../testing/corpus.md) |
| `@osqd/hackerpot/element` | `<hackerpot-dashboard>`, the dashboard as a custom element. See [embedding](../operations/embedding.md) |

ESM and CommonJS, with declarations. Node 20 or later.

---

## The engine

| Export | |
| --- | --- |
| `HoneypotEngine` | runs detectors, scores, picks a response. See below |
| `HoneypotServer` | a hardened standalone HTTP server around an engine: `new HoneypotServer(config)`, `.engine`, `listen(port, host?)`, `address()`, `close()` |
| `EvaluateOptions`, `EvaluationResult` | types for `engine.evaluate` |
| `HoneypotConfig`, `HoneypotHit`, `HitStore`, `HitQuery`, `ShadowEvent` | the core types |
| `VERSION` | the package version |

### `new HoneypotEngine(config)`

| Option | Default | |
| --- | --- | --- |
| `detectors` | `defaultDetectors()` | the exact detector list, in order |
| `extraDetectors` | `[]` | appended to the defaults, one sharing a default's id replacing it; ignored with `detectors` |
| `responseActions` | `defaultResponseActions()` | the actions the policy may name |
| `extraResponseActions` | `[]` | appended |
| `policy` | `defaultResponsePolicy()` | see [writing a policy](../responses/policy.md) |
| `store` | `new MemoryStore()` | see [stores](../operations/stores.md) |
| `blocklist` | `new MemoryBlocklist()` | see [firewall](../operations/firewall.md#the-blocklists) |
| `allowlist` | `[]` | addresses and CIDRs exempt from everything |
| `trustProxy` | `false` | shorthand for `proxy: { trustProxy }`; see [the client IP](../integration/client-ip.md) |
| `proxy` | — | `{ trustProxy, trustedProxies, hops, header }`; see [the client IP](../integration/client-ip.md) |
| `ignorePaths` | `[]` | paths skipped entirely: a string ending in `/` is a prefix, any other string exact, a RegExp tested as written |
| `sensor` | — | `{ id, site?, tags? }` stamped on every incident; see [running many sensors](../operations/fleet.md) |
| `onHit` | — | every recorded incident |
| `onError` | — | every absorbed failure, with `{ source }`: a detector id, `store`, `onHit`, `enricher`, `middleware`, `blocklist`, `subscriber`, `onShadow` |
| `activityWindowMs` | `60000` | |
| `fingerprintWindowMs` | `3600000` | |
| `detectorTimeoutMs` | `2000` | `0` disables |
| `enricher` | `defaultIpEnricher()` | `null` disables |
| `shadowDetectors` | `[]` | |
| `onShadow` | — | |
| `serviceTokens` | — | `{ header?, tokens }` or a `ServiceTokens` |
| `audit` | — | a `TrafficAudit` |

| Member | |
| --- | --- |
| `evaluate(facts, options?)` | run one request: `{ detections, score, totalScore, tracker, actionId, action, fingerprint, path, downgradedFrom?, shadowDetections, serviceToken? }`. Options: `trackActivity`, `recordHit`, `activityStatus`, `blockRequiresProof`, `unprovenBlockFallback`, `now`, `audit` |
| `reconfigure({ detectors?, responseActions?, policy?, allowlist?, shadowDetectors?, serviceTokens? })` | hot-swap; see [runtime changes](../operations/runtime-changes.md) |
| `resolveIp(remoteAddress, headers)` | the client address |
| `isAllowlisted(ip)`, `isBlocked(ip)`, `serviceTokenFor(headers)` | a `true` from `isBlocked` is a refused request: counted in `refusedWhileBlocked` and announced as `refused` |
| `on(event, listener)` | `hit`, `shadow`, `error`, `warning`, `change`, `outcome`, `refused` (at most once a minute per address); returns the way to stop |
| `counters()` | `{ detectorFailures, bypassed, evaluationDuration, refusedWhileBlocked }` for `/metrics` |
| `subscribe(listener)` | every recorded hit, after `onHit`; returns an unsubscribe |
| `publish(hit)` | tell subscribers about a hit recorded elsewhere (a protocol honeypot) |
| `reportError(error, context)`, `reportShadow(facts, detections, alsoHit)` | for front ends |
| `scoreFor(ip)` | |
| `needsBodyPhase` | whether any detector reads bodies |
| `detectors`, `actions`, `policy`, `shadowed`, `allowlist`, `serviceTokens` | live, swappable |
| `store`, `blocklist`, `registry`, `fingerprints`, `audit`, `detectorFailures` | fixed |

## Front ends

| Export | |
| --- | --- |
| `createMiddleware(engine, options?)` | Express, Connect, `node:http`. Options: `blockRequiresProof`, `unprovenBlockFallback`, `failOpen`, `countOnlyMissedPaths` |
| `koaHoneypot(engine, options?)` | Koa middleware |
| `fastifyHoneypot(engine, options?)` | a Fastify `onRequest` hook |
| `fetchHoneypot(engine, options?)` | `(request, { ip }) => Promise<Response \| undefined>` |
| `withFetchHoneypot(engine, handler, options?)` | wraps a Fetch handler |
| `trapFormGuard(engine, options?)` | checks a parsed body for trap form fields and replayed honeytokens |
| `honeytokenGuard(engine, options?)` | the same function, named for an API route |
| `dispatch(engine, res, result, ip, path)` | run the response for an evaluation |
| `hardenHttpServer(server)` | timeouts and a connection cap |
| `MAX_BODY_BYTES`, `mayHaveBody`, `parseQuery`, `pathOf`, `readBody` | request parsing for a front end of your own |

See [adapters](../integration/adapters.md).

## Detectors

| Export | |
| --- | --- |
| `defaultDetectors()` | the 23-detector default set |
| `decoyPathDetector`, `defaultDecoyPaths` | |
| `decoyPathsFor(seed)`, `decoySecrets(seed)`, `decoyHoneytokens(seed)`, `DEFAULT_DECOY_SEED` | the built-in decoys and their [seeded secrets](../detection/decoys.md#seeded-secrets) |
| `payloadInjectionDetector`, `injectionSignatures` | |
| `ssrfProbeDetector`, `nosqlInjectionDetector`, `prototypePollutionDetector`, `insecureDeserializationDetector`, `graphqlAbuseDetector`, `jwtWeaknessDetector`, `crlfInjectionDetector` | |
| `webShellDetector`, `webShellPatterns` | |
| `headerAnomalyDetector`, `headerIntegrityDetector`, `targetIntegrityDetector`, `hostHeaderInjectionDetector` | |
| `sensitiveFileDetector`, `sensitiveFilePatterns` | |
| `openRedirectDetector` | |
| `suspiciousMethodDetector`, `defaultSuspiciousMethods` | |
| `credentialBruteforceDetector`, `pathBruteforceDetector`, `rateSpikeDetector`, `repeatActorDetector`, `uaRotationDetector` | |
| `scannerSignatureDetector`, `attackToolUserAgentPatterns`, `scriptingClientUserAgentPatterns`, `surveyScannerUserAgentPatterns`, `scannerUserAgentPatterns` | |
| `clientAnomalyDetector` | |
| `honeytokenDetector` | |
| `trapDetector`, `DEFAULT_TRAP_PATHS`, `renderTrapLink`, `renderTrapField`, `trapRobotsEntries` | |
| `crawlerVerificationDetector`, `verifiableCrawlers` | |
| `cachingResolver`, `nodeDnsResolver`, `forwardConfirmedReverseDns` | DNS for verification |
| `CrawlerRanges`, `PUBLISHED_CRAWLER_RANGES`, `fetchCrawlerRanges`, `refreshCrawlerRanges`, `startCrawlerRangeRefresh`, `validateRanges` | published ranges |
| `Detector`, `Detection`, `DetectionContext`, `RequestFacts`, and each `…Options` type | |
| `generateRobotsTxt` | |

See [the detectors](../detection/detectors.md) and [writing a detector](../detection/writing-a-detector.md).

## Responses

| Export | |
| --- | --- |
| `defaultResponseActions()`, `defaultResponsePolicy(block?, tarpit?)` | |
| `decoyContentAction`, `notFoundAction`, `redirectAction`, `blockAction`, `tarpitAction`, `dripFeedAction`, `largePayloadAction`, `fakeSuccessAction`, `fakeDataAction`, `gzipBombAction`, `chaosAction`, `rateLimitAction` | |
| `checkResponseActions(actions, { budgetMs? })` | serve each once over loopback |
| `sleep`, `randomBetween`, `resolveDelay` | helpers for custom actions |
| `ResponseAction`, `ResponseContext`, `ResponsePolicy`, `PolicyContext`, and each `…Options` type | |

See [response actions](../responses/actions.md).

## State and identity

| Export | |
| --- | --- |
| `ActivityRegistry`, `IpTracker` | per-address sliding windows |
| `FingerprintRegistry` | fingerprints → suspicious addresses |
| `computeFingerprint(facts)`, `headerOrder(facts)`, `uaClass(userAgent)` | the actor fingerprint |
| `IpAllowlist` | CIDR matching by value; `.allows(ip)`, `.invalid` |
| `defaultIpEnricher()`, `IpEnricher`, `IpEnrichment` | |
| `ServiceTokens`, `DEFAULT_SERVICE_TOKEN_HEADER`, `MIN_SERVICE_TOKEN_LENGTH` | |

## Stores and blocklists

| Export | |
| --- | --- |
| `MemoryStore`, `FileStore`, `RedisStore`, `ElasticStore`, `CompositeStore` | `RedisStore`, `ElasticStore` and `CompositeStore` implement the optional `HitStore.ping()` the readiness probe calls |
| `ECS_INDEX_MAPPINGS`, `ecsIndexTemplate(index)`, `ElasticSchema` | the ECS layout `ElasticStore` writes with `schema: "ecs"`; see [stores](../operations/stores.md#ecs-documents) |
| `RotatingJsonlWriter`, `ScoreLedger` | the file store's writer and score checkpoint |
| `queryHits`, `applyQuery`, `matchesQuery`, `takeLatest` | the shared `HitQuery` semantics |
| `MemoryBlocklist`, `RedisBlocklist`, `CompositeBlocklist` | |
| `EnforcingBlocklist`, `commandEnforcer`, `webhookEnforcer` | firewall enforcement |
| `RecordCipher`, `parseFileKey`, `fileKeyId`, `ENCRYPTED_LINE_PREFIX`, `RecordCipherOptions` | the file store's per-line AES-256-GCM |
| `RetentionSweep`, `DEFAULT_SWEEP_INTERVAL_MS`, `MAX_SUBJECT_EXPORT` | retention sweeps; the file store's export cap |
| `SubjectExport`, `SubjectErasure` | what a store's optional `exportSubject` / `eraseSubject` return |

## Privacy

| Export | |
| --- | --- |
| `Pseudonymizer`, `PseudonymizerOptions` | keyed tokens for addresses: `pseudonym(ip)`, `hit(hit)`, `text(s)`, `keyId` |
| `PseudonymizingStore` | wraps a store so it writes tokens and reads by them; `reveal(token)`, `inner` |
| `SubjectRequests`, `SubjectError` | access and erasure across a store and in-memory state; `export(ip, { by })`, `erase(ip, { by })` |
| `PrivacyActionEvent`, `SubjectExportReport`, `SubjectErasureReport`, `Forgetter`, `SubjectRequestsOptions` | |
| `pseudonymizingSink(sink, pseudonymizer)` | a notification sink that receives tokens |
| `checkSharedKeyId(redis, prefix, keyId)` | warns when replicas sharing a Redis use different keys |
| `canonicalAddress`, `isPseudonym`, `PSEUDONYM_PREFIX`, `MIN_PSEUDONYM_KEY_LENGTH`, `MAX_REVEALABLE` | |

See [privacy and data governance](../operations/privacy.md). `engine.forgetAddress(ip)` clears one
address from the engine's memory (the blocklist excepted).

## Operations

| Export | |
| --- | --- |
| `ManagementServer` | REST, WebSocket, webhooks; `listen()`, `publish(hit)`, `announce(anomaly)`, `forwardOperatorEntry(entry)`, `setKeys(apiKeys, keys)`, `routes`, `refusals`, `broker`, `readiness`, `close()`; over TLS, `secure` and `reloadTls({ cert, key, ca? })`. See [TLS](../operations/management-api.md#tls-and-client-certificates) |
| `ADMIN_ROUTES`, `PrivacyRequestHandler` | the routes limited to administrators; what the privacy routes call |
| `IncidentBroker` | publish and subscribe for incidents |
| `MetricsListener` | serves `/metrics`, counted from a broker, and the `/health` and `/ready` probes; `listen()`, `text()`, `readiness`, `close()`; over TLS, `secure` and `reloadTls()`. See [metrics](../operations/metrics.md#a-listener-for-metrics-only) |
| `Readiness`, `storeReadinessCheck`, `readinessStatus`, `STORE_CHECK_CACHE_MS` | what `/ready` reports: `new Readiness().add({ name, check, cacheMs })`, `shutdown()`, `report()`. Pass one as `readiness` to `ManagementServer` and `MetricsListener` so both agree. See [readiness](../operations/management-api.md#readiness) |
| `WebhookDispatcher` | webhook delivery on its own |
| `listIncidents`, `getIncident`, `computeStats`, `computeIoc`, `computeSessions`, `computeActors` | the functions behind the endpoints |
| `IncidentCounters`, `renderMetrics` | Prometheus |
| `extractApiKey`, `isAuthorized` | management authentication |
| `KeyRing`, `MANAGEMENT_SCOPES`, `hasScope` | [scoped keys](../operations/management-api.md#scoped-keys): constant-time lookup by digest, expiry |
| `RouteScopes`, `DEFAULT_ROUTE_SCOPES` | the route-to-scope table; unmapped routes need `admin` |
| `FileOperatorLog`, `verifyOperatorLog`, `rotatedOperatorLogs`, `hashOperatorEntry`, `formatOperatorEntry`, `AuthFailureRecorder`, `NO_OPERATOR_LOG`, `GENESIS_HASH`, `MAX_OPLOG_QUERY`, `MAX_OPLOG_DETAIL_BYTES` | the [operator log](../operations/operator-log.md); `OperatorLog` is the interface to record through |
| `redactIncident`, `isSecretHeader`, `REDACTED` | |
| `renderAlert`, `renderAnomaly`, `renderOperatorEntry`, `escapeSlack`, `escapeDiscord` | Slack and Discord |
| `SyslogSink`, `truncateBytes` | syslog over UDP, TCP or TLS; `setTls()` replaces the certificates for the next connection |
| `cefFormat`, `syslogLine` | CEF and RFC 3164 |
| `ecsDocument`, `ecsFormat`, `leefFormat`, `ocsfEvent`, `ocsfFormat`, `hitFromEcs`, `ECS_VERSION`, `OCSF_VERSION`, `SiemFormatOptions`, `SiemRecordFormat` | ECS, LEEF 2.0 and OCSF; see [field mappings](field-mappings.md) |
| `SplunkHecSink`, `KafkaSink`, `KafkaClientMissingError`, `OtlpExporter`, `SinkStats`, `SinkCounters` | the SIEM sinks; see [alert sinks](../operations/alert-sinks.md#splunk-http-event-collector) |
| `formatTextLine`, `formatValue` | the injection-safe text log |
| `TrafficAudit`, `DEFAULT_AUDIT_CHECKS` | |
| `sensorStamp`, `defaultSensorId`, `SensorStatus`, `configHash`, `canonicalConfig`, `describeSensor` | sensor identity, the `/sensor` summary and the config hash. See [running many sensors](../operations/fleet.md) |
| `fetchIocFeed`, `applyIocEntries`, `parseIps` | threat-intel ingest |
| `ManagementTlsOptions`, `ListenerTlsOptions`, `ClientAuthMode`, `SyslogTlsOptions` | TLS for the management API, the metrics listener and syslog |
| `collectObservations`, `resolveIntelExportOptions` | this sensor's observations per address, from hits, and the export settings with defaults. See [intel export](../operations/intel-export.md) |
| `buildStixBundle`, `buildStixObjects`, `stixConfidence`, `TLP_MARKING_IDS` | STIX 2.1, pure |
| `buildMispEvent`, `buildMispFeed` | a MISP event and a static MISP feed, pure |
| `DETECTOR_ATTACK_TECHNIQUES` | which ATT&CK technique each detector evidences |
| `handleTaxii`, `TAXII_MEDIA_TYPE`, `STIX_MEDIA_TYPE`, `TAXII_MAX_LIMIT`, `INTEL_EXPORT_SCOPE` | the read-only TAXII 2.1 server, for a listener of your own |
| `DEFAULT_INDICATOR_TTL_SECONDS`, `DEFAULT_TO_IDS_SCORE`, `MAX_INDICATOR_TTL_SECONDS`, `MAX_EXPORT_SOURCES`, `TLP_LEVELS` | export defaults and ceilings |
| `Incident`, `ManagementConfig`, `ManagementKey`, `ManagementScope`, `OperatorLog`, `OperatorLogEntry`, `WebhookConfig`, `StatsSummary`, `IocEntry`, `AttackSession`, `ActorGroup`, `TrafficAnomaly`, `AuditCheck`, … | |

See [operations](../operations/index.md).

## The dashboard

| Export | |
| --- | --- |
| `startDashboard(source, options?)` | on a listener of its own; resolves to `{ url, port, host, clients, close() }` |
| `createDashboardHandler(source, options)` | a request handler to mount; `auth` required |
| `engineSource`, `managementServerSource`, `brokerSource`, `storeSource`, `managementApiSource`, `toDashboardSource` | where it reads from |
| `mergedSource({ sources, timeoutMs?, maxConcurrency? })` | several sources read as one, with a `fleet()` report; see [several sensors at once](../operations/dashboard.md#several-sensors-at-once) |
| `DashboardConfigError` | thrown for a refused configuration (no auth on a public bind) |
| `maskIp` | |
| `renderDashboardPage`, `DASHBOARD_CSS`, `DASHBOARD_MARKUP` | the page itself |
| `DashboardOptions`, `DashboardAuth`, `DashboardRefusal`, `DashboardSections`, `DashboardRedaction`, `DashboardSource`, … | |
| `DashboardOidcOptions`, `DashboardForwardAuthOptions`, `DashboardRole`, `DashboardRoleMap`, `DashboardAuthorizeAnswer` | [single sign-on](../operations/single-sign-on.md), forward auth and [roles](../operations/dashboard.md#roles) |
| `DashboardAccessEvent`, `DashboardIdentity`, `dashboardAccessLine(event)` | what `onAccess` reports, and the flat log line the service writes for it |

See [the dashboard](../operations/dashboard.md), [single sign-on](../operations/single-sign-on.md) and [embedding](../operations/embedding.md).

## Protocol honeypots

| Export | |
| --- | --- |
| `SshHoneypot`, `SmtpHoneypot`, `FtpHoneypot`, `TelnetHoneypot` | `listen()`, `close()` |
| `TelnetCodec` | IAC negotiation |
| `PortScanSentinel` | |
| `FAKE_MOTD`, `fakeShellOutput` | the scripted shell |
| `…HoneypotOptions`, `…Incident`, `…Finding`, `PortScanEvent`, `PortScanSentinelOptions` | |

See [protocols](../protocols/index.md).

## Configuration

| Export | |
| --- | --- |
| `loadConfig`, `loadConfigFile`, `parseConfigText`, `parseConfig`, `defaultConfig`, `describeConfig`, `discoverConfigPath` | |
| `CONFIG_SEARCH_PATHS`, `SYSTEM_CONFIG_PATH`, `CONFIG_PATH_ENV` | |
| `applyEnvOverrides` | |
| `buildHoneypotConfig`, `buildDetectors`, `buildResponseActions`, `buildPolicy`, `buildAudit`, `buildDashboardOptions`, `buildDashboardSource` | |
| `configuredDecoys(config)`, `policyNotices(config)` | the decoys a config serves; what in `[policy]` decides nothing |
| `createStore`, `createBlocklist`, `createManagementServer`, `createOperatorLog`, `createSyslogSink`, `createPortScanSentinel`, `createSmtpHoneypot`, `createSshHoneypot`, `createFtpHoneypot`, `createTelnetHoneypot` | |
| `buildPseudonymizer(config)`, `fileEncryption(config)`, `parseDuration`, `StoreHooks`, `PrivacyConfig` | `[privacy]`, the file store's keys, retention durations |
| `createStore`, `createBlocklist`, `createManagementServer`, `createSyslogSink`, `createPortScanSentinel`, `createSmtpHoneypot`, `createSshHoneypot`, `createFtpHoneypot`, `createTelnetHoneypot` | |
| `planReload` | |
| `ConfigError`, `Section`, `toRegExp` | the reader |
| `HackerpotConfig` and every section type | |

See [configuration](configuration.md#sharing-a-config-with-a-library-deployment).

## Testing

| Export | |
| --- | --- |
| `parseRequest` (formerly `parseRequestText`), `explainRequest`, `formatExplanation` | `hackerpot explain` |
| `parseLogLine`, `readLogLines`, `replayLog`, `formatReplaySummary` | `hackerpot replay` |

See [the command line](../testing/cli.md) and [replay](../testing/replay.md).

## Related

- [Configuration](configuration.md) · [Data shapes](data-shapes.md)
