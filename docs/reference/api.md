# API reference

Every export, grouped by what it is for, and the package subpaths.

← [Documentation](../index.md)

---

The runtime export list is pinned by `tests/public-api.test.ts`: adding a name is a feature, removing one
is a breaking change, and either is a deliberate edit there. Types are exported beside each value. Every
export's full signature, as the published declarations describe it, is in
[`api/hackerpot.api.md`](../../api/hackerpot.api.md), with the experimental and deprecated ones listed
apart; see [stability](../start/stability.md) for what each promises.

## Import paths

| Path | Holds |
| --- | --- |
| `@osqd/hackerpot` | everything below |
| `@osqd/hackerpot/adapters` | `createMiddleware`, `dispatch`, `trapFormGuard`, `honeytokenGuard`, `koaHoneypot`, `fastifyHoneypot`, `fetchHoneypot`, `withFetchHoneypot`, `createDashboardHandler`, and their types. Also exported from the root |
| `@osqd/hackerpot/cli` | `main(argv): Promise<number>`, `readStdin()` |
| `@osqd/hackerpot/corpus` | the labelled traffic corpus and the harness that runs it against a configuration. See [the corpus](../testing/corpus.md) |
| `@osqd/hackerpot/client` | `createManagementClient(options)`, `ManagementApiError`, and the types of every answer: a typed client for the management API's `/v1` routes. Not exported from the root. See [the typed client](../integration/client.md). Experimental |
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
| `honeytokens` | — | a `HoneytokenRegistry`: uses of its tokens are counted and their material scrubbed from incidents. See [the registry](../detection/honeytoken-registry.md) |
| `reputation` | — | a `ReputationLookup` (a `ReputationService`): cached verdicts attached to incidents, lookups asked for after recording. See [reputation lookups](../operations/reputation.md) |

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
| `store`, `blocklist`, `registry`, `fingerprints`, `audit`, `detectorFailures`, `honeytokens`, `reputation` | fixed |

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
| `honeytokenDetector`, `honeytokenHitInfo` | `registry` and `registryScore` watch a [honeytoken registry](../detection/honeytoken-registry.md) |
| `HoneytokenMatcher`, `tokenFingerprint`, `MIN_SUBSTRING_TOKEN_CHARS`, `MAX_SCAN_CHARS` | the registry's bounded matcher, and the fingerprint tokens are named by |
| `MemoryHoneytokenRegistry`, `FileHoneytokenRegistry`, `RedisHoneytokenRegistry`, `HoneytokenRegistry`, `HoneytokenRegistryError`, `MAX_HONEYTOKENS`, `MAX_HONEYTOKEN_FIELD_CHARS`, `sanitizeHoneytoken`, `mergeHoneytoken` | the registry backends |
| `generateHoneytoken`, `HoneytokenGenerateError`, `FAKE_AWS_ACCOUNT_ID`, `buildHtmlDocument`, `buildDocx` | the generators |
| `createHoneytoken`, `retireHoneytoken`, `parseCreateRequest`, `HoneytokenAdmin`, `CreatedHoneytoken` | what the management routes and the CLI call. `createHoneytoken(admin, options, by, tenants?)` and `retireHoneytoken(admin, id, by, tenants?)` take a bound caller's scope |
| `HoneytokenScopeError`, `honeytokenInScope(token, tenants)` | *Experimental.* A plant outside the caller's tenants (403), and whether a token is visible to a reader bound to `tenants`. See [tokens per tenant](../detection/honeytoken-registry.md#tokens-per-tenant) |
| `applyRegisteredToken`, `honeytokenAwareStore` | registered tokens in protocol honeypot hits |
| `HONEYTOKEN_KINDS`, `honeytokenView`, `isWatched`, `HoneytokenRecord`, `HoneytokenView`, `HoneytokenHitInfo`, `HoneytokenKind`, `HoneytokenStatus`, `HoneytokenMatch` | |
| `trapDetector`, `DEFAULT_TRAP_PATHS`, `renderTrapLink`, `renderTrapField`, `trapRobotsEntries` | |
| `crawlerVerificationDetector`, `verifiableCrawlers` | |
| `cachingResolver`, `nodeDnsResolver`, `forwardConfirmedReverseDns` | DNS for verification |
| `CrawlerRanges`, `PUBLISHED_CRAWLER_RANGES`, `fetchCrawlerRanges`, `refreshCrawlerRanges`, `startCrawlerRangeRefresh`, `validateRanges` | published ranges |
| `Detector`, `Detection`, `DetectionContext`, `RequestFacts`, and each `…Options` type | |
| `generateRobotsTxt` | |

See [the detectors](../detection/detectors.md) and [writing a detector](../detection/writing-a-detector.md).

| Rule packs (experimental) | |
| --- | --- |
| `loadRulePacks(config, { fips? })`, `loadRulePack`, `loadSigners`, `packDetectors(packs)` | read, verify and load [rule packs](../detection/rules-as-code.md) as detectors |
| `readPackSource`, `parsePack`, `signPack`, `verifyPack`, `signerFromPem`, `keyIdOf` | a pack's files, its manifest and its signature |
| `parseDetectorRules`, `parseRuleTests`, `ruleDetector`, `regexProblem`, `RULE_LIMITS`, `RuleError` | the declarative rule format and its limits |
| `runPackTests(pack)` | `hackerpot rules test` |
| `exportSigma({ packs?, date?, packsOnly? })`, `SIGMA_FIELD_MAPPING` | `hackerpot rules export --format sigma` |
| `readTar`, `writeTar` | the bounded tar reader packs are read with |
| `RulePack`, `DetectorRule`, `RuleCondition`, `RuleTest`, `PackTestReport`, `RulesConfig` | |
| `signBundle`, `verifyBundle`, `contentFiles`, `PACK_LIMITS`, `BundleKind` | the signing and verification rule packs and deception kits share |

| Deception kits (experimental) | |
| --- | --- |
| `DeceptionKits`, `createDeceptionKits(config)` | the store's active set, loaded, merged and changed at runtime; `layer()` is what is served |
| `KitStore`, `loadKit`, `loadKitSource`, `readKitSource`, `parseKit`, `kitMeta`, `parseKitRef`, `activeSetProblem` | the store on disk, and reading and validating one [kit](../detection/deception-kits.md) |
| `buildLayer`, `byPrecedence`, `fillPlaceholders`, `kitTokenRecord`, `diffKits`, `EMPTY_LAYER` | merging active kits, and comparing two |
| `KIT_LIMITS`, `KIT_CONTENT_TYPES`, `KIT_PLACEHOLDERS`, `KitError` | the format's limits and allowlists |
| `handleKitRoute`, `isKitRoute` | the `/kits` routes, for an embedded management server |
| `ProtocolOverlay` | what a kit changes about the protocol listeners (`overlay` option on each) |

## Responses

| Export | |
| --- | --- |
| `defaultResponseActions()`, `defaultResponsePolicy(block?, tarpit?)` | |
| `decoyContentAction`, `notFoundAction`, `redirectAction`, `blockAction`, `tarpitAction`, `dripFeedAction`, `largePayloadAction`, `fakeSuccessAction`, `fakeDataAction`, `gzipBombAction`, `chaosAction`, `rateLimitAction` | |
| `checkResponseActions(actions, { budgetMs? })` | serve each once over loopback |
| `sleep`, `randomBetween`, `resolveDelay` | helpers for custom actions |
| `ResponseAction`, `ResponseContext`, `ResponsePolicy`, `PolicyContext`, and each `…Options` type | |

See [response actions](../responses/actions.md).

| Policy changes | |
| --- | --- |
| `PolicyChanges`, `PolicyChangeError`, `DEFAULT_PROPOSAL_TTL_MS` | versions, approval, rollback and shadow runs of the policy |
| `MemoryPolicyHistory`, `FilePolicyHistory`, `RedisPolicyHistory`, `DEFAULT_MAX_VERSIONS`, `MAX_POLICY_VERSIONS`, `MAX_PENDING_PROPOSALS`, `MAX_KEPT_PROPOSALS`, `MAX_APPROVERS` | where versions and proposals are kept |
| `PolicyShadow`, `MAX_SHADOW_QUEUE`, `MAX_SHADOW_SAMPLES`, `MAX_SHADOW_SECONDS` | a candidate policy compared against live hits |
| `normalizeSpec`, `policyHash`, `diffPolicies`, `formatPolicyDiff`, `draftRules`, `draftSpec`, `DRAFT_DEFAULTS` | policy specs: hash, rule-level diff, drafts |
| `PolicySpec`, `PolicyVersion`, `PolicyProposal`, `ProposalView`, `ShadowReport`, `PolicyDiff` | |

See [controlled policy changes](../responses/policy-changes.md).

| Block push (experimental) | |
| --- | --- |
| `BlockPushService`, `BlockPushError`, `BLOCK_PUSH_SPECIAL_RANGES`, `MAX_BLOCK_PUSH_ENTRIES`, `MAX_BLOCK_PUSH_PENDING` | decides which addresses go on each list and keeps the lists in step |
| `cloudflareConnector`, `awsWafConnector`, `azureWafConnector`, `edlConnector` | the connectors |
| `handleBlockPushRoute`, `isBlockPushRoute` | the management routes |
| `ipv6Slash64`, `valueKey` | address forms the vendors store |
| `BlockConnector`, `BlockPushEntry`, `BlockPushPolicy`, `PendingBlock`, `ConnectorStats` | |

See [block push](../responses/block-push.md).

| Response playbooks (experimental) | |
| --- | --- |
| `PlaybookService`, `PlaybookRunError`, `PLAYBOOK_RUN_OUTCOMES` | starts, advances, gates and records runs off the request path |
| `parsePlaybooks`, `parsePlaybookFile`, `loadPlaybookFiles`, `PlaybookError`, `PLAYBOOK_LIMITS`, `PLAYBOOK_STEP_KINDS`, `PLAYBOOK_PLACEHOLDERS` | the playbook file format |
| `triggerHitOf`, `triggerMatches`, `evaluatePlaybookCondition`, `dryRunPlaybook`, `redactPlaybookValue` | matching, conditions, dry runs (`hackerpot playbooks test`), redaction |
| `filePlaybookState`, `redisPlaybookShared` | where runs are kept, and the queue to the leader with `[cluster]` |
| `createPlaybooks`, `playbookEffects`, `playbookProblems` | the service `[playbooks]` describes, its steps' effects, and the startup cross-check |
| `handlePlaybookRoute`, `isPlaybookRoute` | the management routes |
| `Playbook`, `PlaybookStep`, `PlaybookTrigger`, `PlaybookEffects`, `PlaybookRunView`, `PlaybookView`, `PlaybookDryRun` | |

See [response playbooks](../responses/playbooks.md).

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
| `MemoryStore`, `FileStore`, `RedisStore`, `ElasticStore`, `CompositeStore` | `RedisStore`, `ElasticStore` and `CompositeStore` implement the optional `HitStore.ping()` the readiness probe calls. Every one (and `PseudonymizingStore`) implements `HitStore.annotate(id, patch)`; the file store only with `FileStoreOptions.annotations` (*experimental*). See [the verdict on the first incident](../operations/reputation.md#the-verdict-on-the-first-incident) |
| `ECS_INDEX_MAPPINGS`, `ecsIndexTemplate(index)`, `ElasticSchema` | the ECS layout `ElasticStore` writes with `schema: "ecs"`; see [stores](../operations/stores.md#ecs-documents) |
| `RotatingJsonlWriter`, `ScoreLedger` | the file store's writer and score checkpoint |
| `queryHits`, `applyQuery`, `matchesQuery`, `takeLatest` | the shared `HitQuery` semantics |
| `MemoryBlocklist`, `RedisBlocklist`, `CompositeBlocklist` | |
| `EnforcingBlocklist`, `commandEnforcer`, `webhookEnforcer` | firewall enforcement |
| `RecordCipher`, `parseFileKey`, `fileKeyId`, `ENCRYPTED_LINE_PREFIX`, `RecordCipherOptions` | the file store's per-line AES-256-GCM |
| `applyDataKeys(config, keyService)`, `rotateDataKey`, `pruneRetiredDataKeys`, `readDataKeyFile`, `dataKeyFilePath`, `DATA_KEY_FILE_FORMAT`, `MAX_DATA_KEYS`, `DataKeyEntry`, `DataKeyFile`, `DataKeyResolution` | experimental: the file store's data keys when `[store.file] kms` names a key service; `resolveConfigSecrets` calls `applyDataKeys` for you. See [keys in a key service](../operations/privacy.md#keys-in-a-key-service) |
| `RetentionSweep`, `DEFAULT_SWEEP_INTERVAL_MS`, `MAX_SUBJECT_EXPORT` | retention sweeps; the file store's export cap |
| `SubjectExport`, `SubjectErasure` | what a store's optional `exportSubject` / `eraseSubject` return |

## Privacy

| Export | |
| --- | --- |
| `Pseudonymizer`, `PseudonymizerOptions` | keyed tokens for addresses: `pseudonym(ip)`, `hit(hit)`, `text(s)`, `keyId` |
| `PseudonymizingStore` | wraps a store so it writes tokens and reads by them; `reveal(token)`, `inner` |
| `SubjectRequests`, `SubjectError` | access and erasure across a store and in-memory state; `export(ip, { by, tenants? })`, `erase(ip, { by, tenants? })` |
| `SubjectScopeError`, `SubjectRequestOptions` | thrown when an erasure scoped to tenants would reach records outside them; see [privacy](../operations/privacy.md#tenants) |
| `PrivacyActionEvent`, `SubjectExportReport`, `SubjectErasureReport`, `Forgetter`, `SubjectRequestsOptions` | |
| `pseudonymizingSink(sink, pseudonymizer)` | a notification sink that receives tokens |
| `checkSharedKeyId(redis, prefix, keyId)` | warns when replicas sharing a Redis use different keys |
| `canonicalAddress`, `isPseudonym`, `PSEUDONYM_PREFIX`, `MIN_PSEUDONYM_KEY_LENGTH`, `MAX_REVEALABLE` | |
| `MAX_PREVIOUS_PSEUDONYM_KEYS` | how many `previous_keys` a pseudonymizer accepts (4); lookups and erasure cover their tokens too |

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
| `RouteScopes`, `DEFAULT_ROUTE_SCOPES`, `RouteTenancy` | the route-to-scope table; unmapped routes need `admin`. An entry's `tenants: "filtered"` admits keys bound to tenants; any other route refuses them. See [tenants](../operations/management-api.md#tenants) |
| `MANAGEMENT_API_PREFIX`, `unversionedPath(path)` | `"/v1"`, and the path with it taken off once: what the server does before the route table sees a request. See [versions](../operations/management-api.md#versions-v1). Experimental |
| `buildOpenApiDocument()`, `MANAGEMENT_OPERATIONS`, `MANAGEMENT_SCHEMAS`, `MANAGEMENT_API_VERSION`, `operationAccess(operation)`, and the types `ManagementOperation`, `OperationParameter`, `OperationResponse`, `JsonSchema` | the management API as data, and the OpenAPI 3.1 document built from it; `operationAccess` looks an operation's scope and tenancy up in the route table. See [the OpenAPI document](../operations/management-api.md#the-openapi-document). Experimental |
| `ManagementJwtVerifier`, `looksLikeJwt`, `managementJwtProblem`, `jwtActorName`, `MANAGEMENT_JWT_ALGORITHMS`, `DEFAULT_MANAGEMENT_JWT_ALGORITHMS`, and the types `ManagementJwtOptions`, `ManagementJwtAlgorithm`, `ManagementJwtCheck`, `VerifiedManagementToken` | experimental: [bearer tokens](../operations/management-api.md#bearer-tokens-from-your-identity-provider) from an identity provider; `verify(token)` never throws. Pass the options as `jwt` to `ManagementServer` |
| `ManagementRateLimiter`, `MAX_RATE_BUCKETS`, and the types `ManagementRateLimitOptions`, `RateDecision` | experimental: per-identity and per-tenant [request budgets](../operations/management-api.md#request-budgets); `take(identity, perMinute, tenants)`. `ManagementServer` takes `rateLimit` and `tenantRateLimit`, a key `rateLimit` |
| `FileOperatorLog` (`chainHead`, `chainSeq`), `verifyOperatorLog` (`onEntry` sees each verified entry), `rotatedOperatorLogs`, `hashOperatorEntry`, `formatOperatorEntry`, `AuthFailureRecorder`, `NO_OPERATOR_LOG`, `GENESIS_HASH`, `MAX_OPLOG_QUERY`, `MAX_OPLOG_DETAIL_BYTES` | the [operator log](../operations/operator-log.md); `OperatorLog` is the interface to record through |
| `OperatorLogAnchor`, `requestTimestamp`, `verifyTimeStampToken`, `buildTimeStampRequest`, `parseTimeStampResponse`, `verifyAnchors`, `readAnchors`, `appendAnchor`, `anchorsPathFor`, and the types `OperatorLogAnchorOptions`, `OperatorLogAnchorRecord`, `AnchorVerification`, `TimeStampResponse`, `TimeStampVerification`, `VerifiedTimeStamp` | experimental: [RFC 3161 anchors](../operations/operator-log.md#anchoring-with-a-time-stamping-authority) for the operator log; verification never throws |
| `redactIncident`, `isSecretHeader`, `REDACTED` | |
| `renderAlert`, `renderAnomaly`, `renderOperatorEntry`, `escapeSlack`, `escapeDiscord` | Slack and Discord |
| `SyslogSink`, `truncateBytes` | syslog over UDP, TCP or TLS; `setTls()` replaces the certificates for the next connection |
| `cefFormat`, `syslogLine` | CEF and RFC 3164 |
| `ecsDocument`, `ecsFormat`, `leefFormat`, `ocsfEvent`, `ocsfFormat`, `hitFromEcs`, `ECS_VERSION`, `OCSF_VERSION`, `SiemFormatOptions`, `SiemRecordFormat` | ECS, LEEF 2.0 and OCSF; see [field mappings](field-mappings.md) |
| `SplunkHecSink`, `KafkaSink`, `KafkaClientMissingError`, `OtlpExporter`, `SinkStats`, `SinkCounters` | the SIEM sinks; see [alert sinks](../operations/alert-sinks.md#splunk-http-event-collector). `SplunkHecSink` and `KafkaSink` also take `sendOperatorEntry(entry)` ([shipping](../operations/operator-log.md#shipping-to-a-siem)) |
| `PagerDutySink`, `OpsgenieSink`, `ServiceNowSink`, `JiraSink`, and their `…Adapter` classes and `…SinkOptions` | the paging and ticketing sinks; see [paging and ticketing](../operations/paging.md) |
| `PagingSink`, `PagingAdapter`, `PagingSinkOptions`, `PagingSinkStats`, `PagingContent`, `PagingResolution`, `PagingGroupRef`, `PagingGroupBy`, `PagingLevel` | the grouping, hourly cap and request queue they share, for a service of your own |
| `groupKey`, `pagingContent`, `pagingLevel`, `dashboardLink`, `alertSuppressed`, `jiraWikiText`, `serviceNowText`, `adfDocument` | the dedup key, the alert content and the per-format escaping, as pure functions |
| `PAGERDUTY_EVENTS_URL`, `OPSGENIE_URLS`, `parseOpsgenieResponder`, `serviceNowBaseUrl` | endpoints and parsing the sinks use |
| `createPagerDutySink`, `createOpsgenieSink`, `createServiceNowSink`, `createJiraSink`, `createPagingSinks` | build them from a resolved config; `PagerDutyConfig`, `OpsgenieConfig`, `ServiceNowConfig`, `JiraConfig`, `PagingCommonConfig` are the section types |
| `Tracer`, `SpanKind`, `parseTraceparent`, `formatTraceparent`, `MAX_SPANS_PER_TRACE`, `createTracer`, `deliverySpans`, and the types `TracerOptions`, `TraceRecording`, `FinishedSpan`, `TraceContext`, `DeliveryAttempt` | OTLP traces without the SDK: one tracer shared by `HoneypotEngine` (`tracer`), `ManagementServer` (`tracer`), the protocol honeypots (`tracer`) and the sinks (`onDelivery`), exported through `OtlpExporter.exportSpans`; see [traces](../operations/alert-sinks.md#traces) |
| `OperationalCounters`, `BuildInfo`, `KeyExpiry` (types) | what `EngineCounters.operational` carries into `/metrics`: `hackerpot_build_info`, store, retention-sweep and operator-log failures, webhook drops; see [metrics](../operations/metrics.md#what-is-exposed) |
| `formatTextLine`, `formatValue` | the injection-safe text log |
| `TrafficAudit`, `DEFAULT_AUDIT_CHECKS` | |
| `sensorStamp`, `defaultSensorId`, `SensorStatus`, `configHash`, `canonicalConfig`, `describeSensor` | sensor identity, the `/sensor` summary and the config hash. See [running many sensors](../operations/fleet.md) |
| `tenantView(store, tenants)`, `TenantStoreView`, `inTenantScope`, `tenantOf`, `effectiveTenants`, `parseTenantParam`, `tenantNameProblem`, `tenantListProblem`, `expandTenantTemplate`, `MAX_TENANTS_PER_BINDING`, `MAX_COUNTED_TENANTS` | tenant filtering: a read-only view of a store holding only some tenants' incidents, and the checks behind `?tenant=`. See [multiple customers on one installation](../operations/multi-tenancy.md) |
| `splunkIndexFor(template, tenant)` | the Splunk index an incident goes to under an `index` holding `{tenant}` |
| `fetchIocFeed`, `applyIocEntries`, `parseIps` | threat-intel ingest |
| `ReputationService`, `abuseIpdbProvider`, `greyNoiseProvider`, `describeReputation`, `ReputationQuotaError`, `MAX_REPUTATION_SCORE_BUMP`, `MAX_REPUTATION_CACHE` | [reputation lookups](../operations/reputation.md), off the request path |
| `ReputationVerdict`, `ReputationSource`, `ReputationClass`, `ReputationProvider`, `ReputationProviderId`, `ReputationServiceOptions`, `ReputationStats`, `ProviderLimits`, `AbuseIpdbOptions`, `GreyNoiseOptions`, `ReputationLookup`, `HitAnnotation` | |
| `ManagementTlsOptions`, `ListenerTlsOptions`, `ClientAuthMode`, `SyslogTlsOptions` | TLS for the management API, the metrics listener and syslog |
| `collectObservations`, `resolveIntelExportOptions` | this sensor's observations per address, from hits, and the export settings with defaults. See [intel export](../operations/intel-export.md) |
| `buildStixBundle`, `buildStixObjects`, `stixConfidence`, `TLP_MARKING_IDS` | STIX 2.1, pure |
| `buildMispEvent`, `buildMispFeed` | a MISP event and a static MISP feed, pure |
| `DETECTOR_ATTACK_TECHNIQUES` | which ATT&CK technique each detector evidences |
| `handleTaxii`, `TAXII_MEDIA_TYPE`, `STIX_MEDIA_TYPE`, `TAXII_MAX_LIMIT`, `INTEL_EXPORT_SCOPE` | the read-only TAXII 2.1 server, for a listener of your own |
| `DEFAULT_INDICATOR_TTL_SECONDS`, `DEFAULT_TO_IDS_SCORE`, `MAX_INDICATOR_TTL_SECONDS`, `MAX_EXPORT_SOURCES`, `TLP_LEVELS` | export defaults and ceilings |
| `TriageService`, `TriageError`, `incidentSubject`, `caseSubject` | [incident triage](../operations/triage.md): status, owner, comments, suppressions, metrics, erasure; `start()`, `update()`, `bulk()`, `comment()`, `suppress()`, `unsuppress()`, `mark(hit)`, `metricsText()`. Pass as `triage` to `ManagementServer` and the dashboard. Every read and write takes an optional `TriageScope` as its last argument |
| `caseTenant(scope)`, `TriageScope` | *Experimental.* The tenants a request may read triage for, and the tenant a case is opened for (`caseSubject(id, tenant)` keys it `case@<tenant>:…`). See [triage: tenants](../operations/triage.md#tenants) |
| `createBackup(config, out, options)`, `restoreBackup(config, file, options)`, `BACKUP_FORMAT`, `MAX_BACKUP_REDIS_KEYS`, `MAX_BACKUP_REDIS_BYTES`, and the types `BackupOptions`, `BackupResult`, `BackupHeader`, `BackupManifest`, `BackupPart`, `BackupPartSummary`, `BackupRedis`, `RestoreOptions`, `RestoreReport` | experimental: `hackerpot backup`; a verified, optionally sealed bundle of the registry, triage, policy history, operator log and Redis keys. See [backup and restore](../operations/backup.md) |
| `residencyReport(config)`, `enforceResidency(config)`, `classifyHost`, `defaultResidencyConfig`, `RESIDENCY_SECTIONS`, and the types `ResidencyConfig`, `ResidencyEndpoint`, `ResidencyReport` | experimental: `[residency]`, every endpoint data is sent to and its region; `loadConfig` and `resolveConfigSecrets` call `enforceResidency`. See [data residency](../operations/residency.md) |
| `MemoryTriageStore`, `FileTriageStore`, `RedisTriageStore` | the triage stores, behind the `TriageStore` interface |
| `withSuppressions(store, marker)`, `SuppressionSet`, `globMatch` | marking suppressed hits before they are recorded; the matcher; the linear path glob |
| `TRIAGE_STATUSES`, `OPEN_TRIAGE_STATUSES`, `isTriageStatus`, `TRIAGE_LIMITS` | statuses and hard ceilings |
| `TriageRecord`, `TriageSummary`, `TriageComment`, `TriageStatus`, `Suppression`, `SuppressionInput`, `TriageStore`, `TriageQuery` | |
| `RedisLeaseCoordinator`, `SingleReplicaCoordinator`, `createClusterCoordinator`, `defaultReplicaId`, `replicaIdProblem`, `leaseTimingProblem`, `LEASE_LIMITS`, `LEASE_RENEW_SCRIPT`, `LEASE_RELEASE_SCRIPT`, `MAX_REPLICA_ID_CHARS` | [several replicas](../operations/high-availability.md): the leader lease on a Redis connection (`start()`, `isLeader()`, `runExclusive(job)`, `stats()`, `close()`), and the always-leader no-op. Pass `runExclusive` as `exclusive` to `RedisStore`, `ElasticStore` or `TriageService` to gate their sweeps |
| `ClusterCoordinator`, `ClusterStats`, `ClusterCounters`, `ExclusiveRunner`, `LeaseGrant`, `LeaseRedisClient`, `RedisLeaseCoordinatorOptions`, `ClusterConfig` (types) | `ClusterCounters` is what `OperationalCounters.cluster` carries into `/metrics` |
| `PagingSharedOptions`, `PagingRedisClient` (types) | `PagingSinkOptions.shared`: paging groups kept in Redis, opened once across replicas |
| `CaseService`, `caseSlaState` | [case management](../operations/cases.md): explicit cases over a `TriageStore`; `start()`, `create()`, `update()`, `bulk()`, `comment()`, `merge()`, `split()`, `link()`, `list()`, `breaches()`, `check()` (the response-time targets), `observe(hit)` (the assignment rules), `metricsText()`, `eraseSubject()`; `isLeader` is the leader-election hook. Pass as `cases` to `ManagementServer` and the dashboard |
| `withCaseRules(store, cases)` | the hit store, with each recorded hit queued for the assignment rules after it is stored |
| `WebhookEscalation`, `pagingEscalation(name, sink)` | breach escalation targets: a signed webhook, and a paging sink by name (`PagingSink.escalate(key, content)`) |
| `CASE_SEVERITIES`, `isCaseSeverity`, `CASE_LIMITS` | severities and hard ceilings |
| `CaseFile`, `CaseSummary`, `CaseListing`, `CaseEvent`, `CaseBreach`, `CaseBreachEntry`, `CaseBreachNotice`, `CaseEscalationTarget`, `CaseInput`, `CasePatch`, `CaseMembers`, `CaseIncidentRef`, `CaseQuery`, `CaseRule`, `CaseSeverity`, `CaseSlaState`, `CaseSlaTarget`, `CaseServiceOptions`, `WebhookEscalationOptions` | |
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
| `DashboardSamlOptions` (`auth: { saml }`) | experimental: [SAML 2.0 sign-in](../operations/single-sign-on.md#saml-20) |
| `DashboardScimOptions` (`scim`), `MemoryScimStore`, `FileScimStore(path)`, `RedisScimStore({ client, keyPrefix?, ownsClient? })`, `ScimDirectoryStore`, `ScimUserRecord`, `ScimGroupRecord` | experimental: [SCIM provisioning](../operations/scim.md) and where its directory is kept |
| `DashboardServer.refusalCounts()` | experimental: refused SAML sign-ins, SCIM requests and directory refusals by `<kind>:<reason>` |
| `DashboardAccessEvent`, `DashboardIdentity`, `dashboardAccessLine(event)` | what `onAccess` reports, and the flat log line the service writes for it |
| `DashboardSource.forTenants(tenants)`, `emptySource`, `mapTenants`, `DashboardTenantMap` | tenant-bound viewers: a source narrowed to some tenants, a source holding nothing, and groups to tenants. See [multiple customers on one installation](../operations/multi-tenancy.md#dashboard-viewers) |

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
| `createBlockPush(config, deps)`, `configuredRulePacks(config)` | `[blockpush]`: the service and the EDL connector, or `undefined` when off; `[rules]`: the verified packs, a refusal as a `ConfigError`. Experimental |
| `createTriageService(config, { redis?, operatorLog?, onError? })` | `[triage]`: the store and the service, or `undefined` when off; `{ service, close() }` |
| `createCaseService(config, triage, { operatorLog?, onError?, pagingSinks?, isLeader? })` | `[cases]`: a `CaseService` over the triage service's store, or `undefined` when off; not started |
| `planReload` | |
| `ChangeControl`, `AccessGrants`, `handleChangeRoute`, `diffConfigTrees`, `classifyConfigDiff`, `formatClassifiedDiff`, `reloadClassOf`, `redactConfigValue`, `CHANGE_AREAS`, `RawConfigTransform` | experimental: [change control](../operations/change-control.md): holding changes to protected areas (`plan` on the parsed TOML, `approve`, `reject`), time-limited grants, and the live configuration diff |
| `loadResolvedConfig(options)`, `resolveConfigSecrets(config, options)` | load and resolve `file:`, `env:`, `vault:`, `aws-sm:`, `gcp-sm:`, `azure-kv:` references; `loadConfig` alone returns them as written |
| `checkSecretReferences(config)`, `SecretResolver`, `MAX_SECRET_REFERENCES` | `hackerpot secrets check`; a resolver whose provider tokens survive between refreshes |
| `parseSecretReference`, `isSecretReference`, `SecretReferenceError`, `SECRET_SCHEMES`, `LITERAL_PREFIX`, `MAX_REFERENCE_CHARS`, `MAX_SECRET_BYTES` | the reference grammar |
| `KeyService`, `parseKmsReference`, `KMS_SCHEMES`, `KmsReference`, `KmsScheme`, `WrappedDataKey` | experimental: data keys made or wrapped by AWS KMS, Cloud KMS, Azure Key Vault keys or Vault Transit, on the `[secrets]` logins: `generate(kms, context)`, `unwrap(wrapped)` |
| `ConfigError`, `Section`, `toRegExp` | the reader |
| `DEPRECATED_CONFIG_KEYS`, `applyConfigDeprecations`, `ConfigDeprecation`, `DeprecatedConfigKey` | deprecated keys and their replacements; a resolved config's `deprecations` lists the ones its file used. See [stability](../start/stability.md#deprecation) |
| `applySecurityConfig`, `fipsConfigProblems`, `FIPS_MIN_HMAC_KEY_BYTES`, `SecurityConfig` | `[security]`: switch FIPS mode on from a config, or say why it cannot be |
| `enableFipsMode`, `fipsMode`, `FipsUnavailableError`, `FIPS_TLS_CIPHERS`, `FIPS_TLS13_CIPHERSUITES`, `FIPS_ECDH_CURVES`, `FIPS_MIN_TLS_VERSION`, `FIPS_SSH_ALGORITHMS`, `FIPS_ID_TOKEN_ALGORITHMS` | [FIPS mode](../operations/fips.md), experimental |
| `buildComplianceReport`, `renderComplianceMarkdown`, `renderComplianceHtml`, `COMPLIANCE_NOTICE`, `ComplianceReport` | the [compliance evidence](../operations/compliance.md) pack, experimental |
| `buildEvidenceBundle`, `verifyEvidenceBundle`, `registerEvidenceSection`, `registerEvidenceCheck`, `evidenceRegistry`, `configSecretValues`, `EvidenceSection`, `EvidenceCheck`, `EvidenceRoute` | the signed [evidence bundle](../operations/compliance.md#the-evidence-bundle) and its extension points, experimental |
| `HackerpotConfig` and every section type | |

See [configuration](configuration.md#sharing-a-config-with-a-library-deployment) and [secrets](../operations/secrets.md).

## Testing

| Export | |
| --- | --- |
| `parseRequest` (formerly `parseRequestText`), `explainRequest`, `formatExplanation` | `hackerpot explain` |
| `parseLogLine`, `readLogLines`, `replayLog`, `formatReplaySummary` | `hackerpot replay` |

See [the command line](../testing/cli.md) and [replay](../testing/replay.md).

## Related

- [Configuration](configuration.md) · [Data shapes](data-shapes.md)
