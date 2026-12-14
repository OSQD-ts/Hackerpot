import { ConfigError } from "./reader.js";
import { tenantSettingsProblem, type HackerpotConfig } from "./schema.js";
import { parseOtlpHeaders } from "../notify/otel.js";
import { parseFileKey } from "../stores/cipher.js";
import { parseKmsReference } from "../secrets/kms.js";
import { MIN_PSEUDONYM_KEY_LENGTH } from "../privacy/pseudonym.js";
import { MAX_SENSOR_ID_CHARS, sensorNameProblem, sensorTagsProblem } from "../sensor.js";
import { tenantNameProblem } from "../tenancy.js";
import { isIndirectSecret } from "../secrets/refs.js";
import { replicaIdProblem } from "../cluster/coordinator.js";
import { applyBlockPushEnv } from "./blockpush.js";

/**
 * Environment-variable overrides, applied on top of a loaded config file.
 *
 * Precedence is: built-in defaults < config file < environment. Containers get
 * their config baked into an image or mounted as a file, then tweak the last
 * mile per deployment with `-e` — so the environment has to win. Every variable
 * here predates the config file and keeps working exactly as before.
 */

function read(env: NodeJS.ProcessEnv, name: string): string | undefined {
  const value = env[name];
  return value && value.trim() ? value.trim() : undefined;
}

function asBoolean(name: string, value: string): boolean {
  const normalized = value.toLowerCase();
  if (["1", "true", "yes", "on"].includes(normalized)) return true;
  if (["0", "false", "no", "off"].includes(normalized)) return false;
  throw new ConfigError(`${name}: must be true or false, got "${value}"`);
}

function asInteger(name: string, value: string): number {
  const parsed = Number(value);
  if (!Number.isInteger(parsed) || parsed < 0) throw new ConfigError(`${name}: must be a non-negative integer, got "${value}"`);
  return parsed;
}

/** Same range rail the config file gets — an override must not smuggle past it. */
function asPort(name: string, value: string): number {
  const parsed = asInteger(name, value);
  if (parsed > 65535) throw new ConfigError(`${name}: must be a TCP port between 0 and 65535, got "${value}"`);
  return parsed;
}

function asList(value: string): string[] {
  return value.split(",").map((entry) => entry.trim()).filter(Boolean);
}

export function applyEnvOverrides(config: HackerpotConfig, env: NodeJS.ProcessEnv = process.env): HackerpotConfig {
  const port = read(env, "PORT");
  if (port !== undefined) config.server.port = asPort("PORT", port);

  const host = read(env, "HOST");
  if (host !== undefined) config.server.host = host;

  // Prefixed, unlike the deployment facts around it: a bare FIPS would collide with whatever
  // else in a container reads that name, and this one changes which algorithms run at all.
  const fips = read(env, "HACKERPOT_FIPS");
  if (fips !== undefined) config.security.fips = asBoolean("HACKERPOT_FIPS", fips);

  const trustProxy = read(env, "TRUST_PROXY");
  if (trustProxy !== undefined) config.server.trustProxy = asBoolean("TRUST_PROXY", trustProxy);
  const trustedProxies = read(env, "TRUSTED_PROXIES");
  if (trustedProxies !== undefined) config.server.trustedProxies = asList(trustedProxies);
  const proxyHops = read(env, "PROXY_HOPS");
  if (proxyHops !== undefined) config.server.proxyHops = asInteger("PROXY_HOPS", proxyHops);
  if (!config.server.trustProxy && (trustedProxies !== undefined || proxyHops !== undefined)) {
    throw new ConfigError(`${trustedProxies !== undefined ? "TRUSTED_PROXIES" : "PROXY_HOPS"} is set but trust_proxy is false, so the forwarded header is never read; set TRUST_PROXY=true or remove it`);
  }
  if (config.server.proxyHops !== undefined && config.server.proxyHops < 1) throw new ConfigError("PROXY_HOPS must be at least 1");

  const logFormat = read(env, "LOG_FORMAT");
  if (logFormat !== undefined) {
    const normalized = logFormat.toLowerCase();
    if (normalized !== "json" && normalized !== "text" && normalized !== "ecs") throw new ConfigError(`LOG_FORMAT: must be "json", "text" or "ecs", got "${logFormat}"`);
    config.logging.format = normalized;
  }

  const scanPorts = read(env, "SCAN_PORTS");
  if (scanPorts !== undefined) {
    config.portScan.ports = asList(scanPorts).map((entry) => asPort("SCAN_PORTS", entry));
    config.portScan.enabled = config.portScan.ports.length > 0;
  }

  const scanBanner = read(env, "SCAN_BANNER");
  if (scanBanner !== undefined) config.portScan.banner = scanBanner;

  const hitLog = read(env, "HIT_LOG");
  if (hitLog !== undefined) {
    config.store.file.path = hitLog;
    config.store.file.enabled = true;
  }

  const redisUrl = read(env, "REDIS_URL");
  if (redisUrl !== undefined) {
    config.store.redis.url = redisUrl;
    config.store.redis.enabled = true;
  }

  const redisTtl = read(env, "REDIS_SCORE_TTL");
  if (redisTtl !== undefined) config.store.redis.scoreTtlSeconds = asInteger("REDIS_SCORE_TTL", redisTtl);

  // Retention has to be tunable from the environment because it is what decides Redis's
  // memory ceiling, and that ceiling is a *deployment* fact. The hit log is one Redis
  // list holding whole incidents, request body included, so its worst case is
  // `max_hits x MAX_BODY_BYTES` — 10000 x 64 KB is roughly 630 MB, well past the memory
  // a modest Redis container is given. No `maxmemory-policy` rescues that either: the
  // list is a single key, so LRU eviction would drop the small score and block keys
  // (the security-critical state) long before it touched the list that is actually
  // growing. Bounding retention is the only thing that bounds it. See docker-compose.yml.
  const redisMaxHits = read(env, "REDIS_MAX_HITS");
  if (redisMaxHits !== undefined) config.store.redis.maxHits = asInteger("REDIS_MAX_HITS", redisMaxHits);

  // Keys belong in the environment rather than in a file baked into an image. Each goes
  // through the same validation the file's value gets, and the cross-field checks run again
  // because the environment can change the answer.
  const hitLogKey = read(env, "HIT_LOG_KEY");
  if (hitLogKey !== undefined) {
    config.store.file.key = hitLogKey;
    config.store.file.keyFile = "";
  }
  const hitLogOldKeys = read(env, "HIT_LOG_OLD_KEYS");
  if (hitLogOldKeys !== undefined) config.store.file.oldKeys = asList(hitLogOldKeys);
  for (const [name, value] of [["HIT_LOG_KEY", hitLogKey], ...(hitLogOldKeys !== undefined ? config.store.file.oldKeys.map((key) => ["HIT_LOG_OLD_KEYS", key]) : [])] as Array<[string, string | undefined]>) {
    // A reference (HIT_LOG_KEY=file:/run/secrets/hit-log-key) is checked once it is resolved.
    if (value === undefined || isIndirectSecret(value)) continue;
    try {
      parseFileKey(value);
    } catch (err) {
      throw new ConfigError(`${name}: ${(err as Error).message}`);
    }
  }
  // A key service in place of a static key (stores/data-keys.ts). Set from the environment, it
  // replaces the file's key, as HIT_LOG_KEY replaces key_file.
  const hitLogKms = read(env, "HIT_LOG_KMS");
  if (hitLogKms !== undefined) {
    try {
      parseKmsReference(hitLogKms);
    } catch (err) {
      throw new ConfigError(`HIT_LOG_KMS: ${(err as Error).message}`);
    }
    if (hitLogKey !== undefined) throw new ConfigError("HIT_LOG_KMS and HIT_LOG_KEY are both set; set one of them");
    config.store.file.kms = hitLogKms;
    config.store.file.key = "";
    config.store.file.keyFile = "";
  }
  if (config.store.file.kms !== "" && hitLogKey !== undefined) throw new ConfigError("HIT_LOG_KEY is set but [store.file] kms names a key service; set one of them");
  if (config.store.file.encrypt && config.store.file.key === "" && config.store.file.keyFile === "" && config.store.file.kms === "") {
    throw new ConfigError("[store.file] encrypt is on but no key is set: set HIT_LOG_KEY, key, key_file or kms");
  }

  const privacyKey = read(env, "PRIVACY_KEY");
  if (privacyKey !== undefined) {
    if (!isIndirectSecret(privacyKey) && privacyKey.length < MIN_PSEUDONYM_KEY_LENGTH) throw new ConfigError(`PRIVACY_KEY: must be at least ${MIN_PSEUDONYM_KEY_LENGTH} characters from a random source`);
    config.privacy.key = privacyKey;
  }
  // The keys used before PRIVACY_KEY, newest first, for the migration window after a rotation.
  const privacyPreviousKeys = read(env, "PRIVACY_PREVIOUS_KEYS");
  if (privacyPreviousKeys !== undefined) {
    config.privacy.previousKeys = asList(privacyPreviousKeys);
    for (const previous of config.privacy.previousKeys) {
      if (!isIndirectSecret(previous) && previous.length < MIN_PSEUDONYM_KEY_LENGTH) throw new ConfigError(`PRIVACY_PREVIOUS_KEYS: every key must be at least ${MIN_PSEUDONYM_KEY_LENGTH} characters from a random source`);
    }
  }
  if (config.privacy.key !== "" && config.privacy.previousKeys.includes(config.privacy.key)) throw new ConfigError("PRIVACY_PREVIOUS_KEYS: lists the current key; a previous key is one used before it, never the key itself");
  const pseudonymize = read(env, "PRIVACY_PSEUDONYMIZE");
  if (pseudonymize !== undefined) config.privacy.pseudonymize = asBoolean("PRIVACY_PSEUDONYMIZE", pseudonymize);
  if (config.privacy.pseudonymize && config.privacy.key === "") throw new ConfigError("[privacy] pseudonymize is on but no key is set: set PRIVACY_KEY or [privacy] key");

  const honeytokens = read(env, "HONEYTOKENS");
  if (honeytokens !== undefined) {
    const tokens = asList(honeytokens).map((value) => ({ value, label: "env-honeytoken" }));
    config.detectors.honeytoken.options.tokens = tokens;
    config.detectors.honeytoken.enabled = tokens.length > 0;
  }

  const managementKeys = read(env, "MANAGEMENT_API_KEYS");
  if (managementKeys !== undefined) {
    config.management.apiKeys = asList(managementKeys);
    config.management.enabled = config.management.apiKeys.length > 0;
  }

  const managementHost = read(env, "MANAGEMENT_HOST");
  if (managementHost !== undefined) config.management.host = managementHost;

  const managementPort = read(env, "MANAGEMENT_PORT");
  if (managementPort !== undefined) config.management.port = asPort("MANAGEMENT_PORT", managementPort);

  // Certificate paths are deployment facts: a container mounts its secrets at paths only the
  // orchestrator knows, so they are settable here the way the bind address is.
  const managementTlsCert = read(env, "MANAGEMENT_TLS_CERT");
  if (managementTlsCert !== undefined) config.management.tlsCert = managementTlsCert;
  const managementTlsKey = read(env, "MANAGEMENT_TLS_KEY");
  if (managementTlsKey !== undefined) config.management.tlsKey = managementTlsKey;
  const managementTlsCa = read(env, "MANAGEMENT_TLS_CA");
  if (managementTlsCa !== undefined) config.management.tlsCa = managementTlsCa;
  const managementClientAuth = read(env, "MANAGEMENT_CLIENT_AUTH");
  if (managementClientAuth !== undefined) {
    if (managementClientAuth !== "none" && managementClientAuth !== "optional" && managementClientAuth !== "require") {
      throw new ConfigError(`MANAGEMENT_CLIENT_AUTH: must be "none", "optional" or "require", got "${managementClientAuth}"`);
    }
    config.management.clientAuth = managementClientAuth;
  }
  // The same pairing rules [management] gets from the file, again, because the environment can
  // change the answer.
  const m = config.management;
  if ((m.tlsCert === "") !== (m.tlsKey === "")) throw new ConfigError("MANAGEMENT_TLS_CERT and MANAGEMENT_TLS_KEY: the management API needs both to serve TLS, or neither");
  if (m.clientAuth !== "none" && (m.tlsCert === "" || m.tlsCa === "")) {
    throw new ConfigError(`MANAGEMENT_CLIENT_AUTH: "${m.clientAuth}" needs tls_cert and tls_ca (MANAGEMENT_TLS_CERT, MANAGEMENT_TLS_CA): client certificates only exist over TLS and are verified against that CA`);
  }
  if (m.clientAuth === "none" && m.tlsCa !== "") throw new ConfigError('MANAGEMENT_TLS_CA: only verifies client certificates, and client_auth = "none" never asks for one; set MANAGEMENT_CLIENT_AUTH');
  if (m.clientCertAuthOnly && m.clientAuth !== "require") throw new ConfigError('MANAGEMENT_CLIENT_AUTH: client_cert_auth_only needs client_auth = "require"');

  // MANAGEMENT_KEY_<NAME> supplies the secret of the [[management.keys]] entry with that name
  // (upper-cased, "." and "-" as "_"), so the file can say what a key may do while the secret
  // stays in the deployment. One naming no entry is refused: it would otherwise do nothing.
  for (const variable of Object.keys(env).sort()) {
    if (!variable.startsWith("MANAGEMENT_KEY_")) continue;
    const secret = read(env, variable);
    if (secret === undefined) continue;
    const wanted = variable.slice("MANAGEMENT_KEY_".length);
    const at = config.management.keys.findIndex((key) => key.name.toUpperCase().replace(/[.-]/g, "_") === wanted);
    if (at === -1) throw new ConfigError(`${variable}: names no [[management.keys]] entry; add one with name = "${wanted.toLowerCase()}" and its scopes`);
    // The environment wins over a digest in the file as well as over a key.
    const { keySha256: _fromFile, ...rest } = config.management.keys[at]!;
    config.management.keys[at] = { ...rest, key: secret };
  }
  for (const key of config.management.keys) {
    if ((key.key ?? "") === "" && (key.keySha256 ?? "") === "") {
      throw new ConfigError(`[[management.keys]] "${key.name}": has no secret; set key, key_sha256, or MANAGEMENT_KEY_${key.name.toUpperCase().replace(/[.-]/g, "_")}`);
    }
  }

  if (config.management.enabled && config.management.apiKeys.length === 0 && config.management.keys.length === 0 && !config.management.clientCertAuthOnly && !config.management.jwt.enabled) {
    throw new ConfigError("MANAGEMENT_API_KEYS: is required when the management API is enabled");
  }

  // The dashboard's credentials belong in the environment rather than in a file baked into
  // an image, and `hackerpot dashboard` run as its own container is configured mostly here.
  const dashboardEnabled = read(env, "DASHBOARD_ENABLED");
  if (dashboardEnabled !== undefined) config.dashboard.enabled = asBoolean("DASHBOARD_ENABLED", dashboardEnabled);

  const dashboardHost = read(env, "DASHBOARD_HOST");
  if (dashboardHost !== undefined) config.dashboard.host = dashboardHost;

  const dashboardPort = read(env, "DASHBOARD_PORT");
  if (dashboardPort !== undefined) config.dashboard.port = asPort("DASHBOARD_PORT", dashboardPort);

  const dashboardToken = read(env, "DASHBOARD_TOKEN");
  const dashboardUser = read(env, "DASHBOARD_USERNAME");
  const dashboardPassword = read(env, "DASHBOARD_PASSWORD");
  if (dashboardToken !== undefined) {
    if (!isIndirectSecret(dashboardToken) && dashboardToken.length < 16) throw new ConfigError("DASHBOARD_TOKEN: must be at least 16 characters from a random source");
    config.dashboard.auth = { kind: "token", token: dashboardToken };
  } else if (dashboardUser !== undefined || dashboardPassword !== undefined) {
    const username = dashboardUser ?? (config.dashboard.auth.kind === "basic" ? config.dashboard.auth.username : "");
    if (username === "" || dashboardPassword === undefined) throw new ConfigError("DASHBOARD_USERNAME and DASHBOARD_PASSWORD: basic auth needs both");
    config.dashboard.auth = { kind: "basic", username, password: dashboardPassword };
  }

  // The single sign-on client secret, kept out of the file for the same reason as a password.
  const dashboardOidcSecret = read(env, "DASHBOARD_OIDC_CLIENT_SECRET");
  if (dashboardOidcSecret !== undefined) config.dashboard.oidc.clientSecret = dashboardOidcSecret;
  const oidc = config.dashboard.oidc;
  if (config.dashboard.auth.kind === "oidc" && oidc.clientSecret === "" && (oidc.tokenEndpointAuth === "client_secret_basic" || oidc.tokenEndpointAuth === "client_secret_post")) {
    throw new ConfigError(`DASHBOARD_OIDC_CLIENT_SECRET: [dashboard.oidc] token_endpoint_auth is ${oidc.tokenEndpointAuth}, which needs a client secret; set it here or as client_secret`);
  }

  // The SCIM bearer token, likewise; a configuration that enables SCIM must end up with one.
  const dashboardScimToken = read(env, "DASHBOARD_SCIM_TOKEN");
  if (dashboardScimToken !== undefined) {
    if (!isIndirectSecret(dashboardScimToken) && dashboardScimToken.length < 32) throw new ConfigError("DASHBOARD_SCIM_TOKEN: must be at least 32 characters from a random source");
    config.dashboard.scim.token = dashboardScimToken;
    config.dashboard.scim.tokenSha256 = "";
  }
  const scim = config.dashboard.scim;
  if (scim.enabled && scim.token === "" && scim.tokenSha256 === "") throw new ConfigError("DASHBOARD_SCIM_TOKEN: [dashboard.scim] is enabled with no token; set it here, or token or token_sha256 in the file");

  // Behind a reverse proxy the dashboard is reached by a public name, which must be listed
  // or the rebinding check refuses it; a container is where that name is known.
  const dashboardAllowedHosts = read(env, "DASHBOARD_ALLOWED_HOSTS");
  if (dashboardAllowedHosts !== undefined) config.dashboard.allowedHosts = asList(dashboardAllowedHosts);

  const dashboardAllowedClients = read(env, "DASHBOARD_ALLOWED_CLIENTS");
  if (dashboardAllowedClients !== undefined) config.dashboard.allowedClients = asList(dashboardAllowedClients);

  const dashboardManagementUrl = read(env, "DASHBOARD_MANAGEMENT_URL");
  if (dashboardManagementUrl !== undefined) config.dashboard.managementUrl = dashboardManagementUrl;

  const dashboardManagementKey = read(env, "DASHBOARD_MANAGEMENT_API_KEY");
  if (dashboardManagementKey !== undefined) config.dashboard.managementApiKey = dashboardManagementKey;

  const dashboardManagementCa = read(env, "DASHBOARD_MANAGEMENT_CA");
  if (dashboardManagementCa !== undefined) config.dashboard.managementCa = dashboardManagementCa;
  const dashboardManagementCert = read(env, "DASHBOARD_MANAGEMENT_CERT");
  if (dashboardManagementCert !== undefined) config.dashboard.managementCert = dashboardManagementCert;
  // _CERT_KEY rather than _KEY: beside DASHBOARD_MANAGEMENT_API_KEY, a bare _KEY would read as the
  // API key, and a key file path sent as a bearer token is a confusing way to find out.
  const dashboardManagementTlsKey = read(env, "DASHBOARD_MANAGEMENT_CERT_KEY");
  if (dashboardManagementTlsKey !== undefined) config.dashboard.managementKey = dashboardManagementTlsKey;
  if ((config.dashboard.managementCert === "") !== (config.dashboard.managementKey === "")) {
    throw new ConfigError("DASHBOARD_MANAGEMENT_CERT and DASHBOARD_MANAGEMENT_CERT_KEY: a client certificate is presented with its key, so set both or neither");
  }
  // Several sources, one key each. Named after the source so each key can live in its own
  // secret, and so `[[dashboard.sources]]` in a file baked into an image needs no key at all.
  for (const source of config.dashboard.sources) {
    const name = dashboardSourceKeyEnv(source.name);
    const key = read(env, name);
    if (key !== undefined) source.apiKey = key;
  }

  // Which sensor this is: a deployment fact if anything is. The same rules `[sensor]` gets.
  const sensorId = read(env, "SENSOR_ID");
  if (sensorId !== undefined) {
    const problem = sensorNameProblem(sensorId, MAX_SENSOR_ID_CHARS);
    if (problem !== undefined) throw new ConfigError(`SENSOR_ID: ${problem}`);
    config.sensor.id = sensorId;
  }
  const sensorSite = read(env, "SENSOR_SITE");
  if (sensorSite !== undefined) {
    const problem = sensorNameProblem(sensorSite, MAX_SENSOR_ID_CHARS);
    if (problem !== undefined) throw new ConfigError(`SENSOR_SITE: ${problem}`);
    config.sensor.site = sensorSite;
  }
  const sensorTags = read(env, "SENSOR_TAGS");
  if (sensorTags !== undefined) {
    const tags = asList(sensorTags);
    const problem = sensorTagsProblem(tags);
    if (problem !== undefined) throw new ConfigError(`SENSOR_TAGS: ${problem}`);
    config.sensor.tags = tags;
  }
  const sensorTenant = read(env, "SENSOR_TENANT");
  if (sensorTenant !== undefined) {
    const problem = tenantNameProblem(sensorTenant);
    if (problem !== undefined) throw new ConfigError(`SENSOR_TENANT: ${problem}`);
    config.sensor.tenant = sensorTenant;
  }
  // Which replica this is, for the cluster lease: a pod name from the downward API fits.
  const replicaId = read(env, "HACKERPOT_REPLICA_ID");
  if (replicaId !== undefined) {
    const problem = replicaIdProblem(replicaId);
    if (problem !== undefined) throw new ConfigError(`HACKERPOT_REPLICA_ID: ${problem}`);
    config.cluster.replicaId = replicaId;
  }
  // Checked once the tenant can no longer change, so a prefix or path meant for one tenant is
  // refused here rather than written to as everybody's.
  const tenantProblem = tenantSettingsProblem(config);
  if (tenantProblem !== undefined) throw new ConfigError(tenantProblem);

  // The same checks `[dashboard]` gets when the file is parsed, again, because the environment
  // can change the answer: DASHBOARD_HOST=0.0.0.0 with no auth would otherwise pass here and
  // fail only once the service had bound every other listener.
  const loopback = ["127.0.0.1", "::1", "localhost"].includes(config.dashboard.host);
  if (config.dashboard.enabled && !loopback && config.dashboard.auth.kind === "default") {
    throw new ConfigError(`DASHBOARD_HOST: the dashboard binds ${config.dashboard.host}, which needs authentication: set DASHBOARD_USERNAME and DASHBOARD_PASSWORD, or DASHBOARD_TOKEN`);
  }
  if (config.dashboard.auth.kind === "basic" && config.dashboard.refusal !== "unauthorized") {
    throw new ConfigError(`DASHBOARD_USERNAME: basic auth cannot work with refusal "${config.dashboard.refusal}", because no browser would ever be asked for the password`);
  }

  applySiemSinkEnv(config, env);
  applyPagingEnv(config, env);
  applySecretsEnv(config, env);
  applyHoneytokenReputationEnv(config, env);
  applyBlockPushEnv(config, env);

  return config;
}

/**
 * The Vault client's own variables, honoured as fallbacks for an empty `[secrets.vault]` key, the
 * way every Vault client reads them. The cloud providers read their standard variables
 * (`AWS_*`, `GOOGLE_APPLICATION_CREDENTIALS`, `AZURE_*`) when they log in, because those can
 * change under a running process (a rotated web-identity token) and are not settings.
 */
function applySecretsEnv(config: HackerpotConfig, env: NodeJS.ProcessEnv): void {
  const vault = config.secrets.vault;
  const address = read(env, "VAULT_ADDR");
  if (vault.address === "" && address !== undefined) {
    if (!/^https?:\/\//i.test(address)) throw new ConfigError(`VAULT_ADDR: must be an http(s) URL, got "${address}"`);
    vault.address = address;
  }
  const namespace = read(env, "VAULT_NAMESPACE");
  if (vault.namespace === "" && namespace !== undefined) vault.namespace = namespace;
  const ca = read(env, "VAULT_CACERT");
  if (vault.caFile === "" && ca !== undefined) vault.caFile = ca;
  const token = read(env, "VAULT_TOKEN");
  if (vault.token === "" && token !== undefined) vault.token = token;
}

/**
 * The reputation API keys, and the honeytoken registry's public URL.
 *
 * The keys are secrets and belong in the environment. The cross-checks run here, after it is
 * applied, because a key supplied only through the environment is a valid configuration.
 */
function applyHoneytokenReputationEnv(config: HackerpotConfig, env: NodeJS.ProcessEnv): void {
  const publicUrl = read(env, "HONEYTOKEN_PUBLIC_URL");
  if (publicUrl !== undefined) {
    if (!/^https?:\/\/[^/\s]+/i.test(publicUrl)) throw new ConfigError(`HONEYTOKEN_PUBLIC_URL: must be an http(s) URL, got "${publicUrl}"`);
    config.honeytokens.publicUrl = publicUrl;
  }
  const abuseKey = read(env, "ABUSEIPDB_API_KEY");
  if (abuseKey !== undefined) config.reputation.abuseipdb.apiKey = abuseKey;
  const greyKey = read(env, "GREYNOISE_API_KEY");
  if (greyKey !== undefined) config.reputation.greynoise.apiKey = greyKey;
  const r = config.reputation;
  if (!r.enabled) return;
  if (!r.abuseipdb.enabled && !r.greynoise.enabled) {
    throw new ConfigError("[reputation] is enabled but turns on no provider: enable [reputation.abuseipdb] or [reputation.greynoise]");
  }
  if (r.abuseipdb.enabled && r.abuseipdb.apiKey === "") {
    throw new ConfigError("[reputation.abuseipdb] api_key: is required; set it in the file or, better, in ABUSEIPDB_API_KEY");
  }
  if (r.greynoise.enabled && r.greynoise.edition === "enterprise" && r.greynoise.apiKey === "") {
    throw new ConfigError('[reputation.greynoise] api_key: is required with edition = "enterprise"; set it in the file or, better, in GREYNOISE_API_KEY');
  }
}

/**
 * The SIEM sinks' secrets and the OpenTelemetry fallbacks.
 *
 * The tokens are the reason these exist: a HEC token or a SASL password belongs in the
 * environment rather than in a file baked into an image. The two `OTEL_EXPORTER_OTLP_*`
 * variables are the ones every OpenTelemetry component reads, honoured here as *fallbacks*:
 * they fill an empty `[otel]` endpoint or headers, and never switch the exporter on by
 * themselves, because a container can carry them for some other process, and an existing
 * deployment must not start pushing data somewhere because it was upgraded.
 */
function applySiemSinkEnv(config: HackerpotConfig, env: NodeJS.ProcessEnv): void {
  const splunkToken = read(env, "SPLUNK_HEC_TOKEN");
  if (splunkToken !== undefined) config.splunk.token = splunkToken;
  const splunkUrl = read(env, "SPLUNK_HEC_URL");
  if (splunkUrl !== undefined) {
    if (!/^https?:\/\//i.test(splunkUrl)) throw new ConfigError(`SPLUNK_HEC_URL: must be an http(s) URL, got "${splunkUrl}"`);
    config.splunk.url = splunkUrl;
    config.splunk.enabled = true;
  }
  if (config.splunk.enabled && config.splunk.token === "") {
    throw new ConfigError("[splunk] token: is required when the Splunk sink is enabled; set it in the file or, better, in SPLUNK_HEC_TOKEN");
  }

  const sentinelSecret = read(env, "SENTINEL_CLIENT_SECRET");
  if (sentinelSecret !== undefined) config.sentinel.clientSecret = sentinelSecret;
  if (config.sentinel.enabled && config.sentinel.clientSecret === "") {
    throw new ConfigError("[sentinel] client_secret: is required when the Sentinel sink is enabled; set it in the file or, better, in SENTINEL_CLIENT_SECRET");
  }
  const chronicleKey = read(env, "CHRONICLE_PRIVATE_KEY");
  if (chronicleKey !== undefined) config.chronicle.privateKey = chronicleKey.replace(/\\n/g, "\n");
  if (config.chronicle.enabled && config.chronicle.credentialsFile === "" && (config.chronicle.clientEmail === "" || config.chronicle.privateKey === "")) {
    throw new ConfigError("[chronicle] credentials_file: the service account is required when the Chronicle sink is enabled: credentials_file, or client_email with private_key (or CHRONICLE_PRIVATE_KEY)");
  }

  const kafkaPassword = read(env, "KAFKA_SASL_PASSWORD");
  if (kafkaPassword !== undefined) config.kafka.sasl.password = kafkaPassword;
  const kafkaBrokers = read(env, "KAFKA_BROKERS");
  if (kafkaBrokers !== undefined) {
    config.kafka.brokers = asList(kafkaBrokers);
    config.kafka.enabled = config.kafka.brokers.length > 0;
  }
  if (config.kafka.enabled && config.kafka.sasl.mechanism !== "none" && config.kafka.sasl.password === "") {
    throw new ConfigError(`[kafka.sasl] password: is required with mechanism "${config.kafka.sasl.mechanism}"; set it in the file or, better, in KAFKA_SASL_PASSWORD`);
  }

  if (config.otel.endpoint === "") {
    const endpoint = read(env, "OTEL_EXPORTER_OTLP_ENDPOINT");
    if (endpoint !== undefined) {
      if (!/^https?:\/\//i.test(endpoint)) throw new ConfigError(`OTEL_EXPORTER_OTLP_ENDPOINT: must be an http(s) URL, got "${endpoint}"`);
      config.otel.endpoint = endpoint;
    }
  }
  if (Object.keys(config.otel.headers).length === 0) {
    const headers = read(env, "OTEL_EXPORTER_OTLP_HEADERS");
    if (headers !== undefined) config.otel.headers = parseOtlpHeaders(headers);
  }
  if (config.otel.enabled && config.otel.endpoint === "") {
    throw new ConfigError("[otel] endpoint: is required when the OpenTelemetry exporter is enabled; set it in the file or in OTEL_EXPORTER_OTLP_ENDPOINT");
  }
}

/**
 * The paging and ticketing sinks' credentials, and the checks that need them.
 *
 * A secret here fills the file's value and never switches a sink on by itself: a container may
 * carry a Jira token for some other process, and an upgrade must not start opening tickets
 * because of it. Each sink is turned on by the setting that says where it sends (a routing or
 * API key written in the file, an instance, a base URL) or by `enabled = true`.
 */
function applyPagingEnv(config: HackerpotConfig, env: NodeJS.ProcessEnv): void {
  const routingKey = read(env, "PAGERDUTY_ROUTING_KEY");
  if (routingKey !== undefined) config.pagerduty.routingKey = routingKey;
  if (config.pagerduty.enabled && config.pagerduty.routingKey === "") {
    throw new ConfigError("[pagerduty] routing_key: is required when the PagerDuty sink is enabled; set it in the file or, better, in PAGERDUTY_ROUTING_KEY");
  }

  const opsgenieKey = read(env, "OPSGENIE_API_KEY");
  if (opsgenieKey !== undefined) config.opsgenie.apiKey = opsgenieKey;
  if (config.opsgenie.enabled && config.opsgenie.apiKey === "") {
    throw new ConfigError("[opsgenie] api_key: is required when the Opsgenie sink is enabled; set it in the file or, better, in OPSGENIE_API_KEY");
  }

  const snPassword = read(env, "SERVICENOW_PASSWORD");
  if (snPassword !== undefined) config.servicenow.password = snPassword;
  const snSecret = read(env, "SERVICENOW_CLIENT_SECRET");
  if (snSecret !== undefined) config.servicenow.clientSecret = snSecret;
  if (config.servicenow.enabled) {
    if (config.servicenow.clientId !== "" && config.servicenow.clientSecret === "") {
      throw new ConfigError("[servicenow] client_secret: is required with client_id; set it in the file or, better, in SERVICENOW_CLIENT_SECRET");
    }
    if (config.servicenow.clientId === "" && config.servicenow.password === "") {
      throw new ConfigError("[servicenow] password: is required for basic auth; set it in the file or, better, in SERVICENOW_PASSWORD, or use client_id and client_secret");
    }
  }

  const jiraToken = read(env, "JIRA_API_TOKEN");
  if (jiraToken !== undefined) config.jira.apiToken = jiraToken;
  const jiraPat = read(env, "JIRA_PAT");
  if (jiraPat !== undefined) config.jira.pat = jiraPat;
  if (config.jira.enabled && config.jira.pat === "" && (config.jira.email === "" || config.jira.apiToken === "")) {
    throw new ConfigError("[jira] needs email and api_token (JIRA_API_TOKEN), or pat (JIRA_PAT), when the Jira sink is enabled");
  }
}

/**
 * The environment variable holding one dashboard source's API key: `DASHBOARD_SOURCE_<NAME>_API_KEY`,
 * the name upper-cased with `-` written as `_`. Source names are validated to letters, digits, `_`
 * and `-`, so every name maps to a valid variable.
 */
export function dashboardSourceKeyEnv(name: string): string {
  return `DASHBOARD_SOURCE_${name.toUpperCase().replace(/-/g, "_")}_API_KEY`;
}
