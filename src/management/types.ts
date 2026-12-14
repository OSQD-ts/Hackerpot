import type { AlertFormat } from "./alerts.js";
import type { HoneypotHit } from "../types.js";
import type { ClientAuthMode } from "../internal/tls.js";
import type { ManagementKey } from "./keys.js";
import type { ManagementJwtOptions } from "./jwt.js";

export type { ClientAuthMode };

/** An incident is a recorded honeypot hit — the detections that fired plus the response that was served. */
export type Incident = HoneypotHit;

export interface WebhookConfig {
  /** Destination URL that each incident is POSTed to as JSON. */
  url: string;
  /**
   * How the request body is rendered. `hackerpot` (the default) posts the native
   * incident JSON to your own receiver. `slack` and `discord` render a human-readable
   * alert those platforms accept directly on an incoming-webhook URL — with the
   * attacker-controlled text escaped, mentions neutered and link previews disabled.
   * See `src/management/alerts.ts` for why each of those matters.
   */
  format?: AlertFormat;
  /** Optional HMAC-SHA256 signing secret. When set, each request carries an `X-Hackerpot-Signature` header. */
  secret?: string;
  /** Extra static headers to send (e.g. an auth token the receiver expects). */
  headers?: Record<string, string>;
  /** Delivery attempts before giving up. Default 3. */
  maxRetries?: number;
  /** Only deliver incidents whose total score is at least this — the "danger" gate for alert webhooks. Default 0 (all). */
  minScore?: number;
  /**
   * Send the source address as its network (`/24`, `/48`) rather than in full. Default false.
   *
   * Worth turning on for a channel somebody else operates. Off by default because a receiver
   * may be feeding automation from these deliveries, and coarsening an address it acts on
   * would break it silently.
   */
  maskIp?: boolean;
  /**
   * Suppress repeat alerts for the same source IP within this many seconds — one noisy
   * attacker becomes one alert, not hundreds. 0/unset disables de-duplication.
   */
  dedupeWindowSeconds?: number;
  /**
   * Rate-limit this webhook: at most `maxPerWindow` deliveries per
   * `throttleWindowSeconds`. Beyond that, incidents are dropped (not queued) until the
   * window rolls, so a flood can't hammer a chat channel or page an operator hundreds of
   * times. Both must be set to take effect.
   */
  throttleWindowSeconds?: number;
  maxPerWindow?: number;
  /**
   * Ceiling on deliveries in flight at once for this webhook. Beyond it, incidents are
   * dropped (not queued) and reported. Default 32. Unlike the throttle above this is
   * always on: it bounds *our* resource use rather than the receiver's alert volume.
   */
  maxInFlight?: number;
  /** Per-attempt deadline in ms. Default 10000. */
  timeoutMs?: number;
  /**
   * Omit the attacker-controlled request `body` from the delivered payload. The score,
   * detectors, IP, and path still go through.
   *
   * Defaults to FALSE for the `hackerpot` format (your own receiver asked for the whole
   * incident) and TRUE for `slack`/`discord`, where the body is raw attacker payload
   * being rendered to everyone in a channel. Set it explicitly to override either way.
   */
  omitBody?: boolean;
  /**
   * Strip credentials from the incident before it leaves the process. Default true.
   *
   * A captured request carries whatever was sent: `Authorization`, `Cookie`, API-key
   * headers, a login form's password. Detection and the store keep all of it; only the
   * copy sent to this webhook is reduced. Credential headers, any header whose name reads
   * as a secret (`secret`, `token`, `api-key`, `passw`, `credential`) and secret-named
   * form or JSON body fields become `[redacted]`, and those values are scrubbed from
   * detection reasons and metadata too. A body that is neither form-encoded nor valid
   * JSON is sent unchanged. Set false only for a receiver you control that needs the
   * captured credentials themselves.
   */
  redact?: boolean;
  /**
   * Also deliver traffic anomalies (a spike in flagged traffic, a new probe campaign, failing
   * detectors) raised by the audit. Default true. They bypass `minScore`, dedupe and the
   * throttle, which are about incidents; the audit's own cooldown keeps them rare.
   */
  anomalies?: boolean;
  /**
   * Also deliver operator log entries (a reload, a policy applied, a refused key). Default
   * false: they describe what operators did, which is a different audience from an alert
   * channel. Bounded at the source, so dedupe, the throttle and `minScore` do not apply.
   */
  oplog?: boolean;
  /**
   * Deliver only incidents stamped with one of these tenants: one customer's alert channel
   * receives that customer's incidents and nobody else's. Unset: every incident, as before.
   * A hook limited to tenants receives no traffic anomalies and no operator log entries,
   * because both describe the whole process rather than one tenant.
   */
  tenants?: string[];
}

export interface ManagementConfig {
  /** Turn the management API on. Defaults to true when at least one API key is set. */
  enabled?: boolean;
  /**
   * Network interface / address the management API binds to. Defaults to
   * "127.0.0.1" — loopback only. Set to an internal address (e.g. a private
   * VPC/overlay IP) to expose it to your own services, but NEVER to a
   * public interface: this API exposes captured attacker data and must not
   * be reachable by the attackers themselves.
   */
  host?: string;
  /** Port the management API listens on. Default 9500. */
  port?: number;
  /** Accepted API keys. Requests must present one via `Authorization: Bearer` or `X-API-Key`. */
  apiKeys?: string[];
  /**
   * Named keys with scopes and an optional expiry. Accepted alongside `apiKeys`, which stay
   * full-access keys. See `src/management/keys.ts`.
   */
  keys?: ManagementKey[];
  /** Enable the WebSocket live feed at `/stream`. Default true. */
  websocket?: boolean;
  /** Webhook destinations pushed to on every incident. */
  webhooks?: WebhookConfig[];
  /** Cap on webhook deliveries started per minute across all hooks together. Unset or 0: unlimited. */
  webhookGlobalMaxPerMinute?: number;
  /**
   * Serve HTTPS (and WSS for the live feed) instead of plain HTTP. Unset: plain HTTP, as before.
   * See `ManagementTlsOptions` for how client certificates combine with API keys.
   */
  tls?: ManagementTlsOptions;
  /**
   * Bearer tokens from the identity provider, accepted alongside the keys. See
   * `src/management/jwt.ts`.
   *
   * @experimental
   */
  jwt?: ManagementJwtOptions;
  /**
   * Requests per minute per admitted identity (a key, a token subject, the client certificate)
   * that has no limit of its own. Unset or 0: unlimited. Past it, `429` with `Retry-After`.
   *
   * @experimental
   */
  rateLimit?: number;
  /**
   * Requests per minute per tenant, across every key and token bound to it. Unset or 0: unlimited.
   *
   * @experimental
   */
  tenantRateLimit?: number;
}

/**
 * TLS for an operator listener: its certificate, and whether clients must present one.
 *
 * `clientAuth`:
 * - `none` (default): no client certificate is asked for.
 * - `optional`: one is asked for; a client without one is still served, a client whose
 *   certificate does not verify against `ca` is refused. The step between the two, for
 *   rolling certificates out to clients one at a time.
 * - `require`: the handshake fails without a certificate that verifies against `ca`.
 */
export interface ListenerTlsOptions {
  /** PEM certificate (chain) the listener presents. */
  cert: string | Buffer;
  /** PEM private key for `cert`. */
  key: string | Buffer;
  /** PEM CA bundle client certificates are verified against. Required unless `clientAuth` is `none`. */
  ca?: string | Buffer;
  clientAuth?: ClientAuthMode;
}

export interface ManagementTlsOptions extends ListenerTlsOptions {
  /**
   * With `clientAuth: "require"`, let a verified client certificate authenticate on its own,
   * without an API key. Default false: the certificate is needed IN ADDITION to the key.
   *
   * Two factors by default because they fail differently: a key leaks through a shell history
   * or a pasted config, a client key through a stolen machine. Requiring both means either leak
   * alone is not enough. Turning this on trades that for not having a shared secret to rotate
   * at all — reasonable when certificates are short-lived and issued per client.
   */
  clientCertAuthOnly?: boolean;
}
