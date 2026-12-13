import type { HoneytokenMatcher } from "../honeytokens/matcher.js";
import type { HoneytokenHitInfo, HoneytokenRecord } from "../honeytokens/types.js";
import type { Detection, DetectionContext, Detector } from "./types.js";

export interface Honeytoken {
  /** The exact secret value seeded as bait (a fake API key, password, session id, account number, …). */
  value: string;
  /** Human-readable name for where you planted it, shown in logs. */
  label?: string;
}

export interface HoneytokenOptions {
  /** The seeded bait values to watch for. */
  tokens: Array<Honeytoken | string>;
  score?: number;
  respondWith?: string;
  /**
   * A honeytoken registry whose watched tokens are matched as well as `tokens`. Read live on
   * every request, so a token planted or retired while the process runs takes effect on the
   * next one without rebuilding the detector. See `HoneytokenRegistry`.
   */
  registry?: { readonly matcher: HoneytokenMatcher };
  /** Points a registered token's use adds. Default `score`. */
  registryScore?: number;
  /** Response for a request to a URL or document token. Default `decoy-content`, serving a 1×1 image. */
  urlRespondWith?: string;
}

/** What a URL token answers with: a 1×1 image, so a document that fetched it renders nothing odd. */
const URL_TOKEN_PAYLOAD = Object.freeze({ status: 200, contentType: "image/svg+xml", body: '<svg xmlns="http://www.w3.org/2000/svg" width="1" height="1"/>' });

/** The incident-safe description of a registered token: never its material. */
export function honeytokenHitInfo(record: HoneytokenRecord): HoneytokenHitInfo {
  return { id: record.id, kind: record.kind, location: record.location, ...(record.owner !== undefined ? { owner: record.owner } : {}), fingerprint: record.fingerprint };
}

interface Normalized {
  value: string;
  label: string;
}

/** The headers whose value is, by definition, `Basic base64(user:password)`. */
const CREDENTIAL_HEADERS = new Set(["authorization", "proxy-authorization"]);

/**
 * The `user:password` inside an HTTP Basic credential, or undefined for anything else.
 *
 * A token replayed as a Basic password never appears in the raw header, only its base64
 * form, so a plain `includes()` missed the most natural place to try a harvested
 * credential. Only these two headers are decoded: their value is base64 by definition,
 * so decoding them adds no false-positive surface. Guessing at base64 inside arbitrary
 * values would.
 */
function decodeBasic(value: string): string | undefined {
  const match = /^\s*basic\s+([A-Za-z0-9+/_-]+=*)\s*$/i.exec(value);
  if (!match) return undefined;
  const decoded = Buffer.from(match[1]!, "base64").toString("utf8");
  return decoded === "" ? undefined : decoded;
}

/**
 * Detects use of a honeytoken — a fake credential/key/id you deliberately
 * seeded somewhere an attacker might harvest it (a decoy `.env`, a fake admin
 * page, a planted config). Because no legitimate client ever possesses these
 * values, seeing one replayed in a request is one of the highest-confidence,
 * lowest-false-positive signals of an actual breach, so it scores very high.
 */
export function honeytokenDetector(options: HoneytokenOptions): Detector {
  const score = options.score ?? 15;
  const registryScore = options.registryScore ?? score;
  const tokens: Normalized[] = options.tokens
    .map((token) => (typeof token === "string" ? { value: token, label: "honeytoken" } : { value: token.value, label: token.label ?? "honeytoken" }))
    .filter((token) => token.value.length > 0);

  return {
    id: "honeytoken",
    description: "A seeded honeytoken (fake credential/key/id) was replayed in a request",
    needsBody: true,
    inspect(ctx: DetectionContext): Detection | undefined {
      // Read live: the registry swaps in a new matcher whenever its set changes.
      const matcher = options.registry?.matcher;
      const watching = matcher !== undefined && !matcher.empty;
      if (tokens.length === 0 && !watching) return undefined;

      const registered = (record: HoneytokenRecord, where: string, isPath: boolean): Detection => {
        const info = honeytokenHitInfo(record);
        const detection: Detection = {
          detector: "honeytoken",
          // The address is left out on purpose: it travels in the incident's own `ip`, which
          // pseudonymisation covers, and a summary is free text that it does not.
          summary: `Honeytoken ${record.fingerprint} (${record.kind}) planted in "${record.location}"${record.owner !== undefined ? ` (owner ${record.owner})` : ""} was used, in ${where}`,
          score: registryScore,
          // Nobody was ever given this value except by finding where it was planted.
          certain: true,
          metadata: { label: `registered ${record.kind} token`, location: where, honeytoken: info, ...(isPath ? { payload: URL_TOKEN_PAYLOAD } : {}) },
        };
        const respondWith = isPath ? (options.urlRespondWith ?? "decoy-content") : options.respondWith;
        if (respondWith) detection.respondWith = respondWith;
        return detection;
      };

      if (watching) {
        const byPath = matcher.matchPath(ctx.path);
        if (byPath) return registered(byPath, "path", true);
      }

      const haystacks: Array<{ location: string; value: string }> = [
        { location: "path", value: ctx.path },
        ...(ctx.rawPath !== undefined ? [{ location: "path (as sent)", value: ctx.rawPath }] : []),
        ...Object.entries(ctx.query).map(([key, value]) => ({ location: `query.${key}`, value })),
      ];
      for (const [name, raw] of Object.entries(ctx.headers)) {
        const value = Array.isArray(raw) ? raw.join(" ") : raw;
        if (value) haystacks.push({ location: `header.${name}`, value });
        if (!CREDENTIAL_HEADERS.has(name)) continue;
        for (const one of Array.isArray(raw) ? raw : [raw]) {
          const decoded = one ? decodeBasic(one) : undefined;
          if (decoded) haystacks.push({ location: `header.${name} (basic, decoded)`, value: decoded });
        }
      }
      if (ctx.body) haystacks.push({ location: "body", value: ctx.body });

      if (watching) {
        for (const haystack of haystacks) {
          const found = matcher.scan(haystack.value);
          if (found) return registered(found.record, haystack.location, false);
        }
      }

      for (const token of tokens) {
        const found = haystacks.find((h) => h.value.includes(token.value));
        if (!found) continue;
        const detection: Detection = {
          detector: "honeytoken",
          summary: `Honeytoken "${token.label}" replayed in ${found.location}`,
          score,
          // No legitimate client has ever been given this value.
          certain: true,
          metadata: { label: token.label, location: found.location },
        };
        if (options.respondWith) detection.respondWith = options.respondWith;
        return detection;
      }
      return undefined;
    },
  };
}
