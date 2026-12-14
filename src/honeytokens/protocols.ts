/**
 * Registered tokens tried against the SSH, FTP, Telnet and SMTP honeypots.
 *
 * A planted database password or API key is as likely to be tried as a login on a protocol
 * listener as to be replayed over HTTP. The protocol honeypots do not run the detector chain;
 * they build their hit directly and hand it to the store. So the store they are given is
 * wrapped: before a hit is written, its captured credential and command are scanned against the
 * registry, and a match adds the same proof detection, the same `honeytoken` field and the same
 * scrubbing the engine applies to HTTP. The hit object is changed in place, because the honeypot
 * passes that same object to its `onHit` next, which is where alerts go.
 */
import { honeytokenHitInfo } from "../detectors/honeytoken.js";
import type { Detection } from "../detectors/types.js";
import type { HitStore, HoneypotHit } from "../types.js";
import { scrubDeep } from "./matcher.js";
import type { HoneytokenRegistry } from "./registry.js";

/**
 * Marks a protocol hit that used a registered token. Returns true when one was found.
 * @experimental
 */
export function applyRegisteredToken(hit: HoneypotHit, registry: HoneytokenRegistry, score = 15): boolean {
  const matcher = registry.matcher;
  if (matcher.empty) return false;
  const haystacks: Array<[string, string]> = [];
  if (hit.body !== undefined) haystacks.push(["capture", hit.body]);
  for (const [name, value] of Object.entries(hit.headers)) {
    if (typeof value === "string") haystacks.push([name, value]);
    else if (Array.isArray(value)) for (const one of value) haystacks.push([name, one]);
  }
  haystacks.push(["summary", hit.path]);
  for (const [where, text] of haystacks) {
    const found = matcher.scan(text);
    if (!found) continue;
    const info = honeytokenHitInfo(found.record);
    const detection: Detection = {
      detector: "honeytoken",
      summary: `Honeytoken ${info.fingerprint} (${info.kind}) planted in "${info.location}"${info.owner !== undefined ? ` (owner ${info.owner})` : ""} was used, in ${hit.method} ${where}`,
      score,
      certain: true,
      metadata: { label: `registered ${info.kind} token`, location: where, honeytoken: info },
    };
    registry.recordUse(info.id, new Date(Date.parse(hit.timestamp) || Date.now()));
    hit.honeytoken = info;
    hit.detections = [detection, ...hit.detections.map((d) => ({ ...d, summary: matcher.scrub(d.summary), ...(d.metadata !== undefined ? { metadata: scrubDeep(matcher, d.metadata) as Record<string, unknown> } : {}) }))];
    hit.score += score;
    hit.totalScore += score;
    hit.confidence = 1;
    if (hit.body !== undefined) hit.body = matcher.scrub(hit.body);
    hit.path = matcher.scrub(hit.path);
    const headers: HoneypotHit["headers"] = {};
    for (const [name, value] of Object.entries(hit.headers)) headers[matcher.scrub(name)] = typeof value === "string" ? matcher.scrub(value) : Array.isArray(value) ? value.map((one) => matcher.scrub(one)) : value;
    hit.headers = headers;
    return true;
  }
  return false;
}

/**
 * `store`, with every recorded hit checked against `registry` first. See the module comment.
 * @experimental
 */
export function honeytokenAwareStore(store: HitStore, registry: HoneytokenRegistry, options: { score?: number; onError?: (error: unknown) => void } = {}): HitStore {
  const wrapped: HitStore = {
    record: (hit: HoneypotHit) => {
      try {
        applyRegisteredToken(hit, registry, options.score);
      } catch (err) {
        // Bookkeeping: a failure here costs the token attribution, never the record.
        options.onError?.(err);
      }
      return store.record(hit);
    },
    list: () => store.list(),
    scoreFor: (ip) => store.scoreFor(ip),
  };
  if (store.query) wrapped.query = (query) => store.query!(query);
  if (store.ping) wrapped.ping = () => store.ping!();
  if (store.exportSubject) wrapped.exportSubject = (ip) => store.exportSubject!(ip);
  if (store.eraseSubject) wrapped.eraseSubject = (ip) => store.eraseSubject!(ip);
  if (store.annotate) wrapped.annotate = (id, patch) => store.annotate!(id, patch);
  return wrapped;
}
