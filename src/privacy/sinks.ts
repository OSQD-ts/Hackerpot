/**
 * Pseudonymisation for what leaves the process through a notification sink.
 *
 * With `[privacy] scope` including `"sinks"`, syslog and webhooks receive the same tokens the
 * stores hold, so a SIEM or a chat channel operated by somebody else never sees an address in
 * clear and can still correlate one source across alerts and across the stored records.
 */
import type { NotifySink } from "../notify/types.js";
import type { FinishedSpan } from "../notify/trace.js";
import type { Pseudonymizer } from "./pseudonym.js";

/** Wraps a sink so every incident it is told about carries tokens instead of addresses. */
export function pseudonymizingSink(sink: NotifySink, pseudonymizer: Pseudonymizer): NotifySink {
  const wrapped: NotifySink = {
    id: sink.id,
    notify: (event) => sink.notify(event.incident ? { ...event, incident: pseudonymizer.hit(event.incident) } : event),
  };
  if (sink.close) wrapped.close = () => sink.close?.();
  return wrapped;
}

/**
 * Spans with every `client.address` attribute replaced by its token, for `[privacy] scope`
 * with `"sinks"`: a trace collector is a sink like any other. Spans without one are passed
 * through as they are.
 */
export function pseudonymizeSpans(spans: FinishedSpan[], pseudonymizer: Pseudonymizer): FinishedSpan[] {
  return spans.map((span) => {
    const address = span.attributes["client.address"];
    if (typeof address !== "string" || address === "") return span;
    return { ...span, attributes: { ...span.attributes, "client.address": pseudonymizer.pseudonym(address) } };
  });
}

/** The structural slice of an ioredis client the key check needs. */
export interface KeyIdRedis {
  set(key: string, value: string, mode: "NX"): Promise<unknown>;
  get(key: string): Promise<string | null>;
}

/**
 * Records this process's pseudonym key id beside the shared data, or finds another one there.
 *
 * Replicas sharing a Redis must share the key: with two keys, one attacker gets two tokens,
 * two score keys, and half the accrued suspicion on each replica, and nothing fails loudly.
 * The first replica writes its key id (never the key); each later one compares and returns a
 * warning when they differ. Best-effort: a Redis error is returned as a warning too.
 */
export async function checkSharedKeyId(redis: KeyIdRedis, keyPrefix: string, keyId: string): Promise<string | undefined> {
  const name = `${keyPrefix}privacy:key-id`;
  try {
    await redis.set(name, keyId, "NX");
    const stored = await redis.get(name);
    if (stored !== null && stored !== keyId) {
      return `[privacy] this process pseudonymises with key id ${keyId}, but ${name} in Redis says ${stored}: replicas sharing this Redis use different keys, so one address gets different tokens and scores split between them`;
    }
    return undefined;
  } catch (err) {
    return `[privacy] could not check the shared pseudonym key id in Redis: ${err instanceof Error ? err.message : String(err)}`;
  }
}
