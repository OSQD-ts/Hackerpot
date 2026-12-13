import { randomFillSync } from "node:crypto";
import { IpAllowlist } from "../allowlist.js";

/**
 * Spans for OTLP traces, without the OpenTelemetry SDK.
 *
 * The SDK would bring a context manager, async hooks, a span processor chain and a protobuf
 * runtime to answer one question: where did the time go on the way through the honeypot. A
 * request here passes four stages in one function (detectors, policy, the proof guard, the
 * recording of the incident), so the spans are recorded by hand, in a flat array, and handed
 * to the OTLP exporter's own bounded batch queue (`OtlpExporter.exportSpans`) as JSON.
 *
 * Three choices make it safe to leave on:
 *
 * - **Decided at the end, not the start.** A recording costs a few `performance.now()` reads
 *   and one small array; ids are generated and the spans serialised only for a trace that is
 *   kept. The decision is made once the outcome is known, so a request whose incident rests on
 *   proof is always kept whatever `sampleRatio` says, and the rest are kept at that ratio.
 * - **An attacker's `traceparent` is never adopted.** Honeypot traffic always starts a new
 *   trace. A well-formed incoming `traceparent` is kept as an attribute
 *   (`hackerpot.trace.incoming`), so it can still be searched for, but it never becomes the
 *   parent: adopting it would let anyone graft spans into somebody else's trace, or flood
 *   one trace id the operator is looking at. Only addresses in `trustedSources` continue a
 *   trace, and the management API continues one only for a request it has authenticated.
 * - **Bounded.** A recording holds at most `MAX_SPANS_PER_TRACE` spans, attribute values are
 *   clipped, and the exporter's queue drops (and counts) past its ceiling like every sink.
 */

/**
 * A span attribute value. Arrays are of strings only, which is all this codebase records.
 * @experimental
 */
export type SpanAttributeValue = string | number | boolean | string[];

/**
 * OTLP span kinds, by their wire numbers.
 * @experimental
 */
export const SpanKind = { INTERNAL: 1, SERVER: 2, CLIENT: 3 } as const;
/** @experimental */
export type SpanKindValue = (typeof SpanKind)[keyof typeof SpanKind];

/**
 * A W3C trace context: whose child a new span would be, and whether the caller sampled it.
 * @experimental
 */
export interface TraceContext {
  traceId: string;
  spanId: string;
  sampled: boolean;
}

/**
 * One finished span, ready for the exporter. Times are epoch milliseconds, fractional.
 * @experimental
 */
export interface FinishedSpan {
  traceId: string;
  spanId: string;
  parentSpanId?: string;
  name: string;
  kind: SpanKindValue;
  startMs: number;
  endMs: number;
  attributes: Record<string, SpanAttributeValue>;
  /** Set for a span that failed; the message is ours, never captured text. */
  error?: string;
}

/**
 * Most spans one recording keeps. More is a programming error, not traffic: dropped and counted.
 * @experimental
 */
export const MAX_SPANS_PER_TRACE = 64;

/** Longest attribute string kept. Attacker-written paths and agents are clipped to it. */
const MAX_ATTRIBUTE_CHARS = 512;

const TRACEPARENT = /^([0-9a-f]{2})-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})(?:-.*)?$/;
const ZERO_TRACE = "0".repeat(32);
const ZERO_SPAN = "0".repeat(16);

/**
 * Parses a W3C `traceparent` header. Undefined for anything that is not one: a wrong length,
 * upper-case hex, version `ff`, or an all-zero id. Read from the first value when a header
 * arrives more than once, and capped before the regex runs.
 * @experimental
 */
export function parseTraceparent(value: string | string[] | undefined): TraceContext | undefined {
  const raw = Array.isArray(value) ? value[0] : value;
  if (raw === undefined || raw.length < 55 || raw.length > 256) return undefined;
  const match = TRACEPARENT.exec(raw.trim());
  if (match === null) return undefined;
  const [, version, traceId, spanId, flags] = match as unknown as [string, string, string, string, string];
  if (version === "ff" || traceId === ZERO_TRACE || spanId === ZERO_SPAN) return undefined;
  // Version 00 has exactly four fields; anything after them is only allowed in later versions.
  if (version === "00" && raw.trim().length !== 55) return undefined;
  return { traceId, spanId, sampled: (Number.parseInt(flags, 16) & 1) === 1 };
}

/**
 * The `traceparent` header for a context.
 * @experimental
 */
export function formatTraceparent(context: TraceContext): string {
  return `00-${context.traceId}-${context.spanId}-${context.sampled ? "01" : "00"}`;
}

function clip(value: SpanAttributeValue): SpanAttributeValue {
  if (typeof value === "string") return value.length <= MAX_ATTRIBUTE_CHARS ? value : `${value.slice(0, MAX_ATTRIBUTE_CHARS - 1)}…`;
  if (Array.isArray(value)) return value.slice(0, 64).map((item) => (item.length <= MAX_ATTRIBUTE_CHARS ? item : `${item.slice(0, MAX_ATTRIBUTE_CHARS - 1)}…`));
  return value;
}

/**
 * Random ids from a pooled buffer refilled 4 KB at a time. One `randomBytes` call per id cost
 * more than the rest of a kept trace together: a proof incident, which is always kept, paid it
 * five times per request.
 */
const ID_POOL = Buffer.alloc(4096);
let idPoolAt = ID_POOL.length;
function randomHex(bytes: number): string {
  if (idPoolAt + bytes > ID_POOL.length) {
    randomFillSync(ID_POOL);
    idPoolAt = 0;
  }
  const hex = ID_POOL.toString("hex", idPoolAt, idPoolAt + bytes);
  idPoolAt += bytes;
  return hex;
}

/** Epoch milliseconds with sub-millisecond resolution, monotonic within the process. */
const epochNow = (): number => performance.timeOrigin + performance.now();

/** @experimental */
export interface TracerOptions {
  /** Where kept spans go. The OTLP exporter's `exportSpans`; called synchronously, must not throw. */
  exporter: (spans: FinishedSpan[]) => void;
  /** Share of ordinary traces kept, in [0, 1]. Proof and failures are kept regardless. Default 0.05. */
  sampleRatio?: number;
  /**
   * Addresses or ranges whose incoming `traceparent` honeypot traffic may continue: a gateway
   * or synthetic monitor of your own. Matched against the client address the engine resolved.
   * Empty (the default): every honeypot request starts a new trace.
   */
  trustedSources?: readonly string[];
  /** Injected for tests. */
  random?: () => number;
  /** Injected for tests: epoch milliseconds. */
  now?: () => number;
}

/**
 * What a tracer has done so far. Counters only rise.
 * @experimental
 */
export interface TracerStats {
  /** Recordings finished, kept or not. */
  traces: number;
  /** Recordings kept and handed to the exporter. */
  sampled: number;
  /** Spans past `MAX_SPANS_PER_TRACE`, dropped. */
  spansDropped: number;
}

interface OpenSpan {
  name: string;
  kind: SpanKindValue;
  parent: number;
  start: number;
  end: number;
  attributes: Record<string, SpanAttributeValue>;
  error?: string;
}

/**
 * One trace being recorded. Index 0 is the root; `child` returns the index of a new span,
 * which `end` closes. Nothing leaves until `finish`, which decides whether the trace is kept.
 * @experimental
 */
export class TraceRecording {
  private readonly spans: OpenSpan[];
  private parent: TraceContext | undefined;
  private finished = false;

  constructor(
    private readonly tracer: Tracer,
    name: string,
    kind: SpanKindValue,
    attributes: Record<string, SpanAttributeValue>,
    startMs: number,
  ) {
    this.spans = [{ name, kind, parent: -1, start: startMs, end: Number.NaN, attributes }];
  }

  /**
   * Considers an incoming `traceparent`. Adopted as the parent only when `trusted`; otherwise a
   * well-formed one is recorded as an attribute on the root and nothing else. A malformed one
   * is ignored, so attacker text never reaches a span through this header.
   */
  incoming(header: string | string[] | undefined, trusted: boolean): void {
    const context = parseTraceparent(header);
    if (context === undefined) return;
    if (trusted) this.parent = context;
    else this.spans[0]!.attributes["hackerpot.trace.incoming"] = formatTraceparent(context);
  }

  /** Starts a span under `parent` (the root by default) and returns its index, or -1 past the cap. */
  child(name: string, attributes: Record<string, SpanAttributeValue> = {}, parent = 0, kind: SpanKindValue = SpanKind.INTERNAL): number {
    if (this.spans.length >= MAX_SPANS_PER_TRACE) {
      this.tracer.countDroppedSpan();
      return -1;
    }
    this.spans.push({ name, kind, parent, start: this.tracer.now(), end: Number.NaN, attributes });
    return this.spans.length - 1;
  }

  /** Ends a span, adding attributes. Ending one twice keeps the first end. */
  end(index: number, attributes?: Record<string, SpanAttributeValue>, error?: string): void {
    const span = this.spans[index];
    if (span === undefined) return;
    if (attributes !== undefined) Object.assign(span.attributes, attributes);
    if (error !== undefined) span.error = error;
    if (Number.isNaN(span.end)) span.end = this.tracer.now();
  }

  /** Sets an attribute on a span, the root by default. */
  set(key: string, value: SpanAttributeValue | undefined, index = 0): void {
    const span = this.spans[index];
    if (span !== undefined && value !== undefined) span.attributes[key] = value;
  }

  /**
   * Ends every open span and decides: kept when `force` (proof, a failure), when a trusted
   * parent was sampled, or at the tracer's ratio. Returns whether it was kept. Finishing twice
   * does nothing the second time.
   */
  finish(options: { force?: boolean; error?: string } = {}): boolean {
    if (this.finished) return false;
    this.finished = true;
    const now = this.tracer.now();
    if (options.error !== undefined) this.spans[0]!.error = options.error;
    for (const span of this.spans) if (Number.isNaN(span.end)) span.end = now;
    return this.tracer.decide(this.spans, this.parent, options.force === true);
  }
}

/**
 * Records spans and decides which traces leave. One per process, shared by the engine, the
 * management API, the protocol listeners and the sinks.
 * @experimental
 */
export class Tracer {
  readonly sampleRatio: number;
  private readonly exporter: (spans: FinishedSpan[]) => void;
  private readonly trusted: IpAllowlist | undefined;
  private readonly random: () => number;
  readonly now: () => number;
  private readonly counters: TracerStats = { traces: 0, sampled: 0, spansDropped: 0 };

  constructor(options: TracerOptions) {
    const ratio = options.sampleRatio ?? 0.05;
    if (!(ratio >= 0 && ratio <= 1)) throw new RangeError(`Tracer: sampleRatio must be between 0 and 1, got ${ratio}`);
    this.sampleRatio = ratio;
    this.exporter = options.exporter;
    this.trusted = options.trustedSources !== undefined && options.trustedSources.length > 0 ? new IpAllowlist([...options.trustedSources]) : undefined;
    if (this.trusted !== undefined && this.trusted.invalid.length > 0) throw new Error(`Tracer: trustedSources has entries that are not addresses or ranges: ${this.trusted.invalid.join(", ")}`);
    this.random = options.random ?? Math.random;
    this.now = options.now ?? epochNow;
  }

  /** Whether honeypot traffic from this address may continue its own trace. */
  trusts(ip: string): boolean {
    return this.trusted?.allows(ip) ?? false;
  }

  /** Starts a recording. Cheap: no ids, no serialisation until `finish` keeps it. */
  begin(name: string, kind: SpanKindValue = SpanKind.INTERNAL, attributes: Record<string, SpanAttributeValue> = {}, startMs?: number): TraceRecording {
    return new TraceRecording(this, name, kind, attributes, startMs ?? this.now());
  }

  /**
   * A trace of one span that already happened: a protocol session, a sink delivery. Kept when
   * `force` or at the ratio.
   */
  record(name: string, kind: SpanKindValue, startMs: number, endMs: number, attributes: Record<string, SpanAttributeValue>, options: { force?: boolean; error?: string } = {}): boolean {
    const span: OpenSpan = { name, kind, parent: -1, start: startMs, end: Math.max(startMs, endMs), attributes };
    if (options.error !== undefined) span.error = options.error;
    return this.decide([span], undefined, options.force === true);
  }

  stats(): TracerStats {
    return { ...this.counters };
  }

  /** @internal Counted by a recording past its cap. */
  countDroppedSpan(): void {
    this.counters.spansDropped += 1;
  }

  /** @internal Samples, assigns ids and exports. Never throws. */
  decide(spans: OpenSpan[], parent: TraceContext | undefined, force: boolean): boolean {
    this.counters.traces += 1;
    const keep = force || parent?.sampled === true || (this.sampleRatio > 0 && this.random() < this.sampleRatio);
    if (!keep) return false;
    try {
      const traceId = parent?.traceId ?? randomHex(16);
      const ids = spans.map(() => randomHex(8));
      const finished: FinishedSpan[] = spans.map((span, index) => {
        const parentSpanId = span.parent >= 0 ? ids[span.parent] : parent?.spanId;
        const attributes: Record<string, SpanAttributeValue> = {};
        for (const [key, value] of Object.entries(span.attributes)) attributes[key] = clip(value);
        return {
          traceId,
          spanId: ids[index]!,
          ...(parentSpanId !== undefined ? { parentSpanId } : {}),
          name: span.name,
          kind: span.kind,
          startMs: span.start,
          endMs: span.end,
          attributes,
          ...(span.error !== undefined ? { error: span.error } : {}),
        };
      });
      this.counters.sampled += 1;
      this.exporter(finished);
      return true;
    } catch {
      return false;
    }
  }
}

/** Epoch milliseconds as the decimal nanosecond string OTLP JSON uses, without losing the fraction to float rounding. */
function spanNanos(ms: number): string {
  const whole = Math.floor(Math.max(0, ms));
  const fraction = Math.round((Math.max(0, ms) - whole) * 1_000_000);
  return `${BigInt(whole) * 1_000_000n + BigInt(Math.min(999_999, fraction))}`;
}

type AnyValue = { stringValue: string } | { intValue: string } | { doubleValue: number } | { boolValue: boolean } | { arrayValue: { values: AnyValue[] } };

function anyValue(value: SpanAttributeValue): AnyValue {
  if (Array.isArray(value)) return { arrayValue: { values: value.map((v) => ({ stringValue: v })) } };
  if (typeof value === "boolean") return { boolValue: value };
  if (typeof value === "number") return Number.isInteger(value) ? { intValue: String(value) } : { doubleValue: value };
  return { stringValue: value };
}

/**
 * One span in the OTLP/JSON mapping: hex ids, nanosecond strings, status code 2 for an error.
 * The exporter wraps these in `resourceSpans` / `scopeSpans`.
 * @experimental
 */
export function otlpSpan(span: FinishedSpan): Record<string, unknown> {
  return {
    traceId: span.traceId,
    spanId: span.spanId,
    ...(span.parentSpanId !== undefined ? { parentSpanId: span.parentSpanId } : {}),
    name: span.name,
    kind: span.kind,
    startTimeUnixNano: spanNanos(span.startMs),
    endTimeUnixNano: spanNanos(span.endMs),
    attributes: Object.entries(span.attributes).map(([key, value]) => ({ key, value: anyValue(value) })),
    status: span.error !== undefined ? { code: 2, message: span.error.slice(0, 256) } : { code: 0 },
  };
}
