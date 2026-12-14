import type { HoneypotHit } from "../types.js";
import type { OperatorLogEntry } from "../oplog.js";
import { BatchQueue, type OutgoingOptions, outgoingCopy, type SinkStats } from "./batch.js";
import { type SiemRecordFormat, siemRecord } from "./siem.js";
import type { NotifyEvent, NotifySink } from "./types.js";

/**
 * Kafka as a sink, without making Kafka a dependency.
 *
 * Speaking the Kafka protocol by hand (SASL/SCRAM, metadata, partition leaders, produce
 * versions) is a client library's worth of code, and pulling one in would make every
 * deployment carry it for the few that use Kafka. So `kafkajs` is an **optional peer
 * dependency**: it is imported only when a Kafka sink starts, and a deployment that configured
 * `[kafka]` without installing it fails at startup with the package named, instead of at the
 * first incident with a module-resolution stack trace.
 *
 * The producer is typed structurally ({@link KafkaProducerLike}), so a test, or a deployment
 * that already holds a producer, can hand one in and the package is never loaded.
 */

/** The part of a kafkajs producer this sink uses. */
export interface KafkaProducerLike {
  connect(): Promise<void>;
  send(record: { topic: string; acks?: number; timeout?: number; messages: Array<{ key?: string; value: string; timestamp?: string }> }): Promise<unknown>;
  disconnect(): Promise<void>;
}

export interface KafkaSaslOptions {
  mechanism: "plain" | "scram-sha-256" | "scram-sha-512";
  username: string;
  password: string;
}

export interface KafkaSinkOptions extends OutgoingOptions {
  /** Bootstrap brokers, `host:port`. */
  brokers: string[];
  /** Topic every incident is produced to. */
  topic: string;
  /** Client id the brokers see. Default "hackerpot". */
  clientId?: string;
  /** SASL authentication. Omitted, none. */
  sasl?: KafkaSaslOptions;
  /** TLS to the brokers: `true` for the system trust store, or a CA bundle to trust. Default false. */
  ssl?: boolean | { ca?: string | Buffer; rejectUnauthorized?: boolean };
  /** What each record's value holds. Default "json". */
  format?: SiemRecordFormat;
  /** Acknowledgement the producer waits for: -1 all in-sync replicas, 1 the leader, 0 none. Default -1. */
  acks?: -1 | 0 | 1;
  /** Records per produce request. Default 100. */
  batchSize?: number;
  /** Longest a record waits for its batch, ms. Default 1000. */
  flushMs?: number;
  /** Ceiling on queued records. Default `batchSize * 20`. */
  maxQueued?: number;
  /** Connect and produce deadline, ms. Default 10000. */
  timeoutMs?: number;
  /** Include the attacker-controlled request body. Default false. */
  includeBody?: boolean;
  /** A producer to use instead of loading kafkajs. Not disconnected by `close()` unless this sink created it. */
  producer?: KafkaProducerLike;
  /** Loads the client module. Defaults to `import("kafkajs")`; replaced in tests. */
  loadModule?: () => Promise<unknown>;
  onError?: (error: Error) => void;
}

/** The package name, in one place, because the startup error has to say it exactly. */
export const KAFKA_PEER_PACKAGE = "kafkajs";

/** The record key every shipped operator log entry carries, keeping them on one partition, in order. */
export const KAFKA_OPLOG_KEY = "hackerpot-oplog";

/** The message a deployment sees when `[kafka]` is configured and the client is not installed. */
export class KafkaClientMissingError extends Error {
  constructor(cause: unknown) {
    super(`[kafka] is configured but the optional package "${KAFKA_PEER_PACKAGE}" is not installed; run \`npm install ${KAFKA_PEER_PACKAGE}\` beside hackerpot, or remove [kafka]`);
    this.name = "KafkaClientMissingError";
    (this as { cause?: unknown }).cause = cause;
  }
}

interface KafkaRecord {
  key: string;
  value: string;
  timestamp?: string;
}

export class KafkaSink implements NotifySink {
  readonly id = "kafka";
  private readonly opts: KafkaSinkOptions;
  private readonly queue: BatchQueue<KafkaRecord>;
  private producer: KafkaProducerLike | undefined;
  private ownsProducer = false;
  private connected = false;
  private connecting: Promise<void> | undefined;

  constructor(options: KafkaSinkOptions) {
    if (options.brokers.length === 0) throw new Error("KafkaSink: at least one broker is required");
    if (options.topic === "") throw new Error("KafkaSink: a topic is required");
    this.opts = options;
    this.producer = options.producer;
    const timeoutMs = options.timeoutMs ?? 10_000;
    this.queue = new BatchQueue<KafkaRecord>({
      name: "kafka",
      batchSize: Math.max(1, options.batchSize ?? 100),
      flushMs: Math.max(1, options.flushMs ?? 1000),
      ...(options.maxQueued !== undefined ? { maxQueued: options.maxQueued } : {}),
      ...(options.onError !== undefined ? { onError: options.onError } : {}),
      ...(options.onDelivery !== undefined ? { onDelivery: options.onDelivery } : {}),
      send: async (batch) => {
        const producer = this.producer;
        if (producer === undefined) throw new Error("the producer has not been started");
        await this.connect(producer);
        try {
          await producer.send({ topic: options.topic, acks: options.acks ?? -1, timeout: timeoutMs, messages: batch });
        } catch (error) {
          // A failed produce usually means a lost connection; dial again on the next attempt
          // rather than trusting a client that has just failed.
          this.connected = false;
          throw error;
        }
      },
    });
  }

  /**
   * Loads the client, when none was handed in, and starts connecting.
   *
   * Rejects with {@link KafkaClientMissingError} when the package is not installed: that is a
   * configuration error the operator must see at startup. A broker that is down is not: the
   * connection is retried with backoff and records are dropped and counted meanwhile.
   */
  async start(): Promise<void> {
    if (this.producer === undefined) this.producer = await this.createProducer();
    void this.connect(this.producer).catch((error: unknown) => this.opts.onError?.(new Error(`kafka: cannot reach the brokers yet (${error instanceof Error ? error.message : String(error)}); records are queued up to the ceiling and dropped past it`)));
  }

  notify(event: NotifyEvent): void {
    if (event.incident !== undefined) this.send(event.incident);
  }

  /** Queues one incident. Never throws and never returns a promise. */
  send(hit: HoneypotHit): void {
    try {
      const outgoing = outgoingCopy(hit, this.opts);
      if (outgoing === undefined) return;
      const time = Date.parse(outgoing.timestamp);
      const value = JSON.stringify(siemRecord(this.opts.format ?? "json", outgoing, { includeBody: this.opts.includeBody === true }));
      // Keyed by source address, so one attacker's incidents land on one partition, in order.
      this.queue.push({ key: outgoing.ip, value, ...(Number.isFinite(time) ? { timestamp: String(time) } : {}) });
    } catch (error) {
      this.opts.onError?.(error as Error);
    }
  }

  /**
   * Queues one operator log entry (`[oplog] ship`) on the same topic: the entry exactly as
   * written plus `kind: "oplog"`. Every entry has the one key `KAFKA_OPLOG_KEY`, so they all
   * land on one partition in chain order, and a consumer checking `prev` against the hash
   * before it sees a gap only where an entry was really lost. Never throws.
   *
   * @experimental
   */
  sendOperatorEntry(entry: OperatorLogEntry): void {
    try {
      const time = Date.parse(entry.ts);
      this.queue.push({ key: KAFKA_OPLOG_KEY, value: JSON.stringify({ kind: "oplog", ...entry }), ...(Number.isFinite(time) ? { timestamp: String(time) } : {}) });
    } catch (error) {
      this.opts.onError?.(error as Error);
    }
  }

  stats(): SinkStats {
    return this.queue.snapshot();
  }

  async close(): Promise<void> {
    await this.queue.close();
    if (this.ownsProducer && this.producer !== undefined && this.connected) {
      await this.producer.disconnect().catch((error: unknown) => this.opts.onError?.(error as Error));
    }
    this.connected = false;
  }

  private connect(producer: KafkaProducerLike): Promise<void> {
    if (this.connected) return Promise.resolve();
    this.connecting ??= producer.connect().then(
      () => {
        this.connected = true;
        this.connecting = undefined;
      },
      (error: unknown) => {
        this.connecting = undefined;
        throw error;
      },
    );
    return this.connecting;
  }

  private async createProducer(): Promise<KafkaProducerLike> {
    let mod: unknown;
    try {
      // The specifier is held in a variable so neither the type checker nor the bundler
      // tries to resolve a package that is, by design, usually absent.
      const specifier = KAFKA_PEER_PACKAGE;
      mod = await (this.opts.loadModule ?? (() => import(specifier)))();
    } catch (error) {
      throw new KafkaClientMissingError(error);
    }
    const root = mod as { Kafka?: unknown; default?: { Kafka?: unknown } };
    const Kafka = (root.Kafka ?? root.default?.Kafka) as (new (config: Record<string, unknown>) => { producer(config: Record<string, unknown>): KafkaProducerLike }) | undefined;
    if (typeof Kafka !== "function") throw new KafkaClientMissingError(new Error(`"${KAFKA_PEER_PACKAGE}" loaded but exports no Kafka class`));
    const timeoutMs = this.opts.timeoutMs ?? 10_000;
    const config: Record<string, unknown> = {
      clientId: this.opts.clientId ?? "hackerpot",
      brokers: this.opts.brokers,
      connectionTimeout: timeoutMs,
      requestTimeout: timeoutMs,
      // Retries and backoff are this sink's, through its bounded queue; the client's own
      // retry loop would hold a batch in memory outside every ceiling here.
      retry: { retries: 0 },
      // kafkajs logs to the console by default; its failures reach the operator through
      // onError instead, under the service's own log kind.
      logLevel: 0,
    };
    if (this.opts.ssl !== undefined && this.opts.ssl !== false) config["ssl"] = this.opts.ssl;
    if (this.opts.sasl !== undefined) config["sasl"] = { ...this.opts.sasl };
    this.ownsProducer = true;
    return new Kafka(config).producer({ allowAutoTopicCreation: false, retry: { retries: 0 } });
  }
}
