import { Kafka, logLevel, type Consumer, type KafkaMessage } from "kafkajs";
import { afterAll, beforeAll, expect, it } from "vitest";
import { KafkaSink, type KafkaSinkOptions } from "../../src/notify/kafka.js";
import { hit } from "../helpers.js";
import { backend, describeWith, eventually, unique } from "./backend.js";

/**
 * `KafkaSink` with the real optional `kafkajs` against a KRaft broker.
 *
 * The sink is built without a producer, so it loads `kafkajs` the way a deployment does, by
 * dynamic import, and connects with the options it builds itself. What it produced is read
 * back with an ordinary consumer. The broker never creates topics on its own, so the suite
 * creates each one first, and one test checks what happens when the topic is missing.
 */

const brokers = backend("HP_IT_KAFKA_BROKERS")?.split(",") ?? [];
const saslBrokers = backend("HP_IT_KAFKA_SASL_BROKERS")?.split(",");

describeWith(["HP_IT_KAFKA_BROKERS"], "KafkaSink with kafkajs against a real broker", () => {
  const kafka = new Kafka({ clientId: "hackerpot-it", brokers, logLevel: logLevel.NOTHING });
  const admin = kafka.admin();
  const consumers: Consumer[] = [];
  const sinks: KafkaSink[] = [];
  const topics: string[] = [];

  const topic = async (): Promise<string> => {
    const name = unique("hp-it");
    await admin.createTopics({ topics: [{ topic: name, numPartitions: 3, replicationFactor: 1 }], waitForLeaders: true });
    topics.push(name);
    return name;
  };

  /** Everything produced to `name`, collected from the beginning. */
  const collect = async (name: string): Promise<KafkaMessage[]> => {
    const received: KafkaMessage[] = [];
    const consumer = kafka.consumer({ groupId: unique("hp-it-group") });
    consumers.push(consumer);
    await consumer.connect();
    await consumer.subscribe({ topic: name, fromBeginning: true });
    await consumer.run({
      eachMessage: async ({ message }) => {
        received.push(message);
      },
    });
    return received;
  };

  const sink = (options: Partial<KafkaSinkOptions> & Pick<KafkaSinkOptions, "topic">): KafkaSink => {
    const created = new KafkaSink({ brokers, flushMs: 50, timeoutMs: 5000, ...options });
    sinks.push(created);
    return created;
  };

  beforeAll(async () => {
    await admin.connect();
  });

  afterAll(async () => {
    for (const s of sinks) await s.close().catch(() => undefined);
    for (const c of consumers) await c.disconnect().catch(() => undefined);
    if (topics.length > 0) await admin.deleteTopics({ topics }).catch(() => undefined);
    await admin.disconnect();
  });

  it("loads kafkajs itself, produces each incident keyed by source address, and redacts on the way out", async () => {
    const name = await topic();
    const received = await collect(name);
    const s = sink({ topic: name });
    await s.start();
    s.send(hit({ id: "one", ip: "198.51.100.1", path: "/.env", headers: { authorization: "Basic YWRtaW46aHVudGVyMg==" } }));
    s.send(hit({ id: "two", ip: "198.51.100.2", path: "/wp-login.php" }));
    s.send(hit({ id: "three", ip: "198.51.100.1", path: "/.git/config" }));
    await eventually("three records on the topic", () => (received.length >= 3 ? true : undefined));
    const records = received.map((m) => ({ key: m.key?.toString(), value: JSON.parse(m.value!.toString()) as Record<string, unknown>, timestamp: m.timestamp }));
    expect(records.map((r) => r.value["id"]).sort()).toEqual(["one", "three", "two"]);
    expect(records.find((r) => r.value["id"] === "one")).toMatchObject({ key: "198.51.100.1", value: { kind: "hit", ip: "198.51.100.1", path: "/.env", detectors: ["decoy-path"] } });
    // One attacker's incidents share a key, so they land on one partition, in order.
    const fromOne = received.filter((m) => m.key?.toString() === "198.51.100.1").map((m) => JSON.parse(m.value!.toString()).id);
    expect(fromOne).toEqual(["one", "three"]);
    // The record carries the incident's own time, not the time it was produced.
    for (const record of records) expect(Number(record.timestamp)).toBe(Date.parse(String(record.value["ts"])));
    expect(JSON.stringify(records)).not.toContain("YWRtaW46aHVudGVyMg==");
    expect(s.stats()).toMatchObject({ sent: 3, dropped: 0, failed: 0, queued: 0 });
  });

  it("writes ECS documents when asked", async () => {
    const name = await topic();
    const received = await collect(name);
    const s = sink({ topic: name, format: "ecs" });
    await s.start();
    s.send(hit({ ip: "203.0.113.50" }));
    await eventually("the ECS record", () => (received.length >= 1 ? true : undefined));
    const doc = JSON.parse(received[0]!.value!.toString()) as Record<string, { ip?: string; kind?: string }>;
    expect(doc["@timestamp"]).toBeDefined();
    expect(doc["source"]!.ip).toBe("203.0.113.50");
    expect(doc["event"]!.kind).toBe("alert");
  });

  it("counts a batch for a topic the broker does not have as failed, and keeps running", async () => {
    const errors: Error[] = [];
    const s = sink({ topic: unique("hp-it-missing"), onError: (error) => errors.push(error) });
    await s.start();
    s.send(hit());
    await eventually("the batch to be given up", () => (s.stats().failed === 1 ? true : undefined), 45_000);
    expect(errors.length).toBeGreaterThan(0);
    expect(s.stats()).toMatchObject({ sent: 0, failed: 1 });
  });

  it("starts against brokers that are down without throwing, and reports it", async () => {
    const errors: Error[] = [];
    const s = new KafkaSink({ brokers: ["127.0.0.1:1"], topic: "unreachable", timeoutMs: 1000, flushMs: 50, onError: (error) => errors.push(error) });
    sinks.push(s);
    await expect(s.start()).resolves.toBeUndefined();
    await eventually("the connection failure to be reported", () => (errors.some((e) => /cannot reach the brokers/.test(e.message)) ? true : undefined));
  });

  it.skipIf(saslBrokers === undefined)("authenticates with SASL/PLAIN, and a wrong password is reported rather than thrown", async () => {
    const name = await topic();
    const received = await collect(name);
    const s = sink({ brokers: saslBrokers!, topic: name, sasl: { mechanism: "plain", username: "hackerpot", password: "hackerpot-secret" } });
    await s.start();
    s.send(hit({ id: "over-sasl" }));
    await eventually("the record sent over SASL", () => (received.length >= 1 ? true : undefined));
    expect(JSON.parse(received[0]!.value!.toString()).id).toBe("over-sasl");

    const errors: Error[] = [];
    const wrong = sink({ brokers: saslBrokers!, topic: name, sasl: { mechanism: "plain", username: "hackerpot", password: "wrong" }, onError: (error) => errors.push(error) });
    await expect(wrong.start()).resolves.toBeUndefined();
    await eventually("the authentication failure", () => (errors.some((e) => /SASL|authenticat/i.test(e.message)) ? true : undefined));
  });
});
