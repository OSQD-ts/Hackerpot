import { EVIDENCE_FRAMEWORKS, evidencePeriod, type EvidenceFramework } from "../compliance-bundle.js";

/**
 * `GET /compliance/evidence`: the auditor evidence bundle (src/compliance-bundle.ts), built on
 * request from this process's config, operator log, policy history and stores, and signed with
 * the `[compliance]` key. Scope `admin`, refused to a tenant-bound key: the bundle describes the
 * whole installation, every tenant's keys and operators included.
 *
 * Building one reads the whole operator log and the stores' oldest records, so one runs at a
 * time; a second request meanwhile is told to come back rather than queued.
 */

/** What the route asks the service for. @experimental */
export interface EvidenceRequest {
  framework: EvidenceFramework;
  from: string;
  to: string;
  /** The admitted key's name, for the operator log. */
  actor: string;
}

/** Builds a bundle. The standalone service wires this when `[compliance] serve` is on. @experimental */
export type EvidenceProvider = (request: EvidenceRequest) => Promise<{ bytes: Buffer; sha256: string }>;

/** The default period, when `from` is not given: ninety days back from `to`. */
const DEFAULT_PERIOD_MS = 90 * 86_400_000;

/** @experimental */
export type EvidenceAnswer = { status: number; json: Record<string, unknown>; headers?: Record<string, string> } | { status: 200; bytes: Buffer; headers: Record<string, string> };

/**
 * Answers one request. Never throws: a provider failure is a 500 with its sentence, since the
 * caller holds `admin` and is the operator who has to fix it.
 * @experimental
 */
export class EvidenceRoute {
  private busy = false;

  constructor(private readonly provider: EvidenceProvider | undefined) {}

  async answer(search: URLSearchParams, actor: string, now: number = Date.now()): Promise<EvidenceAnswer> {
    if (this.provider === undefined) return { status: 404, json: { error: "the evidence bundle is not served: set [compliance] serve = true" } };
    const framework = search.get("framework") ?? "";
    if (!(EVIDENCE_FRAMEWORKS as readonly string[]).includes(framework)) return { status: 400, json: { error: `framework must be one of ${EVIDENCE_FRAMEWORKS.join(", ")}` } };
    const toText = search.get("to") ?? new Date(now).toISOString();
    const toMs = Date.parse(toText);
    const fromText = search.get("from") ?? (Number.isFinite(toMs) ? new Date(toMs - DEFAULT_PERIOD_MS).toISOString() : "");
    let period: { from: string; to: string };
    try {
      period = evidencePeriod(fromText, toText);
    } catch (error) {
      return { status: 400, json: { error: (error as Error).message } };
    }
    if (this.busy) return { status: 503, json: { error: "an evidence bundle is being built; try again shortly" }, headers: { "Retry-After": "10" } };
    this.busy = true;
    try {
      const built = await this.provider({ framework: framework as EvidenceFramework, from: period.from, to: period.to, actor });
      const stamp = (text: string): string => text.replace(/[-:]/g, "").replace(/\.\d+Z$/, "Z");
      return {
        status: 200,
        bytes: built.bytes,
        headers: {
          "Content-Type": "application/gzip",
          "Content-Disposition": `attachment; filename="hackerpot-evidence-${framework}-${stamp(period.from)}-${stamp(period.to)}.tar.gz"`,
          "X-Hackerpot-Evidence-Sha256": built.sha256,
          "Cache-Control": "no-store",
        },
      };
    } catch (error) {
      return { status: 500, json: { error: `the evidence bundle could not be built: ${(error as Error).message}` } };
    } finally {
      this.busy = false;
    }
  }
}
