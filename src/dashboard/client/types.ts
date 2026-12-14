/**
 * The shapes the dashboard API answers in, as the browser sees them.
 *
 * Mirrored rather than imported. The server's own declarations sit beside `node:http`
 * types and the management API's store functions, and importing them into the DOM build
 * would type-check half the library under a lib it was never written for. They are small,
 * the server is the side that has to keep them stable, and `tests/dashboard-client.test.ts`
 * assigns a server value to each of these so the day they drift apart is a compile error
 * rather than a panel that quietly reads `undefined`.
 *
 * Every string in here except the ones the server itself chose (`id`, `timestamp`,
 * `respondedWith`) was written by whoever sent the request. That is the whole reason the
 * client never builds markup out of them.
 */

export interface Detection {
  detector: string;
  summary: string;
  score: number;
  /** Proof rather than suspicion: no legitimate client produces it. */
  certain?: boolean | undefined;
  metadata?: { readonly [key: string]: unknown } | undefined;
}

export interface IpEnrichment {
  category: string;
  global?: boolean | undefined;
  asn?: number | undefined;
  org?: string | undefined;
  country?: string | undefined;
}

/** One recorded honeypot hit. `HoneypotHit` on the server. */
export interface Incident {
  id: string;
  timestamp: string;
  ip: string;
  method: string;
  path: string;
  rawPath?: string | undefined;
  headers: { readonly [name: string]: string | readonly string[] | undefined };
  body?: string | undefined;
  fingerprint?: string | undefined;
  enrichment?: IpEnrichment | undefined;
  detections: readonly Detection[];
  shadowDetections?: readonly Detection[] | undefined;
  score: number;
  totalScore: number;
  respondedWith: string;
  /** Id of the policy rule that chose the response, and the sentence it gave. */
  rule?: string | undefined;
  reason?: string | undefined;
  /** How strong the evidence was, in [0, 1]. Only proof reaches 1. */
  confidence?: number | undefined;
  /** The name this source is known by, when a label matched. A label never exempts. */
  actor?: { readonly name: string; readonly note?: string; readonly matchedOn?: string; readonly hidden?: boolean } | undefined;
  /** The verified marker this client presented. */
  marker?: string | undefined;
  downgradedFrom?: string | undefined;
  /** Which sensor recorded it. A merged dashboard stamps rows from older sensors with the source's name. */
  sensor?: { readonly id: string; readonly site?: string | undefined; readonly tags?: readonly string[] | undefined; readonly tenant?: string | undefined } | undefined;
  /** The registered honeytoken this request used, by fingerprint. Never the material. */
  honeytoken?: { readonly id: string; readonly kind: string; readonly location: string; readonly owner?: string | undefined; readonly fingerprint: string } | undefined;
  /** The reputation verdict looked up after the fact. Only the verdict, never the provider's raw answer. */
  reputation?: ReputationVerdict | undefined;
  /** The suppression that covered it: recorded and scored, not alerted. */
  suppressed?: string | undefined;
  alert?: false | undefined;
}

export type TriageStatus = "new" | "acknowledged" | "false_positive" | "resolved";

/** One note on a triage thread. `TriageComment` on the server. Analyst-written: render as text. */
export interface TriageComment {
  id: string;
  author: string;
  at: string;
  text: string;
}

/** `TriageRecord` on the server. */
export interface TriageRecord {
  target: string;
  kind: "incident" | "case";
  status: TriageStatus;
  owner?: string | undefined;
  ip?: string | undefined;
  detector?: string | undefined;
  createdAt: string;
  updatedAt: string;
  updatedBy: string;
  comments: readonly TriageComment[];
}

/** `TriageSummary` on the server: a record without its thread. */
export type TriageSummary = Omit<TriageRecord, "comments"> & { commentCount: number };

/** `CaseSeverity` on the server. */
export type CaseSeverity = "low" | "medium" | "high" | "critical";

/** `CaseSlaState` on the server: when the targets run out and how long is left, at answer time. */
export interface CaseSla {
  acknowledgeDue?: string;
  resolveDue?: string;
  remainingMs?: number;
  breached: Array<"acknowledge" | "resolve">;
}

/** `CaseBreach` on the server. */
export interface CaseBreachView {
  kind: "acknowledge" | "resolve";
  severity: CaseSeverity;
  dueAt: string;
  at: string;
  escalated: string[];
}

/** One timeline line, `CaseEvent` on the server. */
export interface CaseEventView {
  at: string;
  by: string;
  type: string;
  detail?: string;
}

/** A case as `/api/cases` lists it: `CaseListing` on the server. */
export interface CaseListingView {
  id: string;
  title: string;
  severity: CaseSeverity;
  status: TriageStatus;
  owner?: string;
  group?: string;
  tags: string[];
  tenant?: string;
  incidents: string[];
  cases: string[];
  links: string[];
  mergedInto?: string;
  rule?: string;
  createdAt: string;
  createdBy: string;
  updatedAt: string;
  firstActivity: string;
  lastActivity: string;
  acknowledgedAt?: string;
  resolvedAt?: string;
  breaches: CaseBreachView[];
  commentCount: number;
  incidentCount: number;
  sla: CaseSla;
}

/** One case with its thread and timeline, as `/api/cases/:id` answers it. */
export type CaseView = Omit<CaseListingView, "commentCount" | "incidentCount"> & {
  comments: TriageComment[];
  timeline: CaseEventView[];
  timelineDropped: number;
};

/** `Suppression` on the server. */
export interface Suppression {
  id: string;
  detector: string;
  path?: string | undefined;
  address?: string | undefined;
  fingerprint?: string | undefined;
  reason: string;
  author: string;
  createdAt: string;
  expiresAt: string;
}

/** `ReputationVerdict` on the server. */
export interface ReputationVerdict {
  verdict: "malicious" | "suspicious" | "benign" | "unknown";
  checkedAt: string;
  sources: ReadonlyArray<{ provider: string; verdict: string; score?: number | undefined; classification?: string | undefined; name?: string | undefined; reports?: number | undefined; lastSeen?: string | undefined }>;
  scoreBump?: number | undefined;
}

/** One registered honeytoken, as `/api/honeytokens` lists it. `HoneytokenView` on the server. */
export interface HoneytokenView {
  id: string;
  kind: string;
  match: string;
  fingerprint: string;
  location: string;
  owner?: string | undefined;
  system?: string | undefined;
  tags?: readonly string[] | undefined;
  createdAt: string;
  expiresAt?: string | undefined;
  status: "active" | "triggered" | "retired";
  retiredAt?: string | undefined;
  firstUsedAt?: string | undefined;
  lastUsedAt?: string | undefined;
  uses: number;
  updatedAt: string;
}

export interface StatsSummary {
  totalIncidents: number;
  uniqueIps: number;
  byDetector: { readonly [detector: string]: number };
  byResponse: { readonly [response: string]: number };
  topOffenders: ReadonlyArray<{ ip: string; score: number; incidents: number }>;
  firstSeen?: string | undefined;
  lastSeen?: string | undefined;
}

export interface SessionStep {
  timestamp: string;
  method: string;
  path: string;
  detectors: readonly string[];
  score: number;
  totalScore: number;
  respondedWith: string;
}

export interface AttackSession {
  ip: string;
  score: number;
  incidents: number;
  detectors: readonly string[];
  responses: readonly string[];
  firstSeen: string;
  lastSeen: string;
  timeline: readonly SessionStep[];
}

export interface ActorGroup {
  fingerprint: string;
  ips: readonly string[];
  score: number;
  incidents: number;
  detectors: readonly string[];
  firstSeen: string;
  lastSeen: string;
}

export interface IocEntry {
  ip: string;
  score: number;
  incidents: number;
  detectors: readonly string[];
  firstSeen: string;
  lastSeen: string;
}

/** What `GET /sensor` answers: `SensorSummary` on the server. */
export interface SensorSummary {
  id: string;
  site?: string | undefined;
  tags: readonly string[];
  version: string;
  node: string;
  startedAt: string;
  uptimeSeconds: number;
  configHash: string;
  listeners: ReadonlyArray<{ name: string; address: string; protocol: string }>;
  protocols: readonly string[];
  stores: readonly string[];
  counters: { hits: number; downgrades: number; drops: number };
  lastReload?: { at: string; outcome: "applied" | "unchanged" | "failed"; applied?: readonly string[] | undefined; requiresRestart?: readonly string[] | undefined; error?: string | undefined } | undefined;
}

export type SensorHealth = "up" | "degraded" | "down";

/** One sensor on the Fleet screen. `FleetMember` on the server. */
export interface FleetMember {
  name: string;
  endpoint?: string | undefined;
  status: SensorHealth;
  lastSuccessAt?: string | undefined;
  lastFailureAt?: string | undefined;
  lastError?: string | undefined;
  sensor?: SensorSummary | undefined;
  drift: readonly string[];
  versionSkew: boolean;
}

/** What `/api/fleet` answers inside `{ fleet }`. `FleetReport` on the server. */
export interface FleetReport {
  generatedAt: string;
  members: readonly FleetMember[];
  drift: ReadonlyArray<{ group: string; hashes: ReadonlyArray<{ hash: string; sensors: readonly string[] }> }>;
  versions: ReadonlyArray<{ version: string; sensors: readonly string[] }>;
}

/** The server's `DashboardSections`, with every flag settled. */
export interface Sections {
  overview: boolean;
  incidents: boolean;
  statistics: boolean;
  sessions: boolean;
  actors: boolean;
  intel: boolean;
  /** Absent from a server older than the Fleet screen, which means no fleet to show. */
  fleet?: boolean;
  /** Absent from a server older than the Honeytokens screen, which means no registry to show. */
  honeytokens?: boolean;
}

export type SectionName = keyof Sections;

/**
 * The screens, named after the section that decides whether each exists.
 *
 * One vocabulary rather than two on purpose. A tab called `stats` beside a section called
 * `statistics` is the mismatch that made `hide: { stats: true }` do nothing at all in the
 * sibling project's element; here the name you hide is the name you list.
 */
/**
 * The screens. All but one are named after the section that decides whether they exist; `policy`
 * is there when the deployment granted a policy control, which is a question about what a viewer
 * may *do* rather than what they may see.
 */
export type TabName = SectionName | "policy" | "suppressions" | "cases" | "reference";

/** Where the page opens when embedded, since an element has no URL of its own to read. */
export interface BootView {
  tab?: TabName;
  ip?: string;
  detector?: string;
}

/** `DashboardBootstrap` on the server, plus what the element adds before handing it over. */
export interface Boot {
  base: string;
  title: string;
  instance: string;
  version: string;
  sections: Sections;
  links: ReadonlyArray<{ label: string; href: string }>;
  source: string;
  redaction: { credentials: boolean; maskIp: boolean };
  /** What this viewer may do. Absent from a server older than the controls, which means none. */
  controls?: { testRequest: boolean; previewPolicy: boolean; editPolicy: boolean; triage?: boolean; suppress?: boolean; retireHoneytokens?: boolean } | undefined;
  /** True when the server has triage configured. Absent from older servers, which means none. */
  triage?: boolean | undefined;
  /** True when the server has case management configured. Absent from older servers, which means none. */
  cases?: boolean | undefined;
  /** False when the server has no policy history. Absent from older servers: ask, and show their answer. */
  policyHistory?: boolean | undefined;
  view?: BootView | undefined;
  /** Who is signed in, when the server's authentication names them. Absent from older servers. */
  viewer?: { name: string; role: "viewer" | "analyst" | "admin"; signOut?: string; csrf?: string; tenants?: string[] } | undefined;
}
