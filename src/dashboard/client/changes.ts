import { ApiError, getJson, postJson } from "./api.js";
import { responseBadge } from "./badges.js";
import { BOOT } from "./boot.js";
import { clear, el, maybe } from "./dom.js";
import { fmtInt, fmtTime } from "./format.js";
import { toast } from "./toast.js";

/** The same words the server answers `/api/policy/versions` with when it has no history. */
const NO_HISTORY = "this dashboard has no policy history: it reads another process, or was started without one; use that process's management API or `hackerpot policy`";

/**
 * The policy's history and the changes waiting for approval, on the Policy screen.
 *
 * The editor above says what a rule set *would* do; this says what ran, who put it there and
 * why, and what is waiting for a second person. A rollback is a new version — nothing here
 * rewrites the history — and with four-eyes approval on it becomes a proposal like any other
 * change. Approving and rolling back need the `editPolicy` control; the server refuses them
 * otherwise, whatever this page shows.
 */

interface VersionSummary {
  id: string;
  createdAt: string;
  author: string;
  source: string;
  reason: string;
  hash: string;
  rules: number;
  rollbackOf?: string;
  proposal?: string;
  approvedBy?: string[];
}

interface ShadowReport {
  running: boolean;
  startedAt: string;
  endsAt: string;
  sampleRate: number;
  blockRequiresProof: boolean;
  seen: number;
  compared: number;
  dropped: number;
  same: number;
  differ: number;
  transitions: Record<string, number>;
  unprovenBlocks: number;
  samples: Array<{ id: string; ip: string; path: string; was: string; now: string; rule: string; downgradedFrom?: string }>;
}

interface Proposal {
  id: string;
  createdAt: string;
  expiresAt: string;
  author: string;
  reason: string;
  status: "pending" | "approved" | "rejected" | "expired";
  approvals: Array<{ by: string; at: string }>;
  approversMin: number;
  base?: string;
  rollbackOf?: string;
  version?: string;
  decision?: { status: string; by: string; at: string; note?: string };
  diffText?: string[];
  shadow?: ShadowReport;
}

interface Listing {
  versions: VersionSummary[];
  live: string | null;
  backend: string;
  settings: { requireApproval: boolean; approversMin: number; shadowMs: number };
  viewer: { name: string; distinct: boolean; why?: string };
}

/** Versions listed. The API keeps more; past this it is a list nobody reads on a side panel. */
const MAX_VERSIONS_SHOWN = 30;
/** Shadow examples listed per proposal. */
const MAX_SAMPLES_SHOWN = 10;

let listing: Listing | undefined;
let proposals: Proposal[] = [];
/** The rollback button waiting for its second click, so one stray click changes nothing. */
let armed: string | undefined;

function canEdit(): boolean {
  return BOOT.controls?.editPolicy === true;
}

export function initChanges(): void {
  if (maybe("policy-history") === null) return;
  void refreshChanges();
}

/** Reads the history and the proposals again and redraws both panels. */
export async function refreshChanges(): Promise<void> {
  const history = maybe("policy-history");
  if (history === null) return;
  // Nothing to ask for: the request would only come back 404, which every browser logs as an
  // error in the console (the browser suite caught it in Chromium and WebKit).
  if (BOOT.policyHistory === false) {
    listing = undefined;
    proposals = [];
    for (const id of ["policy-history", "policy-proposals"]) {
      const host = maybe(id);
      if (host === null) continue;
      clear(host);
      host.append(el("p", "sub", NO_HISTORY));
    }
    return;
  }
  try {
    listing = await getJson<Listing>("/api/policy/versions");
    proposals = (await getJson<{ proposals: Proposal[] }>("/api/policy/proposals")).proposals;
  } catch (error) {
    listing = undefined;
    proposals = [];
    const message = error instanceof ApiError && error.status === 404 ? error.message : `The history could not be read: ${error instanceof Error ? error.message : String(error)}`;
    for (const id of ["policy-history", "policy-proposals"]) {
      const host = maybe(id);
      if (host === null) continue;
      clear(host);
      host.append(el("p", "sub", message));
    }
    return;
  }
  renderHistory();
  renderProposals();
  renderRunning();
}

function renderRunning(): void {
  const host = maybe("policy-running");
  if (host === null || listing === undefined) return;
  const live = listing.versions.find((version) => version.id === listing?.live);
  if (live === undefined) return;
  host.textContent = `Version ${live.id}: ${fmtInt(live.rules)} rule${live.rules === 1 ? "" : "s"} from the ${live.source}, by ${live.author}, ${fmtTime(live.createdAt)}. ${live.reason} Hash ${live.hash.slice(0, 12)}.`;
}

function renderHistory(): void {
  const host = maybe("policy-history");
  if (host === null || listing === undefined) return;
  const count = maybe("policy-history-count");
  if (count !== null) count.textContent = `${fmtInt(listing.versions.length)} kept in ${listing.backend}`;
  clear(host);
  if (listing.versions.length === 0) {
    host.append(el("p", "sub", "No version is recorded yet. The policy the process started with is recorded when it starts."));
    return;
  }
  const list = el("div", "stack-gap");
  for (const version of listing.versions.slice(0, MAX_VERSIONS_SHOWN)) list.append(versionRow(version));
  host.append(list);
}

function versionRow(version: VersionSummary): HTMLElement {
  const live = listing?.live === version.id;
  const row = el("div", "notice");
  row.append(el("span", `badge oq-chip oq-sm ${live ? "oq-success" : "oq-neutral"}`, live ? `v${version.id} live` : `v${version.id}`));
  const body = el("div");
  body.append(el("div", null, version.reason));
  const meta = [fmtTime(version.createdAt), version.source, `by ${version.author}`, `${fmtInt(version.rules)} rule${version.rules === 1 ? "" : "s"}`, version.hash.slice(0, 12)];
  if (version.rollbackOf !== undefined) meta.push(`restores v${version.rollbackOf}`);
  if (version.approvedBy !== undefined && version.approvedBy.length > 0) meta.push(`approved by ${version.approvedBy.join(", ")}`);
  body.append(el("div", "faint tiny", meta.join(" · ")));
  const actions = el("div", "policy-actions");
  const diffOut = el("pre", "mono small policy-diff");
  diffOut.hidden = true;
  if (!live && listing?.live !== null && listing?.live !== undefined) {
    const diff = el("button", "oq-btn oq-btn--outline oq-neutral oq-sm", "Diff with live");
    diff.type = "button";
    diff.addEventListener("click", () => void showDiff(version.id, listing?.live ?? "", diffOut));
    actions.append(diff);
    if (canEdit()) {
      const rollback = el("button", "oq-btn oq-btn--outline oq-neutral oq-sm", armed === version.id ? `Roll back to v${version.id}: click again` : "Roll back");
      rollback.type = "button";
      rollback.setAttribute("aria-pressed", armed === version.id ? "true" : "false");
      rollback.addEventListener("click", () => void rollbackTo(version.id));
      actions.append(rollback);
    }
  }
  if (actions.childElementCount > 0) body.append(actions);
  body.append(diffOut);
  row.append(body);
  return row;
}

async function showDiff(from: string, to: string, out: HTMLElement): Promise<void> {
  if (!out.hidden) {
    out.hidden = true;
    return;
  }
  try {
    const answer = await getJson<{ diff: { text: string[] } }>(`/api/policy/diff?from=${encodeURIComponent(from)}&to=${encodeURIComponent(to)}`);
    out.textContent = answer.diff.text.length === 0 ? "These two versions decide every request alike." : `From v${from} to the live v${to}:\n${answer.diff.text.join("\n")}`;
    out.hidden = false;
  } catch (error) {
    toast("bad", "Could not diff", error instanceof Error ? error.message : String(error));
  }
}

/**
 * A destructive change waits for a second click on the same button rather than opening a
 * dialog: a confirmation you can dismiss without reading is a click with extra steps.
 */
async function rollbackTo(id: string): Promise<void> {
  if (armed !== id) {
    armed = id;
    renderHistory();
    return;
  }
  armed = undefined;
  try {
    const answer = await postJson<{ version?: VersionSummary; proposal?: Proposal }>(`/api/policy/rollback/${encodeURIComponent(id)}`, {});
    if (answer.proposal !== undefined) toast("ok", "Rollback proposed", `Proposal ${answer.proposal.id} restores v${id} once somebody else approves it.`);
    else toast("ok", `Rolled back to v${id}`, `Version ${answer.version?.id ?? ""} is live, with the rules of v${id}.`);
  } catch (error) {
    toast("bad", "Not rolled back", error instanceof Error ? error.message : String(error));
  }
  await refreshChanges();
}

function renderProposals(): void {
  const host = maybe("policy-proposals");
  if (host === null) return;
  const pending = proposals.filter((proposal) => proposal.status === "pending");
  const count = maybe("policy-proposal-count");
  if (count !== null) count.textContent = pending.length === 0 ? "" : `${fmtInt(pending.length)} waiting`;
  clear(host);
  if (listing !== undefined && !listing.settings.requireApproval && proposals.length === 0) {
    host.append(el("p", "sub", "Changes apply at once here: [policy.change] require_approval is off, so nothing waits for a second person."));
    return;
  }
  if (listing !== undefined && listing.settings.requireApproval && !listing.viewer.distinct) {
    host.append(el("p", "warn-text", `You cannot propose or approve changes from this dashboard: ${listing.viewer.why ?? "its viewers cannot be told apart"}.`));
  }
  if (proposals.length === 0) {
    host.append(el("p", "sub", "Nothing is waiting. An Apply above becomes a proposal, listed here until somebody else approves or rejects it."));
    return;
  }
  const list = el("div", "stack-gap");
  for (const proposal of proposals.slice(0, MAX_VERSIONS_SHOWN)) list.append(proposalRow(proposal));
  host.append(list);
}

function proposalRow(proposal: Proposal): HTMLElement {
  const row = el("div", "notice");
  const tone = proposal.status === "pending" ? "oq-warning" : proposal.status === "approved" ? "oq-success" : "oq-neutral";
  row.append(el("span", `badge oq-chip oq-sm ${tone}`, proposal.status));
  const body = el("div");
  body.append(el("div", null, proposal.reason));
  const meta = [proposal.id, `by ${proposal.author}`, fmtTime(proposal.createdAt), `${fmtInt(proposal.approvals.length)} of ${fmtInt(proposal.approversMin)} approval${proposal.approversMin === 1 ? "" : "s"}`];
  if (proposal.status === "pending") meta.push(`expires ${fmtTime(proposal.expiresAt)}`);
  if (proposal.rollbackOf !== undefined) meta.push(`restores v${proposal.rollbackOf}`);
  if (proposal.decision !== undefined) meta.push(`${proposal.decision.status} by ${proposal.decision.by}${proposal.version !== undefined ? ` as v${proposal.version}` : ""}`);
  body.append(el("div", "faint tiny", meta.join(" · ")));
  if (proposal.approvals.length > 0) body.append(el("div", "faint tiny", `Approved by ${proposal.approvals.map((approval) => approval.by).join(", ")}`));
  if (proposal.diffText !== undefined) body.append(el("pre", "mono small policy-diff", proposal.diffText.length === 0 ? "Decides every request as the version it was proposed against." : `Against v${proposal.base ?? "?"}:\n${proposal.diffText.join("\n")}`));
  if (proposal.shadow !== undefined) body.append(shadowReport(proposal.shadow));
  if (proposal.status === "pending" && canEdit()) {
    const actions = el("div", "policy-actions");
    const approve = el("button", "primary oq-btn oq-sm", "Approve");
    approve.type = "button";
    approve.addEventListener("click", () => void decide(proposal.id, "approve"));
    const reject = el("button", "oq-btn oq-btn--outline oq-neutral oq-sm", proposal.author === BOOT.viewer?.name ? "Withdraw" : "Reject");
    reject.type = "button";
    reject.addEventListener("click", () => void decide(proposal.id, "reject"));
    actions.append(approve, reject);
    body.append(actions);
  }
  row.append(body);
  return row;
}

/** What the proposal did in shadow, as counts first and examples after. */
function shadowReport(report: ShadowReport): HTMLElement {
  const box = el("div", "stack-gap");
  box.append(el("div", "small", `${report.running ? "In shadow until" : "Shadowed until"} ${fmtTime(report.endsAt)}: ${fmtInt(report.compared)} hits compared, ${fmtInt(report.differ)} answered differently, ${fmtInt(report.same)} the same.`));
  const notes: string[] = [];
  if (report.sampleRate < 1) notes.push(`${Math.round(report.sampleRate * 100)}% of ${fmtInt(report.seen)} hits sampled`);
  if (report.dropped > 0) notes.push(`${fmtInt(report.dropped)} dropped while the comparison was busy`);
  if (report.unprovenBlocks > 0) notes.push(`${fmtInt(report.unprovenBlocks)} block${report.unprovenBlocks === 1 ? "" : "s"} asked for without proof${report.blockRequiresProof ? ", which the proof guard serves as the fallback" : "; the proof guard would refuse them in front of an application"}`);
  if (notes.length > 0) box.append(el("div", "faint tiny", `${notes.join("; ")}.`));
  const transitions = Object.entries(report.transitions).sort((a, b) => b[1] - a[1]);
  if (transitions.length > 0) box.append(el("div", "faint tiny", transitions.map(([change, n]) => `${change}: ${fmtInt(n)}`).join(" · ")));
  if (report.samples.length > 0) {
    const table = el("table", "plain");
    const head = el("tr");
    for (const column of ["Address", "Path", "Was", "Would be"]) head.append(el("th", null, column));
    const thead = el("thead");
    thead.append(head);
    const tbody = el("tbody");
    for (const sample of report.samples.slice(0, MAX_SAMPLES_SHOWN)) {
      const tr = el("tr");
      const was = el("td");
      was.append(responseBadge(sample.was));
      const now = el("td");
      now.append(responseBadge(sample.now));
      if (sample.downgradedFrom !== undefined) now.append(el("div", "faint tiny", `asked for ${sample.downgradedFrom}; the proof guard refused it`));
      tr.append(el("td", "ip", sample.ip), el("td", "path", sample.path), was, now);
      tbody.append(tr);
    }
    table.append(thead, tbody);
    const wrap = el("div", "tablewrap scroll");
    wrap.append(table);
    box.append(wrap);
  }
  return box;
}

async function decide(id: string, verb: "approve" | "reject"): Promise<void> {
  try {
    const answer = await postJson<{ proposal: Proposal }>(`/api/policy/proposals/${encodeURIComponent(id)}/${verb}`, {});
    const status = answer.proposal.status;
    toast("ok", verb === "approve" ? (status === "approved" ? "Approved and live" : "Approval recorded") : "Rejected", status === "approved" && answer.proposal.version !== undefined ? `Version ${answer.proposal.version} is live.` : status === "pending" ? "It needs another approval before it goes live." : "");
  } catch (error) {
    toast("bad", verb === "approve" ? "Not approved" : "Not rejected", error instanceof Error ? error.message : String(error));
  }
  await refreshChanges();
}
