import { ApiError, apiUrl, asApiError, endpointName, getJson, readError, writeHeaders } from "./api.js";
import { BOOT, SECTIONS } from "./boot.js";
import { plainBadge } from "./badges.js";
import { replace } from "./charts.js";
import { $, all, byId, el, maybe } from "./dom.js";
import { DASH, fmtDateTime, fmtInt, plural } from "./format.js";
import { caseFromHash, countdownText, countdownTone, parseMemberList, remainingNow, sortCases } from "./cases-logic.js";
import { state } from "./store.js";
import { toast } from "./toast.js";
import type { CaseListingView, CaseSeverity, CaseView, TriageStatus } from "./types.js";

export { caseFromHash, countdownText, countdownTone, parseMemberList, remainingNow, sortCases } from "./cases-logic.js";

/**
 * The Cases screen: the queue of explicit cases with a live countdown to each response-time
 * target, a case's detail with its timeline and thread, and, where the viewer holds the triage
 * control, the writes: create, change fields, merge, split, link, comment, and bulk changes.
 *
 * Everything a case says came from an analyst, a rule or the service, and is drawn with
 * `textContent` all the same. Hiding a button is a courtesy; the server checks the role on every
 * write. Countdowns are the server's figure at fetch time minus the time since, ticked once a
 * second while the screen is visible: the server stays the clock that decides a breach.
 */

const SEVERITIES: readonly CaseSeverity[] = ["low", "medium", "high", "critical"];
const STATUSES: readonly TriageStatus[] = ["new", "acknowledged", "false_positive", "resolved"];
const STATUS_TEXT: Readonly<Record<TriageStatus, string>> = { new: "New", acknowledged: "Acknowledged", false_positive: "False positive", resolved: "Resolved" };
const SEVERITY_INTENT: Readonly<Record<CaseSeverity, string>> = { critical: "oq-danger", high: "oq-warning", medium: "oq-info", low: "oq-neutral" };
const TONE_INTENT = { over: "oq-danger", soon: "oq-warning", ok: "oq-success", none: "oq-neutral" } as const;

let listing: CaseListingView[] | undefined;
let fetchedAt = 0;
let current: CaseView | undefined;
let currentFetchedAt = 0;
const selected = new Set<string>();
let ticker: ReturnType<typeof setInterval> | undefined;

/** True when the server keeps cases and the Incidents section exists to hang them on. */
export function casesOn(): boolean {
  return BOOT.cases === true && SECTIONS.incidents;
}

/** True when this viewer may change cases: the triage control, granted to their role. */
export function canEditCases(): boolean {
  return casesOn() && BOOT.controls?.triage === true;
}

async function send<T>(method: "POST" | "PATCH", path: string, body: unknown): Promise<T> {
  let response: Response;
  try {
    response = await fetch(apiUrl(path), { method, credentials: "same-origin", cache: "no-store", headers: writeHeaders(), body: JSON.stringify(body) });
  } catch (error) {
    throw new ApiError(0, endpointName(path), error instanceof Error ? error.message : String(error));
  }
  if (!response.ok) throw new ApiError(response.status, endpointName(path), await readError(response));
  return (await response.json()) as T;
}

/** A write, with a toast either way. Answers the result, or undefined after saying why not. */
async function act<T>(what: string, method: "POST" | "PATCH", path: string, body: unknown): Promise<T | undefined> {
  try {
    const answer = await send<T>(method, path, body);
    toast("ok", what);
    return answer;
  } catch (error) {
    toast("bad", `${what}: not saved`, asApiError(error, path).message);
    return undefined;
  }
}

/** Fetches the queue. Quietly empty where the server has none. */
export async function loadCases(): Promise<void> {
  if (!casesOn()) return;
  try {
    const data = await getJson<{ cases?: CaseListingView[] }>("/api/cases?limit=1000");
    listing = Array.isArray(data.cases) ? data.cases : [];
    fetchedAt = Date.now();
  } catch (error) {
    listing = listing ?? [];
    toast("bad", "Could not load cases", asApiError(error, "/api/cases").message);
  }
  for (const id of [...selected]) if (!listing.some((entry) => entry.id === id)) selected.delete(id);
  renderCases();
}

/** Opens one case in the detail panel, from the list or a `#cases?id=` link. */
export async function openCase(id: string): Promise<void> {
  try {
    const data = await getJson<{ case: CaseView }>(`/api/cases/${encodeURIComponent(id)}`);
    current = data.case;
    currentFetchedAt = Date.now();
  } catch (error) {
    current = undefined;
    toast("bad", "Could not open the case", asApiError(error, "/api/cases").message);
  }
  renderDetail();
  renderCases();
}

/** Opens the case a `#cases?id=c_…` hash names, if it does. */
export function followCaseHash(hash: string): void {
  const id = caseFromHash(hash);
  if (id !== undefined && current?.id !== id) void openCase(id);
}

function severityChip(severity: CaseSeverity): HTMLElement {
  return el("span", `badge oq-chip oq-sm ${SEVERITY_INTENT[severity]}`, severity);
}

function countdownChip(remaining: number | undefined, breached: boolean): HTMLElement {
  const tone = countdownTone(remaining, breached);
  const chip = el("span", `badge oq-chip oq-sm case-countdown ${TONE_INTENT[tone]}`, breached && (remaining === undefined || remaining >= 0) ? "breached" : countdownText(remaining));
  return chip;
}

/** Re-draws every countdown on the screen from the time since fetch. Cheap: a handful of text nodes. */
function tick(): void {
  if (state.tab !== "cases") return;
  const now = Date.now();
  for (const node of all<HTMLElement>("[data-case-countdown]")) {
    const id = node.dataset["caseCountdown"];
    const entry = id === current?.id ? current : listing?.find((c) => c.id === id);
    if (entry === undefined) continue;
    const base = id === current?.id ? currentFetchedAt : fetchedAt;
    const remaining = remainingNow(entry, base, now);
    const chip = countdownChip(remaining, entry.sla.breached.length > 0);
    node.replaceChildren(chip);
  }
}

function countdownCell(entry: CaseListingView | CaseView, base: number): HTMLElement {
  const holder = el("span");
  holder.dataset["caseCountdown"] = entry.id;
  holder.append(countdownChip(remainingNow(entry, base, Date.now()), entry.sla.breached.length > 0));
  return holder;
}

export function renderCases(): void {
  const host = maybe("cases-list");
  if (host === null) return;
  const pill = maybe("tc-cases");
  const open = (listing ?? []).filter((c) => c.status === "new" || c.status === "acknowledged");
  if (pill !== null) pill.textContent = fmtInt(open.length);
  const count = maybe("cases-count");
  if (count !== null) count.textContent = listing === undefined ? "" : `${plural(open.length, "open case")}, ${fmtInt(open.filter((c) => c.sla.breached.length > 0).length)} breached`;
  const bulk = maybe("cases-bulk");
  if (bulk !== null) bulk.hidden = !canEditCases() || selected.size === 0;
  const bulkCount = maybe("cases-bulk-count");
  if (bulkCount !== null) bulkCount.textContent = plural(selected.size, "case") + " selected";

  if (listing === undefined) {
    replace(host, el("div", "empty", "Loading cases."));
    return;
  }
  if (listing.length === 0) {
    replace(host, el("div", "empty", canEditCases() ? "No cases yet. Open one below, or let an assignment rule open them." : "No cases yet."));
    return;
  }
  const edit = canEditCases();
  const table = el("table", "oq-table case-table");
  table.append(el("caption", "sr-only", "Every case, open ones first, with severity, status, who has it and the time left to its response-time target."));
  const head = el("thead");
  const headRow = el("tr");
  const columns = ["Case", "Severity", "Status", "Owner / group", "Target", "Incidents", "Last activity"];
  if (edit) columns.unshift("");
  for (const text of columns) {
    const th = el("th", text === "Incidents" ? "r" : "", text);
    th.scope = "col";
    headRow.append(th);
  }
  head.append(headRow);
  const body = el("tbody");
  for (const entry of sortCases(listing)) {
    const tr = el("tr", entry.id === current?.id ? "case-row is-open" : "case-row");
    if (edit) {
      const cell = el("td");
      const box = el("input");
      box.type = "checkbox";
      box.checked = selected.has(entry.id);
      box.setAttribute("aria-label", `Select ${entry.title}`);
      box.addEventListener("change", () => {
        if (box.checked) selected.add(entry.id);
        else selected.delete(entry.id);
        renderCases();
      });
      cell.append(box);
      tr.append(cell);
    }
    const name = el("th");
    name.scope = "row";
    const open = el("button", "case-link", entry.title);
    open.type = "button";
    open.addEventListener("click", () => void openCase(entry.id));
    name.append(open, el("div", "faint tiny", `${entry.id}${entry.rule !== undefined ? ` · rule ${entry.rule}` : ""}${entry.tags.length > 0 ? ` · ${entry.tags.join(", ")}` : ""}`));
    const status = el("td");
    status.append(plainBadge(STATUS_TEXT[entry.status], `tri-chip tri-${entry.status}`));
    const owner = el("td", null, entry.owner ?? DASH);
    if (entry.group !== undefined) owner.append(el("div", "faint tiny", entry.group));
    const target = el("td");
    target.append(countdownCell(entry, fetchedAt));
    const severity = el("td");
    severity.append(severityChip(entry.severity));
    tr.append(name, severity, status, owner, target, el("td", "r num", fmtInt(entry.incidentCount + entry.cases.length)), el("td", "when", fmtDateTime(entry.lastActivity)));
    body.append(tr);
  }
  table.append(head, body);
  const wrap = el("div", "tablewrap scroll");
  wrap.append(table);
  replace(host, wrap);
}

function field(labelText: string, control: HTMLElement): HTMLLabelElement {
  const label = el("label");
  label.append(labelText, control);
  return label;
}

function select<T extends string>(options: readonly T[], value: T, text: (option: T) => string): HTMLSelectElement {
  const node = el("select", "oq-select oq-sm");
  for (const option of options) {
    const opt = el("option", null, text(option));
    opt.value = option;
    opt.selected = option === value;
    node.append(opt);
  }
  return node;
}

function input(value: string, placeholder = ""): HTMLInputElement {
  const node = el("input", "oq-input oq-sm");
  node.type = "text";
  node.value = value;
  node.placeholder = placeholder;
  node.autocomplete = "off";
  node.spellcheck = false;
  return node;
}

function button(text: string, onClick: () => void, primary = false): HTMLButtonElement {
  const node = el("button", primary ? "primary oq-btn oq-sm" : "oq-btn oq-btn--outline oq-neutral oq-sm", text);
  node.type = "button";
  node.addEventListener("click", onClick);
  return node;
}

/** After a write: the answer becomes the open case, and the queue is read again. */
function settle(answer: { case?: CaseView } | undefined): void {
  if (answer?.case === undefined) return;
  current = answer.case;
  currentFetchedAt = Date.now();
  renderDetail();
  void loadCases();
}

export function renderDetail(): void {
  const host = maybe("case-detail");
  if (host === null) return;
  const record = current;
  if (record === undefined) {
    host.hidden = true;
    return;
  }
  host.hidden = false;
  const edit = canEditCases() && record.mergedInto === undefined;
  const path = `/api/cases/${encodeURIComponent(record.id)}`;
  const parts: HTMLElement[] = [];

  const head = el("h2", "feed-head");
  head.append(el("span", null, record.title), el("span", "hint", record.id));
  parts.push(head);
  const facts = el("div", "tri-row");
  facts.append(severityChip(record.severity), plainBadge(STATUS_TEXT[record.status], `tri-chip tri-${record.status}`), countdownCell(record, currentFetchedAt));
  if (record.tenant !== undefined) facts.append(plainBadge(`tenant ${record.tenant}`));
  if (record.rule !== undefined) facts.append(plainBadge(`rule ${record.rule}`));
  if (record.mergedInto !== undefined) {
    const merged = button(`merged into ${record.mergedInto}`, () => void openCase(record.mergedInto as string));
    facts.append(merged);
  }
  parts.push(facts);

  const sla = el("p", "sub");
  sla.textContent = `Acknowledge by ${record.sla.acknowledgeDue !== undefined ? fmtDateTime(record.sla.acknowledgeDue) : DASH}; resolve by ${record.sla.resolveDue !== undefined ? fmtDateTime(record.sla.resolveDue) : DASH}. Activity ${fmtDateTime(record.firstActivity)} to ${fmtDateTime(record.lastActivity)}.`;
  parts.push(sla);
  for (const breach of record.breaches) {
    parts.push(el("p", "case-breach", `Breached: ${breach.kind} target for ${breach.severity} passed ${fmtDateTime(breach.dueAt)}${breach.escalated.length > 0 ? `, escalated to ${breach.escalated.join(", ")}` : ", nobody escalated"}.`));
  }

  if (edit) {
    const form = el("div", "tri-form case-fields");
    const status = select(STATUSES, record.status, (s) => STATUS_TEXT[s]);
    const severity = select(SEVERITIES, record.severity, (s) => s);
    const title = input(record.title);
    const owner = input(record.owner ?? "", "unassigned");
    const group = input(record.group ?? "", "no group");
    const tags = input(record.tags.join(", "), "comma-separated");
    form.append(
      field("Title", title),
      field("Status", status),
      field("Severity", severity),
      field("Owner", owner),
      field("Assignee group", group),
      field("Tags", tags),
      button(
        "Save",
        () =>
          void act<{ case: CaseView }>("Case saved", "PATCH", path, {
            title: title.value,
            status: status.value,
            severity: severity.value,
            owner: owner.value.trim() === "" ? null : owner.value,
            group: group.value.trim() === "" ? null : group.value,
            tags: tags.value
              .split(",")
              .map((tag) => tag.trim())
              .filter((tag) => tag !== ""),
          }).then(settle),
        true,
      ),
    );
    parts.push(form);
  }

  // Members, with boxes to split some out.
  const members = el("section", "case-members");
  members.append(el("h3", null, `Members (${record.incidents.length} incidents, ${record.cases.length} implicit cases)`));
  const chosen = new Set<string>();
  const list = el("ul", "case-member-list");
  for (const id of [...record.cases, ...record.incidents]) {
    const li = el("li");
    if (edit) {
      const box = el("input");
      box.type = "checkbox";
      box.setAttribute("aria-label", `Select ${id}`);
      box.addEventListener("change", () => (box.checked ? chosen.add(id) : chosen.delete(id)));
      li.append(box, " ");
    }
    li.append(el("code", null, id));
    list.append(li);
  }
  if (record.incidents.length + record.cases.length === 0) list.append(el("li", "faint", "Nothing in this case yet."));
  members.append(list);
  if (edit && record.incidents.length + record.cases.length > 0) {
    const into = input("", "new case title (empty: just take them out)");
    const row = el("div", "tri-row");
    members.append(row);
    row.append(
      into,
      button("Split selected", () => {
        if (chosen.size === 0) {
          toast("warn", "Nothing selected", "Tick the members to split out first.");
          return;
        }
        const ids = [...chosen];
        const body: Record<string, unknown> = { incidents: ids.filter((id) => !id.startsWith("ip:") && !id.startsWith("actor:")), cases: ids.filter((id) => id.startsWith("ip:") || id.startsWith("actor:")) };
        if (into.value.trim() !== "") body["into"] = { title: into.value };
        void act<{ case: CaseView; created?: CaseView }>(into.value.trim() !== "" ? "Split into a new case" : "Members taken out", "POST", `${path}/split`, body).then(settle);
      }),
    );
  }
  parts.push(members);

  if (edit) {
    const merge = el("section", "tri-form case-merge");
    const box = el("textarea", "oq-input oq-sm");
    box.rows = 2;
    box.placeholder = "Incident ids, ip:<address>, actor:<fingerprint> or c_… case ids, separated by spaces or commas";
    merge.append(
      el("h3", null, "Merge into this case"),
      box,
      button("Merge", () => {
        const parsed = parseMemberList(box.value);
        if (parsed.incidents.length + parsed.cases.length + parsed.caseFiles.length === 0) {
          toast("warn", "Nothing to merge", "Paste incident ids, implicit case ids or case ids.");
          return;
        }
        void act<{ case: CaseView }>("Merged", "POST", `${path}/merge`, parsed).then(settle);
      }),
    );
    parts.push(merge);
  }

  const links = el("section", "case-links");
  links.append(el("h3", null, "Related cases"));
  const linkList = el("ul", "case-member-list");
  for (const id of record.links) {
    const li = el("li");
    li.append(button(id, () => void openCase(id)));
    if (edit) li.append(" ", button("Unlink", () => void act<{ case: CaseView }>("Unlinked", "POST", `${path}/links`, { case: id, remove: true }).then(settle)));
    linkList.append(li);
  }
  if (record.links.length === 0) linkList.append(el("li", "faint", "None."));
  links.append(linkList);
  if (edit) {
    const other = input("", "c_…");
    const row = el("div", "tri-row");
    row.append(other, button("Link", () => void act<{ case: CaseView }>("Linked", "POST", `${path}/links`, { case: other.value.trim() }).then(settle)));
    links.append(row);
  }
  parts.push(links);

  const timeline = el("section", "case-timeline");
  timeline.append(el("h3", null, `Timeline${record.timelineDropped > 0 ? ` (${fmtInt(record.timelineDropped)} older events rotated out)` : ""}`));
  const events = el("ol", "tri-thread");
  for (const event of [...record.timeline].reverse()) {
    const li = el("li");
    li.append(el("div", "tri-meta", `${fmtDateTime(event.at)} · ${event.by} · ${event.type}`));
    if (event.detail !== undefined) li.append(el("p", null, event.detail));
    events.append(li);
  }
  timeline.append(events);
  parts.push(timeline);

  const thread = el("section", "case-comments");
  thread.append(el("h3", null, `Comments (${record.comments.length})`));
  const comments = el("ol", "tri-thread");
  for (const comment of record.comments) {
    const li = el("li");
    li.append(el("div", "tri-meta", `${comment.author} · ${fmtDateTime(comment.at)}`), el("p", null, comment.text));
    comments.append(li);
  }
  thread.append(comments);
  if (canEditCases()) {
    const text = el("textarea", "oq-input oq-sm");
    text.rows = 3;
    text.placeholder = "What you found, what you did";
    text.setAttribute("aria-label", "New comment");
    thread.append(
      text,
      button(
        "Comment",
        () => {
          if (text.value.trim() === "") return;
          void act<{ case: CaseView }>("Comment added", "POST", `${path}/comments`, { text: text.value }).then(settle);
        },
        true,
      ),
    );
  }
  parts.push(thread);
  const close = button("Close", () => {
    current = undefined;
    renderDetail();
    renderCases();
  });
  parts.push(close);
  replace(host, ...parts);
}

async function bulk(change: Record<string, unknown>, what: string): Promise<void> {
  const ids = [...selected];
  if (ids.length === 0) return;
  const answer = await act<{ updated: number; missing: number }>(what, "POST", "/api/cases/bulk", { ids, ...change });
  if (answer !== undefined) {
    selected.clear();
    await loadCases();
    if (current !== undefined && ids.includes(current.id)) await openCase(current.id);
  }
}

/** Wires the static parts of the screen: the create form and the bulk bar. Once. */
export function initCases(): void {
  if (!casesOn()) return;
  const create = maybe("case-create");
  if (create !== null) create.hidden = !canEditCases();
  if (canEditCases()) {
    $("case-create-submit").addEventListener("click", () => {
      const title = byId<HTMLInputElement>("case-create-title-input").value;
      const severity = byId<HTMLSelectElement>("case-create-severity").value;
      const parsed = parseMemberList(byId<HTMLTextAreaElement>("case-create-members").value);
      const body: Record<string, unknown> = { title, severity };
      if (parsed.incidents.length > 0) body["incidents"] = parsed.incidents;
      if (parsed.cases.length > 0) body["cases"] = parsed.cases;
      void act<{ case: CaseView }>("Case opened", "POST", "/api/cases", body).then((answer) => {
        if (answer === undefined) return;
        byId<HTMLInputElement>("case-create-title-input").value = "";
        byId<HTMLTextAreaElement>("case-create-members").value = "";
        settle(answer);
      });
    });
    $("cases-bulk-ack").addEventListener("click", () => void bulk({ status: "acknowledged" }, "Acknowledged"));
    $("cases-bulk-resolve").addEventListener("click", () => void bulk({ status: "resolved" }, "Resolved"));
    $("cases-bulk-assign").addEventListener("click", () => {
      const owner = byId<HTMLInputElement>("cases-bulk-owner").value.trim();
      void bulk({ owner: owner === "" ? null : owner }, owner === "" ? "Unassigned" : `Assigned to ${owner}`);
    });
    $("cases-bulk-merge").addEventListener("click", () => {
      const ids = sortCases((listing ?? []).filter((c) => selected.has(c.id))).map((c) => c.id);
      const [into, ...rest] = ids;
      if (into === undefined || rest.length === 0) {
        toast("warn", "Select two or more", "The most urgent selected case is kept; the others are merged into it.");
        return;
      }
      void act<{ case: CaseView }>(`Merged ${rest.length} into ${into}`, "POST", `/api/cases/${encodeURIComponent(into)}/merge`, { caseFiles: rest }).then((answer) => {
        selected.clear();
        settle(answer);
      });
    });
  }
  if (ticker === undefined) ticker = setInterval(tick, 1000);
}
