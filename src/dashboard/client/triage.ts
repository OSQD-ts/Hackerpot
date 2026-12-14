import { app } from "./app.js";
import { ApiError, apiUrl, asApiError, endpointName, getJson, readError, writeHeaders } from "./api.js";
import { BOOT, SECTIONS } from "./boot.js";
import { detectorBadge, plainBadge } from "./badges.js";
import { $, byId, clear, el, maybe, setText } from "./dom.js";
import { fmtDateTime, fmtInt, fmtPct } from "./format.js";
import { explainFailure } from "./query.js";
import { state } from "./store.js";
import { toast } from "./toast.js";
import { incidentTarget, noisyRows, triageAllows } from "./triage-logic.js";
import type { Incident, Suppression, TriageRecord, TriageStatus, TriageSummary } from "./types.js";

export { incidentTarget, noisyRows, triageAllows, type NoisyRow, type TriageFilter } from "./triage-logic.js";

/**
 * Triage on the page: a status chip on every row, the status, owner and comment thread on an
 * opened incident, the triage filters, a page-at-a-time acknowledge, the Suppressions screen and
 * the noisy-detectors panel.
 *
 * Everything an analyst types comes back from the server and is drawn with `textContent`, the
 * same as everything an attacker sent: a comment is not trusted because a colleague wrote it.
 *
 * Writes go out only where the server granted the control, with the page's CSRF token via
 * `writeHeaders()`. Hiding a button is a courtesy; the server checks the role on every write.
 */

export const STATUS_LABELS: Readonly<Record<TriageStatus, string>> = {
  new: "New",
  acknowledged: "Acknowledged",
  false_positive: "False positive",
  resolved: "Resolved",
};

const STATUSES: readonly TriageStatus[] = ["new", "acknowledged", "false_positive", "resolved"];

/** True when the server keeps triage and the Incidents section exists to show it on. */
export function triageOn(): boolean {
  return BOOT.triage === true && SECTIONS.incidents;
}

export function canTriage(): boolean {
  return triageOn() && BOOT.controls?.triage === true;
}

export function canSuppress(): boolean {
  return triageOn() && BOOT.controls?.suppress === true;
}

/** An incident's status: its record's, or `new` when nobody has touched it. */
export function statusOf(incident: Pick<Incident, "id">, records: ReadonlyMap<string, TriageSummary> = state.triage): TriageStatus {
  return records.get(incidentTarget(incident.id))?.status ?? "new";
}

/** The filter the Incidents screen applies. Lets everything through where triage is off. */
export function passesTriage(incident: Incident): boolean {
  return !triageOn() || triageAllows(incident, state.triageFilter, state.triage, BOOT.viewer?.name ?? "");
}

export function triageFilterActive(): boolean {
  return triageOn() && (state.triageFilter.status !== "" || state.triageFilter.owner !== "");
}

export function statusChip(status: TriageStatus): HTMLElement {
  return plainBadge(STATUS_LABELS[status], `tri-chip tri-${status}`);
}

// ---- talking to the server ---------------------------------------------------------

async function write<T>(method: "POST" | "PATCH" | "DELETE", path: string, body?: unknown): Promise<T> {
  let response: Response;
  try {
    response = await fetch(apiUrl(path), {
      method,
      credentials: "same-origin",
      cache: "no-store",
      headers: writeHeaders(),
      ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
    });
  } catch (error) {
    throw new ApiError(0, endpointName(path), error instanceof Error ? error.message : String(error));
  }
  if (!response.ok) throw new ApiError(response.status, endpointName(path), await readError(response));
  return (await response.json()) as T;
}

/** Fetches every triage summary. Quietly empty where the server has none. */
export async function loadTriage(): Promise<void> {
  if (!triageOn()) return;
  try {
    const data = await getJson<{ records?: TriageSummary[] }>("/api/triage");
    state.triage = new Map((Array.isArray(data.records) ? data.records : []).map((record) => [record.target, record]));
    app.showFailure("/api/triage", undefined);
  } catch (error) {
    const failure = asApiError(error, "/api/triage");
    app.showFailure(failure.endpoint, explainFailure(failure.status, failure.endpoint, failure.message));
  }
}

export async function loadSuppressions(): Promise<void> {
  if (!triageOn()) return;
  try {
    const data = await getJson<{ suppressions?: Suppression[] }>("/api/suppressions");
    state.suppressions = Array.isArray(data.suppressions) ? data.suppressions : [];
  } catch {
    state.suppressions = [];
  }
  setText("tc-suppressions", fmtInt(activeSuppressions().length));
  renderSuppressions();
}

function remember(record: TriageRecord): void {
  const { comments, ...rest } = record;
  state.triage.set(record.target, { ...rest, commentCount: comments.length });
}

/** Changes status and/or owner. Answers the record, or undefined after telling the person why not. */
async function patch(target: string, change: { status?: TriageStatus; owner?: string | null }): Promise<TriageRecord | undefined> {
  try {
    const { triage } = await write<{ triage: TriageRecord }>("PATCH", `/api/incidents/${encodeURIComponent(target.replace(/^incident:/, ""))}/triage`, change);
    remember(triage);
    app.renderIncidents();
    return triage;
  } catch (error) {
    toast("bad", "The change was not saved", asApiError(error, "/api/incidents").message);
    return undefined;
  }
}

/** Acknowledges every incident given that is still new. Answers how many changed. */
export async function bulkAcknowledge(incidents: readonly Incident[]): Promise<number> {
  const ids = incidents.filter((incident) => statusOf(incident) === "new").map((incident) => incident.id);
  if (ids.length === 0) {
    toast("warn", "Nothing to acknowledge", "Every incident on this page is already triaged.");
    return 0;
  }
  try {
    const { updated } = await write<{ updated: number }>("POST", "/api/triage/bulk", { ids: ids.slice(0, 500), status: "acknowledged" });
    await loadTriage();
    app.renderIncidents();
    toast("ok", `Acknowledged ${fmtInt(updated)} incident${updated === 1 ? "" : "s"}`);
    return updated;
  } catch (error) {
    toast("bad", "Nothing was acknowledged", asApiError(error, "/api/triage/bulk").message);
    return 0;
  }
}

// ---- the opened incident -------------------------------------------------------------

/** The triage block at the top of an opened incident. The thread is fetched when it is built. */
export function buildTriagePanel(incident: Incident): HTMLElement {
  const panel = el("section", "triage-panel");
  const heading = el("h4", null, "Triage");
  panel.append(heading);
  const target = incidentTarget(incident.id);
  const writable = canTriage();

  const statusRow = el("div", "tri-row");
  const group = el("div", "seg oq-segmented");
  group.setAttribute("role", "group");
  group.setAttribute("aria-label", "Status");
  const buttons = new Map<TriageStatus, HTMLButtonElement>();
  const drawStatus = (status: TriageStatus): void => {
    for (const [value, button] of buttons) button.setAttribute("aria-pressed", String(value === status));
  };
  for (const status of STATUSES) {
    const button = el("button", null, STATUS_LABELS[status]);
    button.type = "button";
    button.disabled = !writable;
    button.addEventListener("click", (event) => {
      event.stopPropagation();
      void patch(target, { status }).then((record) => {
        if (record !== undefined) drawStatus(record.status);
      });
    });
    buttons.set(status, button);
    group.append(button);
  }
  statusRow.append(group);
  if (incident.suppressed !== undefined) statusRow.append(plainBadge("suppressed: not alerted", "tri-supp"));
  panel.append(statusRow);

  const ownerRow = el("div", "tri-row");
  const ownerText = el("span", null, "Unassigned");
  ownerRow.append(el("span", "faint", "Owner"), ownerText);
  const drawOwner = (owner: string | undefined): void => {
    ownerText.textContent = owner ?? "Unassigned";
  };
  const me = BOOT.viewer?.name ?? "";
  if (writable) {
    if (me !== "") {
      const mine = el("button", "sm oq-btn oq-btn--outline oq-neutral oq-sm", "Assign to me");
      mine.type = "button";
      mine.addEventListener("click", (event) => {
        event.stopPropagation();
        void patch(target, { owner: me }).then((record) => record && drawOwner(record.owner));
      });
      ownerRow.append(mine);
    }
    const input = el("input", "oq-input oq-sm");
    input.type = "text";
    input.placeholder = "Assign to";
    input.setAttribute("aria-label", "Assign to");
    input.maxLength = 256;
    const assign = el("button", "sm oq-btn oq-btn--outline oq-neutral oq-sm", "Assign");
    assign.type = "button";
    assign.addEventListener("click", (event) => {
      event.stopPropagation();
      const owner = input.value.trim();
      void patch(target, { owner: owner === "" ? null : owner }).then((record) => {
        if (record === undefined) return;
        drawOwner(record.owner);
        input.value = "";
      });
    });
    ownerRow.append(input, assign);
  }
  panel.append(ownerRow);

  const thread = el("ol", "tri-thread");
  thread.setAttribute("aria-label", "Comments");
  const drawThread = (record: TriageRecord): void => {
    clear(thread);
    if (record.comments.length === 0) {
      thread.append(el("li", "faint", writable ? "No comments yet. What you write here is kept with this incident and visible to everyone who can open it." : "No comments yet."));
      return;
    }
    for (const comment of record.comments) {
      const item = el("li");
      item.append(el("div", "tri-meta", `${comment.author} · ${fmtDateTime(comment.at)}`), el("p", null, comment.text));
      thread.append(item);
    }
  };
  panel.append(thread);

  if (writable) {
    const box = el("textarea", "oq-textarea");
    box.rows = 2;
    box.maxLength = 4000;
    box.setAttribute("aria-label", "Add a comment");
    box.placeholder = "Add a comment";
    const send = el("button", "sm oq-btn oq-sm primary", "Comment");
    send.type = "button";
    const result = el("div", "faint tiny");
    result.setAttribute("aria-live", "polite");
    send.addEventListener("click", (event) => {
      event.stopPropagation();
      const text = box.value.trim();
      if (text === "") return;
      send.disabled = true;
      write<{ triage: TriageRecord }>("POST", `/api/incidents/${encodeURIComponent(incident.id)}/comments`, { text })
        .then(({ triage }) => {
          remember(triage);
          drawThread(triage);
          box.value = "";
          result.textContent = "Comment added.";
        })
        .catch((error: unknown) => {
          result.textContent = asApiError(error, "/api/incidents").message;
        })
        .finally(() => {
          send.disabled = false;
        });
    });
    const row = el("div", "tri-row");
    row.append(send, result);
    panel.append(box, row);
  }

  if (canSuppress()) panel.append(suppressFromIncident(incident));

  // The summary already on the page draws the panel at once; the full record brings the thread.
  const known = state.triage.get(target);
  drawStatus(known?.status ?? "new");
  drawOwner(known?.owner);
  getJson<{ triage: TriageRecord }>(`/api/incidents/${encodeURIComponent(incident.id)}/triage`)
    .then(({ triage }) => {
      drawStatus(triage.status);
      drawOwner(triage.owner);
      drawThread(triage);
    })
    .catch((error: unknown) => {
      clear(thread);
      thread.append(el("li", "faint", `The thread could not be read: ${asApiError(error, "/api/incidents").message}`));
    });
  return panel;
}

/**
 * "Suppress this pattern", prefilled from the incident: its strongest detector, and optionally
 * its path and address. The address is not offered while the page masks addresses, because a
 * suppression written against a masked address would silently name the wrong network.
 */
function suppressFromIncident(incident: Incident): HTMLElement {
  const box = el("details", "raw");
  box.append(el("summary", null, "Suppress this pattern"));
  const form = el("div", "tri-form");
  const detector = incident.detections[0]?.detector ?? "";
  form.append(el("p", "faint small", `New incidents where ${detector} fires and the boxes ticked below match will be recorded and scored, but will not alert and will be hidden by default. Detection and the proof guard are unchanged.`));
  const tick = (text: string): HTMLInputElement => {
    const input = el("input");
    input.type = "checkbox";
    const label = el("label");
    label.append(input, ` ${text}`);
    form.append(label);
    return input;
  };
  const byPath = tick(`only on the path ${incident.path}`);
  const byAddress = BOOT.redaction.maskIp ? undefined : tick(`only from ${incident.ip}`);
  const reason = el("input", "oq-input oq-sm");
  reason.type = "text";
  reason.placeholder = "Why this is safe to stop alerting on";
  reason.setAttribute("aria-label", "Reason");
  const days = el("select", "oq-select oq-sm");
  days.setAttribute("aria-label", "Expires after");
  for (const [value, text] of [["1", "1 day"], ["7", "7 days"], ["30", "30 days"]] as const) {
    const option = el("option", null, text);
    option.value = value;
    option.selected = value === "7";
    days.append(option);
  }
  const create = el("button", "sm oq-btn oq-sm primary", "Create suppression");
  create.type = "button";
  const result = el("div", "faint tiny");
  result.setAttribute("aria-live", "polite");
  create.addEventListener("click", (event) => {
    event.stopPropagation();
    const body: Record<string, string> = {
      detector,
      reason: reason.value,
      expiresAt: new Date(Date.now() + Number(days.value) * 86_400_000).toISOString(),
    };
    if (byPath.checked) body["path"] = incident.path;
    if (byAddress?.checked === true) body["address"] = incident.ip;
    // A viewer bound to tenants may only suppress their own tenants' incidents, so the rule is
    // scoped to the tenant of the incident it was made from.
    if (BOOT.viewer?.tenants !== undefined && incident.sensor?.tenant !== undefined) body["tenant"] = incident.sensor.tenant;
    void createSuppression(body, result);
  });
  form.append(reason, days, create, result);
  box.append(form);
  return box;
}

async function createSuppression(body: Record<string, string>, result: HTMLElement): Promise<void> {
  try {
    const { suppression } = await write<{ suppression: Suppression }>("POST", "/api/suppressions", body);
    result.textContent = `Suppression created; it expires ${fmtDateTime(suppression.expiresAt)}.`;
    toast("ok", "Suppression created", `${suppression.detector} will not alert until ${fmtDateTime(suppression.expiresAt)}.`);
    await loadSuppressions();
  } catch (error) {
    result.textContent = asApiError(error, "/api/suppressions").message;
  }
}

// ---- the Suppressions screen ---------------------------------------------------------

function activeSuppressions(now = Date.now()): Suppression[] {
  return state.suppressions.filter((rule) => Date.parse(rule.expiresAt) > now);
}

function describeRule(rule: Suppression): string {
  const parts = [rule.path !== undefined ? `path ${rule.path}` : "", rule.address !== undefined ? `from ${rule.address}` : "", rule.fingerprint !== undefined ? `actor ${rule.fingerprint}` : ""].filter(Boolean);
  return parts.length === 0 ? "wherever it fires" : parts.join(", ");
}

export function renderSuppressions(): void {
  const host = maybe("sup-list");
  if (host === null) return;
  clear(host);
  const rules = activeSuppressions();
  setText("sup-count", rules.length === 0 ? "" : `${fmtInt(rules.length)} active`);
  if (rules.length === 0) {
    host.append(el("div", "empty", canSuppress() ? "No suppressions. Create one below, or from an opened incident with Suppress this pattern." : "No suppressions. An admin can create one from an opened incident."));
    return;
  }
  const table = el("table", "oq-table sup-list");
  const head = el("thead");
  const headRow = el("tr");
  for (const text of ["Detector", "Matches", "Reason", "By", "Expires", ""]) {
    const th = el("th", null, text);
    th.scope = "col";
    headRow.append(th);
  }
  head.append(headRow);
  const body = el("tbody");
  for (const rule of rules) {
    const tr = el("tr");
    const det = el("td");
    det.append(detectorBadge(rule.detector));
    const actions = el("td");
    if (canSuppress()) actions.append(removeButton(rule));
    tr.append(det, el("td", "mono", describeRule(rule)), el("td", null, rule.reason), el("td", null, rule.author), el("td", null, fmtDateTime(rule.expiresAt)), actions);
    body.append(tr);
  }
  table.append(head, body);
  const wrap = el("div", "tablewrap scroll");
  wrap.append(table);
  host.append(wrap);
}

/** A destructive button names its target and waits for a second click, rather than opening a dialog. */
function removeButton(rule: Suppression): HTMLButtonElement {
  const button = el("button", "sm oq-btn oq-btn--outline oq-neutral oq-sm", "Remove");
  button.type = "button";
  let armed: ReturnType<typeof setTimeout> | undefined;
  button.addEventListener("click", () => {
    if (armed === undefined) {
      button.textContent = `Remove the ${rule.detector} suppression? Click again`;
      armed = setTimeout(() => {
        armed = undefined;
        button.textContent = "Remove";
      }, 5000);
      return;
    }
    clearTimeout(armed);
    armed = undefined;
    button.disabled = true;
    write<{ removed: string }>("DELETE", `/api/suppressions/${encodeURIComponent(rule.id)}`)
      .then(() => {
        toast("ok", "Suppression removed", `${rule.detector} alerts again from the next incident.`);
        return loadSuppressions();
      })
      .catch((error: unknown) => {
        button.disabled = false;
        button.textContent = "Remove";
        toast("bad", "The suppression was not removed", asApiError(error, "/api/suppressions").message);
      });
  });
  return button;
}

function initSuppressionForm(): void {
  const panel = maybe("sup-create");
  if (panel === null) return;
  if (!canSuppress()) return;
  panel.hidden = false;
  if (BOOT.redaction.maskIp) maybe("sup-address")?.closest("label")?.remove();
  $("sup-submit").addEventListener("click", () => {
    const value = (id: string): string => maybe<HTMLInputElement>(id)?.value.trim() ?? "";
    const body: Record<string, string> = {
      detector: value("sup-detector"),
      reason: value("sup-reason"),
      expiresAt: new Date(Date.now() + Number(byId<HTMLSelectElement>("sup-days").value) * 86_400_000).toISOString(),
    };
    for (const [key, id] of [["path", "sup-path"], ["address", "sup-address"], ["fingerprint", "sup-fingerprint"]] as const) {
      if (value(id) !== "") body[key] = value(id);
    }
    void createSuppression(body, $("sup-result"));
  });
}

// ---- the noisy-detectors panel -------------------------------------------------------


export function renderNoisy(incidents: readonly Incident[]): void {
  const panel = maybe("st-noisy-panel");
  const host = maybe("st-noisy");
  if (panel === null || host === null) return;
  panel.hidden = !triageOn();
  if (panel.hidden) return;
  clear(host);
  const rows = noisyRows(incidents, state.triage);
  if (rows.length === 0) {
    host.append(el("div", "empty", "Nothing triaged in this window yet. Mark incidents as false positives or resolved on the Incidents screen and each detector's rate appears here."));
    return;
  }
  const table = el("table", "oq-table");
  const head = el("thead");
  const headRow = el("tr");
  for (const [text, right] of [["Detector", false], ["Incidents", true], ["Triaged", true], ["False positives", true], ["False-positive rate", true], ["Suppressed", true]] as const) {
    const th = el("th", right ? "r" : null, text);
    th.scope = "col";
    headRow.append(th);
  }
  head.append(headRow);
  const body = el("tbody");
  for (const row of rows.slice(0, 20)) {
    const tr = el("tr");
    const det = el("td");
    det.append(detectorBadge(row.detector));
    // The rate is of what was triaged, not of everything: untriaged incidents are not evidence either way.
    tr.append(
      det,
      el("td", "r", fmtInt(row.incidents)),
      el("td", "r", fmtInt(row.triaged)),
      el("td", "r", fmtInt(row.falsePositives)),
      el("td", "r", row.triaged === 0 ? "—" : fmtPct(row.falsePositives, row.triaged)),
      el("td", "r", fmtInt(row.suppressed)),
    );
    body.append(tr);
  }
  table.append(head, body);
  const wrap = el("div", "tablewrap");
  wrap.append(table);
  host.append(wrap);
}

// ---- start-up ------------------------------------------------------------------------

/** Wires the triage filters and the Suppressions form. Does nothing where triage is off. */
export function initTriage(onFilter: () => void): void {
  if (!triageOn()) return;
  const filters = maybe("f-triage");
  if (filters !== null) filters.hidden = false;
  const status = maybe<HTMLSelectElement>("f-status");
  status?.addEventListener("change", () => {
    state.triageFilter.status = status.value;
    onFilter();
  });
  const owner = maybe<HTMLSelectElement>("f-owner");
  if (owner !== null && (BOOT.viewer?.name ?? "") === "") owner.querySelector('option[value="me"]')?.remove();
  owner?.addEventListener("change", () => {
    state.triageFilter.owner = owner.value;
    onFilter();
  });
  const suppressed = maybe<HTMLButtonElement>("f-suppressed");
  suppressed?.addEventListener("click", () => {
    state.triageFilter.showSuppressed = !state.triageFilter.showSuppressed;
    suppressed.setAttribute("aria-pressed", String(state.triageFilter.showSuppressed));
    suppressed.textContent = state.triageFilter.showSuppressed ? "Hide suppressed" : "Show suppressed";
    onFilter();
  });
  initSuppressionForm();
}
