import { ApiError, postJson } from "./api.js";
import { BOOT } from "./boot.js";
import { replace } from "./charts.js";
import { el, maybe } from "./dom.js";
import { DASH, fmtCompact, fmtDateTime, fmtInt, plural } from "./format.js";
import { state } from "./store.js";
import { toast } from "./toast.js";
import type { HoneytokenView } from "./types.js";

/**
 * The Honeytokens screen: every token the operator planted, where, whether it has been used,
 * and, for an admin with the control granted, a way to stop watching one.
 *
 * Only what the server lists is drawn, and the server never lists the material: a token is
 * named by its fingerprint. Creating tokens is left to `hackerpot tokens new` and the
 * management API, because a token's material is shown exactly once when it is made, and a page
 * that can be left open on a shared screen is not the place to show it.
 */

const STATUS_INTENT: Readonly<Record<HoneytokenView["status"], string>> = {
  active: "oq-success",
  triggered: "oq-danger",
  retired: "oq-neutral",
};

const STATUS_TEXT: Readonly<Record<HoneytokenView["status"], string>> = {
  active: "watching",
  triggered: "used",
  retired: "retired",
};

/** Whether this viewer may retire tokens from here. */
export function canRetireHoneytokens(): boolean {
  return BOOT.controls?.retireHoneytokens === true;
}

/** Replaces one token in the list with the server's answer, so a retire shows at once. */
function upsert(token: HoneytokenView): void {
  const list = state.honeytokens ?? [];
  const at = list.findIndex((t) => t.id === token.id);
  if (at === -1) list.push(token);
  else list[at] = token;
  state.honeytokens = list;
}

function retireButton(token: HoneytokenView): HTMLButtonElement {
  const button = el("button", "sm", "Retire");
  button.type = "button";
  button.title = "Stop watching this token. A retired token is never matched again, and it cannot be un-retired.";
  let armed = false;
  button.addEventListener("click", () => {
    // Two clicks: retiring is final, and the button sits in a row somebody may be scrolling past.
    if (!armed) {
      armed = true;
      button.textContent = "Confirm retire";
      setTimeout(() => {
        armed = false;
        if (button.isConnected && !button.disabled) button.textContent = "Retire";
      }, 4000);
      return;
    }
    button.disabled = true;
    void postJson<{ honeytoken: HoneytokenView }>(`/api/honeytokens/${encodeURIComponent(token.id)}/retire`, {})
      .then((answer) => {
        upsert(answer.honeytoken);
        toast("ok", "Token retired", `${answer.honeytoken.fingerprint} in ${answer.honeytoken.location}`);
        renderHoneytokens();
      })
      .catch((error: unknown) => {
        button.disabled = false;
        armed = false;
        button.textContent = "Retire";
        toast("bad", "Could not retire the token", error instanceof ApiError ? error.message : String(error));
      });
  });
  return button;
}

export function renderHoneytokens(): void {
  const host = maybe("honeytokens-list");
  if (host === null) return;
  const tokens = state.honeytokens;
  const pill = maybe("tc-honeytokens");
  if (pill !== null) pill.textContent = fmtCompact(tokens?.filter((t) => t.status === "triggered").length ?? 0);
  const count = maybe("honeytokens-count");
  if (count !== null) count.textContent = tokens === undefined ? "" : plural(tokens.length, "token");

  if (tokens === undefined) {
    replace(host, el("div", "empty", "Loading honeytokens."));
    return;
  }
  if (tokens.length === 0) {
    replace(host, el("div", "empty", "No honeytokens are registered. Plant one with hackerpot tokens new <kind> --location <where>."));
    return;
  }

  const retire = canRetireHoneytokens();
  const table = el("table", "oq-table honeytoken-table");
  const caption = el("caption", "sr-only", "Every registered honeytoken, with where it was planted, whether it has been used, and when.");
  const head = el("thead");
  const headRow = el("tr");
  const columns: Array<readonly [string, string]> = [
    ["Token", ""],
    ["Kind", ""],
    ["Planted in", ""],
    ["Status", ""],
    ["Uses", "r"],
    ["First used", ""],
    ["Last used", ""],
  ];
  if (retire) columns.push(["", ""]);
  for (const [text, cls] of columns) {
    const th = el("th", cls, text);
    th.scope = "col";
    headRow.append(th);
  }
  head.append(headRow);
  const body = el("tbody");
  // Used tokens first: they are the reason anybody opens this screen.
  const order: Record<HoneytokenView["status"], number> = { triggered: 0, active: 1, retired: 2 };
  const sorted = [...tokens].sort((a, b) => order[a.status] - order[b.status] || (b.lastUsedAt ?? b.createdAt).localeCompare(a.lastUsedAt ?? a.createdAt));
  for (const token of sorted) {
    const tr = el("tr", `honeytoken-${token.status}`);
    const name = el("th");
    name.scope = "row";
    name.append(el("code", null, token.fingerprint), el("div", "faint tiny", token.id));

    const where = el("td");
    where.append(token.location);
    const owner = [token.owner, token.system].filter((part) => part !== undefined && part !== "").join(" · ");
    if (owner !== "") where.append(el("div", "faint tiny", owner));
    if (token.tags !== undefined && token.tags.length > 0) where.append(el("div", "faint tiny", token.tags.join(", ")));

    const status = el("td");
    status.append(el("span", `badge oq-chip oq-sm ${STATUS_INTENT[token.status]}`, STATUS_TEXT[token.status]));
    if (token.status === "retired" && token.retiredAt !== undefined) status.append(el("div", "faint tiny", fmtDateTime(token.retiredAt)));
    else if (token.expiresAt !== undefined) status.append(el("div", "faint tiny", `expires ${fmtDateTime(token.expiresAt)}`));

    tr.append(
      name,
      el("td", null, token.kind),
      where,
      status,
      el("td", "r num", fmtInt(token.uses)),
      el("td", "when", token.firstUsedAt === undefined ? DASH : fmtDateTime(token.firstUsedAt)),
      el("td", "when", token.lastUsedAt === undefined ? DASH : fmtDateTime(token.lastUsedAt)),
    );
    if (retire) {
      const cell = el("td");
      if (token.status !== "retired") cell.append(retireButton(token));
      tr.append(cell);
    }
    body.append(tr);
  }
  table.append(caption, head, body);
  const wrap = el("div", "tablewrap scroll");
  wrap.append(table);
  replace(host, wrap, el("p", "foot", "Tokens are named by a fingerprint of their material; the material itself is never sent to this page. Any use of a token is proof: nobody has a reason to hold it."));
}
