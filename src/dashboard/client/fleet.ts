import { replace } from "./charts.js";
import { el, maybe } from "./dom.js";
import { driftLines, fleetNotice, shortHash, STATUS_TEXT, statusSentence } from "./fleet-text.js";
import { fmtCompact, fmtDateTime, fmtDur, fmtInt, plural } from "./format.js";
import { state } from "./store.js";
import type { SensorHealth } from "./types.js";

/**
 * The Fleet screen: every sensor behind this dashboard, whether it is answering, what it runs,
 * and where sensors that should match do not.
 *
 * Status, version skew and drift are each said in words as well as shown as a chip, because a
 * colour alone is lost on a fair share of the people who will read this. Nothing here is
 * computed in the browser that the server did not already decide: the server knows which reads
 * failed and when, so the page draws its verdict rather than guessing at one.
 */

const STATUS_INTENT: Readonly<Record<SensorHealth, string>> = {
  up: "oq-success",
  degraded: "oq-warning",
  down: "oq-danger",
};

function statusChip(status: SensorHealth): HTMLElement {
  return el("span", `badge oq-chip oq-sm ${STATUS_INTENT[status]}`, STATUS_TEXT[status]);
}

function flagChip(text: string, title: string): HTMLElement {
  const chip = el("span", "badge oq-chip oq-sm oq-warning", text);
  chip.title = title;
  return chip;
}

export function renderFleet(): void {
  const host = maybe("fleet-list");
  if (host === null) return;
  const report = state.fleet;
  const pill = maybe("tc-fleet");
  if (pill !== null) pill.textContent = fmtCompact(report?.members.length ?? 0);
  const count = maybe("fleet-count");
  if (count !== null) count.textContent = report === undefined ? "" : plural(report.members.length, "sensor");

  const drift = maybe("fleet-drift");
  if (drift !== null) {
    const lines = report === undefined ? [] : driftLines(report);
    if (lines.length === 0) {
      replace(drift, el("p", "panel-note", report === undefined ? "" : "Every site and tag runs one configuration, and every sensor runs the same version."));
    } else {
      const list = el("ul", "drift-list");
      for (const line of lines) list.append(el("li", null, line));
      replace(drift, list);
    }
  }

  if (report === undefined) {
    replace(host, el("div", "empty", "Loading sensors."));
    return;
  }
  if (report.members.length === 0) {
    replace(host, el("div", "empty", "No sensors are configured. Add [[dashboard.sources]] entries, or pass --source name=url, and restart the dashboard."));
    return;
  }

  const table = el("table", "oq-table fleet-table");
  const caption = el("caption", "sr-only", "Every sensor this dashboard reads, with its status, version, uptime and configuration hash.");
  const head = el("thead");
  const headRow = el("tr");
  for (const [text, cls] of [
    ["Sensor", ""],
    ["Status", ""],
    ["Site and tags", ""],
    ["Version", ""],
    ["Uptime", "r"],
    ["Config", ""],
    ["Incidents", "r"],
    ["Last answered", ""],
  ] as const) {
    const th = el("th", cls, text);
    th.scope = "col";
    headRow.append(th);
  }
  head.append(headRow);
  const body = el("tbody");
  const now = Date.now();
  for (const member of report.members) {
    const sensor = member.sensor;
    const tr = el("tr", `fleet-${member.status}`);
    const name = el("th", "fleet-name");
    name.scope = "row";
    name.append(el("div", null, member.name));
    const detail = sensor !== undefined && sensor.id !== member.name ? `id ${sensor.id}` : member.endpoint;
    if (detail !== undefined) name.append(el("div", "faint tiny", detail));

    const status = el("td");
    status.append(statusChip(member.status), el("div", "faint tiny", statusSentence(member, now)));

    const where = el("td");
    if (sensor === undefined) where.append("—");
    else {
      where.append(sensor.site ?? "no site");
      if (sensor.tags.length > 0) where.append(el("div", "faint tiny", sensor.tags.join(", ")));
    }

    const version = el("td");
    if (sensor === undefined) version.append("—");
    else {
      version.append(sensor.version);
      if (member.versionSkew) version.append(" ", flagChip("behind", "This sensor runs an older version than the newest in the fleet."));
      version.append(el("div", "faint tiny", `node ${sensor.node}`));
    }

    const uptime = el("td", "r num", sensor === undefined ? "—" : fmtDur(sensor.uptimeSeconds * 1000));

    const config = el("td");
    if (sensor === undefined) config.append(member.status === "up" ? "not reported" : "—");
    else {
      const code = el("code", null, shortHash(sensor.configHash));
      code.title = sensor.configHash;
      config.append(code);
      if (member.drift.length > 0) config.append(" ", flagChip("drift", `Differs from the configuration most of ${member.drift.join(" and ")} runs.`));
      if (sensor.lastReload !== undefined) config.append(el("div", "faint tiny", `reload ${sensor.lastReload.outcome} ${fmtDateTime(sensor.lastReload.at)}`));
    }

    const hits = el("td", "r num", sensor === undefined ? "—" : fmtInt(sensor.counters.hits));
    if (sensor !== undefined && (sensor.counters.drops > 0 || sensor.counters.downgrades > 0)) {
      hits.append(el("div", "faint tiny", `${fmtInt(sensor.counters.drops)} dropped · ${fmtInt(sensor.counters.downgrades)} downgraded`));
    }

    const last = el("td", "when", member.lastSuccessAt === undefined ? "never" : fmtDateTime(member.lastSuccessAt));
    tr.append(name, status, where, version, uptime, config, hits, last);
    body.append(tr);
  }
  table.append(caption, head, body);
  const wrap = el("div", "tablewrap scroll");
  wrap.append(table);
  replace(host, wrap, el("p", "foot", `Checked ${fmtDateTime(report.generatedAt)}. A sensor that misses one read is degraded; one that has not answered for five minutes is down.`));
}

/** The notice across the top of every screen. */
export function drawFleetNotice(): void {
  const notice = maybe("fleet-notice");
  if (notice === null) return;
  const text = fleetNotice(state.fleet);
  notice.hidden = text === undefined;
  const target = maybe("fleet-notice-text");
  if (target !== null) target.textContent = text ?? "";
}
