// History: the score as one line over time (trend.js), then what was changed
// (audit log) with its undo, what people decided (◆), what the monitors saw,
// and two scans side by side. All of it comes from the agent; nothing is kept
// locally.
import { h, icon, mono, sev } from "../dom.js";
import { decisionLine, runFix, undoDecision } from "../flows.js";
import { when } from "../format.js";
import { t } from "../i18n.js";
import { level, said } from "../model.js";
import { approver } from "./sections.js";
import { levelWord, logRow, reach } from "./common.js";
import { auditTitle } from "./selfupdate.js";
import { compareAndExport, trendSection } from "./trend.js";

const OUTCOME_GLYPH = { succeeded: "ok", partial: "warn", failed: "bad", cancelled: "info" };
/** The actions whose old values the agent keeps as a run that can be undone. */
const JOURNALLED = ["fix.setting", "fix.batch", "expert.profile.apply"];

/**
 * The undoable run behind a line of the change log. The log carries no run id,
 * so it is the one run applied while that action ran; none when that is not
 * exactly one.
 */
export function runOf(outcome, runs = []) {
  if (!JOURNALLED.includes(outcome.action_id)) return null;
  const [from, to] = [outcome.started_at, outcome.finished_at].map((v) => new Date(v).getTime());
  const found = runs.filter((r) => { const at = new Date(r.applied_at).getTime(); return at >= from && at <= to; });
  return found.length === 1 ? found[0] : null;
}

const NAMES = 3;

/** What a change was about: "chrome.exe × 14, conhost.exe". Process numbers and folders say nothing here; the failed ones are listed in full. */
export function touched(outcome) {
  const names = new Map();
  for (const i of outcome.items) {
    const name = /^([A-Za-z]:\\|\/)/.test(i.name) ? i.name.split(/[\\/]/).pop() : i.name.replace(/ \(process \d+\)$/, "");
    names.set(name, (names.get(name) || 0) + 1);
  }
  if (!names.size) return t("history.items", { n: 0 });
  const shown = [...names].slice(0, NAMES).map(([name, n]) => h("bdi", {}, n > 1 ? `${name} × ${n}` : name));
  return [shown.flatMap((x, i) => (i ? [", ", x] : [x])), names.size > NAMES ? [" ", t("history.others", { n: names.size - NAMES })] : null];
}

function undoRun(ctx, outcome) {
  const run = runOf(outcome, ctx.insights?.profile_runs);
  if (run?.rolled_back_at) return h("span", { class: "rs-muted" }, t("profile.undone", { time: when(run.rolled_back_at) }));
  if (!run?.priors?.length || !ctx.actions.has("expert.profile.rollback")) return null;
  return h("button", { class: "link", type: "button", dataset: { key: `undo:${run.id}` }, onclick: () => runFix(ctx, "expert.profile.rollback", { run: run.id }) }, icon("undo"), t("plan.undo"));
}

export function history(ctx) {
  const { audit, events } = ctx;
  const decisions = ctx.m.acceptances;
  // Until the agent has answered, "nothing here" would not be true yet.
  const loading = !ctx.sideLoaded && ctx.m.online;
  const none = (text) => h("p", { class: "rs-muted", role: loading ? "status" : null }, loading ? t("history.loading") : text);
  const title = (id) => ctx.actions.get(id)?.title || auditTitle(id) || id;
  // The agent's own update events carry a title of their own.
  const eventTitle = (e) => (e.check_id === "agent.update" || e.check_id === "agent.content" ? [t(`history.ev.${e.check_id}`), " · "] : null);
  const group = (id, name, body) => h("section", { class: "group", "aria-labelledby": id }, h("h2", { id }, name), body);

  return h("div", { class: "page flat hist-page", "aria-busy": loading ? "true" : null },
    h("header", { class: "hd" }, h("div", {}, h("h1", { class: "display", id: "h-title" }, t("history.title")), h("p", {}, t("history.lede")))),
    trendSection(ctx),
    group("h-actions", t("history.changes"), audit.length ? h("ol", { class: "rows" }, audit.map((o) => {
      const failed = o.items.filter((i) => !i.succeeded);
      const row = logRow(o.finished_at, sev(OUTCOME_GLYPH[o.status] || "info", t(`outcome.${o.status}`)), [
        h("b", {}, title(o.action_id)), h("small", {}, touched(o), o.reboot_required ? [" · ", t("history.restart")] : null, " · ", approver(o)),
        failed.length ? h("ul", { class: "plain hist-failed" }, failed.map((i) => h("li", {}, i.name, i.detail ? ` · ${i.detail}` : ""))) : null,
      ], undoRun(ctx, o));
      if (!ctx.target?.key || ctx.target.key !== o.finished_at) return row;
      row.setAttribute("tabindex", "-1");
      return reach(ctx, row);
    })) : none(ctx.auditError || t("history.changes_none"))),
    group("h-decisions", t("history.decisions"), decisions.length ? h("ul", { class: "rows" }, decisions.map((a) => logRow(a.at, mono(a.check_id, "mono-ltr"),
      [decisionLine(a), a.subject ? h("small", {}, mono(a.subject)) : null],
      h("button", { class: "link", type: "button", onclick: () => undoDecision(ctx, a) }, icon("undo"), t("decide.undo")))))
      : h("p", { class: "rs-muted" }, t("history.decisions_none"))),
    group("h-events", t("history.events"), events.length ? h("ol", { class: "rows" }, events.map((e) => {
      const lvl = level(e);
      return logRow(e.observed_at, sev(lvl, levelWord(lvl)), [eventTitle(e), said(e)]);
    })) : none(t(ctx.m.status?.monitors?.length ? "history.events_none" : "history.events_no_monitors"))),
    compareAndExport(ctx));
}
