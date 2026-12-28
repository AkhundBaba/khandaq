// Expert: fix-first order, Essential Eight coverage, hardening profiles and
// drift. Everything comes from the agent's `insights` answer; nothing here is
// counted locally except to find a finding's row for "See details".
import { openUrl } from "../api.js";
import { h, icon, mono, sev } from "../dom.js";
import { runFix } from "../flows.js";
import { when } from "../format.js";
import { t } from "../i18n.js";
import { checkTitle, level, prioritySummary, said } from "../model.js";
import { choice, line } from "../parts.js";
import { levelWord, logRow, offlineState } from "./common.js";
import { fixLabel } from "../remedy.js";

const TABS = ["priorities", "e8", "frameworks", "harden", "drift"];
const CONTROL_LINE = { failing: "bad", attention: "warn", aligned: "ok", unknown: "unknown", not_assessed: "na" };
const STATE_LINE = { pass: "ok", problem: "warn", accepted: "info", unknown: "unknown", not_applicable: "na" };
const SHOWN = 10;

/** The first row of a check's problems, for "See details". */
const rowFor = (ctx, checkId) => ctx.m.problems.find((f) => f.check_id === checkId) || ctx.m.findings.find((f) => f.check_id === checkId);

const notice = (title, text) => h("div", { class: "rs-state", role: "note" }, h("b", {}, title), h("span", { class: "rs-muted" }, text));

export function expert(ctx) {
  if (!ctx.m.report) return offlineState(ctx);
  const ins = ctx.insights;
  const ui = ctx.ui.expert || (ctx.ui.expert = { tab: "priorities", all: false });
  if (ctx.route.key && TABS.includes(ctx.route.key)) ui.tab = ctx.route.key;

  const head = h("header", { class: "hd" }, h("div", {},
    h("h1", { class: "display", id: "x-title", tabindex: "-1" }, t("expert.title")),
    h("p", {}, t("expert.lede")),
    ins ? roleLine(ins.role) : null));
  if (!ins) return h("div", { class: "page flat expert" }, head, h("div", { class: "group" }, notice(t("expert.unavailable.title"), t("expert.unavailable.body"))));

  return h("div", { class: "page flat expert" }, head,
    h("div", { class: "x-tabs" }, h("span", { id: "x-tabs", class: "sr-only" }, t("expert.tabs")),
      choice("x-tabs", TABS.map((id) => [id, t(`expert.tab.${id}`)]), ui.tab, (id) => { ui.tab = id; ctx.rerender(); })),
    { priorities, e8: coverage, frameworks, harden, drift }[ui.tab](ctx, ins, ui));
}

function roleLine(role) {
  const why = role.signals?.chassis_type != null ? t("role.why.chassis") : role.signals?.battery != null ? t(role.signals.battery ? "role.why.battery" : "role.why.no_battery") : t("role.why.edition");
  return h("p", {}, t(role.certain ? "role.line" : "role.line_guess", { role: t(`role.${role.role}`) }), " ", why);
}

// ---------------------------------------------------------------- fix first

function priorities(ctx, ins, ui) {
  const list = ins.priorities;
  if (!list.length) return h("p", { class: "group" }, t("prio.none"));
  const shown = ui.all ? list : list.slice(0, SHOWN);
  return h("section", { class: "group", "aria-labelledby": "p-h" },
    h("h2", { id: "p-h" }, t("prio.title"), h("small", { class: "rs-muted" }, t("prio.count", { n: list.length }))),
    h("p", { class: "rs-muted" }, t("prio.how")),
    h("ol", { class: "rows" }, shown.map((p, i) => priorityRow(ctx, p, i + 1))),
    list.length > SHOWN ? h("button", { class: "link", type: "button", onclick: () => { ui.all = !ui.all; ctx.rerender(); } },
      ui.all ? t("prio.fewer") : t("prio.all", { n: list.length })) : null);
}

function priorityRow(ctx, p, n) {
  const lvl = level({ status: p.status, severity: p.severity });
  // The problem named here, not just any of its check.
  const row = ctx.m.findings.find((f) => f.check_id === p.check_id && f.english === p.summary) || rowFor(ctx, p.check_id);
  const hosted = p.fix && ctx.actions.has(p.fix.action_id);
  // Severity shows as the line and its word, and effort at the end.
  const reasons = p.reasons.filter((r) => !["severity", "one_click_fix", "high_effort"].includes(r.code)).map((r) => t(`prio.reason.${r.code}`));
  return h("li", { class: "row x-prio" },
    mono(String(n), "rs-muted"), line(lvl),
    h("div", { class: "grow" },
      h("b", {}, prioritySummary(ctx.m, p)), p.problems > 1 ? h("span", { class: "rs-muted" }, " ", t("prio.more", { n: p.problems - 1 })) : null,
      h("small", {}, [levelWord(lvl), ...reasons, t(`prio.effort.${p.effort}`)].join(" · ")),
      p.role_note ? h("small", {}, t(`role.note.${p.role_note}`)) : null,
      h("small", {}, mono(p.check_id, "mono-ltr"))),
    hosted ? h("button", { class: "rs-btn small", type: "button", onclick: () => runFix(ctx, p.fix.action_id, p.fix.args || {}) }, fixLabel(ctx, p.fix)) : null,
    row ? h("button", { class: "link", type: "button", onclick: () => ctx.nav("findings", row.key) }, t("action.see_details")) : null);
}

// --------------------------------------------------------- Essential Eight

function coverage(ctx, ins) {
  return [
    h("div", { class: "group" }, notice(t("e8.disclaimer_title"), t("e8.disclaimer"))),
    ins.essential_eight.map((s) => {
      const checks = s.levels.flatMap((l) => l.checks);
      const problems = checks.filter((c) => c.state === "problem").length;
      const unknown = checks.filter((c) => c.state === "unknown").length;
      const name = [line(!checks.length ? "na" : problems ? "warn" : unknown ? "unknown" : "ok"), h("h2", {}, t(`e8.strategy.${s.strategy}`)),
        h("span", { class: "rs-muted" }, checks.length ? t("e8.counts", { checks: checks.length, problems, unknown }) : t("e8.not_covered"))];
      return h("details", { class: "fold x-fold", open: problems > 0, dataset: { key: `e8:${s.strategy}` } }, h("summary", {}, name),
        h("div", {}, s.levels.map((l) => h("div", { class: "x-level" },
          mono(t("e8.level", { n: l.level }), "rs-muted"),
          l.checks.length
            ? h("ul", { class: "plain" }, l.checks.map((c) => h("li", { class: "x-check" }, line(STATE_LINE[c.state]),
                h("span", { class: "grow" }, checkTitle(c.check_id, c.title, ctx.m.platform?.family), h("small", {}, t(`e8.state.${c.state}`), " · ", mono(c.check_id, "mono-ltr"))))))
            : h("span", { class: "rs-muted" }, t("e8.level_gap"))))));
    }),
  ];
}

/** CIS Controls v8 IG1, NIST CSF 2.0, ISO/IEC 27001:2022, Cyber Essentials. */
function frameworks(ctx, ins, ui) {
  const list = ins.controls || [];
  if (!list.length) return h("p", { class: "group rs-muted" }, t("fwc.unavailable"));
  ui.fw ||= {};
  return [
    h("div", { class: "group" }, notice(t("fwc.disclaimer_title"), t("fwc.disclaimer"))),
    list.map((f) => {
      const open = !!ui.fw[f.framework];
      const failing = f.controls.filter((c) => c.state === "failing").length;
      const attention = f.controls.filter((c) => c.state === "attention").length;
      const shown = open ? f.controls : f.controls.filter((c) => c.state === "failing" || c.state === "attention");
      const meter = h("div", { class: "x-meter", role: "meter", "aria-valuemin": "0", "aria-valuemax": String(f.assessed || 1), "aria-valuenow": String(f.aligned),
        "aria-label": t("fwc.meter", { aligned: f.aligned, assessed: f.assessed }) }, h("span"));
      meter.style.setProperty("--part", `${f.assessed ? (f.aligned / f.assessed) * 100 : 0}%`);
      return h("section", { class: "group", "aria-labelledby": `fw-${f.framework}` },
        h("h2", { id: `fw-${f.framework}` }, f.title, h("small", { class: "rs-muted" }, t("fwc.counts", { aligned: f.aligned, assessed: f.assessed, total: f.controls.length }))),
        meter,
        h("p", { class: "rs-muted" }, failing || attention ? t("fwc.open", { failing, attention }) : t("fwc.all_aligned")),
        shown.length ? h("ul", { class: "rows" }, shown.map((c) => h("li", { class: "row" }, line(CONTROL_LINE[c.state]), mono(c.id, "x-control"),
          h("span", { class: "grow" }, c.topic, h("small", {}, t(`fwc.state.${c.state}`), c.checks.length ? ` · ${t("fwc.checks", { n: c.checks.length })}` : ""))))) : null,
        h("button", { class: "link", type: "button", "aria-expanded": String(open), dataset: { key: `fw:${f.framework}` },
          onclick: () => { ui.fw[f.framework] = !open; ctx.rerender(); } }, t(open ? "fwc.show_open" : "fwc.show_all", { n: f.controls.length })));
    }),
  ];
}

// --------------------------------------------------------------- hardening

function harden(ctx, ins) {
  const canApply = ctx.actions.has("expert.profile.apply");
  const canUndo = ctx.actions.has("expert.profile.rollback");
  const runs = ins.profile_runs;
  return [
    h("p", { class: "group rs-muted x-how" }, t("profile.how")),
    canApply ? null : h("p", { class: "rs-state", role: "note" }, t("profile.not_hosted")),
    ins.profiles.map((p) => {
      const compat = p.settings.filter((s) => s.compat);
      return h("section", { class: "group", "aria-labelledby": `pr-${p.profile}` },
        h("h2", { id: `pr-${p.profile}` }, t(`profile.${p.profile}`), h("small", { class: "rs-muted" }, t("profile.settings", { n: p.settings.length }))),
        h("p", {}, t(`profile.${p.profile}.what`)),
        compat.length ? h("p", { class: "line" }, icon("alert"), h("span", {}, h("b", {}, t("profile.compat_title")), " ", t("profile.compat", { n: compat.length }))) : null,
        h("button", { class: `rs-btn${p.profile === "recommended" ? " rs-btn-primary" : ""}`, type: "button", disabled: !canApply,
          onclick: () => runFix(ctx, "expert.profile.apply", { profile: p.profile }) }, t("profile.review")),
        h("details", { class: "fold", dataset: { key: `profile:${p.profile}` } }, h("summary", {}, t("profile.list")),
          h("ul", { class: "rows" }, p.settings.map((s) => h("li", { class: "row" },
            h("div", { class: "grow" }, h("b", {}, t(`setting.${s.id}`)), s.reboot ? h("span", { class: "rs-muted" }, " · ", t("profile.reboot")) : null,
              h("small", {}, mono(location(s), "mono-ltr")),
              s.compat ? h("small", { class: "line" }, icon("alert"), h("span", {}, t(`setting.${s.id}.compat`))) : null))))));
    }),
    h("section", { class: "group", "aria-labelledby": "pr-runs" },
      h("h2", { id: "pr-runs" }, t("profile.runs")),
      runs.length ? h("ol", { class: "rows" }, runs.map((r) => logRow(r.applied_at,
        h("b", {}, r.profile ? t(`profile.${r.profile}`) : r.title || t("profile.fix_run")),
        t("profile.run_line", { n: r.priors.length, by: r.applied_by }),
        r.rolled_back_at
          ? h("span", { class: "rs-muted" }, t("profile.undone", { time: when(r.rolled_back_at) }))
          : h("button", { class: "link", type: "button", disabled: !canUndo || !r.priors.length,
              onclick: () => runFix(ctx, "expert.profile.rollback", { run: r.id }) }, icon("undo"), t("profile.undo")))))
        : h("p", { class: "rs-muted" }, t("profile.runs_none"))),
  ];
}

const location = (s) => (s.target.kind === "registry" ? `HKLM\\${s.target.key}\\${s.target.name} = ${s.value}` : `${s.target.key} = ${s.value}`);

// ------------------------------------------------------------------- drift

function drift(ctx, ins) {
  return h("section", { class: "group", "aria-labelledby": "d-h" },
    h("h2", { id: "d-h" }, t("drift.title")),
    h("p", { class: "rs-muted" }, t("drift.how")),
    ins.drift.length ? h("ol", { class: "rows" }, ins.drift.map((e) => {
      const ev = e.evidence || {};
      return logRow(e.observed_at, sev(level(e), t(`drift.kind.${ev.drift === "changed" ? "changed" : "regressed"}`)), [
        said(e),
        ev.before ? h("small", {}, t("drift.before", { text: ev.before })) : null,
        ev.change && ev.after ? h("small", {}, t("drift.after", { text: ev.after })) : null,
        ev.check ? h("small", {}, mono(ev.check, "mono-ltr")) : null]);
    })) : h("p", {}, t("drift.none")));
}

// ----------------------------------------------------- finding detail part

/** Framework references and the Fix-first place of one check, for an opened finding. */
export function frameworkSection(ctx, f) {
  const ins = ctx.insights;
  const m = ins?.frameworks?.[f.check_id];
  const rank = ins ? ins.priorities.findIndex((p) => p.check_id === f.check_id) : -1;
  if (!m && rank < 0) return null;
  const attack = m?.attack || [];
  const pair = (name, ...value) => h("div", {}, h("dt", {}, name), h("dd", {}, value));
  return h("section", { class: "prob-standards", "aria-labelledby": "fw-h" },
    h("h4", { id: "fw-h" }, t("fw.title")),
    rank >= 0 ? h("p", {}, t("fw.rank", { n: rank + 1, total: ins.priorities.length })) : null,
    m ? h("dl", {},
      pair(t("fw.e8"), m.essential_eight.length ? m.essential_eight.map((r) => t("fw.e8_ref", { strategy: t(`e8.strategy.${r.strategy}`), n: r.level })).join(" · ") : t("fw.none")),
      pair(t("fw.baseline"), m.baselines.length ? h("ul", { class: "plain" }, m.baselines.map((b) => h("li", {}, b))) : t("fw.none")),
      pair(t("fw.attack"), attack.length ? h("span", { class: "line wrap" }, attack.map((id) =>
        h("a", { href: "#", class: "link mono-ltr", title: t("fw.attack_open"), onclick: (e) => { e.preventDefault(); openUrl(`attack:${id}`); } }, id))) : t("fw.none"))) : null,
    m ? h("p", { class: "rs-muted" }, t("fw.note")) : null);
}
