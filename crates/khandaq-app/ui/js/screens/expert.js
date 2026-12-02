// Expert: fix-first order, Essential Eight coverage, hardening profiles and
// drift. Everything comes from the agent's `insights` answer; nothing here is
// counted locally except to find a finding's row for "See details".
import { openUrl } from "../api.js";
import { glyph, h, mono, srGap, sev } from "../dom.js";
import { runFix } from "../flows.js";
import { when } from "../format.js";
import { t } from "../i18n.js";
import { checkTitle, level, prioritySummary, said } from "../model.js";
import { levelWord, offlineState } from "./common.js";
import { rovingRadio } from "./findings.js";
import { fixLabel } from "../remedy.js";

const TABS = ["priorities", "e8", "frameworks", "harden", "drift"];
const CONTROL_GLYPH = { failing: "bad", attention: "warn", aligned: "ok", unknown: "unknown", not_assessed: "na" };
const STATE_GLYPH = { pass: "ok", problem: "warn", accepted: "info", unknown: "unknown", not_applicable: "na" };
const SHOWN = 10;

/** Glyph level of a ranked item, from its severity and status. */
const levelOf = (p) => level({ status: p.status, severity: p.severity });

/** The first row of a check's problems, for "See details". */
const rowFor = (ctx, checkId) => ctx.m.problems.find((f) => f.check_id === checkId) || ctx.m.findings.find((f) => f.check_id === checkId);

export function expert(ctx) {
  if (!ctx.m.report) return offlineState(ctx);
  const ins = ctx.insights;
  const ui = ctx.ui.expert || (ctx.ui.expert = { tab: "priorities", all: false });
  if (ctx.route.key && TABS.includes(ctx.route.key)) ui.tab = ctx.route.key;

  const head = h("section", { class: "stack gap-2", "aria-labelledby": "x-title" },
    h("h1", { class: "display", id: "x-title", tabindex: "-1" }, t("expert.title")),
    h("p", { class: "lede" }, t("expert.lede")),
    ins ? roleLine(ins.role) : null);
  if (!ins) {
    return h("div", { class: "page one" }, h("div", { class: "col" }, head,
      h("div", { class: "rs-state", role: "note" }, h("span", { class: "line" }, glyph("unknown"), h("b", {}, t("expert.unavailable.title"))),
        h("span", { class: "muted" }, t("expert.unavailable.body")))));
  }

  const seg = h("div", { class: "rs-seg", role: "radiogroup", "aria-label": t("expert.tabs") },
    TABS.map((id) => h("button", {
      type: "button", role: "radio", "aria-checked": String(id === ui.tab), tabindex: id === ui.tab ? "0" : "-1",
      dataset: { key: `seg:expert:${id}` }, onclick: () => { ui.tab = id; ctx.rerender(); },
    }, t(`expert.tab.${id}`))));
  rovingRadio(seg);

  const body = { priorities, e8: coverage, frameworks, harden, drift }[ui.tab](ctx, ins, ui);
  return h("div", { class: "page one" }, h("div", { class: "col" }, head, seg, body));
}

function roleLine(role) {
  const why = role.signals?.chassis_type != null ? t("role.why.chassis") : role.signals?.battery != null ? t(role.signals.battery ? "role.why.battery" : "role.why.no_battery") : t("role.why.edition");
  return h("p", { class: "small muted line wrap" }, glyph("info"),
    h("span", {}, t(role.certain ? "role.line" : "role.line_guess", { role: t(`role.${role.role}`) }), " ", why));
}

// ---------------------------------------------------------------- fix first

function priorities(ctx, ins, ui) {
  const list = ins.priorities;
  if (!list.length) return h("div", { class: "rs-state" }, h("span", { class: "line" }, glyph("ok"), h("span", {}, t("prio.none"))));
  const shown = ui.all ? list : list.slice(0, SHOWN);
  return h("section", { class: "kq-card", "aria-labelledby": "p-h" },
    h("div", { class: "card-head" }, h("h2", { class: "title", id: "p-h" }, t("prio.title")), h("span", { class: "rs-spacer" }),
      mono(t("prio.count", { n: list.length }), "rs-muted tiny")),
    h("p", { class: "small muted card-pad-x" }, t("prio.how")),
    h("ol", { class: "plain prio" }, shown.map((p, i) => priorityRow(ctx, p, i + 1))),
    list.length > SHOWN ? h("div", { class: "card-foot" },
      h("button", { class: "rs-btn rs-btn-ghost", type: "button", onclick: () => { ui.all = !ui.all; ctx.rerender(); } },
        ui.all ? t("prio.fewer") : t("prio.all", { n: list.length }))) : null);
}

export function priorityRow(ctx, p, n, compact = false) {
  const lvl = levelOf(p);
  const text = prioritySummary(ctx.m, p);
  const row = rowFor(ctx, p.check_id);
  const hosted = p.fix && ctx.actions.has(p.fix.action_id);
  // Severity shows as the glyph and effort as its own chip.
  const reasons = p.reasons.filter((r) => !["severity", "one_click_fix", "high_effort"].includes(r.code));
  return h("li", { class: "prio-row" },
    mono(String(n), "n"), srGap(),
    h("div", { class: "stack gap-1" },
      h("span", { class: "line wrap" }, sev(lvl, levelWord(lvl)), srGap(), h("span", { class: "t", title: text }, text),
        p.problems > 1 ? [srGap(), mono(t("prio.more", { n: p.problems - 1 }), "tiny muted")] : null, srGap()),
      compact ? null : h("span", { class: "line wrap" },
        reasons.map((r) => [h("span", { class: `rs-chip reason ${r.points < 0 ? "down" : "up"}` }, t(`prio.reason.${r.code}`)), srGap()]),
        h("span", { class: "rs-chip" }, t(`prio.effort.${p.effort}`))),
      p.role_note ? h("span", { class: "small muted" }, t(`role.note.${p.role_note}`)) : null,
      compact ? null : mono(p.check_id, "tiny muted")),
    h("div", { class: "line" },
      hosted ? h("button", { class: "rs-btn", type: "button", onclick: () => runFix(ctx, p.fix.action_id, p.fix.args || {}) }, fixLabel(ctx, p.fix)) : null,
      row ? h("button", { class: "rs-btn rs-btn-ghost", type: "button", onclick: () => ctx.nav("findings", row.key) }, t("action.see_details")) : null));
}

// --------------------------------------------------------- Essential Eight

function coverage(ctx, ins) {
  return h("div", { class: "stack gap-4" },
    h("div", { class: "rs-banner", role: "note" }, glyph("info"), h("span", {}, h("b", {}, t("e8.disclaimer_title")), " ", t("e8.disclaimer"))),
    ins.essential_eight.map((s) => {
      const checks = s.levels.flatMap((l) => l.checks);
      const problems = checks.filter((c) => c.state === "problem").length;
      const unknown = checks.filter((c) => c.state === "unknown").length;
      return h("section", { class: "kq-card card-pad stack gap-3", "aria-labelledby": `e8-${s.strategy}` },
        h("div", { class: "line wrap" }, h("h2", { class: "title", id: `e8-${s.strategy}` }, t(`e8.strategy.${s.strategy}`)), h("span", { class: "rs-spacer" }),
          checks.length ? mono(t("e8.counts", { checks: checks.length, problems, unknown }), "rs-muted tiny") : h("span", { class: "rs-chip" }, glyph("unknown"), t("e8.not_covered"))),
        s.levels.map((l) => h("div", { class: "e8-level" },
          mono(t("e8.level", { n: l.level }), "lvl"),
          l.checks.length
            ? h("ul", { class: "plain stack gap-1" }, l.checks.map((c) => h("li", { class: "line" },
                glyph(STATE_GLYPH[c.state], t(`e8.state.${c.state}`)), h("span", {}, checkTitle(c.check_id, c.title, ctx.m.platform?.family)), mono(c.check_id, "tiny muted"))))
            : h("span", { class: "small muted" }, t("e8.level_gap")))));
    }));
}

/** CIS Controls v8 IG1, NIST CSF 2.0, ISO/IEC 27001:2022, Cyber Essentials. */
function frameworks(ctx, ins, ui) {
  const list = ins.controls || [];
  if (!list.length) return h("p", { class: "small muted" }, t("fwc.unavailable"));
  ui.fw ||= {};
  return h("div", { class: "stack gap-4" },
    h("div", { class: "rs-banner", role: "note" }, glyph("info"), h("span", {}, h("b", {}, t("fwc.disclaimer_title")), " ", t("fwc.disclaimer"))),
    list.map((f) => {
      const open = !!ui.fw[f.framework];
      const failing = f.controls.filter((c) => c.state === "failing").length;
      const attention = f.controls.filter((c) => c.state === "attention").length;
      const shown = open ? f.controls : f.controls.filter((c) => c.state === "failing" || c.state === "attention");
      const pct = f.assessed ? Math.round((f.aligned / f.assessed) * 100) : 0;
      return h("section", { class: "kq-card card-pad stack gap-3", "aria-labelledby": `fw-${f.framework}` },
        h("div", { class: "line wrap" },
          h("h2", { class: "title", id: `fw-${f.framework}` }, f.title),
          h("span", { class: "rs-spacer" }),
          mono(t("fwc.counts", { aligned: f.aligned, assessed: f.assessed, total: f.controls.length }), "rs-muted tiny")),
        h("div", { class: "fw-meter", role: "meter", "aria-valuemin": "0", "aria-valuemax": String(f.assessed || 1), "aria-valuenow": String(f.aligned),
          "aria-label": t("fwc.meter", { aligned: f.aligned, assessed: f.assessed }) },
          h("span", { class: `fw-fill p${Math.round(pct / 5) * 5}` })),
        h("p", { class: "small muted" }, failing || attention ? t("fwc.open", { failing, attention }) : t("fwc.all_aligned")),
        shown.length ? h("ul", { class: "plain stack gap-1" }, shown.map((c) => h("li", { class: "fw-row" },
          glyph(CONTROL_GLYPH[c.state], t(`fwc.state.${c.state}`)),
          mono(c.id, "fw-id"),
          h("span", {}, c.topic),
          h("span", { class: "tiny muted" }, t(`fwc.state.${c.state}`), c.checks.length ? ` · ${t("fwc.checks", { n: c.checks.length })}` : "")))) : null,
        h("button", { class: "rs-btn rs-btn-ghost self-start", type: "button", "aria-expanded": String(open),
          onclick: () => { ui.fw[f.framework] = !open; ctx.rerender(); } }, t(open ? "fwc.show_open" : "fwc.show_all", { n: f.controls.length })));
    }));
}

// --------------------------------------------------------------- hardening

function harden(ctx, ins) {
  const canApply = ctx.actions.has("expert.profile.apply");
  const canUndo = ctx.actions.has("expert.profile.rollback");
  const cards = ins.profiles.map((p) => {
    const compat = p.settings.filter((s) => s.compat);
    return h("section", { class: "kq-card card-pad stack gap-3", "aria-labelledby": `pr-${p.profile}` },
      h("div", { class: "line wrap" }, h("h2", { class: "title", id: `pr-${p.profile}` }, t(`profile.${p.profile}`)), h("span", { class: "rs-spacer" }),
        mono(t("profile.settings", { n: p.settings.length }), "rs-muted tiny")),
      h("p", { class: "small" }, t(`profile.${p.profile}.what`)),
      compat.length ? h("div", { class: "warn-line" }, glyph("warn"), h("span", {}, h("b", {}, t("profile.compat_title")), " ", t("profile.compat", { n: compat.length }))) : null,
      h("details", {}, h("summary", { class: "small" }, t("profile.list")),
        h("ul", { class: "plain stack gap-1 small" }, p.settings.map((s) => h("li", { class: "stack" },
          h("span", { class: "line" }, s.compat ? glyph("warn") : glyph("ok"), h("span", {}, t(`setting.${s.id}`)), s.reboot ? mono(t("profile.reboot"), "tiny muted") : null),
          mono(location(s), "tiny muted mono-ltr"),
          s.compat ? h("span", { class: "tiny muted" }, t(`setting.${s.id}.compat`)) : null)))),
      h("div", { class: "line" },
        h("button", { class: `rs-btn${p.profile === "recommended" ? " rs-btn-primary" : ""}`, type: "button", disabled: !canApply,
          onclick: () => runFix(ctx, "expert.profile.apply", { profile: p.profile }) }, t("profile.review"))));
  });
  const runs = ins.profile_runs;
  return h("div", { class: "stack gap-4" },
    h("p", { class: "small muted" }, t("profile.how")),
    canApply ? null : h("div", { class: "rs-state", role: "note" }, h("span", { class: "line" }, glyph("unknown"), h("span", {}, t("profile.not_hosted")))),
    cards,
    h("section", { class: "kq-card card-pad", "aria-labelledby": "pr-runs" },
      h("h2", { class: "title", id: "pr-runs" }, t("profile.runs")),
      runs.length ? h("ol", { class: "plain hist" }, runs.map((r) => h("li", {},
        mono(when(r.applied_at), "rs-muted"),
        h("span", {}, r.profile ? t(`profile.${r.profile}`) : r.title || t("profile.fix_run")),
        h("span", { class: "line wrap" },
          h("span", { class: "small muted" }, t("profile.run_line", { n: r.priors.length, by: r.applied_by })),
          h("span", { class: "rs-spacer" }),
          r.rolled_back_at
            ? h("span", { class: "small muted" }, t("profile.undone", { time: when(r.rolled_back_at) }))
            : h("button", { class: "rs-btn rs-btn-ghost", type: "button", disabled: !canUndo || !r.priors.length,
                onclick: () => runFix(ctx, "expert.profile.rollback", { run: r.id }) }, t("profile.undo"))))))
        : h("p", { class: "small muted" }, t("profile.runs_none"))));
}

const location = (s) => (s.target.kind === "registry" ? `HKLM\\${s.target.key}\\${s.target.name} = ${s.value}` : `${s.target.key} = ${s.value}`);

// ------------------------------------------------------------------- drift

function drift(ctx, ins) {
  return h("div", { class: "stack gap-4" },
    h("p", { class: "small muted" }, t("drift.how")),
    h("section", { class: "kq-card card-pad", "aria-labelledby": "d-h" },
      h("h2", { class: "title", id: "d-h" }, t("drift.title")),
      ins.drift.length ? h("ol", { class: "plain hist" }, ins.drift.map((e) => {
        const lvl = level(e);
        const ev = e.evidence || {};
        return h("li", {},
          mono(when(e.observed_at), "rs-muted"),
          sev(lvl, t(`drift.kind.${ev.drift === "changed" ? "changed" : "regressed"}`)),
          h("span", { class: "stack gap-1" },
            h("span", {}, said(e)),
            ev.before ? h("span", { class: "small muted" }, t("drift.before", { text: ev.before })) : null,
            mono(ev.check || "", "tiny muted")));
      })) : h("p", { class: "small muted" }, t("drift.none"))));
}

// ----------------------------------------------------- finding detail part

/** Framework references and role advice for one check, for the finding detail. */
export function frameworkSection(ctx, f) {
  const ins = ctx.insights;
  const m = ins?.frameworks?.[f.check_id];
  const rank = ins ? ins.priorities.findIndex((p) => p.check_id === f.check_id) : -1;
  const note = rank >= 0 ? ins.priorities[rank].role_note : null;
  if (!m && rank < 0) return null;
  const attack = m?.attack || [];
  return h("section", { class: "kq-card card-pad stack gap-3", "aria-labelledby": "fw-h" },
    h("h2", { class: "title", id: "fw-h" }, t("fw.title")),
    rank >= 0 ? h("p", { class: "small line" }, glyph("info"), h("span", {}, t("fw.rank", { n: rank + 1, total: ins.priorities.length }))) : null,
    note ? h("p", { class: "small" }, t(`role.note.${note}`)) : null,
    m ? h("dl", { class: "kq-kv" },
      h("dt", {}, t("fw.e8")),
      h("dd", {}, m.essential_eight.length ? m.essential_eight.map((r) => t("fw.e8_ref", { strategy: t(`e8.strategy.${r.strategy}`), n: r.level })).join(" · ") : t("fw.none")),
      h("dt", {}, t("fw.baseline")),
      h("dd", {}, m.baselines.length ? h("ul", { class: "plain stack gap-1" }, m.baselines.map((b) => h("li", { class: "small" }, b))) : t("fw.none")),
      h("dt", {}, t("fw.attack")),
      h("dd", {}, attack.length ? h("span", { class: "line wrap" }, attack.map((id) =>
        h("a", { href: "#", class: "kq-link rs-mono", title: t("fw.attack_open"), onclick: (e) => { e.preventDefault(); openUrl(`attack:${id}`); } }, id))) : t("fw.none"))) : null,
    m ? h("p", { class: "tiny muted" }, t("fw.note")) : null);
}
