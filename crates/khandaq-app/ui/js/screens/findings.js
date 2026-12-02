// Findings: the grouped list (dock) and the selected finding's detail.
import { call } from "../api.js";
import { h, icon, longValue, mono, rovingRadio, sev } from "../dom.js";
import { evidenceLabel, splitEvidence } from "../evidence.js";
import { decide, decisionLine, errorText, runFix, toast, undoDecision } from "../flows.js";
import { when } from "../format.js";
import { t } from "../i18n.js";
import { rank, whyKey } from "../model.js";
import { levelWord, offlineState } from "./common.js";
import { frameworkSection } from "./expert.js";
import { autoFixable, fixAllButton, remedyParts, tierChip } from "../remedy.js";
import { isExpert } from "../mode.js";
import { glossTree, glossed } from "../glossary.js";

const FILTERS = [
  // "all" is the problem count every screen shows; each chip is its group header.
  { id: "all", test: (f) => f.counted },
  { id: "crit", test: (f) => f.counted && f.level === "crit" },
  { id: "bad", test: (f) => f.counted && f.level === "bad" },
  { id: "warn", test: (f) => f.counted && f.level === "warn" },
  { id: "auto", test: (f) => f.counted && autoFixable(f) },
  { id: "info", test: (f) => f.level === "info" && !f.accepted },
  { id: "unknown", test: (f) => f.level === "unknown" },
  { id: "accepted", test: (f) => f.decided },
];
const GROUPS = ["crit", "bad", "warn", "info", "unknown"];
/** A heading longer than this may be cut by the four-line clamp, so Evidence repeats it whole. */
const LONG_TITLE = 160;
const byId = (id) => FILTERS.find((x) => x.id === id);

export function findings(ctx) {
  const m = ctx.m;
  if (!m.report) return offlineState(ctx);
  const ui = ctx.ui.findings || (ctx.ui.findings = { filter: "all", domain: null, key: null });
  // Arriving for one layer (Overview's strata) or for all of them: that list,
  // from the top, never the filter or finding the page was last left on.
  if (ctx.route.domain !== undefined) {
    ui.domain = ctx.route.domain;
    ui.filter = "all";
    ui.key = null;
  }
  // Arriving for one finding: the list it is in, wherever the page was left.
  const asked = ctx.route.key ? m.byKey(ctx.route.key) : null;
  if (asked) {
    ui.key = asked.key;
    if (ui.domain && asked.domain !== ui.domain) ui.domain = null;
    if (!(byId(ui.filter) || FILTERS[0]).test(asked)) ui.filter = FILTERS.find((x) => x.id !== "auto" && x.test(asked))?.id || "all";
  }

  const inDomain = (f) => !ui.domain || f.domain === ui.domain;
  const pool = m.findings.filter(inDomain);
  // A layer with no problems left still has its "couldn't check" or info rows to show.
  if (ctx.route.domain && !pool.some(byId("all").test)) ui.filter = pool.some(byId("unknown").test) ? "unknown" : "info";
  const filter = byId(ui.filter) || FILTERS[0];
  // Display order: worst level first, failures before warnings within a level.
  const shown = pool.filter(filter.test)
    .sort((a, b) => rank(b.level) - rank(a.level) || (a.status === "fail" ? 0 : 1) - (b.status === "fail" ? 0 : 1));
  // The finding last open (it stays after a fix), if it is in this layer; else the first one listed.
  const kept = ui.key ? m.byKey(ui.key) : null;
  let selected = (kept && inDomain(kept) ? kept : null) || shown[0] || null;
  if (selected) ui.key = selected.key;

  const seg = h("div", { class: "rs-seg", role: "radiogroup", "aria-label": t("findings.show") },
    FILTERS.map((x) => {
      const n = pool.filter(x.test).length;
      if ((x.id === "accepted" || x.id === "auto" || x.id === "info") && !n && x.id !== filter.id) return null;
      return h("button", {
        type: "button", role: "radio", "aria-checked": String(x.id === filter.id), tabindex: x.id === filter.id ? "0" : "-1",
        dataset: { key: `seg:findings:${x.id}` },
        onclick: () => { ui.filter = x.id; ui.key = null; ctx.rerender(); },
      }, t(`findings.filter.${x.id}`), " ", mono(String(n)));
    }));
  rovingRadio(seg);

  const list = h("div", { class: "rs-list", role: "list", "aria-label": t("findings.list") });
  const groups = filter.id === "accepted" ? [["accepted", shown]] : GROUPS.map((g) => [g, shown.filter((f) => f.level === g)]);
  for (const [g, items] of groups) {
    if (!items.length) continue;
    list.append(h("div", { class: "rs-micro group-head", role: "presentation" },
      g === "accepted" ? h("span", { class: "gold", "aria-hidden": "true" }, "◆") : h("span", { class: `kq-g ${g}`, "aria-hidden": "true" }),
      t(`findings.group.${g}`), h("span", { class: "rs-spacer" }), mono(String(items.length))));
    for (const f of items) {
      // A list item holding a button: rows keep both list and button semantics.
      list.append(h("div", { role: "listitem" }, h("button", {
        type: "button", class: "f-row", "aria-current": f.key === selected?.key ? "true" : null,
        dataset: { key: f.key },
        onclick: () => { ui.key = f.key; ctx.rerender({ focusKey: f.key }); },
      },
      h("span", { class: "g" }, h("span", { class: `kq-g ${f.level}`, "aria-hidden": "true" })),
      h("span", {}, h("span", { class: "sr-only" }, `${levelWord(f.level)}: `),
        h("span", { class: "t", title: f.level === "unknown" ? f.title : f.summary }, f.level === "unknown" ? f.title : f.summary),
        // Check ids are for experts; simple mode names the layer only.
        h("span", { class: "s rs-mono" }, isExpert(ctx) ? `${t(`domain.${f.domain}`)} · ${f.check_id}` : t(`domain.${f.domain}`))))));
    }
  }
  if (!shown.length) list.append(h("div", { class: "rs-state" }, t("findings.none")));
  list.addEventListener("keydown", (e) => {
    if (e.key !== "ArrowDown" && e.key !== "ArrowUp") return;
    const rows = [...list.querySelectorAll(".f-row")];
    const i = rows.indexOf(document.activeElement);
    const next = rows[Math.min(rows.length - 1, Math.max(0, i + (e.key === "ArrowDown" ? 1 : -1)))];
    if (next) { e.preventDefault(); next.focus(); }
  });

  const dock = h("aside", { class: "rs-dock dock", "aria-labelledby": "list-h" },
    h("div", { class: "rs-dock-head" },
      h("h2", { id: "list-h" }, t(isExpert(ctx) ? "nav.findings" : "nav.problems")),
      h("span", { class: "rs-spacer" }),
      mono(t("findings.summary", { problems: m.problems.length, unknown: m.unknownChecks }), "rs-muted tiny")),
    ui.domain ? h("div", { class: "filters line" }, h("span", { class: "rs-chip" }, t(`domain.${ui.domain}`)),
      h("button", { class: "rs-btn rs-btn-ghost", type: "button", onclick: () => { ui.domain = null; ctx.rerender(); } }, t("findings.all_layers"))) : null,
    h("div", { class: "filters" }, seg),
    fixAllButton(ctx, pool) ? h("div", { class: "filters line" }, fixAllButton(ctx, pool, "rs-btn rs-btn-primary")) : null,
    list);

  return h("div", { class: "split" }, dock, selected ? detail(ctx, selected) : h("div", { class: "detail" }, h("div", { class: "rs-state empty" }, t("findings.pick"))));
}

function detail(ctx, f) {
  const expert = isExpert(ctx);
  const { named: shownEv, technical: restEv } = splitEvidence(f.evidence);
  const isProblem = f.status === "fail" || f.status === "warn";
  const heading = f.level === "unknown" ? f.title : f.summary;

  const checkAgain = h("button", { class: "rs-btn kq-btn-lg", type: "button" }, icon("scan"), t("action.check_again"));
  checkAgain.addEventListener("click", async () => {
    checkAgain.disabled = true;
    try {
      await call({ cmd: "scan_now", only: f.check_id });
      toast(t("detail.queued", { check: f.title }), "info");
    } catch (e) {
      toast(errorText(e), "bad");
    }
    checkAgain.disabled = false;
  });

  const fixTitle = f.fix ? ctx.actions.get(f.fix.action_id)?.title || t("action.fix") : null;
  const parts = isProblem ? remedyParts(ctx, f) : { items: [], buttons: [], fixes: [] };
  const steps = [];
  if (f.level === "unknown") steps.push(t(whyKey(f)));
  else if (parts.items.length) steps.push(...parts.items);
  else if (isProblem) steps.push(t("detail.no_remediation"));
  if (f.fix && !f.remedy) steps.push(t("detail.step_plan", { action: fixTitle }));
  if (isProblem || f.level === "unknown") steps.push(t("detail.step_check"));
  const fixButtons = f.remedy
    ? parts.buttons
    : f.fix ? [h("button", { class: "rs-btn rs-btn-primary kq-btn-lg", type: "button", onclick: () => runFix(ctx, f.fix.action_id, f.fix.args || {}) }, fixTitle)] : [];

  const decisionSection = () => {
    if (f.accepted) {
      return h("section", { class: "decision", "aria-label": t("decide.section") },
        h("div", { class: "decided" }, decisionLine(f.accepted), h("span", { class: "rs-spacer" }),
          h("button", { class: "rs-btn rs-btn-ghost", type: "button", onclick: () => undoDecision(ctx, f.accepted) }, t("decide.undo"))));
    }
    if (!isProblem) return null;
    return h("section", { class: "decision", "aria-label": t("decide.section") },
      h("button", { class: "rs-btn rs-btn-ghost", type: "button", onclick: () => decide(ctx, f, "risk") }, t("decide.risk.button")),
      h("p", {}, t("decide.risk.explain")));
  };

  return h("main", { class: "detail", "aria-labelledby": "f-title", id: "detail" },
    h("section", { class: "head" },
      h("div", { class: "line gap-3" }, sev(f.level, levelWord(f.level)),
        mono(t("detail.found", { domain: t(`domain.${f.domain}`), time: when(f.observed_at) }), "rs-muted tiny")),
      // Clamped to four lines (app.css); a long one is in full under Evidence.
      h("h1", { class: "display f-title", id: "f-title", tabindex: "-1", title: heading }, heading),
      h("p", {}, glossed(f.level === "unknown" ? t(whyKey(f)) : t("detail.check", { title: f.title }), "head")),
      // Terms in the title itself: the heading stays plain text, the words are explained under it.
      glossLine(f)),
    h("div", { class: "body" },
      h("section", { class: "stack gap-4", "aria-labelledby": "fix-h" },
        h("div", { class: "line wrap" },
          h("h2", { class: "title", id: "fix-h" }, isProblem ? t("detail.how") : f.level === "unknown" ? t("detail.how_unknown") : t("detail.status")),
          isProblem ? tierChip(f) : null),
        steps.length
          ? glossTree(h("ol", { class: "plain stack gap-3 steps" }, steps.map((s, i) => h("li", {}, h("span", { class: "rs-mono n", "aria-hidden": "true" }, String(i + 1)), h("span", {}, s)))), "steps")
          : h("p", { class: "small muted" }, t("detail.passing")),
        h("div", { class: "line wrap" }, fixButtons, checkAgain),
        f.references?.length ? h("div", { class: "stack gap-1 small muted" }, h("span", {}, t("detail.references")),
          f.references.map((r) => mono(r, "tiny mono-ltr"))) : null),
      h("section", { class: "kq-card card-pad", "aria-labelledby": "ev-h" },
        h("h2", { class: "title", id: "ev-h" }, t("detail.evidence")),
        h("dl", { class: "kq-kv ev" },
          heading.length > LONG_TITLE ? [h("dt", {}, t("detail.full_text")), h("dd", {}, longValue(heading, t("remedy.copy_aria")))] : null,
          shownEv.flatMap(([k, v]) => [h("dt", { title: k }, evidenceLabel(k)), h("dd", {}, longValue(v, t("remedy.copy_aria")))]),
          expert ? [h("dt", {}, t("detail.check_id")), h("dd", {}, f.check_id)] : null,
          h("dt", {}, t("detail.observed")), h("dd", {}, when(f.observed_at))),
        restEv.length ? h("details", { class: "evidence-more" }, h("summary", {}, t("detail.technical", { n: restEv.length })),
          h("dl", { class: "kq-kv ev" }, restEv.flatMap(([k, v]) => [h("dt", {}, k), h("dd", {}, longValue(v, t("remedy.copy_aria")))]))) : null),
      expert ? frameworkSection(ctx, f) : null),
    decisionSection());
}

/**
 * "Words used here: [BitLocker] [TPM]": the glossary terms in a finding's
 * heading, as toggletips, since the heading itself is plain text. Null when
 * it has none.
 */
function glossLine(f) {
  const heading = f.level === "unknown" ? f.title : f.summary;
  const terms = glossed(heading, "title").filter((p) => typeof p !== "string");
  if (!terms.length) return null;
  return h("p", { class: "small muted line wrap gap-2 gloss-line" }, h("span", {}, t("glossary.words_here")), terms);
}

// Moved to dom.js; kept here for the screens that import it from this file.
export { rovingRadio };
