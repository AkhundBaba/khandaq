// Problems: the climb from today's score to Safe, then the causes behind the
// problems in three groups (climb.js), each opening in place; and a second view
// with every result, filtered. One row is open at a time.
import { drawing, h, icon, longValue, mono, rovingRadio } from "../dom.js";
import { evidenceLabel, splitEvidence } from "../evidence.js";
import { decide, decisionLine, runFix, undoDecision } from "../flows.js";
import { when } from "../format.js";
import { t } from "../i18n.js";
import { headline, rank, resolve, whyKey } from "../model.js";
import { checkAgain, levelWord, offlineState, unknownCard } from "./common.js";
import { frameworkSection } from "./expert.js";
import { autoFixable, fixAllButton, fixLabel, remedyParts, tierChip } from "../remedy.js";
import { isExpert } from "../mode.js";
import { glossTree, glossed } from "../glossary.js";
import { choice, line } from "../parts.js";
import { climb, SAFE } from "../climb.js";
import { shortName } from "../trenches.js";
import { whyNow } from "./overview.js";

const FILTERS = [
  { id: "every", test: () => true },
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
const GROUPS = ["crit", "bad", "warn", "info", "unknown", "ok", "na"];
/** A closed row cuts its sentence after three lines, so Evidence repeats a longer one with a Copy button. */
const LONG_TITLE = 160;
/** The row that stands for the checks Safe waits for. */
const UNKNOWN = "unknown";
const byId = (id) => FILTERS.find((x) => x.id === id) || FILTERS[1];
/** Rows a group shows before "Show all": a few causes, more of a plain list. */
const FEW = { causes: 5, all: 20 };
/** With more steps than this the climb has no room for their names, and says nothing the list does not. */
const MOST_STEPS = 12;
const isProblem = (f) => f.status === "fail" || f.status === "warn";

export function findings(ctx) {
  const m = ctx.m;
  if (!m.report) return offlineState(ctx);
  const ui = ctx.ui.findings || (ctx.ui.findings = { domain: null, key: null });
  if (ui.only) return named(ctx, ui);
  // Links from the top strip, a toast or the tray set only a filter.
  const fresh = !ui.view;
  ui.view ||= ui.filter && ui.filter !== "all" ? "all" : "causes";
  ui.filter ||= "all";
  const arrived = ctx.route.domain !== undefined;
  // Arriving for one layer (Home's lines) or for all of them: that list, from
  // the top, never the view or finding the page was last left on.
  if (arrived) Object.assign(ui, { domain: ctx.route.domain, view: "causes", filter: "all", key: null });
  const asked = ctx.route.key ? m.byKey(ctx.route.key) : null;
  // Arriving for one finding: the view and list it is in, wherever the page was left.
  if (asked) {
    ui.key = asked.key;
    if (ui.domain && asked.domain !== ui.domain) ui.domain = null;
    if (asked.counted && !(ui.view === "all" && byId(ui.filter).test(asked))) ui.view = "causes";
    else if (!asked.counted) {
      ui.view = "all";
      if (!byId(ui.filter).test(asked)) ui.filter = FILTERS.find((x) => x.id !== "every" && x.test(asked))?.id || "every";
    }
  }

  const inDomain = (f) => !ui.domain || f.domain === ui.domain;
  const pool = m.findings.filter(inDomain);
  // A layer with no problems left still has its "couldn't check" or other rows to show.
  if (ctx.route.domain && !pool.some(byId("all").test)) {
    ui.view = "all";
    ui.filter = pool.some(byId("unknown").test) ? "unknown" : pool.some(byId("info").test) ? "info" : "every";
  }

  const way = climb(m, ctx.insights, ctx.actions);
  const groups = ui.view === "causes" ? causeGroups(ctx, way, inDomain) : resultGroups(ui, pool);
  // On arrival the first row is open; after that it is the person's choice.
  if (ui.key == null && !asked && (fresh || arrived)) ui.key = groups[0]?.rows[0]?.key ?? null;
  // The finding last open stays after its fix, at the top of the page, saying that it passed.
  const kept = ui.key && ui.key !== UNKNOWN ? m.byKey(ui.key) : null;
  if (kept && inDomain(kept) && !groups.some((g) => g.rows.some((r) => holds(r, ui.key)))) {
    groups.unshift({ id: "kept", title: levelWord(kept.level), rows: [resultRow(kept)] });
  }

  const n = m.problems.length;
  const list = h("div", { class: "prob-list", onkeydown: arrows }, groups.filter((g) => g.rows.length).map((g) => section(ctx, ui, g)));
  if (!list.children.length) list.append(h("p", { class: "rs-state" }, t(ui.view === "causes" ? "prio.none" : "findings.none")));

  const page = h("div", { class: "page flat problems" },
    h("header", { class: "hd" },
      h("div", {},
        h("h1", { class: "display", id: "prob-h", tabindex: "-1" }, n ? t("nav.count", { n }) : t("nav.problems")),
        h("p", {}, way.then > m.score.value ? t("problems.lede", { now: m.score.value, then: way.then }) : t("findings.summary", { problems: n, unknown: m.unknownChecks }))),
      choice("prob-h", [["causes", t("problems.view_fix")], ["all", t("problems.view_all", { n: pool.length })]], ui.view,
        (v) => { Object.assign(ui, { view: v, key: null, filter: v === "all" ? "every" : "all" }); ctx.rerender(); })),
    ui.domain ? h("p", { class: "line wrap gap-3 prob-layer" }, icon(ui.domain), h("b", {}, t(`domain.${ui.domain}`)),
      h("button", { class: "link", type: "button", dataset: { key: "all-layers" }, onclick: () => { ui.domain = null; ctx.rerender({ focusId: "prob-h" }); } }, t("findings.all_layers"))) : null,
    ui.view === "all" ? filters(ctx, ui, pool) : ui.domain ? null : picture(ctx, ui, way),
    list);
  // The heading takes focus on arrival (app.js); a finding asked for takes it from there.
  if (asked) queueMicrotask(() => page.querySelector('.f-row[aria-expanded="true"]')?.focus());
  return page;
}

/** Exactly the problems a notice named, as they are now; what is fixed or changed since says so. */
function named(ctx, ui) {
  const m = ctx.m;
  const { found, gone } = resolve(m, ctx.events, ui.only.refs);
  const one = found.length === 1 && !gone.length;
  if (!ui.only.reached) ui.key = one ? found[0].key : null;
  const left = found.filter((f) => isProblem(f) && !f.accepted).length;
  const past = found.length + gone.length - left;
  const page = h("div", { class: "page flat problems" },
    h("header", { class: "hd" }, h("div", {},
      h("h1", { class: "display", id: "prob-h", tabindex: "-1" }, left ? t("nav.count", { n: left }) : t("problems.named_none")),
      past ? h("p", {}, t("problems.named_past", { n: past })) : null),
    m.problems.length ? h("button", { class: "link", type: "button", onclick: () => ctx.nav("findings", null, null) }, t("overview.all_problems", { n: m.problems.length })) : null),
    h("div", { class: "prob-list", onkeydown: arrows }, h("ul", { class: "rows" }, found.map((f) => item(ctx, ui, resultRow(f))),
      gone.map((g) => h("li", { class: "row prob-gone" }, line("na"),
        h("span", { class: "grow" }, g.title ? t("problems.named_gone", { check: g.title }) : t("problems.named_gone_other")),
        g.now ? h("button", { class: "link", type: "button", onclick: () => ctx.nav("findings", g.now.key) }, t("problems.named_now")) : null)))));
  if (one && !ui.only.reached) queueMicrotask(() => page.querySelector('.f-row[aria-expanded="true"]')?.focus());
  ui.only.reached = true;
  return page;
}

// ------------------------------------------------------------------- the rows
// A row: { key, level, title, findings, gain, cost }. `key` is a finding's (or UNKNOWN).

const holds = (row, key) => row.key === key || !!row.findings?.some((f) => f.key === key);

const resultRow = (f) => ({ key: f.key, level: f.level, title: headline(f), findings: [f] });

const causeRow = (x) => ({ id: x.id, key: x.findings[0].key, level: x.findings[0].level, title: headline(x.findings[0]), findings: x.findings, gain: x.gain });

function causeGroups(ctx, way, inDomain) {
  const rows = (list) => list.filter((x) => inDomain(x.findings[0])).map(causeRow);
  const waiting = way.unknown.filter(inDomain);
  const needed = rows(way.needed);
  if (waiting.length) needed.push({ key: UNKNOWN, level: "unknown", title: t("overview.layer_unknown", { n: new Set(waiting.map((f) => f.check_id)).size }), unknown: waiting });
  const one = rows(way.one);
  return [
    { id: "needed", title: t("problems.needed"), note: t("problems.rule"), rows: needed },
    { id: "one", title: t("problems.one"), extra: fixAllButton(ctx, ctx.m.findings.filter(inDomain)), rows: one },
    { id: "hand", title: t("problems.hand"), rows: rows(way.hand) },
  ].filter((g) => g.rows.length);
}

function resultGroups(ui, pool) {
  // Worst level first, failures before warnings within a level.
  const shown = pool.filter(byId(ui.filter).test)
    .sort((a, b) => rank(b.level) - rank(a.level) || (a.status === "fail" ? 0 : 1) - (b.status === "fail" ? 0 : 1));
  const title = (g) => (["ok", "na"].includes(g) ? levelWord(g) : t(`findings.group.${g}`));
  const groups = ui.filter === "accepted" ? [["accepted", shown]] : GROUPS.map((g) => [g, shown.filter((f) => f.level === g)]);
  return groups.filter(([, items]) => items.length).map(([g, items]) => ({ id: g, title: title(g), count: items.length, rows: items.map(resultRow) }));
}

function filters(ctx, ui, pool) {
  const seg = h("div", { class: "rs-seg prob-filters", role: "radiogroup", "aria-label": t("findings.show") }, FILTERS.map((x) => {
    const n = pool.filter(x.test).length;
    if (!n && x.id !== ui.filter && x.id !== "all") return null;
    return h("button", { type: "button", role: "radio", "aria-checked": String(x.id === ui.filter), tabindex: x.id === ui.filter ? "0" : "-1",
      dataset: { key: `seg:findings:${x.id}` }, onclick: () => { ui.filter = x.id; ui.key = null; ctx.rerender(); } },
    x.id === "every" ? t("problems.every") : t(`findings.filter.${x.id}`), " ", mono(String(n)));
  }));
  rovingRadio(seg);
  return seg;
}

/** Up and down move between the rows. */
function arrows(e) {
  if ((e.key !== "ArrowDown" && e.key !== "ArrowUp") || !e.target.matches?.(".f-row")) return;
  const rows = [...e.currentTarget.querySelectorAll(".f-row")];
  const next = rows[rows.indexOf(e.target) + (e.key === "ArrowDown" ? 1 : -1)];
  e.preventDefault();
  next?.focus();
}

function section(ctx, ui, g) {
  const id = `prob-${g.id}`;
  const few = FEW[ui.view];
  // An open row is never among the hidden ones. One row more is shown rather than a button for it.
  const all = !!ui.more?.[id] || g.rows.length <= few + 1 || g.rows.slice(few).some((r) => holds(r, ui.key));
  return h("section", { class: "group", "aria-labelledby": id },
    h("div", { class: "prob-head" }, h("h2", { id }, g.title), g.count || g.rows.length > 1 ? mono(String(g.count || g.rows.length), "rs-muted") : null, g.extra || null),
    g.note ? h("p", { class: "rs-muted prob-note" }, g.note) : null,
    h("ul", { class: "rows" }, (all ? g.rows : g.rows.slice(0, few)).map((r) => item(ctx, ui, r))),
    all ? null : h("button", { class: "link prob-all", type: "button", onclick: () => {
      (ui.more ||= {})[id] = true;
      ctx.rerender({ focusKey: g.rows[few].key });
    } }, t("prio.all", { n: g.rows.length })));
}

/** One row and, when open, its body under it. Pointing at a cause marks its step in the picture. */
function item(ctx, ui, r) {
  const open = holds(r, ui.key);
  const lead = r.findings?.[0];
  const body = `body-${r.key}`;
  const more = r.findings?.length > 1 ? t("prio.more", { n: r.findings.length - 1 }) : null;
  const point = (on) => () => mark(r.id, on);
  return h("li", { class: "prob", onpointerenter: r.id ? point(true) : null, onpointerleave: r.id ? point(open) : null },
    h("h3", {}, h("button", { type: "button", class: "f-row", "aria-expanded": String(open), "aria-controls": open ? body : null, dataset: { key: r.key },
      onclick: () => { ui.key = open ? null : r.key; ctx.rerender({ focusKey: r.key }); } },
    line(r.level),
    h("span", { class: "grow" }, h("b", { class: "t", title: r.title }, r.title),
      // Check ids are for experts; simple mode names the level only.
      lead ? h("small", {}, [levelWord(r.level), lead.accepted ? `${t("decide.marked")} ◆` : null, more].filter(Boolean).join(" · "), isExpert(ctx) ? [" · ", mono(lead.check_id, "mono-ltr")] : null) : null),
    lead ? h("span", { class: "prob-layer-name" }, icon(lead.domain), t(`domain.${lead.domain}`)) : null,
    r.gain ? h("span", { class: "prob-gain" }, t("score.gain", { n: r.gain })) : null)),
    open ? h("div", { class: "prob-body", id: body }, r.unknown ? unknownCard(ctx, r.unknown) : detail(ctx, ui, ctx.m.byKey(ui.key) || lead, r.findings)) : null);
}

// -------------------------------------------------------------------- the climb

const H = 190;
const LEAD = 80;
const smooth = (x, from, to) => `H${x - 7}C${x} ${from} ${x} ${to} ${x + 7} ${to}`;

function mark(id, on) {
  for (const el of document.querySelectorAll(".climb [data-part]")) el.classList.toggle("on", on && el.dataset.part === id);
}

/** The score as one rising line: today's number, a step for each cause in the order of the list, and the line Safe asks for. */
function picture(ctx, ui, way) {
  const { steps } = way;
  if (!steps.length || steps.length > MOST_STEPS) return null;
  const now = steps[0].from;
  const lo = Math.min(now, SAFE - 4);
  const Y = (v) => Math.round(H - 44 - ((v - lo) / (100 - lo)) * (H - 84));
  const w = (1000 - LEAD) / steps.length;
  const causes = new Map([...way.needed, ...way.one, ...way.hand].map((x) => [x.id, x]));
  const part = (s, i) => {
    const x = LEAD + w * i;
    return `M${x - 14} ${Y(s.from)}${smooth(x, Y(s.from), Y(s.to))}H${x + w - 14}`;
  };
  const opened = steps.find((s) => causes.get(s.id).findings.some((f) => f.key === ui.key))?.id;
  const svg = drawing(`0 0 1000 ${H}`, "", `<path class="safe" d="M0 ${Y(SAFE)}H1000"/><path class="today" d="M0 ${Y(now)}H${LEAD - 14}"/>`
    + `<path class="rest" d="${steps.map(part).join("")}"/>${steps.map((s, i) => `<path class="part" d="${part(s, i)}"/>`).join("")}`);
  svg.setAttribute("preserveAspectRatio", "none");
  // Set here, not in the markup: check ids come from the agent.
  svg.querySelectorAll(".part").forEach((el, i) => {
    el.dataset.part = steps[i].id;
    if (steps[i].id === opened) el.classList.add("on");
  });
  const at = (el, x, y) => {
    el.style.setProperty("--x", `${(x / 10).toFixed(2)}%`);
    el.style.setProperty("--y", `${y}px`);
    return el;
  };
  const label = (s, i) => {
    const x = causes.get(s.id);
    const el = at(h("span", { class: "climb-step" }, h("span", {}, shortName(x.findings[0], ctx.m.runs.find((r) => r.check_id === s.id)?.title))), LEAD + w * i + 9, Y(s.to));
    // Away from the Safe line, so the dots never run through a name.
    if (s.to >= SAFE) el.classList.add("over");
    el.style.setProperty("--w", `${((w - 18) / 10).toFixed(2)}%`);
    return el;
  };
  // The list under it says the same in words, so the picture is one image to a screen reader.
  return h("figure", { class: "climb", role: "img", "aria-label": `${t("trend.now", { score: now })}. ${t("trend.safe_line")}` }, svg,
    at(h("span", { class: `climb-now${now >= SAFE ? " over" : ""}` }, String(now)), 0, Y(now)),
    at(h("span", { class: "climb-bead" }), LEAD - 14, Y(now)),
    at(h("span", { class: `climb-safe${now >= SAFE ? "" : " over"}` }, t("trend.safe_line")), 0, Y(SAFE)),
    steps.map(label));
}

// ------------------------------------------------------------- an opened finding

/** What to do, what was found and why it matters; then the decision and, for experts, the standards. */
function detail(ctx, ui, f, siblings) {
  const expert = isExpert(ctx);
  const problem = isProblem(f);
  const unknown = f.level === "unknown";
  const heading = headline(f);
  const p = problem ? ctx.insights?.priorities?.find((q) => q.check_id === f.check_id) : null;
  const reasons = whyNow(p);
  const { named, technical } = splitEvidence(f.evidence);
  const copy = t("remedy.copy_aria");

  const again = h("button", { class: "rs-btn", type: "button", onclick: (e) => checkAgain(ctx, f, e.currentTarget) }, icon("scan"), t("action.check_again"));
  const { steps, buttons, command } = howTo(ctx, f, p);
  const facts = [
    h("dl", { class: "prob-ev" },
      heading.length > LONG_TITLE ? [h("dt", {}, t("detail.full_text")), h("dd", {}, longValue(heading, copy))] : null,
      named.flatMap(([k, v]) => [h("dt", { title: k }, evidenceLabel(k)), h("dd", {}, longValue(v, copy))]),
      h("dt", {}, t("detail.check_id")), h("dd", {}, glossed(f.title, "head"), expert ? [" ", mono(f.check_id, "mono-ltr")] : null),
      h("dt", {}, t("detail.observed")), h("dd", {}, when(f.observed_at))),
    technical.length ? h("details", { class: "fold" }, h("summary", {}, t("detail.technical", { n: technical.length })),
      h("dl", { class: "prob-ev" }, technical.flatMap(([k, v]) => [h("dt", {}, k), h("dd", {}, longValue(v, copy))]))) : null];
  return [
    h("div", { class: "prob-cols" },
      h("section", {},
        h("h4", {}, problem ? t("detail.how") : unknown ? t("detail.how_unknown") : t("detail.status")),
        expert && problem ? tierChip(f) : null,
        steps.length === 1 ? glossTree(h("p", {}, steps), "steps") : steps.length ? glossTree(h("ol", { class: "prob-steps" }, steps.map((s) => h("li", {}, s))), "steps")
          : h("p", {}, f.level === "na" ? levelWord("na") : t("detail.passing")),
        h("div", { class: "line wrap gap-3" }, buttons, f.live ? inProtection(ctx, f) : again),
        command,
        expert && f.references?.length ? h("div", { class: "rs-muted prob-refs" }, h("span", {}, t("detail.references")), f.references.map((r) => mono(r, "mono-ltr"))) : null),
      h("section", {},
        h("h4", {}, t("problems.behind")),
        siblings.length > 1 ? h("ul", { class: "plain prob-behind" }, siblings.map((s) => h("li", {}, h("button", { class: "link", type: "button", "aria-pressed": String(s.key === f.key),
          dataset: { key: `behind:${s.key}` }, onclick: () => { ui.key = s.key; ctx.rerender({ focusKey: `behind:${s.key}` }); } }, headline(s))))) : null,
        // Terms in the title itself: the row stays plain text, the words are explained here.
        glossLine(f),
        expert ? facts : h("details", { class: "fold", dataset: { key: `facts:${f.key}` } }, h("summary", {}, t("detail.evidence")), facts)),
      problem ? h("section", {},
        h("h4", {}, t("problems.why")),
        h("p", {}, t(`problems.weight.${f.level}`)),
        p?.role_note ? h("p", {}, t(`role.note.${p.role_note}`)) : null,
        reasons.length ? h("ul", { class: "plain prob-why" }, reasons.map((r) => h("li", {}, r))) : null) : null),
    f.live ? null : decision(ctx, f),
    expert ? frameworkSection(ctx, f) : null,
  ];
}

/** What a protection monitor saw is dealt with where it happened: its event on Protection. */
const inProtection = (ctx, f) => (f.check_id.startsWith("av.") ? h("button", { class: "rs-btn", type: "button", onclick: () => ctx.nav("protection", f.evidence?.detection_id ?? f.evidence?.sha256) }, t("open.app:protection")) : null);

/** What to do, step by step, and the buttons that do it. */
function howTo(ctx, f, p) {
  const again = f.live ? [] : t("detail.step_check");
  if (f.level === "unknown") return { steps: [t(whyKey(f)), again].flat(), buttons: [] };
  if (!isProblem(f)) return { steps: [], buttons: f.fix ? [fixNow(ctx, f.fix, ctx.actions.get(f.fix.action_id)?.title || t("action.fix"))] : [] };
  const { items, buttons, command } = remedyParts(ctx, f);
  const steps = items.length ? [...items] : [t("detail.no_remediation")];
  if (f.remedy) return { steps: [...steps, again].flat(), buttons, command };
  // No structured remedy: the check's own action, else the one Fix first names for this check.
  const ranked = p?.fix && ctx.actions.has(p.fix.action_id) ? p.fix : null;
  const label = f.fix ? ctx.actions.get(f.fix.action_id)?.title || t("action.fix") : ranked ? fixLabel(ctx, ranked) : null;
  return { steps: label ? [...steps, t("detail.step_plan", { action: label }), again].flat() : [...steps, again].flat(), buttons: label ? [fixNow(ctx, f.fix || ranked, label)] : [] };
}

const fixNow = (ctx, fix, label) => h("button", { class: "rs-btn rs-btn-primary", type: "button", onclick: () => runFix(ctx, fix.action_id, fix.args || {}) }, label);

function decision(ctx, f) {
  if (f.accepted) {
    return h("section", { class: "prob-decision", "aria-label": t("decide.section") }, decisionLine(f.accepted),
      h("button", { class: "link", type: "button", onclick: () => undoDecision(ctx, f.accepted) }, icon("undo"), t("decide.undo")));
  }
  if (!isProblem(f)) return null;
  return h("section", { class: "prob-decision", "aria-label": t("decide.section") },
    h("button", { class: "link", type: "button", onclick: () => decide(ctx, f, "risk") }, t("decide.risk.button")),
    h("p", { class: "rs-muted" }, t("decide.risk.explain")));
}

/**
 * "Words used here: [BitLocker] [TPM]": the glossary terms in a finding's
 * heading, as toggletips, since the heading itself is plain text. Null when
 * it has none.
 */
function glossLine(f) {
  const terms = glossed(headline(f), "title").filter((p) => typeof p !== "string");
  if (!terms.length) return null;
  return h("p", { class: "rs-muted line wrap gap-2 gloss-line" }, h("span", {}, t("glossary.words_here")), terms);
}

// Moved to dom.js; kept here for the screens that import it from this file.
export { rovingRadio };
