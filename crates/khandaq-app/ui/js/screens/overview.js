// Home: what the verdict means for the person, the one next step, the score, and
// the computer as four lines (lines.js) with a trench for each problem
// (trenches.js). Pressing a trench opens it: what is behind it, why it comes
// first and its fix. Under the lines, the details of the last scan.
import { diamond, drawing, glyph, h, icon, mono, sev } from "../dom.js";
import { ago, clock, duration, isStale } from "../format.js";
import { rtl, t } from "../i18n.js";
import { Lines, spread, strandAt, trenchSize } from "../lines.js";
import { checkTitle, fullScan, headline, prioritySummary, refOf, said } from "../model.js";
import { band, gainIfFixed, isExpert } from "../mode.js";
import { glossed } from "../glossary.js";
import { labelWidths, shortName, trenches } from "../trenches.js";
import { canStartService, checkAgain, levelWord, offlineState, unknownCard } from "./common.js";
import { fixAllButton, remedyParts } from "../remedy.js";
import { homeUpdateLine } from "./selfupdate.js";

const SCALE = '<path d="M0 7H200"/><path d="M160 2V12"/><circle cy="7" r="4"/>';
const STRANDS = 5;

/** What the last overview() built, and the one of those that is on screen (a redraw that changes nothing is dropped). */
let built = null;
let drawn = null;
let lines = null;

export function overview(ctx) {
  const m = ctx.m;
  // Not running: starting it is the one next step. Old results wait behind a link.
  if (!m.online && (!m.report || canStartService(ctx))) return offlineState(ctx);
  homeUpdateLine(ctx);
  const ui = (ctx.ui.home ||= { open: null });
  const scanning = fullScan(m);
  const room = roomIn(lines?.W || window.innerWidth || 1200);
  const layers = trenches(m, ctx.insights, room);
  // A problem that was fixed, or a scan that starts, closes its trench.
  const open = scanning ? null : layers.flatMap((l) => l.items).find((x) => x.id === ui.open && !x.more) || null;
  ui.open = open?.id ?? null;
  built = { ctx, layers, open, room, scan: scanning ? progressOf(m) : m.report ? null : 0 };

  const stage = h("section", { class: `stage${open ? " open" : ""}`, "aria-labelledby": "verdict", onpointermove: pluck, onpointerleave: () => { lastY = null; },
    onkeydown: (e) => { if (e.key === "Escape" && open && !e.defaultPrevented) close(ctx); } },
  h("div", { class: "lines", "aria-hidden": "true" }),
  open ? h("button", { class: "link back", type: "button", dataset: { key: "home:back" }, onclick: () => close(ctx) }, icon("back", true), t("home.back")) : say(ctx, layers, scanning),
  score(m, scanning, open),
  open ? opened(ctx, open) : [layerList(ctx, layers, scanning), scanning || !m.report ? null : finder(ctx, layers)]);

  return h("div", { class: "page flat home" }, stage, m.report && !open ? details(ctx) : null);
}

const progressOf = (m) => { const p = m.status.scan_progress; return p?.total ? p.done / p.total : 0; };

function openTrench(ctx, id) {
  ctx.ui.home.open = id;
  ctx.rerender({ focusId: "verdict" });
}

function close(ctx) {
  const id = ctx.ui.home.open;
  ctx.ui.home.open = null;
  ctx.rerender({ focusKey: `tag:${id}` });
}

/** The headline, the next step in one sentence, and its button: the page's one main button. */
function say(ctx, layers, scanning) {
  const m = ctx.m;
  const cuts = !scanning && layers.some((l) => l.items.some((x) => !x.unknown));
  const words = (title, text, ...actions) => h("div", { class: "say" },
    h("h1", { class: "display", id: "verdict", tabindex: "-1" }, title),
    text ? h("p", {}, text) : null,
    actions.some(Boolean) ? h("div", { class: "line wrap gap-3" }, actions) : null,
    cuts ? h("p", { class: "legend" }, t("home.legend")) : null);
  if (scanning) {
    const p = m.status.scan_progress;
    return words(t("scan.running"), p?.current_check ? t("scan.progress", { title: checkTitle(p.current_check, p.current_title || p.current_check, m.platform?.family) }) : null);
  }
  if (!m.report) {
    return words(t("firstrun.result.none_title"), t("firstrun.check.lede"),
      h("button", { class: "rs-btn rs-btn-primary", type: "button", onclick: (e) => ctx.scanNow(e.currentTarget) }, icon("scan"), t("firstrun.check.start")));
  }
  const s = m.score;
  // The serious ones by number, then how many smaller ones there are: 45 of anything is no place to start.
  const serious = s.verdict === "critical" ? m.counts.crit : m.counts.crit + m.counts.bad;
  const smaller = serious ? m.problems.length - serious : 0;
  const head = s.verdict === "at_risk" && serious ? t("overview.head_serious", { n: serious }) : t(`overview.head_${s.verdict}`, { n: serious || m.problems.length });
  // The agent's first priority, else the worst problem, else what could not be checked.
  const p = ctx.insights?.priorities?.[0];
  const f = p ? m.problems.find((x) => x.check_id === p.check_id) : m.problems[0];
  const all = fixAllButton(ctx, m.findings);
  if (p || f) {
    const id = p?.check_id || f.check_id;
    const shown = layers.some((l) => l.items.some((x) => x.id === id));
    return words(head, [glossed(t("overview.lede_top", { summary: p ? prioritySummary(m, p) : headline(f) }), "next"), smaller ? [" ", t("overview.then_smaller", { n: smaller })] : null],
      go(() => (shown ? openTrench(ctx, id) : ctx.nav("findings", f?.key ?? null))), all);
  }
  if (m.unknown.length) {
    return words(head, t("overview.next_best_unknown", { n: m.unknownChecks }),
      go(() => openTrench(ctx, layers.flatMap((l) => l.items).find((x) => x.unknown).id)));
  }
  return words(head, t("overview.needs_none"));
}

const go = (run) => h("button", { class: "rs-btn rs-btn-primary", type: "button", dataset: { key: "home:next" }, onclick: run }, t("overview.next_best_go"), icon("arrow", true));

/** The number, its place on the scale (the mark at 80 is where "good" starts), and the verdict's word. */
function score(m, scanning, open) {
  if (scanning || !m.score) {
    const p = scanning ? m.status.scan_progress : null;
    return h("div", { class: "score" }, h("p", { class: "count" }, p?.total ? t("scan.progress_count", { done: p.done, total: p.total }) : scanning ? null : t("na.privacy.title")));
  }
  const s = m.score;
  const scale = drawing("0 0 200 14", "scale", SCALE);
  scale.style.setProperty("--at", `${s.value * 2}px`);
  const old = !m.online || isStale(m);
  return h("div", { class: `score${old ? " is-stale" : ""}` },
    h("div", { class: "kq-score", dir: "ltr" }, String(s.value)),
    scale,
    h("p", { class: "word" }, h("span", { class: "rs-muted", dir: "ltr" }, "/ 100"), verdictLine(s)),
    open?.gain ? h("p", { class: "rs-muted" }, t("home.after", { n: s.value + open.gain })) : null,
    // An old score says so: it is the last scan's, not this computer's now.
    old ? h("p", { class: "stale-note" }, glyph("warn"), " ", t("overview.score_stale", { ago: ago(m.report.started_at) })) : null);
}

// ------------------------------------------------------------- the four lines

/** The lines as a list, for the eye over the canvas and for everyone else by itself. */
function layerList(ctx, layers, scanning) {
  return h("ol", { class: "plain strata", "aria-label": t("overview.layers") }, layers.map(({ domain, d, items }) => {
    const known = ctx.m.report && !scanning;
    const state = !known ? null : d.problems.length ? t("nav.count", { n: d.problems.length }) : d.unknownChecks ? t("overview.layer_unknown", { n: d.unknownChecks }) : t("overview.checks", { n: d.checks });
    const label = [icon(domain), h("span", {}, t(`domain.${domain}`)), state ? h("small", {}, state) : null];
    return h("li", {},
      known ? h("button", { class: "lay", type: "button", dataset: { key: `lay:${domain}` },
        "aria-label": `${t(`domain.${domain}`)}: ${d.problems.length || d.unknownChecks ? state : `${levelWord("ok")}, ${state}`}`, onclick: () => ctx.nav("findings", null, domain) }, label)
        : h("div", { class: "lay" }, label),
      known && items.length ? h("ul", { class: "plain" }, items.map((x) => h("li", {}, tag(ctx, x, domain)))) : null);
  }));
}

/** One trench's words, a button under its floor. */
function tag(ctx, x, domain) {
  const lead = x.findings[0];
  const rest = x.findings.length - 1;
  const gain = x.gain ? t("score.gain", { n: x.gain }) : null;
  const text = x.more ? t("home.smaller", { n: x.more }) : x.unknown ? t("overview.layer_unknown", { n: new Set(x.findings.map((f) => f.check_id)).size }) : shortName(lead, ctx.m.runs.find((r) => r.check_id === x.id)?.title);
  // The words on screen, then the whole sentence when it does not hold them already.
  const says = headline(lead);
  const full = says.includes(text) ? says : `${text}: ${says}`;
  const name = x.more || x.unknown ? text : [`${levelWord(lead.level)}: ${full}`, rest ? t("prio.more", { n: rest }) : null, gain].filter(Boolean).join(", ");
  return h("button", { class: `tag${x.unknown ? " unk" : ""}`, type: "button", title: name, "aria-label": name, dataset: { key: `tag:${x.id}`, cut: x.id },
    onclick: () => (x.more ? ctx.openProblems(x.findings.map(refOf)) : openTrench(ctx, x.id)) },
  h("span", {}, text), x.gain ? h("i", { dir: "ltr" }, `+${x.gain}`) : null);
}

/** Why a problem comes where it does, without what its level already says. */
export const whyNow = (p) => (p?.reasons || []).filter((r) => !["severity", "only_warning"].includes(r.code)).map((r) => t(`prio.reason.${r.code}`));

/** An opened trench: what is behind it on the strands, then why it matters and what to do. */
function opened(ctx, x) {
  const lead = x.findings[0];
  if (x.unknown) {
    return h("div", { class: "behind solo" },
      h("h1", { class: "display", id: "verdict", tabindex: "-1" }, t("overview.layer_unknown", { n: new Set(x.findings.map((f) => f.check_id)).size })),
      unknownCard(ctx, x.findings));
  }
  const p = ctx.insights?.priorities?.find((q) => q.check_id === x.id);
  const reasons = whyNow(p);
  const { items, buttons, command } = remedyParts(ctx, lead);
  const shown = x.findings.length > STRANDS ? x.findings.slice(0, STRANDS - 1) : x.findings;
  return [
    x.findings.length > 1 ? h("ul", { class: "plain strands" }, shown.map((f) => h("li", {}, h("button", { class: "link", type: "button", title: headline(f), onclick: () => ctx.nav("findings", f.key) }, headline(f)))),
      shown.length < x.findings.length ? h("li", {}, h("button", { class: "link", type: "button", onclick: () => ctx.openProblems(x.findings.map(refOf)) }, t("prio.more", { n: x.findings.length - shown.length }))) : null) : null,
    h("div", { class: "behind" },
      h("div", { class: "stack gap-3" },
        h("h1", { class: "display", id: "verdict", tabindex: "-1" }, headline(lead)),
        h("div", { class: "line wrap gap-3" }, sev(lead.level, levelWord(lead.level)), h("span", { class: "rs-muted" }, t(`domain.${lead.domain}`)),
          isExpert(ctx) ? mono(x.id, "rs-muted mono-ltr") : null)),
      h("div", { class: "stack gap-3" },
        h("h2", {}, t("detail.how")),
        items.length ? h("ol", { class: `how${items.length === 1 ? " plain" : ""}` }, items.map((n) => h("li", {}, n))) : h("p", {}, t("detail.no_remediation")),
        h("div", { class: "line wrap gap-3" }, buttons, h("button", { class: "rs-btn", type: "button", onclick: (e) => checkAgain(ctx, lead, e.currentTarget) }, icon("scan"), t("action.check_again"))),
        command),
      h("div", {},
        h("h2", {}, t("problems.why")),
        h("p", {}, t(`problems.weight.${lead.level}`)),
        p?.role_note ? h("p", {}, t(`role.note.${p.role_note}`)) : null,
        reasons.length ? h("ul", { class: "plain why" }, reasons.map((r) => h("li", {}, r))) : null,
        h("button", { class: "link", type: "button", onclick: () => ctx.nav("findings", lead.key) }, t("action.see_details")))),
  ];
}

const edge = (W) => (W > 860 ? 40 : 28);
/** Where trenches may start: past the layers' names. */
const from = (W) => Math.max(W * 0.3, 260);
const roomIn = (W) => Math.min(4, Math.max(2, Math.floor((W - from(W) - edge(W)) / 150)));

/**
 * After each redraw (app.js): moves the live canvas into the page just drawn
 * and gives it what changed. Off Home, the engine stops altogether.
 */
export function mountHome(ctx, root, replaced) {
  const host = root.querySelector(".stage .lines");
  if (!host) {
    lines?.detach();
    return;
  }
  if (!replaced && lines?.on) return;
  drawn = { ...built, stage: host.parentNode };
  if (!lines) {
    lines = new Lines(place);
    lines.onresize = () => {
      if (roomIn(lines.W) !== drawn.room) drawn.ctx.rerender();
      else fit();
    };
    document.fonts?.ready.then(() => { if (lines.on) fit(); });
  }
  lines.attach(host);
  fit();
}

let sayEnd = 0;

/** Lays the lines out for the space there is: they start under the headline and leave the find box free. */
function fit() {
  const { stage, layers, open, scan, room } = drawn;
  const bottom = (el) => el.offsetTop + el.offsetHeight;
  lines.size();
  const { W } = lines;
  if (!W) return;
  let H = Math.max(540, stage.parentNode.clientHeight - 28);
  const text = stage.querySelector(".say");
  if (text) sayEnd = bottom(text);
  const top = Math.max(H * 0.42, sayEnd + 46);
  const last = Math.max(0, ...layers[3].items.map((x) => x.cost));
  let gap = (H - 62 - top) / 4;
  for (let i = 0; i < 2; i++) gap = (H - 62 - top - (layers[3].items.length ? 38 + (last ? trenchSize(last, { W, gap, slot: 200 }).D : 0) : 12)) / 3;
  if (gap < 62) {
    H += (62 - gap) * 3;
    gap = 62;
  }
  stage.style.setProperty("--h", `${Math.round(H)}px`);
  lines.size();

  const lo = from(W);
  const hi = W - edge(W);
  const slot = (hi - lo) / room;
  const tags = new Map([...stage.querySelectorAll(".tag")].map((el) => [el.dataset.cut, el]));
  for (const el of tags.values()) el.style.setProperty("--slot", "none");
  const wants = new Map([...tags].map(([id, el]) => [id, el.offsetWidth + 1]));
  layers.forEach(({ items }, i) => {
    const xs = spread(items.map((x) => lo + x.at * (hi - lo)), slot, lo + slot / 2, hi - slot / 2);
    lines.set(i, Math.round(top + gap * i) + 0.5, scan === null ? items.map((x, j) => ({
      id: x.id, x: xs[j], unknown: !!x.unknown, ...(x.unknown ? { w: Math.min(slot * 0.4, W * 0.055), D: 0 } : trenchSize(x.cost, { W, gap, slot })),
    })) : []);
    labelWidths(xs, items.map((x) => wants.get(x.id) ?? 0), lo, W - 8).forEach((w, j) => tags.get(items[j].id)?.style.setProperty("--slot", `${w}px`));
  });
  lines.scan(scan);

  lines.zoomed = !!open;
  if (open) {
    const i = layers.findIndex((l) => l.items.includes(open));
    const cut = lines.cut(open.id);
    const low = H < 720;
    const n = open.findings.length > 1 ? Math.min(STRANDS, open.findings.length) : 0;
    const y = bottom(stage.querySelector(".score")) + (low ? 14 : 34);
    const D = Math.min(H * (low ? 0.27 : 0.37), 40 * n + 60);
    lines.zoom = { id: open.id, i, x: cut.x, s: Math.min(W * 0.4, 330) / cut.w, y, D, n };
    stage.style.setProperty("--pit", `${Math.round(y + D + 34)}px`);
  }
  lines.now();
}

/** After each paint: the words go where the lines are. */
function place(engine) {
  const { stage, layers, open } = drawn;
  const way = rtl() ? -1 : 1;
  const put = (el, x, y, centred, seen) => {
    el.style.transform = `translate(${(way * x).toFixed(1)}px, ${y.toFixed(1)}px)${centred ? ` translateX(${way * -50}%)` : ""}`;
    el.style.opacity = Math.min(1, Math.max(0, seen)).toFixed(2);
  };
  if (open) {
    const { zoom, z } = engine;
    const depth = zoom.D * z * Math.max(0, engine.cut(open.id)?.h ?? 0);
    stage.querySelectorAll(".strands > li").forEach((el, j) => put(el, engine.W / 2, engine.sy(zoom.i) + strandAt(j, zoom.n, depth) - 25, true, z * 2.2 - 1.2));
    return;
  }
  const seen = 1 - engine.z * 2.4;
  stage.querySelectorAll(".lay").forEach((el, i) => put(el, edge(engine.W), engine.lines[i].y - 32, false, Math.min(seen, engine.draw * 2)));
  const at = new Map(layers.flatMap((l, i) => l.items.map((x) => [x.id, i])));
  for (const el of stage.querySelectorAll(".tag")) {
    const i = at.get(el.dataset.cut);
    const c = engine.cut(el.dataset.cut);
    if (c) put(el, c.x, engine.lines[i].y + engine.sway(i, c.x) + c.D * Math.max(0, c.h) + 6, true, Math.min(seen, c.h * 2 - 1));
  }
}

let lastY = null;

/** The pointer plucks a line it crosses. */
function pluck(e) {
  if (!lines?.on || lines.zoomed) return;
  const box = lines.canvas.getBoundingClientRect();
  const y = e.clientY - box.top;
  const x = rtl() ? box.right - e.clientX : e.clientX - box.left;
  if (lastY !== null) lines.lines.forEach((line, i) => { if ((lastY - line.y) * (y - line.y) < 0) lines.pluck(i, x, Math.max(-3.4, Math.min(3.4, (y - lastY) * 0.22))); });
  lastY = y;
}

// --------------------------------------------------------------- the find box

/** What the find box can reach: Scan now, every problem, and every check by its title. */
export function findable(ctx, layers) {
  const out = [{ text: t("action.scan_now"), run: () => ctx.scanNow() }];
  layers.forEach(({ domain, items }, i) => {
    const word = t(`domain.${domain}`);
    for (const x of items) for (const f of x.findings) {
      out.push({ text: headline(f), also: `${f.title} ${f.check_id} ${word}`, note: levelWord(f.level), cut: x.id, line: i, hot: !x.unknown, run: () => (x.more ? ctx.nav("findings", f.key) : openTrench(ctx, x.id)) });
    }
  });
  const done = new Set(ctx.m.problems.concat(ctx.m.unknown).map((f) => f.check_id));
  for (const f of ctx.m.findings) {
    if (done.has(f.check_id)) continue;
    done.add(f.check_id);
    out.push({ text: f.title, also: `${f.summary} ${f.check_id}`, note: levelWord(f.level), run: () => ctx.nav("findings", f.key) });
  }
  return out;
}

/** The first results that hold every word typed. */
export function match(list, typed, most = 6) {
  const words = typed.trim().toLowerCase().split(/\s+/).filter(Boolean);
  if (!words.length) return [];
  return list.filter((r) => words.every((w) => `${r.text} ${r.also || ""} ${r.note || ""}`.toLowerCase().includes(w))).slice(0, most);
}

function finder(ctx, layers) {
  const all = findable(ctx, layers);
  let found = [];
  let at = 0;
  const list = h("ul", { class: "plain", id: "found", role: "listbox", "aria-label": t("home.find") });
  const input = h("input", { type: "text", id: "find", autocomplete: "off", spellcheck: "false", placeholder: t("home.find"), "aria-label": t("home.find"),
    role: "combobox", "aria-autocomplete": "list", "aria-controls": "found", "aria-expanded": "false" });
  const show = (results) => {
    found = results;
    at = 0;
    list.replaceChildren(...found.map((r, i) => h("li", { role: "option", id: `found-${i}`, onpointerdown: (e) => { e.preventDefault(); pick(r); } },
      h("span", {}, r.text), r.note ? h("small", {}, r.note) : null)));
    input.setAttribute("aria-expanded", String(!!found.length));
    if (lines) {
      lines.beads = found.filter((r) => r.cut).map((r) => ({ i: r.line, x: lines.cut(r.cut)?.x ?? 0, hot: r.hot }));
      lines.wake();
    }
    mark();
  };
  const mark = () => {
    [...list.children].forEach((li, i) => li.setAttribute("aria-selected", String(i === at)));
    if (found.length) input.setAttribute("aria-activedescendant", `found-${at}`);
    else input.removeAttribute("aria-activedescendant");
  };
  const pick = (r) => {
    input.value = "";
    show([]);
    r.run();
  };
  input.addEventListener("input", () => show(match(all, input.value)));
  input.addEventListener("focus", () => show(match(all, input.value)));
  input.addEventListener("blur", () => show([]));
  input.addEventListener("keydown", (e) => {
    const step = { ArrowDown: 1, ArrowUp: -1 }[e.key];
    if (step && found.length) {
      e.preventDefault();
      at = (at + step + found.length) % found.length;
      mark();
    } else if (e.key === "Enter" && found[at]) {
      e.preventDefault();
      pick(found[at]);
    } else if (e.key === "Escape") {
      input.value = "";
      show([]);
    }
  });
  return h("div", { class: "find", role: "search" }, icon("search"), input, list);
}

// ------------------------------------------------------- under the lines

function details(ctx) {
  const m = ctx.m;
  const s = m.score;
  const since = h("section", { class: "group", "aria-labelledby": "since" },
    h("h2", { id: "since" }, t("overview.since")),
    h("ul", { class: "rows" },
      m.newProblems.length
        ? [m.newProblems.slice(0, 4).map((f) => h("li", { class: "row" }, h("span", { class: "rs-mark" }, t("overview.new")),
          h("span", { class: "grow" }, h("button", { class: "link", type: "button", onclick: () => ctx.openProblems([refOf(f)]) }, said(f))))),
        m.newProblems.length > 4 ? h("li", { class: "row" }, h("button", { class: "link", type: "button", onclick: () => ctx.openProblems(m.newProblems.map(refOf)) }, t("prio.more", { n: m.newProblems.length - 4 }))) : null]
        : h("li", { class: "row" }, t("overview.no_new")),
      h("li", { class: "row" }, h("span", { class: "grow" }, t("overview.unchanged", { n: m.problems.filter((f) => !isNew(m, f)).length })),
        m.problems.length ? h("button", { class: "link", type: "button", onclick: () => ctx.nav("findings", null, null) }, t("overview.all_problems", { n: m.problems.length })) : null)));

  const machine = h("section", { class: "group", "aria-labelledby": "mach" },
    h("h2", { id: "mach" }, t("overview.machine")),
    h("dl", { class: "kq-kv" },
      h("dt", {}, t("overview.system")), h("dd", {}, `${m.platform.name}${m.platform.version ? ` ${m.platform.version}` : ""}`),
      h("dt", {}, t("overview.role")), h("dd", {}, (ctx.insights ? t(`role.${ctx.insights.role.role}`) : t(`edition.${m.platform.edition}`)) + (m.platform.wsl ? " · WSL" : "")),
      h("dt", {}, t("overview.checks_label")), h("dd", {}, t("overview.checks_run", { total: m.runs.length, run: m.runs.length - m.unknownChecks, skipped: m.unknownChecks })),
      h("dt", {}, t("overview.scan_took")), h("dd", {}, scanLine(m.scan)),
      h("dt", {}, t("overview.rights")), h("dd", {}, m.elevated ? t("overview.elevated") : t("overview.not_elevated")),
      h("dt", {}, t("overview.service")), h("dd", {}, ctx.info.demo ? t("overview.service_demo") : t("overview.service_running", { version: m.status.agent_version }))));

  return h("div", { class: "under", "aria-label": t("overview.side"), role: "group" },
    // Results, not checks: one check can pass or fail several things.
    h("p", { class: "rs-muted" }, t("overview.counts", { failed: s.failed, warnings: s.warnings, passed: s.passed }), " ", t("overview.counts_from", { n: m.runs.length })),
    scoreWhy(ctx),
    h("div", { class: "two" }, since, machine),
    h("div", { class: "two" }, h("div", { class: "group" }, unknownCard(ctx, m.unknown)), hacked(ctx)));
}

/**
 * "What does 71 mean?": a disclosure under the verdict. What the number is,
 * how problems take points off, and which problems cost the most now, each
 * with the points fixing it would give back.
 */
function scoreWhy(ctx) {
  const m = ctx.m;
  const s = m.score;
  const drivers = (s.drivers || []).slice(0, 3);
  const words = (d) => {
    const f = m.problems.find((x) => x.check_id === d.check_id && x.english === d.summary)
      || m.findings.find((x) => x.check_id === d.check_id);
    return f ? f.summary : d.summary;
  };
  return h("details", { class: "fold", dataset: { key: "score-why" } },
    h("summary", {}, t("score.what", { value: s.value })),
    h("div", { class: "stack gap-2" },
      h("p", {}, t(`score.band.${band(s.value)}`, { value: s.value })),
      h("p", {}, t("score.how")),
      drivers.length
        ? [h("p", {}, t("score.drivers")),
          h("ul", { class: "plain stack gap-1" }, drivers.map((d) => h("li", { class: "line wrap gap-2" },
            h("span", {}, glossed(words(d), `why:${d.check_id}`)),
            h("span", { class: "rs-chip" }, t("score.gain", { n: gainIfFixed(s, d.cost) })))))]
        : h("p", {}, t("score.full")),
      s.lost > 60 ? h("p", { class: "muted" }, t("score.soft")) : null,
      m.unknownChecks ? h("p", { class: "muted" }, t("score.unknown", { n: m.unknownChecks })) : null,
      s.accepted ? h("p", { class: "muted" }, t("score.accepted", { n: s.accepted })) : null));
}

/** Whether a counted problem is one of this scan's new ones. */
const isNew = (m, f) => m.newProblems.some((p) => p.check_id === f.check_id && p.summary === f.english);

/** "All 131 checks · 10:45 · 13.5 s": which scan, when, and how long. */
function scanLine(s) {
  const args = { run: s.run, total: s.total, time: clock(s.at), took: duration(s.ms) };
  return t(s.run === s.total ? "overview.scan_line_all" : "overview.scan_line", args);
}

/** The way into the incident triage page, always on Home. */
function hacked(ctx) {
  return h("section", { class: "group", "aria-labelledby": "ir-card" },
    h("h2", { id: "ir-card" }, t("ir.card_title")),
    h("p", { class: "rs-muted" }, t("ir.card_body")),
    h("div", { class: "line wrap gap-3" }, h("button", { class: "rs-btn", type: "button", onclick: () => ctx.nav("triage") }, t("ir.card_button")),
      h("button", { class: "link", type: "button", onclick: () => ctx.nav("triage", "agent") }, t("ir.card_agent"))));
}

export const verdictGlyph = (v) => ({ safe: "ok", incomplete: "unknown", at_risk: "warn", critical: "crit" })[v] || "unknown";

/** "● Safe · 2 accepted ◆": the verdict word, plus accepted risks when there are any. */
export const verdictLine = (s) =>
  h("span", { class: "line" }, sev(verdictGlyph(s.verdict), t(`verdict.${s.verdict}`)),
    s.accepted ? h("span", { class: "small muted" }, "· ", t("overview.accepted", { n: s.accepted }), " ", diamond()) : null);
