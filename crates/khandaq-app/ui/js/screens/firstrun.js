// First run, in three short steps (session 5B):
//   1. "We'll check this PC": the first scan, live, as four lines that turn
//      from dots to solid (lines.js);
//   2. one plain privacy choice (look up known problems online?), with every
//      connection a click away;
//   3. the result on the same lines, and the one thing to fix first.
// The language comes first and stays at the top of every step.
// Works with the service stopped (Start protection, 4B) and offline: every
// step has something true to say and a way on. No jargon until step 3 names
// a real problem; each primary button says what happens next.
// Styles: ui/css/firstrun.css.
import { call, openUrl } from "../api.js";
import { brandMark, endorsement, h } from "../dom.js";
import { toast, errorText } from "../flows.js";
import { productName, t } from "../i18n.js";
import { Lines, spread, trenchSize } from "../lines.js";
import { DOMAINS, prioritySummary } from "../model.js";
import { choice, line } from "../parts.js";
import { trenches } from "../trenches.js";
import { canStartService, levelWord, startButton } from "./common.js";
import { connectionList } from "./privacy.js";
import { note } from "./sections.js";
import { langOptions, loadPrivacy, savePrivacy } from "./settings.js";

const PREFIX = { net: "network", sw: "software", os: "os", hw: "hardware" };

/**
 * Where the person is. Kept outside ctx.prefs: a first run that is closed
 * half way starts again at step 1. `seen`: layers the scan has been through.
 */
const fr = { step: 1, lookup: "no", touched: false, seen: new Set(), connectionsOpen: false, saving: false };

/** For tests and "Show first run again". */
export function resetFirstRun() {
  fr.step = 1; fr.lookup = "no"; fr.touched = false; fr.seen = new Set(); fr.connectionsOpen = false; fr.saving = false;
}

const go = (ctx, step) => {
  fr.step = step;
  ctx.rerender({ focusMain: true });
};

/** Leaves the first run for `section` (optionally one finding). */
function finish(ctx, section = "overview", key = null) {
  resetFirstRun();
  lines?.detach();
  ctx.setPref("firstRunDone", true, false);
  if (key) ctx.ui.findings = { filter: "all", domain: null, key };
  ctx.nav(section, key);
}

/** The layer the scan is in now, from the check it is running. */
export function layerOf(checkId) {
  return PREFIX[String(checkId || "").split(".")[0]] || null;
}

/**
 * Each layer's state in the first scan: "done", "active", "waiting", or
 * "off" (the service is not running and nothing was checked).
 */
export function layerStates(m) {
  const progress = m.status?.scan_progress;
  const current = m.scanning ? layerOf(progress?.current_check) : null;
  if (current) fr.seen.add(current);
  const states = {};
  for (const d of DOMAINS) {
    if (m.report && !m.scanning) states[d] = "done";
    else if (!m.online && !m.report) states[d] = "off";
    else if (d === current) states[d] = "active";
    else if (m.scanning && fr.seen.has(d)) states[d] = "done";
    else if (m.report) states[d] = "done";
    else states[d] = "waiting";
  }
  // Scanning, but the agent does not say where: every layer is in play.
  if (m.scanning && !current) for (const d of DOMAINS) if (states[d] === "waiting") states[d] = "active";
  return states;
}

const steps = (n) => h("p", { class: "rs-muted" }, t("firstrun.step_of", { n, total: 3 }));

// ------------------------------------------------------------- the four lines

let lines = null;

/** The four layers on their lines: dots until the scan has passed, a trench for each problem after it. */
function scanView(ctx) {
  const m = ctx.m;
  const states = layerStates(m);
  const progress = m.scanning ? m.status?.scan_progress : null;
  const current = DOMAINS.find((d) => states[d] === "active");
  // After the redraw has put this on the page (app.js draws in one go).
  queueMicrotask(() => mountLines(ctx));
  return h("div", { class: "fr-scan" },
    h("div", { class: "fr-stage" }, h("div", { class: "lines", "aria-hidden": "true" }),
      h("ol", { class: "plain", "aria-label": t("firstrun.layers") },
        DOMAINS.map((d) => h("li", { class: `fr-layer is-${states[d]}` },
          h("b", {}, t(`domain.${d}`)), h("span", { class: "what" }, t(`firstrun.plain.${d}`)), h("span", { class: "state" }, t(`firstrun.layer_state.${states[d]}`)))))),
    progress?.total ? h("p", {
      class: "rs-muted", role: "progressbar", "aria-label": t("scan.progress_label"), "aria-valuemin": "0", "aria-valuemax": String(progress.total), "aria-valuenow": String(progress.done),
    }, t("scan.progress_count", { done: progress.done, total: progress.total })) : null,
    // One short line per layer change for screen readers, not every check.
    h("p", { class: "sr-only", role: "status", "aria-live": "polite" },
      current && m.scanning ? t("firstrun.now_checking", { layer: t(`domain.${current}`) }) : m.report && !m.scanning ? t("firstrun.check_done") : ""));
}

/** Moves the live canvas into the step just drawn; a step without lines stops it. */
function mountLines(ctx) {
  const host = document.querySelector(".fr-stage .lines");
  if (!host) return lines?.detach();
  if (typeof ResizeObserver === "undefined") return; // the tests' DOM draws nothing
  lines ||= new Lines(() => {});
  const fit = () => {
    const m = ctx.m;
    lines.size();
    const { W } = lines;
    if (!W) return;
    const lo = W * 0.06;
    const room = Math.max(2, Math.min(4, Math.floor(W / 200)));
    const slot = (W - 2 * lo) / room;
    const result = m.report && !m.scanning ? trenches(m, ctx.insights, room) : null;
    [...host.parentNode.querySelectorAll(".fr-layer")].forEach((li, i) => {
      const items = result?.[i].items || [];
      const xs = spread(items.map((x) => lo + x.at * (W - 2 * lo)), slot, lo + slot / 2, W - lo - slot / 2);
      lines.set(i, li.offsetTop + li.firstElementChild.offsetHeight + 8.5, items.map((x, j) => ({
        id: x.id, x: xs[j], unknown: !!x.unknown, ...(x.unknown ? { w: W * 0.05, D: 0 } : trenchSize(x.cost, { W, gap: li.offsetHeight, slot })),
      })));
    });
    const p = m.scanning ? m.status?.scan_progress : null;
    lines.scan(result ? null : p?.total ? p.done / p.total : 0);
    lines.now();
  };
  lines.onresize = fit;
  lines.attach(host);
  fit();
}

/** What is true about the service, with Start protection when it can help. */
function serviceNote(ctx) {
  const m = ctx.m;
  if (m.online || ctx.info.demo) return null;
  if (!m.error) return h("p", { role: "status" }, t("firstrun.connecting"));
  return h("div", { class: "fr-note" }, note("unknown", t(m.error.code === "old_agent" ? "firstrun.old_service" : "firstrun.not_running")),
    canStartService(ctx) ? startButton(ctx) : null);
}

async function checkNow(btn) {
  btn.disabled = true;
  try {
    await call({ cmd: "scan_now" });
  } catch (e) {
    toast(errorText(e), "bad");
    btn.disabled = false;
  }
}

function stepCheck(ctx) {
  const m = ctx.m;
  const idle = m.online && !m.scanning && !m.report;
  return [
    steps(1),
    h("h1", { class: "display", id: "fr-h" }, t("firstrun.check.title")),
    h("p", { class: "lede" }, t("firstrun.promise"), " ", t("firstrun.check.lede")),
    scanView(ctx),
    serviceNote(ctx),
    h("div", { class: "fr-actions" },
      idle ? h("button", { class: "rs-btn", type: "button", onclick: (e) => checkNow(e.currentTarget) }, t("firstrun.check.start")) : null,
      h("span", { class: "rs-spacer" }),
      h("button", { class: "rs-btn rs-btn-primary", type: "button", onclick: () => go(ctx, 2) }, t("firstrun.check.next"))),
  ];
}

const option = (value, title, body, disabled) => h("label", { class: "row fr-choice", dataset: { key: `fr-choice:${value}` } },
  h("input", { type: "radio", name: "fr-lookup", value, checked: fr.lookup === value, disabled: disabled ? "" : null, onchange: () => { fr.lookup = value; } }),
  h("span", { class: "grow" }, h("b", {}, title), h("small", {}, body)));

async function saveChoice(ctx) {
  const p = loadPrivacy(ctx);
  // Undecided already means no, so "no" needs no administrator.
  if (fr.lookup === "yes" && p?.nvd_lookups !== true && !p?.nvd_managed && ctx.m.online) {
    fr.saving = true;
    ctx.rerender();
    await savePrivacy(ctx, { nvd_lookups: true });
    fr.saving = false;
  }
  go(ctx, 3);
}

function stepPrivacy(ctx) {
  const m = ctx.m;
  const p = m.online ? loadPrivacy(ctx) : null;
  if (p?.nvd_lookups === true && fr.lookup === "no" && !fr.touched) fr.lookup = "yes";
  const managed = !!p?.nvd_managed;
  // The choice is saved by the service; while it is not running, "yes" waits for Settings.
  const canAllow = m.online && !managed;
  if (!canAllow && fr.lookup === "yes" && p?.nvd_lookups !== true) fr.lookup = "no";
  const group = h("div", { role: "radiogroup", "aria-labelledby": "fr-h" },
    option("yes", t("firstrun.privacy.yes"), t("firstrun.privacy.yes_body"), !canAllow),
    option("no", t("firstrun.privacy.no"), t("firstrun.privacy.no_body"), managed));
  group.addEventListener("change", () => { fr.touched = true; ctx.rerender(); });
  const details = h("details", {
    class: "fold fr-all", open: fr.connectionsOpen,
    ontoggle: (e) => { fr.connectionsOpen = e.currentTarget.open; if (fr.connectionsOpen) ctx.rerender(); },
  }, h("summary", {}, t("firstrun.privacy.see_all")),
  fr.connectionsOpen ? connectionList(ctx, { toggles: false }) : null);
  return [
    steps(2),
    h("h1", { class: "display", id: "fr-h" }, t("firstrun.privacy.title")),
    h("p", { class: "lede" }, t("firstrun.privacy.lede")),
    managed ? note("info", t("firstrun.privacy.managed")) : group,
    !m.online && !managed ? h("p", { class: "rs-muted" }, t("firstrun.privacy.later")) : null,
    h("p", { class: "rs-muted" }, t("firstrun.privacy.change_later")),
    details,
    h("div", { class: "fr-actions" },
      h("button", { class: "rs-btn rs-btn-ghost", type: "button", onclick: () => go(ctx, 1) }, t("firstrun.back")),
      h("span", { class: "rs-spacer" }),
      h("button", { class: "rs-btn rs-btn-primary", type: "button", disabled: fr.saving, "aria-busy": fr.saving ? "true" : null, onclick: () => saveChoice(ctx) },
        t(fr.lookup === "yes" && !managed ? "firstrun.privacy.next_yes" : "firstrun.privacy.next_no"))),
  ];
}

/** The one problem to fix first: the agent's ranking when it has one, else the worst. */
export function fixFirst(ctx) {
  const m = ctx.m;
  const top = ctx.insights?.priorities?.[0];
  if (top) {
    const f = m.problems.find((x) => x.check_id === top.check_id) || null;
    return { text: prioritySummary(m, top), finding: f, level: f?.level || "bad" };
  }
  const f = m.problems[0];
  return f ? { text: f.summary, finding: f, level: f.level } : null;
}

function stepResult(ctx) {
  const m = ctx.m;
  const open = (label, primary = true) => h("button", { class: `rs-btn${primary ? " rs-btn-primary" : ""}`, type: "button", onclick: () => finish(ctx) }, label);
  const back = h("button", { class: "rs-btn rs-btn-ghost", type: "button", onclick: () => go(ctx, 2) }, t("firstrun.back"));
  if (!m.report) {
    const waiting = m.online || ctx.info.demo;
    return [
      steps(3),
      h("h1", { class: "display", id: "fr-h" }, t(waiting ? "firstrun.result.waiting_title" : "firstrun.result.none_title")),
      h("p", { class: "lede" }, t(waiting ? "firstrun.result.waiting" : "firstrun.result.none")),
      waiting ? scanView(ctx) : serviceNote(ctx),
      h("div", { class: "fr-actions" }, back, h("span", { class: "rs-spacer" }), open(t("firstrun.result.open"))),
    ];
  }
  const n = m.problems.length;
  const first = fixFirst(ctx);
  const score = m.score?.value;
  return [
    steps(3),
    h("h1", { class: "display", id: "fr-h" }, n ? t("firstrun.result.problems", { n }) : t("firstrun.result.clear_title")),
    h("p", { class: "lede" }, n ? t("firstrun.result.problems_lede") : t("firstrun.result.clear")),
    score != null ? h("p", { class: "rs-muted" }, t("firstrun.result.score", { score })) : null,
    m.scanning ? h("p", { class: "rs-muted", role: "status" }, t("firstrun.result.still_scanning")) : null,
    scanView(ctx),
    first ? h("section", { class: "fr-one", "aria-labelledby": "fr-first-h" },
      h("h2", { id: "fr-first-h" }, t("firstrun.result.first")),
      h("p", { class: "pg-note" }, line(first.level), h("span", {}, h("span", { class: "sr-only" }, levelWord(first.level)), h("b", {}, first.text),
        first.finding?.remediation ? h("small", {}, first.finding.remediation) : null))) : null,
    h("div", { class: "fr-actions" },
      back,
      h("span", { class: "rs-spacer" }),
      first?.finding ? open(t("firstrun.result.overview"), false) : null,
      first?.finding
        ? h("button", { class: "rs-btn rs-btn-primary", type: "button", onclick: () => finish(ctx, "findings", first.finding.key) }, t("firstrun.result.fix"))
        : open(t("firstrun.result.open"))),
  ];
}

export function firstRun(ctx) {
  const m = ctx.m;
  const linux = ctx.info.os === "linux";
  const body = fr.step === 2 ? stepPrivacy(ctx) : fr.step === 3 ? stepResult(ctx) : stepCheck(ctx);
  return h("main", { class: "first", "aria-labelledby": "fr-h" },
    h("header", { class: "fr-top" },
      h("div", { class: "arrival", role: "group", "aria-label": productName() }, brandMark(40),
        h("span", {}, h("b", {}, productName()), h("small", {}, `${ctx.info.host || t("overview.machine")} · ${m.platform?.name || (linux ? "Linux" : "Windows")}`))),
      h("div", { class: "fr-tongue" }, h("span", { id: "fr-lang-l", class: "rs-muted" }, t("settings.language")),
        choice("fr-lang-l", langOptions(), ctx.prefs.lang, (v) => ctx.setPref("lang", v)))),
    h("div", { class: "fr-step", dataset: { key: `fr-step:${fr.step}` } }, body),
    // First run is an endorsement placement. On a splash the AB mark may be at
    // most 40 % of the product mark, which is under its 90 px floor: the brand
    // rule says drop the mark and keep the words.
    h("footer", {}, endorsement(t, openUrl, 0), h("span", { class: "rs-micro" }, t("about.copyright"))));
}
