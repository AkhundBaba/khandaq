// First run, in three short steps (session 5B):
//   1. "We'll check this PC": the first scan, live, layer by layer;
//   2. one plain privacy choice (look up known problems online?), with every
//      connection a click away;
//   3. the result, and the one thing to fix first.
// Works with the service stopped (Start protection, 4B) and offline: every
// step has something true to say and a way on. No jargon until step 3 names
// a real problem; each primary button says what happens next.
import { call, openUrl } from "../api.js";
import { brandMark, endorsement, h, icon } from "../dom.js";
import { toast, errorText } from "../flows.js";
import { productName, t } from "../i18n.js";
import { DOMAINS, prioritySummary } from "../model.js";
import { canStartService, levelWord, startButton } from "./common.js";
import { rovingRadio } from "./findings.js";
import { connectionList } from "./privacy.js";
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

const steps = (n) => h("p", { class: "fr-steps tiny", "aria-label": t("firstrun.step_of", { n, total: 3 }) },
  h("span", { "aria-hidden": "true", class: "fr-dots" }, [1, 2, 3].map((i) => h("span", { class: `fr-dot${i === n ? " is-current" : i < n ? " is-done" : ""}` }))),
  h("span", { "aria-hidden": "true" }, t("firstrun.step_of", { n, total: 3 })));

/** The four layers as bands that fill as the scan goes through them. */
function scanView(ctx) {
  const m = ctx.m;
  const states = layerStates(m);
  const progress = m.status?.scan_progress;
  const current = DOMAINS.find((d) => states[d] === "active");
  let bar = null;
  if (m.scanning && progress?.total) {
    // Width through the CSSOM: the page's CSP allows no inline style attributes.
    const fill = h("span", { class: "fill" });
    fill.style.width = `${Math.round((100 * progress.done) / progress.total)}%`;
    bar = h("div", {
      class: "fr-bar", role: "progressbar", "aria-label": t("scan.progress_label"),
      "aria-valuemin": "0", "aria-valuemax": String(progress.total), "aria-valuenow": String(progress.done),
      "aria-valuetext": t("scan.progress_count", { done: progress.done, total: progress.total }),
    }, fill);
  }
  return h("div", { class: "fr-scan" },
    h("ol", { class: "plain fr-strata", "aria-label": t("firstrun.layers") },
      DOMAINS.map((d) => h("li", { class: `fr-band is-${states[d]}`, dataset: { key: `band:${d}` } },
        h("span", { class: "fr-band-name" }, t(`domain.${d}`)),
        h("span", { class: "fr-band-what small muted" }, t(`firstrun.plain.${d}`)),
        h("span", { class: "fr-band-state tiny" }, states[d] === "done" ? icon("check") : null, t(`firstrun.layer_state.${states[d]}`))))),
    bar,
    // One short line per layer change for screen readers, not every check.
    h("p", { class: "sr-only", role: "status", "aria-live": "polite" },
      current && m.scanning ? t("firstrun.now_checking", { layer: t(`domain.${current}`) }) : m.report && !m.scanning ? t("firstrun.check_done") : ""));
}

/** What is true about the service, in one card, with Start protection when it can help. */
function serviceNote(ctx) {
  const m = ctx.m;
  if (m.online || ctx.info.demo) return null;
  if (!m.error) return h("p", { class: "rs-state small", role: "status" }, t("firstrun.connecting"));
  return h("div", { class: "rs-state fr-note stack gap-2" },
    h("p", { class: "small" }, t(m.error.code === "old_agent" ? "firstrun.old_service" : "firstrun.not_running")),
    canStartService(ctx) ? h("div", { class: "line" }, startButton(ctx)) : null);
}

function langPicker(ctx) {
  const group = h("div", { class: "rs-seg", role: "radiogroup", "aria-labelledby": "fr-lang-l" },
    langOptions().map(([v, label, attrs]) => h("button", {
      type: "button", role: "radio", "aria-checked": String(ctx.prefs.lang === v), tabindex: ctx.prefs.lang === v ? "0" : "-1",
      dataset: { key: `seg:fr-lang-l:${v}` }, ...attrs, onclick: () => ctx.setPref("lang", v),
    }, label)));
  rovingRadio(group);
  return h("div", { class: "line gap-3 fr-lang" }, h("span", { id: "fr-lang-l", class: "small muted" }, t("settings.language")), group);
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
    h("h1", { id: "fr-h" }, t("firstrun.check.title")),
    h("p", { class: "lede" }, t("firstrun.check.lede")),
    scanView(ctx),
    serviceNote(ctx),
    h("div", { class: "fr-actions line gap-3" },
      idle ? h("button", { class: "rs-btn", type: "button", onclick: (e) => checkNow(e.currentTarget) }, t("firstrun.check.start")) : null,
      h("span", { class: "rs-spacer" }),
      h("button", { class: "rs-btn rs-btn-primary kq-btn-lg", type: "button", onclick: () => go(ctx, 2) }, t("firstrun.check.next"))),
    langPicker(ctx),
  ];
}

function choice(value, title, body, disabled) {
  return h("label", { class: `mode fr-choice${disabled ? " is-disabled" : ""}`, dataset: { key: `fr-choice:${value}` } },
    h("input", {
      type: "radio", name: "fr-lookup", value, checked: fr.lookup === value, disabled: disabled ? "" : null,
      onchange: () => { fr.lookup = value; },
    }),
    h("span", { class: "stack gap-1" }, h("span", { class: "fr-choice-t" }, title), h("span", { class: "small muted" }, body)));
}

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
  const group = h("div", { class: "stack gap-2", role: "radiogroup", "aria-labelledby": "fr-h" },
    choice("yes", t("firstrun.privacy.yes"), t("firstrun.privacy.yes_body"), !canAllow),
    choice("no", t("firstrun.privacy.no"), t("firstrun.privacy.no_body"), managed));
  group.addEventListener("change", () => { fr.touched = true; ctx.rerender(); });
  const details = h("details", {
    class: "fr-connections", open: fr.connectionsOpen,
    ontoggle: (e) => { fr.connectionsOpen = e.currentTarget.open; if (fr.connectionsOpen) ctx.rerender(); },
  }, h("summary", { class: "kq-link small" }, t("firstrun.privacy.see_all")),
  fr.connectionsOpen ? connectionList(ctx, { toggles: false }) : null);
  return [
    steps(2),
    h("h1", { id: "fr-h" }, t("firstrun.privacy.title")),
    h("p", { class: "lede" }, t("firstrun.privacy.lede")),
    managed ? h("p", { class: "rs-state small" }, t("firstrun.privacy.managed")) : group,
    !m.online && !managed ? h("p", { class: "tiny muted" }, t("firstrun.privacy.later")) : null,
    h("p", { class: "tiny muted" }, t("firstrun.privacy.change_later")),
    details,
    h("div", { class: "fr-actions line gap-3" },
      h("button", { class: "rs-btn rs-btn-ghost", type: "button", onclick: () => go(ctx, 1) }, t("firstrun.back")),
      h("span", { class: "rs-spacer" }),
      h("button", { class: "rs-btn rs-btn-primary kq-btn-lg", type: "button", disabled: fr.saving, "aria-busy": fr.saving ? "true" : null, onclick: () => saveChoice(ctx) },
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
  const open = (label, primary = true) => h("button", { class: `rs-btn${primary ? " rs-btn-primary kq-btn-lg" : ""}`, type: "button", onclick: () => finish(ctx) }, label);
  const back = h("button", { class: "rs-btn rs-btn-ghost", type: "button", onclick: () => go(ctx, 2) }, t("firstrun.back"));
  if (!m.report) {
    const waiting = m.online || ctx.info.demo;
    return [
      steps(3),
      h("h1", { id: "fr-h" }, t(waiting ? "firstrun.result.waiting_title" : "firstrun.result.none_title")),
      h("p", { class: "lede" }, t(waiting ? "firstrun.result.waiting" : "firstrun.result.none")),
      waiting ? scanView(ctx) : serviceNote(ctx),
      h("div", { class: "fr-actions line gap-3" }, back, h("span", { class: "rs-spacer" }), open(t("firstrun.result.open"))),
    ];
  }
  const n = m.problems.length;
  const first = fixFirst(ctx);
  const score = m.score?.value;
  return [
    steps(3),
    h("h1", { id: "fr-h" }, n ? t("firstrun.result.problems", { n }) : t("firstrun.result.clear_title")),
    h("p", { class: "lede" }, n ? t("firstrun.result.problems_lede") : t("firstrun.result.clear")),
    score != null ? h("p", { class: "small muted" }, t("firstrun.result.score", { score })) : null,
    m.scanning ? h("p", { class: "tiny muted", role: "status" }, t("firstrun.result.still_scanning")) : null,
    first ? h("section", { class: "kq-card card-pad fr-first stack gap-2", "aria-labelledby": "fr-first-h" },
      h("h2", { class: "title small", id: "fr-first-h" }, t("firstrun.result.first")),
      h("p", { class: "line gap-2" }, h("span", { class: `kq-g ${first.level}`, "aria-hidden": "true" }), h("span", { class: "sr-only" }, levelWord(first.level)), h("span", { class: "fr-first-t" }, first.text)),
      first.finding?.remediation ? h("p", { class: "small muted" }, first.finding.remediation) : null) : null,
    h("div", { class: "fr-actions line gap-3" },
      back,
      h("span", { class: "rs-spacer" }),
      first?.finding ? open(t("firstrun.result.overview"), false) : null,
      first?.finding
        ? h("button", { class: "rs-btn rs-btn-primary kq-btn-lg", type: "button", onclick: () => finish(ctx, "findings", first.finding.key) }, t("firstrun.result.fix"))
        : open(t("firstrun.result.open"))),
  ];
}

export function firstRun(ctx) {
  const m = ctx.m;
  const linux = ctx.info.os === "linux";
  const body = fr.step === 2 ? stepPrivacy(ctx) : fr.step === 3 ? stepResult(ctx) : stepCheck(ctx);
  return h("main", { class: "firstrun fr", "aria-labelledby": "fr-h" },
    h("section", { class: "arrival", "aria-label": productName() },
      brandMark(96),
      h("p", { class: "fr-name" }, productName()),
      h("p", { class: "promise" }, t("firstrun.promise")),
      h("p", { class: "rs-mono machine" }, `${ctx.info.host || t("overview.machine")} · ${m.platform?.name || (linux ? "Linux" : "Windows")}`)),
    h("div", { class: "setup fr-step", dataset: { key: `fr-step:${fr.step}` } }, body),
    // First run is an endorsement placement. On a splash the AB mark may be at
    // most 40 % of the product mark (96 px here, so 38 px), which is under its
    // 90 px floor: brand rule says drop the mark and keep the words.
    h("footer", { class: "firstrun-credit" }, endorsement(t, openUrl, 0), h("span", { class: "tiny muted" }, t("about.copyright"))));
}
