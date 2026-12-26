// Main window: side rail, top strip, the sections, first run. State arrives from
// Rust as `kq:state` snapshots; a snapshot that says nothing new is ignored.
// Screens are built from the model each time, but only the regions whose
// build changed replace what is on screen, and focus, caret, typed text, open
// <details> and scroll carry over by key (dom.js), so a redraw is invisible.
// Entry motion plays on navigation only.
import { appInfo, call, getState, inTauri, onNavigate, whenFirstState, onState, setLanguage } from "./api.js";
import { brandMark, clear, glyph, h, icon, loadEndorsement, mono, nameLists, redraw } from "./dom.js";
import { announce, errorText, mountLayer, toast } from "./flows.js";
import { dragRegion, mountFrame, relabel } from "./frame.js";
import { captureLeaving, countUp, indeterminate, playLeaving, safeMoment, setMotionPref, transition } from "./motion.js";
import { bannerStack, noticeBell, observe } from "./notices.js";
import { setSoundPref, setSoundVolume } from "./sound.js";
import { ago, clock, isStale, setCalendar } from "./format.js";
import { LANGS, pick, productName, setDigits, setLang, t } from "./i18n.js";
import { build, checkTitle, fullScan, localAction, markOf, questionOf, toneOf } from "./model.js";
import { about } from "./screens/about.js";
import { findings } from "./screens/findings.js";
import { firstRun } from "./screens/firstrun.js";
import { history } from "./screens/history.js";
import { mountHome, overview } from "./screens/overview.js";
import { privacy } from "./screens/privacy.js";
import { devices, remote } from "./screens/sections.js";
import { protection } from "./screens/protection.js";
import { updates } from "./screens/updates.js";
import { expert } from "./screens/expert.js";
import { triage } from "./screens/triage.js";
import { openSettings, settings } from "./screens/settings.js";
import { licenceStrip } from "./screens/licence.js";
import { canStartService, sayAgain, startButton } from "./screens/common.js";
import { navKey, railSections, readPrefs } from "./mode.js";

const SECTIONS = [
  ["overview", "overview", overview],
  ["findings", "findings", findings],
  ["expert", "expert", expert],
  ["protection", "protection", protection],
  ["updates", "updates", updates],
  ["devices", "devices", devices],
  ["remote", "remote", remote],
  ["history", "history", history],
  ["settings", "settings", settings],
];
// Reached from Settings and the tray menu, not from the rail.
const PAGES = [...SECTIONS, ["about", "info", about], ["triage", "alert", triage], ["privacy", "privacy", privacy]];

// Per-viewer conveniences only; the agent holds everything that matters.
function loadPrefs() {
  // lang: null until chosen; boot() then takes the system's (app_info.lang).
  const defaults = { lang: null, theme: "system", digits: "latin", calendar: "solar", firstRunDone: false, sound: "important", soundVolume: 70, motion: "system" };
  // Simple mode for a new install; an upgrade keeps the full UI (mode.js).
  return readPrefs(defaults);
}

/** The rail as the current mode shows it. */
const shownSections = () => railSections(SECTIONS, ctx.prefs.mode);

const ctx = {
  info: null,
  snapshot: null,
  m: build(null),
  prefs: loadPrefs(),
  route: { section: "overview" },
  ui: {},
  actions: new Map(),
  audit: [],
  auditError: null,
  events: [],
  // The agent's `insights` answer; null when it cannot give one (older agent).
  insights: null,
  user: "",
};

const root = document.getElementById("app");
const media = window.matchMedia("(prefers-color-scheme: light)");

function applyTheme() {
  const light = ctx.prefs.theme === "light" || (ctx.prefs.theme === "system" && media.matches);
  document.documentElement.classList.toggle("pearl", light);
  document.documentElement.style.colorScheme = light ? "light" : "dark";
}

ctx.setPref = async (key, value, redraw = true) => {
  ctx.prefs[key] = value;
  try { localStorage.setItem("kq.prefs", JSON.stringify(ctx.prefs)); } catch { /* private mode: keep in memory */ }
  if (key === "lang") {
    await setLang(value);
    setLanguage(value);
    // Summaries are resolved when the model is built.
    ctx.m = build(ctx.snapshot);
  }
  if (key === "theme") applyTheme();
  if (key === "digits") setDigits(value === "eastern");
  if (key === "calendar") setCalendar(value);
  if (key === "sound") setSoundPref(value);
  if (key === "soundVolume") setSoundVolume(value);
  if (key === "motion") setMotionPref(value);
  if (key === "mode") {
    // The page someone is on stays; the rail and the details change.
    if (redraw) render({ focusKey: `seg:s-mode:${value}` });
    return;
  }
  if (redraw) render();
};

/** `key`: the one thing on that page to open or go to. `only`: refs (model.js) of the problems Problems shows by themselves. */
ctx.nav = (section, key = null, domain, only = null) => {
  ctx.route = { section, key, ...(domain !== undefined ? { domain } : {}) };
  ctx.target = { key, reached: false };
  (ctx.ui.findings ||= { domain: null, key: null }).only = only && { refs: only, reached: false };
  transition(() => render({ focusMain: true, nav: true }));
};

/** Opens exactly the problems a notice, a toast or a list names. The agent's news about itself is in Settings, a frozen program in Protection. */
ctx.openProblems = (refs) => {
  if (refs.every((r) => r.check_id === "agent.update")) return openSettings(ctx, "updates");
  const question = questionOf(ctx.m, ctx.events, refs);
  return question ? ctx.nav("protection", question) : ctx.nav("findings", null, undefined, refs);
};

ctx.rerender = (opts) => render(opts);
// After a change: redraw from the latest snapshot now; the poller pushes the
// agent's next one as soon as it has it.
ctx.refresh = async () => {
  ctx.m = build(await getState());
  await loadSide();
  render();
};
ctx.checkedAt = () => (ctx.m.report ? clock(ctx.m.report.started_at) : "—");

/** Actions, audit log and monitor events: fetched when the snapshot changes. */
async function loadSide() {
  if (!ctx.m.online) return;
  const [actions, audit, events, insights] = await Promise.allSettled([
    call({ cmd: "list_actions" }),
    call({ cmd: "audit_log", limit: 100 }),
    call({ cmd: "recent_events", limit: 100 }),
    call({ cmd: "insights" }),
  ]);
  ctx.insights = insights.status === "fulfilled" ? insights.value : null;
  if (actions.status === "fulfilled") ctx.actions = new Map(actions.value.map((a) => [a.id, localAction(a)]));
  ctx.audit = audit.status === "fulfilled" ? audit.value : [];
  ctx.auditError = audit.status === "rejected" ? errorText(audit.reason) : null;
  ctx.events = events.status === "fulfilled" ? events.value : [];
  if (!ctx.sideLoaded && ctx.route.section === "history") announce(t("history.loaded"));
  ctx.sideLoaded = true;
}

async function scanNow(btn = null) {
  if (btn) btn.disabled = true;
  try {
    await call({ cmd: "scan_now" });
    ctx.scanRequested = true;
    toast(t("scan.queued"), "info");
  } catch (e) {
    toast(errorText(e), "bad");
  }
  if (btn) btn.disabled = false;
}
ctx.scanNow = scanNow;

/** The strip over the page: the window's drag area, what is out of the ordinary, and the bell. */
function topbar() {
  const m = ctx.m;
  const p = m.platform;
  const stale = isStale(m);
  const licence = licenceStrip(ctx);
  let strip = null;
  if (ctx.info.demo && m.online) {
    strip = h("span", { class: "rs-strip banner-demo" }, glyph("info"), t("state.demo"));
  } else if (!m.online) {
    strip = h("button", { class: "rs-strip rs-strip-alert", type: "button", onclick: () => ctx.nav("overview") }, glyph("warn"),
      // When the agent last scanned, as the "Last scan" line says it: never when the app last polled.
      m.report ? t("state.offline_last", { ago: ago(m.report.started_at) }) : t("state.offline"));
  } else if (licence) {
    strip = licence;
  } else if (m.unknown.length) {
    strip = h("button", { class: "rs-strip", type: "button", onclick: () => { ctx.ui.findings = { filter: "unknown" }; ctx.nav("findings"); } },
      glyph("unknown"), t("strip.unchecked", { n: m.unknownChecks }));
  }
  const progress = m.status?.scan_progress;
  let checked = null;
  if (m.scanning && progress) {
    checked = h("span", { class: "checked" }, t("scan.progress", { title: checkTitle(progress.current_check, progress.current_title || progress.current_check || "…", p?.family) }));
  } else if (stale && m.report && m.online) {
    checked = h("span", { class: "checked" }, glyph("warn"), " ", t("topbar.stale", { ago: ago(m.report.started_at) }));
  }
  // Home has the start button itself then (screens/overview.js).
  const onStart = canStartService(ctx) && ctx.route.section === "overview";
  const desk = h("span", { class: "desk" }, `${ctx.info.host || t("overview.machine")} · ${p ? p.name : ctx.info.os === "linux" ? "Linux" : "Windows"}`);
  const spacer = h("div", { class: "rs-spacer" });
  const header = h("header", { class: "topbar" }, desk, spacer, checked, strip, onStart ? null : startButton(ctx), noticeBell(ctx));
  dragRegion(header, desk, spacer, checked);
  return header;
}

/** Scan now. While a scan runs it counts the checks, with the real progress along its lower edge. */
function scanControl() {
  const m = ctx.m;
  const progress = m.status?.scan_progress;
  // A disabled button says why, to everyone (title) and to screen readers.
  const why = !m.online ? t("scan.disabled_offline") : m.scanning ? t("scan.disabled_running") : null;
  const word = !m.scanning ? t("action.scan_now") : progress?.total ? t("scan.progress_count", { done: progress.done, total: progress.total }) : t("scan.running");
  const btn = h("button", { class: `rs-btn rs-btn-primary${m.online ? "" : " off"}`, type: "button", disabled: !!why, title: why || word, "aria-describedby": why ? "scan-why" : null, dataset: { key: "scan" } },
    icon("scan"), h("span", { class: "rail-label" }, word));
  btn.addEventListener("click", () => scanNow(btn));
  return h("div", { class: "scan" }, btn, scanBar(progress, m.scanning), why ? h("span", { id: "scan-why", class: "sr-only" }, why) : null);
}

/**
 * The scan's real progress as a line along Scan now's lower edge. It
 * moves from where it last was, so it glides instead of jumping back to 0 on
 * every redraw. Until the agent reports done/total, a scan that is running
 * shows the indeterminate band (motion.js).
 */
function scanBar(progress, scanning) {
  if (!scanning || !progress?.total) {
    ctx.scanPct = null;
    return scanning ? indeterminate(t("scan.progress_label"), "scanbar") : null;
  }
  const pct = Math.round((100 * progress.done) / progress.total);
  const fill = h("span", { class: "fill" });
  const bar = h("div", {
    class: "scanbar", role: "progressbar", "aria-label": t("scan.progress_label"),
    "aria-valuemin": "0", "aria-valuemax": String(progress.total), "aria-valuenow": String(progress.done),
    "aria-valuetext": t("scan.progress_count", { done: progress.done, total: progress.total }),
  }, fill);
  fill.style.width = `${ctx.scanPct ?? pct}%`;
  ctx.scanPct = pct;
  requestAnimationFrame(() => { void fill.offsetWidth; fill.style.width = `${pct}%`; });
  return bar;
}

/** The score, its word and when the last scan was; dashes while there is nothing true to say. */
function mini() {
  const m = ctx.m;
  const known = m.online && m.score && !fullScan(m);
  const word = !m.online ? t("verdict.offline") : fullScan(m) ? t("scan.running") : m.score ? t(`verdict.${m.score.verdict}`) : t("na.privacy.title");
  const when = !m.report ? null : isStale(m) ? t("topbar.stale", { ago: ago(m.report.started_at) }) : t("topbar.checked", { time: clock(m.report.started_at) });
  return h("a", { href: "#overview", class: "mini", title: [word, when].filter(Boolean).join(" · "), onclick: (e) => { e.preventDefault(); ctx.nav("overview"); } },
    h("b", { dir: "ltr" }, known ? String(m.score.value) : "–"),
    h("span", { class: "mini-text" }, word, when ? h("small", {}, when) : null));
}

/** Light or dark in one press. "Follow system" stays in Settings. */
function themeButton() {
  const next = document.documentElement.classList.contains("pearl") ? "dark" : "light";
  const word = t(`settings.theme_${next}`);
  return h("button", { type: "button", dataset: { key: "theme" }, title: `${t("settings.theme")}: ${word}`, "aria-label": `${t("settings.theme")}: ${word}`,
    onclick: () => ctx.setPref("theme", next) }, icon(next === "dark" ? "moon" : "sun"), h("span", { class: "rail-label" }, word));
}

function rail() {
  const link = (id, ico, label, keys) => h("a", {
    href: `#${id}`, "aria-current": ctx.route.section === id || (id === "settings" && ctx.route.section === "privacy") ? "page" : null, dataset: { section: id },
    "aria-keyshortcuts": keys, title: keys ? `${label} (${keys})` : label,
    onclick: (e) => { e.preventDefault(); ctx.nav(id); },
  }, icon(ico), h("span", { class: "rail-label" }, label),
  id === "findings" && ctx.m.problems.length ? h("span", { class: "rs-count", "aria-label": t("nav.count", { n: ctx.m.problems.length }) }, String(ctx.m.problems.length)) : null);
  const brand = h("div", { class: "brand" }, brandMark(24), h("span", { class: "name" }, productName()));
  dragRegion(brand);
  const nav = h("nav", { "aria-label": t("nav.sections") },
    // Alt+1..9 count the sections as shown.
    shownSections().map(([id, ico], i) => link(id, ico, t(navKey(id, ctx.prefs.mode)), `Alt+${i + 1}`)));
  nav.addEventListener("keydown", (e) => {
    if (e.key !== "ArrowDown" && e.key !== "ArrowUp") return;
    const links = [...nav.querySelectorAll("a")];
    const i = links.indexOf(document.activeElement);
    const next = links[(i + (e.key === "ArrowDown" ? 1 : -1) + links.length) % links.length];
    e.preventDefault();
    next.focus();
  });
  return h("div", { class: `rail${ctx.prefs.mode === "expert" ? " many" : ""}` }, brand, scanControl(), nav,
    h("div", { class: "foot" }, mini(), h("div", { class: "tools" }, themeButton(), link("about", "info", t("settings.about"), null))));
}

// Scrolling panes whose position survives a redraw of the same screen.
const SCROLLERS = ".page, .rs-list, .detail, .nlist, .rail";

// What is on screen: the regions as drawn (dom.js redraw).
let shell = null;

/**
 * Draws the current screen. Each region (top bar, rail, page; or the first
 * run) is built afresh, but replaces the one on screen only when it differs
 * from the last build, and what the person had in a replaced region (focus,
 * caret, typed text, open sections, scroll) is carried over by key. So a
 * snapshot or the minute tick that changes nothing visible changes nothing.
 *
 * opts.nav: a new screen (entry motion, focus to its heading, no carry-over);
 * opts.focusMain / focusKey / focusId: where focus goes instead of where it was.
 */
function render(opts = {}) {
  ctx.user = ctx.user || ctx.info.user || "";
  // The verdict's light (css/tokens.css), on every page.
  document.documentElement.dataset.tone = ctx.prefs.firstRunDone ? toneOf(ctx.m) : "";
  let mode;
  let fresh;
  if (!ctx.prefs.firstRunDone) {
    mode = "first";
    fresh = { first: firstRun(ctx) };
    document.title = productName();
  } else {
    mode = "main";
    const section = PAGES.find(([id]) => id === ctx.route.section) || SECTIONS[0];
    // The page is the window's <main> landmark, unless the screen draws its own.
    const page = section[2](ctx);
    const own = [page].flat().some((n) => n?.nodeType === 1 && (n.matches("main") || n.querySelector("main")));
    const view = h(own ? "div" : "main", { class: `view${opts.nav ? " enter" : ""}`, id: "view" }, bannerStack(ctx), page);
    fresh = { top: topbar(), rail: rail(), view };
    document.title = section[0] === "about" ? t("about.title") : `${productName()} · ${t(navKey(section[0], ctx.prefs.mode))}`;
    ctx.route = { section: section[0] };
  }

  const frame = (f) => {
    if (mode === "first") return h("div", { class: "app" }, skipLink(), f.first);
    // The plan panel's layer lives as long as the shell, not one draw.
    const layer = h("div", { id: "layer", hidden: true });
    mountLayer(layer);
    return h("div", { class: "app" }, skipLink(), f.rail, h("div", { class: "main" }, f.top, h("div", { class: "app-row" }, f.view, layer)));
  };
  // A fixed problem's row folds away (motion.js): only for a new snapshot.
  const leave = opts.leaving ? rowLeaves(opts.leaving) : null;
  const captured = leave ? captureLeaving(root, leave.before) : [];
  const focus = () => {
    if (opts.focusMain) {
      const h1 = root.querySelector("h1[tabindex], h1");
      if (h1 && !h1.hasAttribute("tabindex")) h1.setAttribute("tabindex", "-1");
      return h1;
    }
    if (opts.focusKey) return root.querySelector(`[data-key="${CSS.escape(opts.focusKey)}"]`);
    return opts.focusId ? document.getElementById(opts.focusId) : null;
  };
  let replaced;
  ({ shell, replaced } = redraw(root, shell, {
    mode, fresh, frame, force: opts.nav ? ["view"] : [], scrollers: SCROLLERS,
    carry: !opts.nav, focus, scrollIntoView: !!opts.focusMain,
  }));
  if (replaced.length) nameLists(root);
  // The four lines: the live canvas moves into the new page (screens/overview.js).
  mountHome(ctx, root, replaced.includes("view"));
  if (leave) playLeaving(root, captured, leave.after);
  relabel();

  // The score counts from the value shown before, never from 0.
  const score = ctx.m.score?.value ?? null;
  if (replaced.includes("view")) {
    const scoreEl = root.querySelector(".kq-score");
    if (scoreEl && ctx.m.online && score != null && ctx.shownScore != null && ctx.shownScore !== score) countUp(scoreEl, ctx.shownScore, score);
  }
  if (score != null) ctx.shownScore = score;
}

/**
 * "Skip to main content": the first stop for the keyboard. It moves focus to
 * the page's heading (or the <main> landmark itself), past the top bar and rail.
 */
function skipLink() {
  return h("a", {
    class: "skip-link", href: "#view",
    onclick: (e) => {
      e.preventDefault();
      const main = root.querySelector("main");
      const target = main?.querySelector("h1") || main;
      if (!target) return;
      if (!target.hasAttribute("tabindex")) target.setAttribute("tabindex", "-1");
      target.focus();
    },
  }, t("a11y.skip"));
}

// A finding's identity across snapshots (its `key` is its position).
const identity = (f) => `${f.check_id}|${f.evidence?.subject ?? ""}`;

/** Which finding rows are leaving because the problem went away, between `prev` and the model now. */
function rowLeaves(prev) {
  const selector = ".f-row[data-key]";
  const before = new Map(prev.findings.map((f) => [f.key, identity(f)]));
  const after = new Map(ctx.m.findings.map((f) => [f.key, identity(f)]));
  const was = new Set(prev.problems.map(identity));
  const still = new Set(ctx.m.problems.map(identity));
  return {
    before: { selector, id: (el) => before.get(el.dataset.key), leaving: (el) => { const i = before.get(el.dataset.key); return was.has(i) && !still.has(i); } },
    after: { selector, id: (el) => after.get(el.dataset.key) },
  };
}

// The last snapshot drawn, without its receive times: a snapshot that says
// the same again (the poller, the first-state retry) changes nothing.
let lastSnapshot = null;
const sameness = (s) => JSON.stringify({ ...s, received_at: !!s?.received_at, polled_at: null });

async function onSnapshot(snapshot) {
  const same = sameness(snapshot);
  if (same === lastSnapshot) return;
  lastSnapshot = same;
  const prev = ctx.m;
  ctx.snapshot = snapshot;
  ctx.m = build(snapshot);
  // An open row stays with its problem: `key` is only a place in one report.
  const open = ctx.ui.findings && prev.byKey(ctx.ui.findings.key);
  if (open) ctx.ui.findings.key = ctx.m.findings.find((f) => f.check_id === open.check_id && markOf(f) === markOf(open))?.key ?? open.key;
  observe(ctx, prev, ctx.m);
  await loadSide();
  if (!quiet()) render({ leaving: prev });
  sayAgain(ctx);
  // The verdict just turned safe: a calm moment (motion.js). Not on start-up.
  if (prev.score && prev.score.verdict !== "safe" && ctx.m.score?.verdict === "safe") safeMoment();
}

// Don't redraw under an open dialog or plan panel, or while the person is
// selecting text: it would lose their place. The next snapshot catches up.
function quiet() {
  if (document.querySelector("dialog[open]") || document.getElementById("layer")?.hidden === false) return true;
  const sel = document.getSelection();
  return !!sel && !sel.isCollapsed && root.contains(sel.anchorNode);
}

/** Where a toast or tray link asks to go (src/links.rs). */
function follow(target) {
  if (!target || !ctx.prefs.firstRunDone) return;
  if (typeof target === "string") return ctx.nav(target);
  if (target.kind === "section") return ctx.nav(target.section);
  if (target.kind === "findings") {
    ctx.ui.findings = { filter: target.filter, domain: null, key: null };
    return ctx.nav("findings");
  }
  if (target.kind === "problems") ctx.openProblems(target.items);
}

async function boot() {
  ctx.info = await appInfo();
  ctx.user = ctx.info.user;
  ctx.prefs.lang = pick(ctx.prefs.lang || ctx.info.lang);
  setDigits(ctx.prefs.digits === "eastern");
  setCalendar(ctx.prefs.calendar);
  await Promise.all([setLang(ctx.prefs.lang), loadEndorsement()]);
  setLanguage(ctx.prefs.lang);
  applyTheme();
  setSoundPref(ctx.prefs.sound);
  setSoundVolume(ctx.prefs.soundVolume);
  setMotionPref(ctx.prefs.motion);
  media.addEventListener("change", () => { applyTheme(); if (!quiet()) render(); });
  await mountFrame(ctx.info);
  onState(onSnapshot);
  onNavigate(follow);
  // Keyboard: Alt+1..9 jumps to a section, numbered as the rail shows them.
  document.addEventListener("keydown", (e) => {
    // "/" goes to the page's find box, unless something is being typed.
    const find = e.key === "/" && !e.ctrlKey && !e.metaKey && !e.target.closest?.("input, textarea, select, [contenteditable], dialog") ? document.getElementById("find") : null;
    if (find) {
      e.preventDefault();
      find.focus();
      return;
    }
    const target = e.altKey && e.key >= "1" && e.key <= "9" && ctx.prefs.firstRunDone ? shownSections()[Number(e.key) - 1] : null;
    if (target) {
      e.preventDefault();
      ctx.nav(target[0]);
    }
  });
  // Relative times ("3 h ago") age without a new snapshot.
  setInterval(() => { if (!quiet()) render(); }, 60000);
  const initial = await getState();
  if (location.hash.length > 1) {
    // "#findings", "#findings/ps", "#firstrun": a starting screen for review and
    // screenshots (`--section`). Not saved to the person's preferences.
    const [section, extra] = location.hash.slice(1).split("/");
    ctx.route = { section };
    ctx.prefs.firstRunDone = section !== "firstrun";
    if (LANGS.some(([code]) => code === extra)) {
      ctx.prefs.lang = extra;
      await setLang(extra);
      setLanguage(extra);
    }
  }
  await onSnapshot(initial);
  render();
  whenFirstState(initial, onSnapshot);
  if (inTauri) follow(await window.__TAURI__.core.invoke("take_pending_link"));
}

boot().catch((e) => {
  clear(root);
  root.append(h("div", { class: "rs-state empty" }, mono(String(e?.message || e))));
});
