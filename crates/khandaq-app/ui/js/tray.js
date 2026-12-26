// Tray flyout (Windows, left click on the tray icon): the score in the light of
// its verdict, the next step, what couldn't be checked, Open and Scan now. Same
// data as the main window. Styles: ui/css/pages.css.
import { call, errorOf, getState, hideFlyout, onLanguage, onState, showMain, whenFirstState } from "./api.js";
import { brandMark, clear, h, icon } from "./dom.js";
import { clock } from "./format.js";
import { pick, productName, setDigits, setLang, t } from "./i18n.js";
import { setMotionPref } from "./motion.js";
import { build, headline, markOf, toneOf } from "./model.js";
import { line } from "./parts.js";
import { verdictLine } from "./screens/overview.js";

const root = document.getElementById("flyout");
const media = window.matchMedia("(prefers-color-scheme: light)");
let m = build(null);
let info = { os: "windows" };
// The last "Scan now" that failed, until the next one or until a scan runs.
let scanError = null;
// The agent's ranking of what to fix first (as Home shows it), and the snapshot it is for.
let ranked = { for: null, ids: [] };

function prefs() {
  try { return JSON.parse(localStorage.getItem("kq.prefs") || "{}"); } catch { return {}; }
}

/** Theme, digits and motion as chosen in the main window's Settings (same storage). */
function applyPrefs() {
  const p = prefs();
  const theme = p.theme || "system";
  const light = theme === "light" || (theme === "system" && media.matches);
  document.documentElement.classList.toggle("pearl", light);
  document.documentElement.style.colorScheme = light ? "light" : "dark";
  setDigits(p.digits === "eastern");
  setMotionPref(p.motion);
}

/** Asks for the ranking once per snapshot; until it is here the worst problem comes first. */
function rank() {
  const stamp = m.receivedAt || null;
  if (!m.online || ranked.for === stamp) return;
  ranked.for = stamp;
  call({ cmd: "insights" }).then((i) => {
    if (ranked.for !== stamp) return;
    ranked.ids = (i?.priorities || []).map((p) => p.check_id);
    render();
  }, () => { ranked.ids = []; });
}

/** The main window at this problem (src/links.rs). */
const openProblem = (f) => showMain(`problems/${f.check_id}~${markOf(f)}`);

function render() {
  rank();
  document.documentElement.dataset.tone = toneOf(m);
  clear(root);
  const s = m.score;
  const place = (f) => { const i = ranked.ids.indexOf(f.check_id); return i < 0 ? Infinity : i; };
  const problems = m.problems.filter((f) => f.level !== "info");
  const first = problems.reduce((a, f) => (a && place(a) <= place(f) ? a : f), null);
  // One row a check: three programs without support are one thing to do.
  const rest = [...new Map(problems.toReversed().map((f) => [f.check_id, f])).values()].filter((f) => f.check_id !== first?.check_id)
    .sort((a, b) => place(a) - place(b)).slice(0, 2);
  if (m.scanning) scanError = null;
  const scan = h("button", { class: "rs-btn", type: "button", disabled: !m.online || m.scanning,
    title: !m.online ? t("scan.disabled_offline") : m.scanning ? t("scan.disabled_running") : null }, icon("scan"), m.scanning ? t("scan.running") : t("action.scan_now"));
  scan.addEventListener("click", async () => {
    scan.disabled = true;
    scanError = null;
    try {
      await call({ cmd: "scan_now" });
    } catch (e) {
      const err = errorOf(e);
      scanError = t(`error.${err.code}`, { message: err.message });
      render();
    }
  });
  // Service down: the main window's overview has "Start protection" (it asks
  // for administrator approval, which would hide this flyout mid-way).
  const open = m.online || !m.error || m.error.code === "old_agent"
    ? h("button", { class: "rs-btn rs-btn-primary", type: "button", onclick: () => showMain(null) }, t("tray.open"))
    : h("button", { class: "rs-btn rs-btn-primary", type: "button", onclick: () => showMain("overview") }, icon("power"), t("offline.start"));
  root.append(h("section", { class: "fly", "aria-labelledby": "fly-h" },
    h("header", {}, brandMark(18), h("h1", { id: "fly-h" }, productName()),
      m.report ? h("small", {}, t("tray.checked", { time: clock(m.report.started_at) })) : null),
    h("div", { class: "fly-score" },
      m.online && s ? [h("span", { class: "n" }, String(s.value)), h("span", { class: "rs-muted", dir: "ltr" }, "/ 100"), verdictLine(s)] : h("b", {}, t("state.offline"))),
    scanError ? h("p", { class: "pg-note", role: "alert" }, line("bad"), h("span", {}, scanError)) : null,
    h("div", { class: "fly-next" },
      first && m.online ? [h("h2", {}, t("firstrun.result.first")), h("p", { class: "next" }, headline(first)), h("button", { class: "link", type: "button", onclick: () => openProblem(first) }, t("overview.next_best_go"), icon("arrow", true))]
        : h("p", { class: "next" }, t(m.online ? "tray.all_clear" : "tray.offline_summary")),
      m.online && rest.length ? h("ul", { class: "rows" }, rest.map((f) => h("li", { class: "row" }, line(f.level),
        h("span", { class: "grow" }, h("button", { class: "link t", type: "button", onclick: () => openProblem(f) }, headline(f)), h("small", {}, `${t(`level.${f.level}`)} · ${t(`domain.${f.domain}`)}`))))) : null,
      m.unknown.length ? h("p", { class: "pg-note" }, line("unknown"), h("button", { class: "link", type: "button", onclick: () => showMain("findings/unknown") }, t("strip.unchecked", { n: m.unknownChecks }))) : null),
    h("footer", {}, open, scan)));
}

async function boot() {
  const p = prefs();
  if (window.__TAURI__) info = await window.__TAURI__.core.invoke("app_info");
  await setLang(pick(p.lang || info?.lang));
  applyPrefs();
  media.addEventListener("change", applyPrefs);
  window.addEventListener("focus", () => { applyPrefs(); render(); });
  document.addEventListener("keydown", (e) => { if (e.key === "Escape") hideFlyout(); });
  onLanguage(async (lang) => { await setLang(lang); render(); });
  onState((s) => { m = build(s); render(); });
  const initial = await getState();
  m = build(initial);
  render();
  whenFirstState(initial, (s) => { m = build(s); render(); });
}

boot();
