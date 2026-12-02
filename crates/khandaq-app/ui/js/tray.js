// Tray flyout (Windows, left click on the tray icon): verdict, top fixes,
// what couldn't be checked, Open and Scan now. Same data as the main window.
import { call, errorOf, getState, hideFlyout, onLanguage, onState, showMain, whenFirstState } from "./api.js";
import { brandMark, clear, glyph, h, icon, mono, sev } from "./dom.js";
import { clock } from "./format.js";
import { pick, productName, setDigits, setLang, t } from "./i18n.js";
import { setMotionPref } from "./motion.js";
import { build } from "./model.js";
import { verdictLine } from "./screens/overview.js";

const root = document.getElementById("flyout");
const media = window.matchMedia("(prefers-color-scheme: light)");
let m = build(null);
let info = { os: "windows" };
// The last "Scan now" that failed, until the next one or until a scan runs.
let scanError = null;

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

function render() {
  clear(root);
  const s = m.score;
  const linux = info.os === "linux";
  const head = h("div", { class: "fh" }, brandMark(18), h("span", { class: "title small" }, productName()), h("span", { class: "rs-spacer" }),
    m.online && s ? [verdictLine(s), h("span", { class: "rs-mono small", dir: "ltr" }, String(s.value), h("span", { class: "muted" }, "/100"))]
      : sev("info", t("state.offline")));
  const top = m.problems.filter((f) => f.level !== "info").slice(0, 3);
  const summary = !m.online ? t("tray.offline_summary") : top[0] ? top[0].summary : t("tray.all_clear");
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
    : h("button", { class: "rs-btn rs-btn-primary", type: "button", onclick: () => showMain("overview") }, icon("shield"), t("offline.start"));
  root.append(h("section", { class: "flyout rs-solid", "aria-labelledby": "fly-sum" },
    head,
    h("p", { class: "sum", id: "fly-sum" }, summary),
    scanError ? h("p", { class: "line small fly-err", role: "alert" }, glyph("bad"), h("span", {}, scanError)) : null,
    top.length ? [h("h3", { class: "rs-micro" }, t("tray.top_fixes")),
      h("ul", { class: "plain top" }, top.map((f) => h("li", {},
        h("span", { class: "line" }, glyph(f.level)),
        h("span", { class: "stack" }, h("span", { class: "n" }, f.summary), h("span", { class: "d" }, `${t(`level.${f.level}`)} · ${t(`domain.${f.domain}`)}`)),
        h("button", { class: "rs-btn", type: "button", onclick: () => showMain("findings") }, t("action.see_details")))))]
      : h("div", { class: "top" }),
    h("div", { class: "meta" },
      m.unknown.length ? h("span", { class: "line small" }, glyph("unknown"), t("strip.unchecked", { n: m.unknown.length })) : null,
      m.report ? mono(t("tray.checked", { time: clock(m.report.started_at) }), "tiny muted") : null),
    h("div", { class: "fb" },
      open,
      scan)));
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
