// The app's screenshots in docs/screenshots/: every screen in English, Pashto and
// Dari, dark and light, with the built-in demo data ("free for personal use").
// The app (1280 x 768) sits under a drawn window title bar (the real frame only
// exists in the Tauri app) on a 1360 x 880 canvas, at device scale 1.
//
//   node tools/screenshots.mjs [--out <dir>] [--only <screen>,...] [--langs en,ps,fa-AF] [--themes dark,light]
//
// Needs Node 22+ and Edge or Chrome (set CHROME=<path> to choose). No packages.
// Pashto and Dari are set in the licensed Bahij TheSansArabic: the tool serves
// ui/fonts/licensed/ (or KHANDAQ_LICENSED_FONTS_DIR) and refuses to take ps or
// fa-AF shots without it, rather than shoot them in a fallback face.
//
// While shooting it reports anything in the top bar that is cut off (an
// ellipsis), and any page that scrolls sideways.
import { spawn } from "node:child_process";
import { createServer } from "node:http";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const args = process.argv.slice(2);
const opt = (name, def) => (args.includes(name) ? args[args.indexOf(name) + 1] : def);
const out = path.resolve(opt("--out", path.join(root, "docs", "screenshots")));
const langs = opt("--langs", "en,ps,fa-AF").split(",");
const themes = opt("--themes", "dark,light").split(",");
const only = opt("--only", null)?.split(",");

// [file stem, mode, hash section, expert tab to click]
const SCREENS = [
  ["overview", "simple", "overview"],
  ["findings", "simple", "findings"],
  ["protection", "simple", "protection"],
  ["updates", "simple", "updates"],
  ["settings", "simple", "settings"],
  ["firstrun", "simple", "firstrun"],
  ["privacy", "simple", "privacy"],
  ["about", "simple", "about"],
  ["expert-overview", "expert", "overview"],
  ["expert-fix-first", "expert", "expert", "priorities"],
  ["expert-essential-eight", "expert", "expert", "e8"],
  ["expert-frameworks", "expert", "expert", "frameworks"],
  ["expert-hardening", "expert", "expert", "harden"],
  ["expert-triage", "expert", "triage"],
  ["devices", "expert", "devices"],
  ["remote", "expert", "remote"],
  ["history", "expert", "history"],
].filter(([stem]) => !only || only.includes(stem));

const licensedDir = process.env.KHANDAQ_LICENSED_FONTS_DIR || path.join(root, "ui", "fonts", "licensed");
const bahij = existsSync(path.join(licensedDir, "BahijTheSansArabic-Plain.woff2"));
if (!bahij && langs.some((l) => l !== "en")) {
  console.error(`Bahij TheSansArabic not found in ${licensedDir}: Pashto and Dari need it.\nSet KHANDAQ_LICENSED_FONTS_DIR, or pass --langs en.`);
  process.exit(2);
}

const browser = [process.env.CHROME, "C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe", "C:/Program Files/Google/Chrome/Application/chrome.exe",
  "/usr/bin/google-chrome", "/usr/bin/chromium", "/usr/bin/chromium-browser", "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"].find((p) => p && existsSync(p));
if (!browser) { console.error("No Chrome or Edge found; set CHROME."); process.exit(2); }

const MARK = readFileSync(path.join(root, "ui", "js", "dom.js"), "utf8").match(/const MARK =\s*"([^"]+)"/)[1];
const NAME = { en: "Al-Khandaq", ps: "الخندق", "fa-AF": "الخندق" };

// The canvas and the window frame around the app. Colours follow the app's
// --bg-void and ink for each theme; the window's corners have a 9 px radius.
const frame = (src, lang, theme) => {
  const dark = theme === "dark";
  const c = dark
    ? { canvas: "radial-gradient(140% 140% at 0% 0%, #3a4551 0%, #2c353e 45%, #1f252d 100%)", bar: "#0b1016", ink: "#c3cad2", border: "#414a54", shadow: "rgba(0,0,0,.5)" }
    : { canvas: "radial-gradient(140% 140% at 0% 0%, #d8d3c9 0%, #c9c3b7 45%, #b2aa9d 100%)", bar: "#ece7dd", ink: "#3b3833", border: "#99938a", shadow: "rgba(60,50,30,.35)" };
  const glyph = (d) => `<span class="cap"><svg viewBox="0 0 10 10" width="10" height="10"><path d="${d}"/></svg></span>`;
  return `<!doctype html><html><head><meta charset="utf-8"><style>
html, body { margin: 0; width: 1360px; height: 880px; overflow: hidden; background: ${c.canvas}; }
.win { position: absolute; left: 40px; top: 40px; width: 1280px; height: 800px; border-radius: 9px; overflow: hidden;
  box-shadow: 0 0 0 1px ${c.border}, 0 24px 60px ${c.shadow}, 0 4px 14px ${c.shadow}; background: ${c.bar}; }
.bar { height: 32px; display: flex; align-items: center; background: ${c.bar}; color: ${c.ink}; font: 12px "Segoe UI", system-ui, sans-serif; }
.bar .mark { width: 16px; height: 16px; margin: 0 8px 0 12px; }
.bar .title { flex: 1; }
.cap { width: 46px; height: 32px; display: grid; place-items: center; }
.cap svg { fill: none; stroke: ${c.ink}; stroke-width: 1; shape-rendering: crispEdges; }
iframe { display: block; width: 1280px; height: 768px; border: 0; }
</style></head><body><div class="win">
<div class="bar" dir="ltr"><svg class="mark" viewBox="0 0 256 256"><path fill="currentColor" d="${MARK}"/></svg>
<span class="title" lang="${lang}">${NAME[lang]}</span>${glyph("M0 5h10")}${glyph("M.5.5h9v9h-9z")}${glyph("M0 0l10 10M10 0 0 10")}</div>
<iframe id="app" src="${src}"></iframe></div></body></html>`;
};

const TYPES = { ".html": "text/html", ".js": "text/javascript", ".css": "text/css", ".json": "application/json", ".svg": "image/svg+xml", ".woff2": "font/woff2", ".woff": "font/woff", ".ttf": "font/ttf", ".png": "image/png" };
const server = createServer((req, res) => {
  const url = new URL(req.url, "http://x");
  if (url.pathname === "/__frame") {
    res.writeHead(200, { "content-type": "text/html; charset=utf-8" }).end(frame(url.searchParams.get("src"), url.searchParams.get("lang"), url.searchParams.get("theme")));
    return;
  }
  const rel = decodeURIComponent(url.pathname);
  const file = rel.startsWith("/ui/fonts/licensed/") ? path.join(licensedDir, path.basename(rel)) : path.join(root, rel);
  if (!(file.startsWith(root) || file.startsWith(licensedDir)) || !existsSync(file)) { res.writeHead(404).end(); return; }
  try { res.writeHead(200, { "content-type": TYPES[path.extname(file)] || "application/octet-stream" }).end(readFileSync(file)); } catch { res.writeHead(404).end(); }
}).listen(0, "127.0.0.1");
await new Promise((r) => server.once("listening", r));
const base = `http://127.0.0.1:${server.address().port}`;

const port = 9500 + Math.floor(Math.random() * 200);
const proc = spawn(browser, ["--headless=new", `--remote-debugging-port=${port}`, `--user-data-dir=${mkdtempSync(path.join(tmpdir(), "kqshot-"))}`,
  "--no-first-run", "--hide-scrollbars=false", "--force-device-scale-factor=1", "about:blank"], { stdio: "ignore" });
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let targets;
for (let i = 0; i < 60; i++) { try { targets = await (await fetch(`http://127.0.0.1:${port}/json`)).json(); if (targets.length) break; } catch { /* starting */ } await sleep(200); }
const ws = new WebSocket(targets.find((t) => t.type === "page").webSocketDebuggerUrl);
await new Promise((r) => (ws.onopen = r));
let n = 0; const waiting = new Map();
ws.onmessage = (m) => { const d = JSON.parse(m.data); waiting.get(d.id)?.(d); waiting.delete(d.id); };
const send = (method, params = {}) => new Promise((res) => { const i = ++n; waiting.set(i, res); ws.send(JSON.stringify({ id: i, method, params })); });
const ev = async (expression) => {
  const r = await send("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true });
  if (r.result?.exceptionDetails) throw new Error(r.result.exceptionDetails.exception?.description || r.result.exceptionDetails.text);
  return r.result?.result?.value;
};

await send("Page.enable");
await send("Emulation.setDeviceMetricsOverride", { width: 1360, height: 880, deviceScaleFactor: 1, mobile: false });
await send("Emulation.setEmulatedMedia", { features: [{ name: "prefers-reduced-motion", value: "reduce" }] });

// Runs in the frame page: waits for the app inside the iframe to draw, its fonts
// to load and the first snapshot to settle, then reports what is cut off.
const READY = (tab) => `(async () => {
  const win = () => document.getElementById("app").contentWindow;
  for (let i = 0; i < 100; i++) {
    const d = win()?.document;
    if (d && d.querySelector(".app") && !d.querySelector(".boot")) break;
    await new Promise((r) => setTimeout(r, 100));
  }
  const d = win().document;
  await d.fonts.ready;
  await new Promise((r) => setTimeout(r, 900));
  ${tab ? `d.querySelector('[data-key="seg:expert:${tab}"]').click(); await new Promise((r) => setTimeout(r, 600));` : ""}
  await d.fonts.ready;
  // Toasts leave on their own after a few seconds and would cover the screen.
  d.querySelectorAll(".rs-toast").forEach((e) => e.remove());
  const cut = [...d.querySelectorAll(".topbar *")].filter((e) => {
    const cs = win().getComputedStyle(e);
    return cs.textOverflow === "ellipsis" && e.scrollWidth > e.clientWidth + 1;
  }).map((e) => e.textContent.trim().slice(0, 60));
  const sideways = d.documentElement.scrollWidth > d.documentElement.clientWidth + 1;
  const bahij = [...d.fonts].some((f) => f.family.includes("Bahij") && f.status === "loaded");
  return { cut, sideways, bahij, lang: d.documentElement.lang };
})()`;

mkdirSync(out, { recursive: true });
const problems = [];
for (const [stem, mode, section, tab] of SCREENS) {
  for (const lang of langs) {
    for (const theme of themes) {
      const file = `${stem}${lang === "en" ? "" : `-${lang}`}${theme === "light" ? "-light" : ""}.png`;
      // A new install's storage each time, so every shot starts from the same state.
      await send("Page.navigate", { url: `${base}/ui/favicon.svg` });
      await sleep(150);
      await ev(`localStorage.clear(); localStorage.setItem("kq.prefs", ${JSON.stringify(JSON.stringify({ lang, theme, mode, motion: "reduce", firstRunDone: section !== "firstrun" }))}); true`);
      const src = `/ui/index.html?free#${section}/${lang}`;
      await send("Page.navigate", { url: `${base}/__frame?${new URLSearchParams({ src, lang, theme })}` });
      await sleep(300);
      const r = await ev(READY(tab));
      if (r.lang !== lang) problems.push(`${file}: page language is ${r.lang}`);
      if (lang !== "en" && !r.bahij) problems.push(`${file}: Bahij did not load`);
      if (r.cut.length) problems.push(`${file}: cut off in the top bar: ${r.cut.join(" | ")}`);
      if (r.sideways) problems.push(`${file}: scrolls sideways`);
      const shot = await send("Page.captureScreenshot", { format: "png", clip: { x: 0, y: 0, width: 1360, height: 880, scale: 1 } });
      writeFileSync(path.join(out, file), Buffer.from(shot.result.data, "base64"));
      console.log(file);
    }
  }
}
for (const p of problems) console.warn(`! ${p}`);
ws.close();
proc.kill();
server.close();
process.exit(problems.some((p) => /Bahij|language/.test(p)) ? 1 : 0);
