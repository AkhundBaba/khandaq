// Long-text check for the app UI: loads every section with the long-text fixture
// (fixtures/status_long.json: very long titles, a 170-character driver path, an
// encoded command line, checks that timed out) in a headless Chromium browser and
// fails when anything is wider than its container or the page scrolls sideways.
//
//   node tools/ui-overflow-check.mjs [--shots <dir>] [--quick]
//   KQ_FIXTURE=crowded (45 problems) and KQ_MODE=expert choose the data and the mode.
//
// Needs Node 22+ and Edge or Chrome (set CHROME=<path> to choose). No packages.
// Screens x sizes (1920x1080, 800x600) x English / Dari / Pashto x light / dark.
import { spawn } from "node:child_process";
import { createServer } from "node:http";
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const args = process.argv.slice(2);
const shots = args.includes("--shots") ? args[args.indexOf("--shots") + 1] : null;
const quick = args.includes("--quick");
if (shots) mkdirSync(shots, { recursive: true });

const browser = [process.env.CHROME, "C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe", "C:/Program Files/Google/Chrome/Application/chrome.exe",
  "/usr/bin/google-chrome", "/usr/bin/chromium", "/usr/bin/chromium-browser", "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"].find((p) => p && existsSync(p));
if (!browser) { console.error("No Chrome or Edge found; set CHROME."); process.exit(2); }

const TYPES = { ".html": "text/html", ".js": "text/javascript", ".css": "text/css", ".json": "application/json", ".svg": "image/svg+xml", ".woff2": "font/woff2", ".woff": "font/woff", ".ttf": "font/ttf", ".png": "image/png" };
const server = createServer((req, res) => {
  const file = path.join(root, decodeURIComponent(new URL(req.url, "http://x").pathname));
  if (!file.startsWith(root) || !existsSync(file)) { res.writeHead(404).end(); return; }
  try { res.writeHead(200, { "content-type": TYPES[path.extname(file)] || "application/octet-stream" }).end(readFileSync(file)); } catch { res.writeHead(404).end(); }
}).listen(0);
const base = `http://127.0.0.1:${server.address().port}`;

const port = 9700 + Math.floor(Math.random() * 200);
const proc = spawn(browser, ["--headless=new", `--remote-debugging-port=${port}`, `--user-data-dir=${mkdtempSync(path.join(tmpdir(), "kqov-"))}`, "--no-first-run", "about:blank"], { stdio: "ignore" });
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let targets;
for (let i = 0; i < 60; i++) { try { targets = await (await fetch(`http://127.0.0.1:${port}/json`)).json(); if (targets.length) break; } catch { /* starting */ } await sleep(200); }
const ws = new WebSocket(targets.find((t) => t.type === "page").webSocketDebuggerUrl);
await new Promise((r) => (ws.onopen = r));
let n = 0; const waiting = new Map();
ws.onmessage = (m) => { const d = JSON.parse(m.data); waiting.get(d.id)?.(d); waiting.delete(d.id); };
const send = (method, params = {}) => new Promise((res) => { const i = ++n; waiting.set(i, res); ws.send(JSON.stringify({ id: i, method, params })); });
const ev = async (expression) => (await send("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true })).result?.result?.value;

// Runs in the page: every element must sit inside its parent's box (a rounding of 2 px).
const AUDIT = `(() => {
  const out = [];
  const win = document.documentElement.clientWidth;
  if (document.documentElement.scrollWidth > win + 1) out.push("document scrolls sideways: " + document.documentElement.scrollWidth + " > " + win);
  const name = (e) => e.tagName.toLowerCase() + (e.className && typeof e.className === "string" ? "." + e.className.trim().split(/\\s+/).join(".") : "") + " \\"" + (e.textContent || "").trim().slice(0, 40) + "\\"";
  for (const e of document.querySelectorAll("#app *")) {
    if (e.closest("svg, .sr-only, [hidden], .boot, option, dialog:not([open])") || e.classList.contains("sr-only")) continue;
    const cs = getComputedStyle(e);
    if (cs.display === "none" || cs.display === "contents" || cs.position === "fixed" || cs.visibility === "hidden") continue;
    const r = e.getBoundingClientRect();
    if (r.width === 0 || r.height === 0) continue;
    if (e.scrollWidth > e.clientWidth + 2 && cs.overflowX !== "visible" && cs.overflowX !== "hidden" && e.clientWidth > 0 && !e.matches("html, body")) out.push("scrolls sideways: " + name(e));
    let p = e.parentElement;
    while (p && getComputedStyle(p).display === "contents") p = p.parentElement;
    if (!p || p.id === "app") continue;
    const pr = p.getBoundingClientRect();
    const ps = getComputedStyle(p);
    if (ps.display === "none" || pr.width === 0) continue;
    // a line clamp / ellipsis box clips its own overflow on purpose
    if (ps.overflowX === "hidden" || ps.overflowX === "clip" || ps.overflowX === "auto") {
      continue;
    }
    if (cs.position === "absolute" && !p.matches(".page, .col")) continue;
    if (r.right > pr.right + 2 || r.left < pr.left - 2) out.push("wider than its parent (" + Math.round(r.left - pr.left) + ".." + Math.round(r.right - pr.right) + "): " + name(e) + " in " + name(p).slice(0, 60));
    if (r.right > win + 2 || r.left < -2) out.push("outside the window: " + name(e));
  }
  return [...new Set(out)].slice(0, 12);
})()`;

const SECTIONS = ["overview", "findings", "expert", "protection", "updates", "devices", "remote", "history", "settings", "about", "triage"];
const SIZES = quick ? [[800, 600]] : [[1920, 1080], [800, 600]];
const LANGS = quick ? ["en", "fa-AF"] : ["en", "fa-AF", "ps"];
const THEMES = quick ? ["dark"] : ["light", "dark"];
let bad = 0, count = 0;
for (const [w, h] of SIZES) for (const lang of LANGS) for (const theme of THEMES) for (const section of SECTIONS) {
  await send("Emulation.setDeviceMetricsOverride", { width: w, height: h, deviceScaleFactor: 1, mobile: false });
  await send("Page.navigate", { url: `${base}/ui/index.html?fixture=${process.env.KQ_FIXTURE || "long"}#${section}/${lang}` });
  await sleep(300);
  await ev(`localStorage.setItem("kq.prefs", JSON.stringify({theme:"${theme}", lang:"${lang}", firstRunDone:true${process.env.KQ_MODE ? `, mode:"${process.env.KQ_MODE}"` : ""}})); localStorage.removeItem("kq.notices");`);
  await send("Page.reload");
  for (let i = 0; i < 80 && !(await ev(`!!document.querySelector(".page h1")`)); i++) await sleep(250);
  await sleep(700);
  // the Findings detail on a failing item and on a check that did not run
  const views = section === "findings" ? [null, "unknown"] : section === "expert" ? [null, "e8", "frameworks"] : [null];
  for (const view of views) {
    if (view === "unknown") await ev(`document.querySelector('.rs-seg button:nth-last-child(1), .rs-seg [aria-checked]')?.parentElement && [...document.querySelectorAll('.rs-seg button')].pop().click()`);
    else if (view) await ev(`[...document.querySelectorAll('.rs-seg button')].find((b) => b.textContent.length)?.parentElement && document.querySelectorAll('.rs-seg button')[${view === "e8" ? 1 : 2}].click()`);
    await sleep(400);
    const found = await ev(AUDIT);
    count++;
    const label = `${section}${view ? "/" + view : ""} ${lang} ${theme} ${w}x${h}`;
    if (found.length) { bad++; console.log(`FAIL ${label}`); found.forEach((f) => console.log("   " + f)); } else console.log(`ok   ${label}`);
    if (shots) {
      const s = await send("Page.captureScreenshot", { format: "png" });
      writeFileSync(path.join(shots, `${section}${view ? "-" + view : ""}-${lang}-${theme}-${w}x${h}.png`), Buffer.from(s.result.data, "base64"));
    }
  }
}
ws.close(); proc.kill(); server.close();
console.log(`${count - bad}/${count} views clean`);
process.exit(bad ? 1 : 0);
