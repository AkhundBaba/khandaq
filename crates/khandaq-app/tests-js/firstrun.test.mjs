// The first run's three steps and Settings → Privacy (session 5B): what each
// step says with the service running, stopped and mid-scan; the one thing to
// fix first; every connection listed, with switches only where the app can
// change the real setting.
//
//   node --test crates/khandaq-app/tests-js/
//
// Strings and fixtures are read from disk, as the browser preview reads them.
import { test, beforeEach } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { fileURLToPath } from "node:url";
import { installDom } from "./dom-shim.mjs";

installDom();
const ui = new URL("../ui/", import.meta.url);
// The preview backend asks for "i18n/en.json" and "../fixtures/x.json" (relative to ui/).
globalThis.fetch = async (url) => {
  const file = fileURLToPath(new URL(String(url), ui));
  try {
    const body = fs.readFileSync(file, "utf8");
    return { ok: true, json: async () => JSON.parse(body), text: async () => body };
  } catch {
    return { ok: false, json: async () => ({}), text: async () => "" };
  }
};
globalThis.location = { search: "", hash: "" };

const { setLang, t } = await import("../ui/js/i18n.js");
const { build, prioritySummary } = await import("../ui/js/model.js");
const { firstRun, resetFirstRun, layerStates, fixFirst } = await import("../ui/js/screens/firstrun.js");
const { privacy, forThisSystem, resetPrivacyScreen } = await import("../ui/js/screens/privacy.js");

const fixture = (name) => JSON.parse(fs.readFileSync(new URL(`../fixtures/${name}`, import.meta.url), "utf8"));
const REGISTRY = fixture("connections.json");
const settle = () => new Promise((r) => setTimeout(r, 30));

await setLang("en");

function makeCtx(snapshot, extra = {}) {
  const ctx = {
    m: build(snapshot),
    info: { os: "windows", host: "PC-1", demo: false, endpoint: "pipe" },
    prefs: { lang: "en", breach: "off", firstRunDone: false },
    ui: {},
    actions: new Map(),
    insights: null,
    navs: [],
    redraws: 0,
    rerender() { ctx.redraws++; },
    setPref(k, v) { ctx.prefs[k] = v; },
    nav(section, key) { ctx.navs.push([section, key ?? null]); },
    refresh: async () => {},
    ...extra,
  };
  return ctx;
}

const offline = () => ({ online: false, error: { code: "offline", message: "" }, status: null, acceptances: [] });
const online = (status) => ({ online: true, error: null, status, acceptances: [], received_at: "2026-11-13T10:00:00Z" });
const scanning = (check, done = 3, total = 40) => online({ agent_version: "1.0.0", scanning: true, report: null, scan_progress: { current_check: check, done, total } });

/** Draws the first run into the page and returns it. */
function draw(ctx) {
  for (const n of [...document.body.childNodes]) n.remove();
  const el = firstRun(ctx);
  document.body.append(el);
  return el;
}
const buttons = (el) => el.querySelectorAll("button");
const primary = (el) => [...buttons(el)].filter((b) => b.className.includes("rs-btn-primary")).at(-1);
const byText = (el, text) => [...buttons(el)].find((b) => b.textContent.includes(text));

beforeEach(() => {
  resetFirstRun();
  resetPrivacyScreen();
  globalThis.location.search = "";
});

test("step 1 speaks plainly, says what comes next, and offers Start protection when the service is down", async () => {
  const ctx = makeCtx(offline());
  draw(ctx);
  await settle();
  const el = draw(ctx);
  assert.equal(el.querySelector("h1").textContent, t("firstrun.check.title"));
  const text = el.textContent;
  for (const jargon of ["LLMNR", "TPM", "BitLocker", "NetBIOS", "Secure Boot", "CVE", "NVD", "agent", "firewall"]) {
    assert.ok(!text.toLowerCase().includes(jargon.toLowerCase()), `step 1 says "${jargon}"`);
  }
  assert.equal(primary(el).textContent, t("firstrun.check.next"));
  assert.ok(text.includes(t("firstrun.not_running")));
  assert.ok(byText(el, t("offline.start")), "Start protection is offered");
  assert.deepEqual(Object.values(layerStates(ctx.m)), ["off", "off", "off", "off"]);
});

test("the scan shows the layer being checked, and the layers it has been through", () => {
  let ctx = makeCtx(scanning("net.firewall.profiles", 3, 40));
  let el = draw(ctx);
  assert.deepEqual(layerStates(ctx.m), { network: "active", software: "waiting", os: "waiting", hardware: "waiting" });
  const bar = el.querySelector("[role='progressbar']");
  assert.equal(bar.getAttribute("aria-valuenow"), "3");
  assert.equal(bar.getAttribute("aria-valuemax"), "40");

  ctx = makeCtx(scanning("sw.vuln.kev", 20, 40));
  el = draw(ctx);
  assert.deepEqual(layerStates(ctx.m), { network: "done", software: "active", os: "waiting", hardware: "waiting" });
  assert.ok(el.querySelector(".fr-band.is-active").textContent.includes(t("domain.software")));
  assert.equal(el.querySelector("[role='status'][aria-live]").textContent, t("firstrun.now_checking", { layer: t("domain.software") }));

  // Finished: every layer is done.
  ctx = makeCtx(online(fixture("status.json")));
  assert.deepEqual(Object.values(layerStates(ctx.m)), ["done", "done", "done", "done"]);
});

test("step 2 asks one plain question; with the service down, yes waits for Settings", async () => {
  const ctx = makeCtx(offline());
  primary(draw(ctx)).click();
  const el = draw(ctx);
  assert.equal(el.querySelector("h1").textContent, t("firstrun.privacy.title"));
  assert.ok(el.textContent.includes(t("firstrun.privacy.lede")));
  const [yes, no] = el.querySelectorAll("input[type='radio']");
  assert.ok(yes.disabled, "yes cannot be saved without the service");
  assert.ok(!no.disabled && no.checked);
  assert.ok(el.textContent.includes(t("firstrun.privacy.later")));
  assert.equal(primary(el).textContent, t("firstrun.privacy.next_no"));
});

test("step 2: saying yes changes the button to say what happens next", async () => {
  const ctx = makeCtx(online(fixture("status.json")));
  primary(draw(ctx)).click();
  draw(ctx);
  await settle(); // the agent's privacy answer
  let el = draw(ctx);
  const yes = el.querySelector("input[value='yes']");
  assert.ok(!yes.disabled);
  yes.checked = true;
  yes.dispatchEvent(new Event("change", { bubbles: true }));
  el = draw(ctx);
  assert.equal(primary(el).textContent, t("firstrun.privacy.next_yes"));
});

test("see every connection lists the registry for this system, read-only", async () => {
  const ctx = makeCtx(online(fixture("status.json")));
  primary(draw(ctx)).click();
  let el = draw(ctx);
  const details = el.querySelector("details.fr-connections");
  details.open = true;
  details.dispatchEvent(new Event("toggle"));
  draw(ctx);
  await settle();
  el = draw(ctx);
  const rows = el.querySelectorAll(".pc-row");
  const windows = forThisSystem(REGISTRY, "windows");
  assert.equal(rows.length, windows.length);
  assert.ok(windows.length >= 15 && windows.length < REGISTRY.length, "Linux-only entries are left out");
  assert.equal(el.querySelectorAll(".pc-list [role='radiogroup']").length, 0, "no switches on the first run");
  assert.ok(el.textContent.includes(t("privacy.conn.nvd.name")));
});

test("step 3 names the one thing to fix first and opens it", async () => {
  const ctx = makeCtx(online(fixture("status.json")), { insights: fixture("insights.json") });
  primary(draw(ctx)).click();
  primary(draw(ctx)).click(); // "See my result": nothing to save
  await settle();
  const el = draw(ctx);
  const n = ctx.m.problems.length;
  assert.ok(n > 1);
  assert.equal(el.querySelector("h1").textContent, t("firstrun.result.problems", { n }));
  const first = fixFirst(ctx);
  assert.equal(first.text, prioritySummary(ctx.m, ctx.insights.priorities[0]));
  assert.ok(el.querySelector(".fr-first").textContent.includes(first.text));
  const fix = primary(el);
  assert.equal(fix.textContent, t("firstrun.result.fix"));
  fix.click();
  assert.equal(ctx.prefs.firstRunDone, true);
  assert.deepEqual(ctx.navs.at(-1), ["findings", first.finding.key]);
  assert.equal(ctx.ui.findings.key, first.finding.key);
});

test("step 3 without the agent's ranking takes the worst problem", () => {
  const ctx = makeCtx(online(fixture("status.json")));
  assert.equal(fixFirst(ctx).finding, ctx.m.problems[0]);
});

test("step 3 with the service down: no result yet, and a way on", async () => {
  const ctx = makeCtx(offline());
  primary(draw(ctx)).click();
  primary(draw(ctx)).click();
  await settle();
  const el = draw(ctx);
  assert.equal(el.querySelector("h1").textContent, t("firstrun.result.none_title"));
  assert.ok(byText(el, t("offline.start")));
  const open = primary(el);
  assert.equal(open.textContent, t("firstrun.result.open"));
  open.click();
  assert.equal(ctx.prefs.firstRunDone, true);
  assert.deepEqual(ctx.navs.at(-1), ["overview", null]);
});

test("Settings → Privacy: every destination, switches only where they set the real setting", async () => {
  const ctx = makeCtx(online(fixture("status.json")), { actions: new Map([["av.settings.set", {}]]) });
  privacy(ctx);
  await settle(); // registry
  privacy(ctx);
  await settle(); // antivirus settings
  const el = privacy(ctx);
  document.body.append(el);
  const ids = [...el.querySelectorAll(".pc-row")].map((r) => r.getAttribute("data-key").slice(3));
  assert.deepEqual(ids, ["updates", "kev", "loldrivers", "yara_forge", "upnp", "dns", "windows_update", "winget", "nvd", "epss", "hashlookup", "pwned_passwords", "hibp_account", "abuse_ch", "webhook", "syslog"]);
  const switched = ids.filter((id) => el.querySelector(`[data-key='pc:${id}'] [role='radiogroup']`));
  assert.deepEqual(switched, ["yara_forge", "nvd", "epss", "hashlookup", "pwned_passwords", "hibp_account"]);
  // Machine data is flagged and off.
  const nvd = el.querySelector("[data-key='pc:nvd']");
  assert.ok(nvd.textContent.includes(t("privacy.screen.machine_data")));
  assert.ok(nvd.textContent.includes(t("privacy.state.off")));
  // The breach entries switch the breach check in Settings.
  const on = el.querySelector("[data-key='seg:pc-pwned_passwords:on']");
  on.click();
  assert.equal(ctx.prefs.breach, "on");
});

test("Settings → Privacy with the service down: the built-in list, marked, and no switches it cannot honour", async () => {
  globalThis.location.search = "?offline";
  const ctx = makeCtx(offline());
  privacy(ctx);
  await settle();
  const el = privacy(ctx);
  assert.ok(el.textContent.includes(t("privacy.screen.not_live")));
  assert.equal(el.querySelectorAll(".pc-row").length, forThisSystem(REGISTRY, "windows").length);
  for (const id of ["nvd", "hashlookup", "yara_forge"]) {
    assert.equal(el.querySelector(`[data-key='pc:${id}'] [role='radiogroup']`), null, `${id} has a switch with no service`);
  }
});

test("each system sees its own connections", () => {
  const ids = (os) => forThisSystem(REGISTRY, os).map((c) => c.id);
  assert.ok(ids("linux").includes("osv") && ids("linux").includes("system_updates"));
  assert.ok(!ids("linux").includes("windows_update") && !ids("linux").includes("loldrivers"));
  assert.ok(ids("windows").includes("windows_update") && !ids("windows").includes("osv"));
  assert.ok(ids("macos").includes("system_updates"));
});

test("in Pashto and Dari no step shows a bare string key", async () => {
  for (const lang of ["ps", "fa-AF"]) {
    await setLang(lang);
    const ctx = makeCtx(online(fixture("status.json")), { insights: fixture("insights.json") });
    resetFirstRun();
    for (let step = 1; step <= 3; step++) {
      const el = draw(ctx);
      assert.doesNotMatch(el.textContent, /\b(firstrun|privacy|domain|offline)\.[a-z_]+/, `${lang} step ${step}`);
      primary(el).click();
      await settle();
    }
    const page = privacy(ctx);
    await settle();
    assert.doesNotMatch(privacy(ctx).textContent, /\bprivacy\.[a-z_.]+/, `${lang} privacy screen`);
    assert.ok(page);
  }
  await setLang("en");
});

test("the first run names the product once, in the UI's language", async () => {
  const { productName } = await import("../ui/js/i18n.js");
  try {
    for (const [code, name, other] of [["en", "Al-Khandaq", "الخندق"], ["ps", "الخندق", "Al-Khandaq"], ["fa-AF", "الخندق", "Al-Khandaq"]]) {
      await setLang(code);
      assert.equal(productName(), name);
      const arrival = draw(makeCtx(offline())).querySelector(".arrival");
      assert.equal(arrival.getAttribute("aria-label"), name);
      assert.ok(arrival.textContent.includes(name), `${code}: ${arrival.textContent}`);
      assert.ok(!arrival.textContent.includes(other), `${code}: both names shown`);
    }
  } finally {
    await setLang("en");
  }
});
