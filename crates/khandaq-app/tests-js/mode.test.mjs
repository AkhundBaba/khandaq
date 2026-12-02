// Simple and expert mode (session 5A): which mode an install gets and keeps,
// the rail each mode shows, what Settings hides and how its search works,
// the score's arithmetic, and the glossary toggletips by keyboard.
//
//   node --test crates/khandaq-app/tests-js/
import { test, beforeEach } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { installDom, pointerDown, press, type } from "./dom-shim.mjs";

installDom();
const { h, redraw } = await import("../ui/js/dom.js");
const mode = await import("../ui/js/mode.js");
const glossary = await import("../ui/js/glossary.js");
const { settings } = await import("../ui/js/screens/settings.js");
const { build } = await import("../ui/js/model.js");

let root;
let shell;

beforeEach(() => {
  for (const n of [...document.body.childNodes]) n.remove();
  document.activeElement.blur();
  localStorage.removeItem("kq.prefs");
  root = h("div", { id: "app" });
  document.body.append(root);
  shell = null;
  glossary.close();
});

function draw(fresh, opts = {}) {
  ({ shell } = redraw(root, shell, {
    mode: "main", fresh, frame: (f) => h("div", { class: "app" }, ...Object.values(f)), ...opts,
  }));
}

const DEFAULTS = { lang: null, theme: "system", firstRunDone: false };

// ------------------------------------------------------------ which mode

test("a new install starts in simple mode and saves nothing yet", () => {
  const prefs = mode.readPrefs(DEFAULTS);
  assert.equal(prefs.mode, "simple");
  assert.equal(localStorage.getItem("kq.prefs"), null);
});

test("an install upgraded from before simple mode keeps the full UI, for good", () => {
  localStorage.setItem("kq.prefs", JSON.stringify({ lang: "ps", firstRunDone: true, theme: "dark" }));
  const prefs = mode.readPrefs(DEFAULTS);
  assert.equal(prefs.mode, "expert");
  assert.equal(prefs.lang, "ps");
  // Written back at once: the next start reads the saved mode, not a guess.
  assert.equal(JSON.parse(localStorage.getItem("kq.prefs")).mode, "expert");
  assert.equal(mode.readPrefs(DEFAULTS).mode, "expert");
});

test("someone who never finished the first run before the upgrade gets simple mode", () => {
  localStorage.setItem("kq.prefs", JSON.stringify({ lang: "fa-AF", firstRunDone: false }));
  assert.equal(mode.readPrefs(DEFAULTS).mode, "simple");
});

test("a chosen mode persists either way", () => {
  localStorage.setItem("kq.prefs", JSON.stringify({ firstRunDone: true, mode: "simple" }));
  assert.equal(mode.readPrefs(DEFAULTS).mode, "simple");
  localStorage.setItem("kq.prefs", JSON.stringify({ firstRunDone: false, mode: "expert" }));
  assert.equal(mode.readPrefs(DEFAULTS).mode, "expert");
});

test("unreadable or odd stored prefs fall back to a new install", () => {
  localStorage.setItem("kq.prefs", "{not json");
  assert.equal(mode.readPrefs(DEFAULTS).mode, "simple");
  localStorage.setItem("kq.prefs", JSON.stringify({ firstRunDone: true, mode: "wizard" }));
  assert.equal(mode.readPrefs(DEFAULTS).mode, "expert");
});

// ------------------------------------------------------------------ rail

const ALL = ["overview", "findings", "expert", "protection", "updates", "devices", "remote", "history", "settings"].map((id) => [id, id, () => null]);

test("simple mode's rail is Home, Problems, Protection, Updates, Settings", () => {
  assert.deepEqual(mode.railSections(ALL, "simple").map(([id]) => id), ["overview", "findings", "protection", "updates", "settings"]);
  assert.equal(mode.navKey("overview", "simple"), "nav.home");
  assert.equal(mode.navKey("findings", "simple"), "nav.problems");
  assert.equal(mode.navKey("protection", "simple"), "nav.protection");
});

test("expert mode's rail is the full one, with its old names", () => {
  assert.deepEqual(mode.railSections(ALL, "expert"), ALL);
  assert.equal(mode.navKey("overview", "expert"), "nav.overview");
  assert.equal(mode.navKey("findings", "expert"), "nav.findings");
});

// ----------------------------------------------------------------- score

test("the score explanation's points match score.rs", () => {
  assert.equal(mode.soften(0), 100);
  assert.equal(mode.soften(29), 71);
  assert.equal(mode.soften(60), 40);
  assert.equal(mode.soften(120), 20);
  // Linear part: fixing a problem gives its cost back.
  assert.equal(mode.gainIfFixed({ value: 71, lost: 29 }, 15), 15);
  // Softened part: less than the cost, never negative.
  assert.equal(mode.gainIfFixed({ value: mode.soften(120), lost: 120 }, 30), mode.soften(90) - 20);
  assert.equal(mode.gainIfFixed({ value: 100, lost: 0 }, 0), 0);
  // An older agent sends no `lost`: taken from the value.
  assert.equal(mode.gainIfFixed({ value: 85 }, 6), 6);
  assert.deepEqual([90, 80, 79, 50, 49].map(mode.band), ["good", "good", "fair", "fair", "poor"]);
});

// -------------------------------------------------------------- settings

function settingsCtx(m) {
  const ctx = {
    info: { demo: true, endpoint: "\\\\.\\pipe\\khandaq-test", version: "1.0.0", os: "windows" },
    m: build(null),
    prefs: { lang: "en", theme: "system", sound: "important", motion: "system", mode: m },
    ui: {},
    actions: new Map(),
    notifyPrefs: { level: "important", quiet: null, snooze_until: null },
    rerender: () => draw({ view: settings(ctx) }),
    setPref: () => {},
    nav: () => {},
  };
  return ctx;
}

test("simple Settings hides endpoint, protocol and monitors; expert shows them", () => {
  const simple = settingsCtx("simple");
  simple.ui.settings = { tab: "about" };
  draw({ view: settings(simple) });
  const text = root.textContent;
  assert.ok(!text.includes("khandaq-test"), "no endpoint");
  assert.ok(!text.includes("settings.protocol") && !text.includes("settings.monitors"));
  assert.equal(root.querySelector("#settings-q"), null, "no search in simple mode");
  // Both modes: section navigation and one section at a time.
  assert.deepEqual(root.querySelectorAll(".sx-tab").map((b) => b.dataset.key),
    ["general", "notifications", "privacy", "updates", "licence", "advanced", "about"].map((id) => `sx-tab:${id}`));
  assert.deepEqual(root.querySelectorAll(".set-group").map((g) => g.dataset.key), ["sg:about"]);

  shell = null;
  for (const n of [...root.childNodes]) n.remove();
  const expert = settingsCtx("expert");
  expert.ui.settings = { tab: "about" };
  draw({ view: settings(expert) });
  assert.ok(root.textContent.includes("khandaq-test"));
  assert.ok(root.textContent.includes("settings.protocol"));
  // Panel titles sit one level under their section's heading.
  assert.equal(root.querySelector("#sg-about").tagName, "H2");
  assert.equal(root.querySelector("#s-agent").tagName, "H3");
});

test("the section navigation shows one section and marks it current", () => {
  const ctx = settingsCtx("simple");
  draw({ view: settings(ctx) });
  assert.deepEqual(root.querySelectorAll(".set-group").map((g) => g.dataset.key), ["sg:general"], "General first");
  assert.equal(root.querySelector("[data-key='sx-tab:general']").getAttribute("aria-current"), "page");
  root.querySelector("[data-key='sx-tab:advanced']").click();
  assert.equal(ctx.ui.settings.tab, "advanced");
  assert.deepEqual(root.querySelectorAll(".set-group").map((g) => g.dataset.key), ["sg:advanced"]);
  assert.equal(root.querySelector("[data-key='sx-tab:general']").getAttribute("aria-current"), null);
  assert.ok(root.querySelector("#s-reset"), "reset sits under Advanced");
});

test("an organisation-managed notification level is locked with a reason", () => {
  const ctx = settingsCtx("simple");
  ctx.m = { ...ctx.m, status: { ...(ctx.m.status || {}), managed: { sources: ["GPO"], locked: ["notifications.level"] } } };
  ctx.ui.settings = { tab: "notifications" };
  draw({ view: settings(ctx) });
  const rowEl = root.querySelector("[data-key='row:s-level']");
  assert.ok(rowEl.className.includes("is-locked"));
  assert.ok(rowEl.textContent.includes("managed.locked"));
  for (const b of rowEl.querySelectorAll("[role=radio]")) assert.ok(b.hasAttribute("disabled"));
  // The page says so once at the top, with a way to the details.
  assert.ok(root.querySelector(".sx-managed"));
  root.querySelector("[data-key='sx-managed-more']").click();
  assert.equal(ctx.ui.settings.tab, "advanced");
  assert.ok(root.querySelector("#s-managed"));
});

test("quiet hours is a switch that saves notify.json", () => {
  const ctx = settingsCtx("simple");
  ctx.ui.settings = { tab: "notifications" };
  draw({ view: settings(ctx) });
  const sw = root.querySelector("[data-key='sw:s-quiet']");
  assert.equal(sw.getAttribute("role"), "switch");
  assert.equal(sw.getAttribute("aria-checked"), "false");
  sw.click();
  assert.deepEqual(ctx.notifyPrefs.quiet, { from: "22:00", to: "07:00" });
  assert.equal(root.querySelector("[data-key='sw:s-quiet']").getAttribute("aria-checked"), "true");
  assert.ok(root.querySelector("#q-from") && root.querySelector("#q-to"));
});

test("the mode switch is a radio group in Settings, keyed for redraws", () => {
  const ctx = settingsCtx("simple");
  let picked = null;
  ctx.setPref = (k, v) => { picked = [k, v]; };
  draw({ view: settings(ctx) });
  const simple = root.querySelector("[data-key='seg:s-mode:simple']");
  const expert = root.querySelector("[data-key='seg:s-mode:expert']");
  assert.equal(simple.getAttribute("aria-checked"), "true");
  assert.equal(expert.getAttribute("aria-checked"), "false");
  expert.click();
  assert.deepEqual(picked, ["mode", "expert"]);
});

test("searching Settings looks in every section and keeps the caret in the box", () => {
  const ctx = settingsCtx("expert");
  draw({ view: settings(ctx) });
  const box = root.querySelector("#settings-q");
  type(box, "endpoint");
  box.dispatchEvent(new Event("input", { bubbles: true }));
  // Only the panel with the endpoint is left, in its section.
  assert.deepEqual(root.querySelectorAll(".set-group").map((g) => g.dataset.key), ["sg:about"]);
  assert.ok(root.querySelector("#s-agent"));
  assert.equal(root.querySelector("#s-keys"), null);
  assert.equal(root.querySelector(".sx-tab[aria-current]"), null, "no section is current while searching");
  const now = root.querySelector("#settings-q");
  assert.equal(document.activeElement, now, "focus stays in the search box");
  assert.equal(now.value, "endpoint");
  assert.equal(root.querySelector("#settings-q-result").textContent, "settings.search_count");

  // A section's own name shows the whole section.
  type(now, "settings.section.privacy");
  now.dispatchEvent(new Event("input", { bubbles: true }));
  assert.deepEqual(root.querySelectorAll(".set-group").map((g) => g.dataset.key), ["sg:privacy"]);

  type(root.querySelector("#settings-q"), "zzzz-nothing");
  root.querySelector("#settings-q").dispatchEvent(new Event("input", { bubbles: true }));
  assert.equal(root.querySelectorAll(".set-group").length, 0);
  assert.equal(root.querySelector("#settings-q-result").textContent, "settings.search_none");

  // Esc empties the box and brings the current section back.
  press("Escape", root.querySelector("#settings-q"));
  assert.deepEqual(root.querySelectorAll(".set-group").map((g) => g.dataset.key), ["sg:general"]);
  assert.equal(root.querySelector("#settings-q").value, "");
});

// -------------------------------------------------------------- glossary

test("terms are found as whole words only", () => {
  assert.deepEqual(glossary.termsIn("LLMNR is enabled; TPM 2.0 and BitLocker are off"), ["llmnr", "tpm", "bitlocker"]);
  assert.deepEqual(glossary.termsIn("Fix CVE-2024-1234 now"), []);
  assert.deepEqual(glossary.termsIn("Turn off SMBv1, then SMB signing"), ["smb"]);
  assert.deepEqual(glossary.termsIn("C:\\TPM\\tool.exe and xTPM"), []);
  assert.deepEqual(glossary.termsIn("د LLMNR نوم موندنه بند کړئ"), ["llmnr"], "found in Pashto text");
});

test("a toggletip opens and closes by keyboard, and says what it means", () => {
  draw({ view: h("main", {}, h("p", {}, glossary.glossed("LLMNR is enabled", "t1"))) });
  const button = root.querySelector(".kq-term");
  const tip = root.querySelector(".kq-tip");
  assert.equal(button.tagName, "BUTTON", "a real button: Tab reaches it, Enter and Space press it");
  assert.equal(button.getAttribute("aria-controls"), tip.id);
  assert.equal(tip.getAttribute("role"), "status", "read out when it opens");
  assert.equal(button.getAttribute("aria-expanded"), "false");
  assert.equal(tip.textContent, "");

  button.focus();
  button.click(); // what Enter or Space does on a button
  assert.equal(button.getAttribute("aria-expanded"), "true");
  assert.ok(tip.textContent.includes("glossary.llmnr"));

  press("Escape");
  assert.equal(button.getAttribute("aria-expanded"), "false");
  assert.equal(tip.textContent, "");
  assert.equal(document.activeElement, button, "focus stays on the term");

  button.click();
  button.click();
  assert.equal(button.getAttribute("aria-expanded"), "false", "a second press closes it");
});

test("only one toggletip is open, and a press elsewhere closes it", () => {
  draw({ view: h("main", {}, h("p", {}, glossary.glossed("TPM and BitLocker", "t2")), h("button", { type: "button", id: "other" }, "Other")) });
  const [tpm, bl] = root.querySelectorAll(".kq-term");
  tpm.click();
  bl.click();
  assert.equal(tpm.getAttribute("aria-expanded"), "false");
  assert.equal(bl.getAttribute("aria-expanded"), "true");
  pointerDown(root.querySelector("#other"));
  assert.equal(bl.getAttribute("aria-expanded"), "false");
});

test("an open toggletip and its focus survive a redraw", () => {
  let n = 1;
  const fresh = () => ({ view: h("main", {}, h("p", {}, `Scan ${n}`), h("p", {}, glossary.glossed("Secure Boot is off", "t3"))) });
  draw(fresh());
  const button = root.querySelector(".kq-term");
  button.focus();
  button.click();
  n = 2;
  draw(fresh());
  const again = root.querySelector(".kq-term");
  assert.notEqual(again, button, "the region was redrawn");
  assert.equal(document.activeElement, again);
  assert.equal(again.getAttribute("aria-expanded"), "true");
  assert.ok(root.querySelector(".kq-tip").textContent.includes("glossary.secure_boot"));
});

test("glossTree leaves commands and ids alone and explains each term once", () => {
  const tree = h("ol", {},
    h("li", {}, h("span", {}, "Turn off LLMNR in Group Policy.")),
    h("li", {}, h("span", {}, "LLMNR again, then run "), h("code", {}, "Set-LLMNR TPM")),
    h("li", {}, h("span", { class: "rs-mono" }, "TPM")));
  glossary.glossTree(tree, "steps");
  assert.equal(tree.querySelectorAll(".kq-term").length, 1);
  assert.equal(tree.querySelector("code").textContent, "Set-LLMNR TPM");
  assert.equal(tree.textContent.replace(/\s+/g, " ").includes("LLMNR again"), true);
});

// ---------------------------------------------------------------- strings

test("every 5A string is in all three languages, with every term defined", () => {
  const read = (lang) => JSON.parse(readFileSync(new URL(`../ui/i18n/${lang}.json`, import.meta.url), "utf8"));
  const [en, ps, fa] = ["en", "ps", "fa-AF"].map(read);
  const keys = [
    "nav.home", "nav.problems", "settings.mode", "settings.mode_simple", "settings.mode_expert",
    "settings.mode_note_simple", "settings.mode_note_expert", "settings.search", "settings.search_count",
    "settings.search_none", "overview.next_best", "overview.next_best_go", "overview.next_best_unknown",
    "score.what", "score.band.good", "score.band.fair", "score.band.poor", "score.how", "score.drivers",
    "score.full", "score.gain", "score.soft", "score.unknown", "score.accepted", "glossary.words_here",
    ...["general", "privacy", "updates", "system"].flatMap((g) => [`settings.group.${g}`, `settings.group.${g}_note`]),
    ...["general", "notifications", "privacy", "updates", "licence", "advanced", "about"].flatMap((g) => [`settings.section.${g}`, `settings.section.${g}_note`]),
    "settings.sections", "settings.sub.language", "settings.sub.appearance", "settings.managed_details", "settings.first_run_note",
    "settings.reset", "settings.reset_note", "settings.reset_button", "settings.reset_confirm_title", "settings.reset_confirm", "settings.reset_done", "settings.open",
    ...glossary.TERMS.map(([id]) => `glossary.${id}`),
  ];
  for (const k of keys) {
    for (const [lang, table] of [["en", en], ["ps", ps], ["fa-AF", fa]]) {
      assert.ok(typeof table[k] === "string" && table[k].length, `${k} missing in ${lang}`);
      if (lang !== "en") assert.notEqual(table[k], en[k], `${k} is still English in ${lang}`);
    }
  }
});
