// Session 5C: the motion and feedback helpers (ui/js/motion.js) and the
// sound settings (ui/js/sound.js), under both reduced-motion paths.
//
//   node --test crates/khandaq-app/tests-js/
import { test, beforeEach, mock } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { installDom } from "./dom-shim.mjs";

installDom();
// The app's own English strings, so the tests see real words.
const EN = JSON.parse(readFileSync(new URL("../ui/i18n/en.json", import.meta.url), "utf8"));
globalThis.fetch = async () => ({ ok: true, json: async () => EN, text: async () => JSON.stringify(EN) });
const { h } = await import("../ui/js/dom.js");
const { setLang } = await import("../ui/js/i18n.js");
const motion = await import("../ui/js/motion.js");
const sound = await import("../ui/js/sound.js");
await setLang("en");

const animationEnd = (el) => {
  const ev = new Event("animationend", { bubbles: true });
  el.dispatchEvent(ev);
};

beforeEach(() => {
  for (const n of [...document.body.childNodes]) n.remove();
  motion.setMotionPref("system");
  sound.setSoundPref("important");
  sound.setSoundVolume(70);
});

test("both reduced-motion paths turn motion off", () => {
  assert.equal(motion.motionOn(), true);
  motion.setMotionPref("reduce");
  assert.equal(motion.motionOn(), false);
  assert.ok(document.documentElement.classList.contains("no-motion"), "the in-app setting sets no-motion");
  assert.equal(motion.duration("--dur-2"), 0);
  motion.setMotionPref("system");
  assert.ok(!document.documentElement.classList.contains("no-motion"));
  assert.ok(motion.duration("--dur-2") > 0);
});

test("exit: the element loses its id and focus at once, and goes after its animation", () => {
  const panel = h("section", { id: "notices", class: "notices" }, h("h2", { id: "notices-h" }, "x"));
  document.body.append(panel);
  motion.exit(panel);
  assert.equal(document.getElementById("notices"), null, "no longer found by id");
  assert.equal(document.getElementById("notices-h"), null, "nor its parts");
  assert.ok(panel.classList.contains("leaving"));
  assert.equal(panel.getAttribute("aria-hidden"), "true");
  assert.equal(panel.inert, true);
  assert.ok(panel.isConnected, "still on screen while it fades");
  animationEnd(panel);
  assert.ok(!panel.isConnected, "removed when the animation ends");
});

test("exit with motion off removes at once; `into` moves a leaving sheet out of its layer", () => {
  const layer = h("div", { id: "layer" });
  const row = h("div", { class: "app-row" }, layer);
  document.body.append(row);
  const sheet = h("aside", { class: "plan" });
  layer.append(sheet);
  motion.exit(sheet, { into: row });
  assert.equal(sheet.parentNode, row);
  animationEnd(sheet);
  assert.ok(!sheet.isConnected);

  motion.setMotionPref("reduce");
  const quick = h("div", { id: "q" });
  document.body.append(quick);
  motion.exit(quick);
  assert.ok(!quick.isConnected);
});

function fakeDialog() {
  const d = h("dialog", { class: "sheet" });
  d.close = (v) => { d.open = false; d.returnValue = v; d.dispatchEvent(new Event("close")); };
  d.open = true;
  document.body.append(d);
  return d;
}

test("closeDialog waits for the exit animation; Esc goes the same way", () => {
  const d = fakeDialog();
  let closed = 0;
  d.addEventListener("close", () => closed++);
  motion.closeDialog(d);
  assert.ok(d.classList.contains("closing"));
  assert.equal(d.open, true, "open while it fades");
  motion.closeDialog(d); // a second press does not close twice
  animationEnd(d);
  assert.equal(d.open, false);
  assert.equal(closed, 1);
  assert.ok(!d.classList.contains("closing"));

  const e = motion.wireDialog(fakeDialog());
  const cancel = new Event("cancel", { cancelable: true });
  e.dispatchEvent(cancel);
  assert.equal(cancel.defaultPrevented, true, "Esc is held for the animation");
  assert.ok(e.classList.contains("closing"));
});

test("closeDialog with motion off closes at once and Esc is left to the browser", () => {
  motion.setMotionPref("reduce");
  const d = motion.wireDialog(fakeDialog());
  motion.closeDialog(d);
  assert.equal(d.open, false);
  const f = motion.wireDialog(fakeDialog());
  const cancel = new Event("cancel", { cancelable: true });
  f.dispatchEvent(cancel);
  assert.equal(cancel.defaultPrevented, false);
});

test("Copied: a text button says so, an icon button changes its name, both come back", () => {
  mock.timers.enable({ apis: ["setTimeout"] });
  try {
    const text = h("button", { type: "button" }, "Copy");
    const iconOnly = h("button", { type: "button", "aria-label": "Copy path", title: "Copy path" }, h("svg"));
    document.body.append(text, iconOnly);
    text.dispatchEvent(new Event("kq-copied", { bubbles: true }));
    motion.copied(iconOnly);
    assert.equal(text.textContent, EN["remedy.copied"]);
    assert.ok(text.classList.contains("is-copied"));
    assert.equal(iconOnly.getAttribute("aria-label"), EN["remedy.copied"]);
    assert.equal(document.getElementById("sr-announce").textContent, EN["remedy.copied"], "said to screen readers");
    mock.timers.tick(2000);
    assert.equal(text.textContent, "Copy");
    assert.ok(!text.classList.contains("is-copied"));
    assert.equal(iconOnly.getAttribute("aria-label"), "Copy path");
    assert.equal(iconOnly.getAttribute("title"), "Copy path");
  } finally {
    mock.timers.reset();
  }
});

test("indeterminate progress has a name and no value", () => {
  const bar = motion.indeterminate("Working out the plan…");
  assert.equal(bar.getAttribute("role"), "progressbar");
  assert.equal(bar.getAttribute("aria-label"), "Working out the plan…");
  assert.equal(bar.hasAttribute("aria-valuenow"), false);
  assert.ok(bar.classList.contains("indeterminate"));
});

/** A findings list as the screen draws it: listitems holding keyed row buttons. */
const list = (ids) => h("div", { role: "list" },
  h("div", { class: "group-head" }, "High"),
  ids.map((id, i) => h("div", { role: "listitem" }, h("button", { class: "f-row", dataset: { key: `0.${i}` }, "data-id": id }, id))));

test("a fixed finding's row folds away between its old neighbours", () => {
  const root = h("div", {}, list(["a", "b", "c"]));
  document.body.append(root);
  const id = (el) => el.getAttribute("data-id");
  const captured = motion.captureLeaving(root, { selector: ".f-row", id, leaving: (el) => id(el) === "b" });
  assert.equal(captured.length, 1);
  // The redraw: "b" is gone and the keys moved up (keys are positions).
  root.replaceChildren(list(["a", "c"]));
  motion.playLeaving(root, captured, { selector: ".f-row", id });
  const items = root.querySelectorAll("[role='listitem']");
  assert.equal(items.length, 3, "the copy is back for its exit");
  const ghost = items[1];
  assert.ok(ghost.classList.contains("row-leaving"));
  assert.equal(ghost.getAttribute("aria-hidden"), "true");
  assert.equal(ghost.inert, true);
  assert.equal(ghost.textContent, "b");
  animationEnd(ghost);
  assert.equal(root.querySelectorAll("[role='listitem']").length, 2);
});

test("a row that is still on screen, or any row with motion off, is left alone", () => {
  const root = h("div", {}, list(["a", "b"]));
  document.body.append(root);
  const id = (el) => el.getAttribute("data-id");
  const captured = motion.captureLeaving(root, { selector: ".f-row", id, leaving: () => true });
  root.replaceChildren(list(["a", "b"]));
  motion.playLeaving(root, captured, { selector: ".f-row", id });
  assert.equal(root.querySelectorAll(".row-leaving").length, 0);

  motion.setMotionPref("reduce");
  assert.deepEqual(motion.captureLeaving(root, { selector: ".f-row", id, leaving: () => true }), []);
});

test("the safe moment is said to screen readers, and animates only with motion on", () => {
  motion.safeMoment();
  assert.equal(document.getElementById("sr-announce").textContent, EN["motion.safe_now"]);
  assert.ok(document.documentElement.classList.contains("safe-moment"));
  document.documentElement.classList.remove("safe-moment");
  motion.setMotionPref("reduce");
  motion.safeMoment();
  assert.ok(!document.documentElement.classList.contains("safe-moment"));
});

/** Web Audio stand-in: counts notes and records each cue's output gain. */
function fakeAudio() {
  const log = { oscillators: 0, gains: [] };
  const param = () => ({ value: 0, setValueAtTime() {}, linearRampToValueAtTime() {}, exponentialRampToValueAtTime() {} });
  const node = (extra = {}) => ({ connect: (n) => n, ...extra });
  globalThis.AudioContext = class {
    constructor() { this.state = "running"; this.currentTime = 0; this.destination = node(); }
    resume() { return Promise.resolve(); }
    createGain() { const g = node({ gain: param() }); log.gains.push(g); return g; }
    createBiquadFilter() { return node({ frequency: param() }); }
    createOscillator() { log.oscillators++; return node({ frequency: param(), start() {}, stop() {} }); }
  };
  return log;
}

test("sound: volume is clamped, the preview plays what the setting allows, scaled by volume", () => {
  sound.setSoundVolume(140);
  assert.equal(sound.soundVolume(), 100);
  sound.setSoundVolume("x");
  assert.equal(sound.soundVolume(), 70);
  sound.setSoundVolume(-5);
  assert.equal(sound.soundVolume(), 0);

  sound.setSoundPref("important");
  assert.deepEqual(sound.allowedCues(), ["fix", "threat", "critical"]);
  sound.setSoundPref("all");
  assert.deepEqual(sound.allowedCues(), ["scan", "fix", "threat", "critical"]);
  sound.setSoundPref("off");
  assert.deepEqual(sound.allowedCues(), []);

  const log = fakeAudio();
  mock.timers.enable({ apis: ["setTimeout"] });
  try {
    sound.setSoundPref("important");
    sound.setSoundVolume(50);
    sound.preview();
    mock.timers.tick(3000);
    const notes = ["fix", "threat", "critical"].reduce((n, c) => n + sound.CUES[c].notes.length, 0);
    assert.equal(log.oscillators, notes, "every allowed cue played");
    const outs = log.gains.filter((g) => g.gain.value > 0); // the per-cue outputs (envelopes start at 0)
    assert.deepEqual(outs.map((g) => g.gain.value), ["fix", "threat", "critical"].map((c) => sound.CUES[c].gain * 0.5));
  } finally {
    mock.timers.reset();
    delete globalThis.AudioContext;
  }
});

test("sound: the critical cue is soft (no square wave, a lower pitch, a gentler filter)", () => {
  const c = sound.CUES.critical;
  assert.notEqual(c.type, "square");
  assert.ok(Math.max(...c.notes.map(([f]) => f)) <= 700, "no shrill top note");
  assert.ok(!c.cutoff || c.cutoff <= 1500);
  assert.ok(c.gain <= sound.CUES.threat.gain, "no louder than a new problem");
});

test("sound controls: a named volume slider and a sample button, disabled while sound is off", () => {
  let saved = null;
  sound.setSoundPref("important");
  const row = sound.soundControls((n) => { saved = n; });
  const slider = row.querySelector("input");
  assert.equal(slider.getAttribute("type"), "range");
  assert.equal(row.querySelector("label").getAttribute("for"), slider.id);
  assert.equal(row.querySelector("label").textContent, EN["settings.sound_volume"]);
  assert.equal(row.querySelector("button").textContent, EN["settings.sound_preview"]);
  slider.value = "40";
  slider.dispatchEvent(new Event("input"));
  slider.dispatchEvent(new Event("change"));
  assert.equal(saved, 40);
  assert.equal(sound.soundVolume(), 40);

  sound.setSoundPref("off");
  const off = sound.soundControls(() => {});
  assert.ok(off.querySelector("input").disabled);
  assert.ok(off.querySelector("button").disabled);
});
