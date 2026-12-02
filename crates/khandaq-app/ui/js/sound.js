// Four short cues, synthesised with Web Audio (no files, nothing to load):
//   scan  - a scan finished (soft; "All" only)
//   fix   - a fix was applied
//   threat - a new problem appeared
//   critical - a new critical problem appeared
//
// Settings (Sound): "off", "important" (default: fix, threat, critical) or
// "all", a volume (0-100, default 70) and a preview button (soundControls).
// Cues play only while this window is visible and in front; when it isn't,
// the tray's toast carries Windows' own sound. Callers play cues for real
// changes only (never on boot or a redraw).
//
// The critical cue is urgent but not alarming: two soft falling notes, a
// warm (triangle) voice through a low-pass filter, no harsh square wave.
import { h } from "./dom.js";
import { t } from "./i18n.js";

let pref = "important";
let volume = 0.7;
let ctx = null;

export function setSoundPref(value) {
  pref = ["off", "important", "all"].includes(value) ? value : "important";
}

/** 0-100 from Settings; anything else falls back to 70. */
export function setSoundVolume(value) {
  const n = Number(value);
  volume = Number.isFinite(n) ? Math.min(100, Math.max(0, n)) / 100 : 0.7;
}

export const soundVolume = () => Math.round(volume * 100);

const IMPORTANT = new Set(["fix", "threat", "critical"]);

function audio() {
  if (!ctx) {
    const Ctor = window.AudioContext || window.webkitAudioContext;
    if (!Ctor) return null;
    ctx = new Ctor();
  }
  if (ctx.state === "suspended") ctx.resume().catch(() => {});
  return ctx;
}

// The first click or key press unlocks audio, as browsers require.
for (const type of ["pointerdown", "keydown"]) {
  window.addEventListener(type, () => { if (pref !== "off") audio(); }, { once: true, capture: true });
}

/** [frequency Hz, start s, length s] per note; one voice shape per cue. Gains are at full volume. */
export const CUES = {
  scan: { type: "sine", gain: 0.05, notes: [[659, 0, 0.09], [880, 0.08, 0.14]] },
  fix: { type: "triangle", gain: 0.07, notes: [[523, 0, 0.08], [659, 0.07, 0.08], [784, 0.14, 0.18]] },
  threat: { type: "triangle", gain: 0.08, notes: [[740, 0, 0.12], [554, 0.13, 0.2]] },
  critical: { type: "triangle", gain: 0.075, cutoff: 1400, notes: [[659, 0, 0.16], [494, 0.2, 0.32]] },
};

/** The cues the current setting plays, in order. */
export const allowedCues = () => (pref === "off" ? [] : Object.keys(CUES).filter((c) => pref === "all" || IMPORTANT.has(c)));

export function play(cue) {
  if (pref === "off" || (pref === "important" && !IMPORTANT.has(cue))) return;
  if (document.visibilityState !== "visible" || !document.hasFocus()) return;
  voice(cue);
}

function voice(cue) {
  const spec = CUES[cue];
  const ac = spec && volume > 0 && audio();
  if (!ac || ac.state === "closed") return false;
  const t0 = ac.currentTime + 0.01;
  const out = ac.createGain();
  out.gain.value = spec.gain * volume;
  let tail = out;
  if (spec.cutoff) {
    const lp = ac.createBiquadFilter();
    lp.type = "lowpass";
    lp.frequency.value = spec.cutoff;
    out.connect(lp);
    tail = lp;
  }
  tail.connect(ac.destination);
  for (const [freq, at, len] of spec.notes) {
    const osc = ac.createOscillator();
    const env = ac.createGain();
    osc.type = spec.type;
    osc.frequency.value = freq;
    // Short attack and release: no clicks.
    env.gain.setValueAtTime(0, t0 + at);
    env.gain.linearRampToValueAtTime(1, t0 + at + 0.015);
    env.gain.exponentialRampToValueAtTime(0.001, t0 + at + len);
    osc.connect(env).connect(out);
    osc.start(t0 + at);
    osc.stop(t0 + at + len + 0.02);
  }
  return true;
}

let previewTimers = [];

/**
 * Plays every cue the current setting allows, one after another, at the
 * current volume: the person hears what they chose. Pressing it is the
 * gesture that unlocks audio, so it does not wait for focus checks.
 */
export function preview() {
  previewTimers.forEach(clearTimeout);
  previewTimers = allowedCues().map((cue, i) => setTimeout(() => voice(cue), i * 700));
}

/**
 * The Settings hook: volume slider and "Play a sample", as one set-row.
 * `onVolume(n)` saves the new volume (ctx.setPref("soundVolume", n, false)).
 * Both are disabled while sound is off.
 */
export function soundControls(onVolume) {
  const off = pref === "off";
  const label = t("settings.sound_volume");
  const slider = h("input", {
    type: "range", id: "s-volume", min: "0", max: "100", step: "5", value: String(soundVolume()), disabled: off,
    "aria-valuetext": `${soundVolume()}%`, dataset: { key: "s-volume" },
  });
  slider.addEventListener("input", () => {
    setSoundVolume(slider.value);
    slider.setAttribute("aria-valuetext", `${slider.value}%`);
  });
  slider.addEventListener("change", () => {
    onVolume?.(soundVolume());
    preview();
  });
  const sample = h("button", { class: "rs-btn", type: "button", disabled: off, dataset: { key: "s-sound-preview" }, onclick: preview },
    t("settings.sound_preview"));
  return h("div", { class: "set-row sound-row" }, h("label", { for: "s-volume" }, label),
    h("div", { class: "line gap-3 wrap" }, slider, sample));
}
