// Simple and expert mode, and what the score means.
//
// Simple mode is the default for a new install: five rail items (Home,
// Problems, Protection, Updates, Settings) and no check ids, protocol,
// endpoint or monitor names. Expert mode is the full app as it was before
// simple mode existed. An install that already had saved preferences from
// before this switch (it finished the first run) upgrades into expert mode,
// so nobody who knew the app finds half of it gone.

export const MODES = ["simple", "expert"];

/** The rail in simple mode, in this order; every other page is still reachable by link. */
export const SIMPLE_SECTIONS = ["overview", "findings", "protection", "updates", "settings"];

/**
 * The mode for preferences read from storage. `stored` is the parsed
 * `kq.prefs` object, or null when nothing was saved (a new install).
 * A saved mode wins; without one, a person who had already finished the
 * first run is an upgrade and keeps the full UI.
 */
export function modeFor(stored) {
  if (stored && MODES.includes(stored.mode)) return stored.mode;
  if (stored && stored.firstRunDone === true) return "expert";
  return "simple";
}

export const isExpert = (ctx) => ctx.prefs?.mode === "expert";

/**
 * The app's preferences (`kq.prefs`) over `defaults`, with a mode. When the
 * stored ones have no mode yet (an install from before simple mode), the mode
 * modeFor() picks is saved straight away, so the answer never changes later.
 * A new install saves nothing until the person changes something.
 */
export function readPrefs(defaults, storage = globalThis.localStorage) {
  let stored = null;
  try {
    stored = JSON.parse(storage.getItem("kq.prefs") || "null");
  } catch { /* unreadable: start as a new install */ }
  if (!stored || typeof stored !== "object") stored = null;
  const prefs = { ...defaults, ...(stored || {}) };
  if (!MODES.includes(prefs.mode)) {
    prefs.mode = modeFor(stored);
    if (stored) try { storage.setItem("kq.prefs", JSON.stringify(prefs)); } catch { /* private mode: keep in memory */ }
  }
  return prefs;
}

/** The rail's [id, icon, screen] rows for a mode, from the full list. */
export function railSections(all, mode) {
  if (mode === "expert") return all;
  return SIMPLE_SECTIONS.map((id) => all.find(([s]) => s === id)).filter(Boolean);
}

/** Rail label key: simple mode says Home and Problems, expert mode keeps its names. */
export function navKey(id, mode) {
  if (mode !== "expert" && id === "overview") return "nav.home";
  if (mode !== "expert" && id === "findings") return "nav.problems";
  return `nav.${id}`;
}

// ------------------------------------------------------------------ score

/** Points per problem, as khandaq-core/src/score.rs counts them (a warning costs half). */
export const PENALTY = { critical: 30, high: 15, medium: 6, low: 2 };

/** score.rs `soften`: 100 - lost up to 60 points lost, then the last 40 halve every further 60. */
export function soften(lost) {
  if (lost <= 60) return 100 - lost;
  return Math.floor(40 * 0.5 ** ((lost - 60) / 60));
}

/** How many points the score would go up if a problem costing `cost` points were fixed. */
export function gainIfFixed(score, cost) {
  if (!score || !cost) return 0;
  const lost = score.lost ?? 100 - score.value;
  return Math.max(0, soften(Math.max(0, lost - cost)) - soften(lost));
}

/** "good" (80+), "fair" (50–79) or "poor": the band a score sits in. */
export const band = (value) => (value >= 80 ? "good" : value >= 50 ? "fair" : "poor");
