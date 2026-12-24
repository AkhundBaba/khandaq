// Settings, on one page of quiet sections with a search box:
//
//   General        language, digits, calendar · detail, theme, motion · sound
//   Notifications  what the tray toasts about, quiet hours, presentation mode
//   Privacy        what may leave this computer, NVD, names in exports, breach check
//   Updates        Al-Khandaq's own updates (selfupdate.js)
//   Licence        free use and the optional organisation key (licence.js)
//   Advanced       organisation policy, diagnostics, welcome screen, reset
//   About          versions and the background service, keyboard shortcuts
//
// Every setting is a row: its name and a one-line description on one side,
// its control (switch, choice or button) on the other. A setting the
// organisation manages keeps its row, disabled, with a lock. Language, theme
// and the other app preferences are stored in this app only; notification
// preferences in notify.json (read by the tray); privacy choices by the agent.
// Styles: ui/css/settings.css.
import { breachAccount, breachPassword, call, collectDiagnostics, getNotifyPrefs, setNotifyPrefs } from "../api.js";
import { diamond, drawing, h, icon } from "../dom.js";
import { choice, toggle } from "../parts.js";
import { asAdminIfNeeded, errorText, toast } from "../flows.js";
import { clock } from "../format.js";
import { LANGS, rtl, t, withoutIsolates } from "../i18n.js";
import { isExpert } from "../mode.js";
import { closeDialog, wireDialog } from "../motion.js";
import { isManaged } from "./common.js";
import { licenceCard } from "./licence.js";
import { note } from "./sections.js";
import { selfUpdateCard } from "./selfupdate.js";
import { soundControls } from "../sound.js";

// ------------------------------------------------------------------ controls

/** Label and choice as one row (the Privacy screen uses this too). */
export const seg = (label, id, options, value, onPick) => setRow({ id, label, control: choice(id, options, value, onPick) });

/** Choices of a setting the organisation may lock: disabled, with the reason. */
export const lockable = (options, locked) => locked
  ? options.map(([v, text, attrs]) => [v, text, { ...(attrs || {}), disabled: true, title: t("managed.locked") }])
  : options;

/**
 * One setting: name, lock, one-line description, control; `below` holds
 * anything that needs the full width (time fields, a check form).
 */
export function setRow({ id, label, desc, control, below, locked = false, lockText, labelFor }) {
  const descId = desc ? `${id}-d` : null;
  if (descId && control?.setAttribute && !control.hasAttribute("aria-describedby")) control.setAttribute("aria-describedby", descId);
  return h("div", { class: `row set${locked ? " is-locked" : ""}`, dataset: { key: `row:${id}` } },
    h("div", { class: "grow" },
      h(labelFor ? "label" : "span", { id, for: labelFor || null }, label),
      desc ? h("small", { id: descId }, desc) : null,
      locked ? h("small", { class: "set-lock" }, icon("lock"), h("span", {}, lockText || t("managed.locked"))) : null),
    control || null,
    below ? h("div", { class: "set-below" }, below) : null);
}

/**
 * Changes to a settings object that are not saved yet, by path
 * ("restart.mode"). They live in `store` (part of ctx.ui), so a redraw keeps
 * them; one that matches what is saved is no change and goes.
 */
export function draft(store, saved) {
  const edits = (store.edits ||= {});
  const read = (path) => path.split(".").reduce((o, k) => o?.[k], saved);
  for (const p of Object.keys(edits)) if (JSON.stringify(edits[p] ?? null) === JSON.stringify(read(p) ?? null)) delete edits[p];
  return {
    has: (path) => path in edits,
    get: (path) => (path in edits ? edits[path] : read(path)),
    /** `undefined` takes the change back. */
    set(path, value) {
      if (value === undefined) delete edits[path];
      else edits[path] = value;
    },
    dirty: Object.keys(edits).length > 0,
    merged() {
      const out = structuredClone(saved);
      for (const [path, value] of Object.entries(edits)) {
        const keys = path.split(".");
        const last = keys.pop();
        keys.reduce((o, k) => (o[k] ??= {}), out)[last] = value;
      }
      return out;
    },
  };
}

/** A titled part of a section; without a title its rows speak for themselves. */
export const panel = (id, title, ...children) => h("section", { class: "set-panel", "aria-labelledby": title ? id : null, dataset: { key: `sp:${id}` } },
  title ? h("h3", { id }, title) : null, ...children);

/** The button that sends a draft for approval; it waits until something changed. */
export const saveButton = (d, key, label, onSave) => h("div", { class: "set-save" },
  h("button", { class: "rs-btn", type: "button", disabled: !d.dirty, dataset: { key }, onclick: onSave }, label, " ", diamond()));

/** English · پښتو · دری, each in its own language and direction. */
export function langOptions() {
  return LANGS.map(([code, name]) => [code, name, { lang: code, dir: code === "en" ? "ltr" : "rtl", class: code === "en" ? null : "lang-rtl-btn" }]);
}

// ------------------------------------------------------------------ screen

/** The sections, in order: [id, panels(ctx)]. Expert mode adds details inside them. */
const SECTIONS = [
  ["general", (ctx) => [languagePanel(ctx), appearancePanel(ctx), soundPanel(ctx)]],
  ["notifications", (ctx) => [notificationsPanel(ctx)]],
  ["privacy", (ctx) => [privacyPanel(ctx), breachPanel(ctx)]],
  ["updates", (ctx) => [selfUpdateCard(ctx)]],
  ["licence", (ctx) => [licenceCard(ctx)]],
  ["advanced", (ctx) => [managedPanel(ctx), supportPanel(ctx)]],
  ["about", (ctx) => [servicePanel(ctx), helpPanel(ctx)]],
];

/** Opens Settings at section `id` (Home's update line, the licence strip, Privacy's back button). */
export function openSettings(ctx, id) {
  ctx.ui.settings = { q: "", tab: id };
  ctx.nav("settings");
}

/** Text a search compares: lower case, without bidi isolates or runs of spaces. */
const searchable = (text) => withoutIsolates(text).toLocaleLowerCase().replace(/\s+/g, " ").trim();

export function settings(ctx) {
  const ui = ctx.ui.settings || (ctx.ui.settings = { q: "" });
  const q = searchable(ui.q || "");

  let matched = 0;
  const sections = SECTIONS.map(([id, panels]) => {
    const name = t(`settings.section.${id}`);
    const all = panels(ctx).filter(Boolean);
    // A section whose name matches shows whole; otherwise only its matching panels.
    const shown = !q || searchable(name).includes(q) ? all : all.filter((p) => searchable(p.textContent).includes(q));
    matched += shown.length;
    if (!shown.length) return null;
    return h("section", { class: "group sec", "aria-labelledby": `sg-${id}`, dataset: { key: `sg:${id}` } },
      h("header", {}, h("h2", { id: `sg-${id}`, tabindex: "-1" }, name), h("p", {}, t(`settings.section.${id}_note`))),
      h("div", {}, shown));
  });
  if (ui.tab) requestAnimationFrame(() => showSection(ui));

  return h("div", { class: "page flat pg" },
    h("header", { class: "hd" }, h("h1", { class: "display" }, t("nav.settings")),
      h("div", { class: "set-search", role: "search" },
        h("label", { for: "settings-q" }, t("settings.search")),
        h("input", {
          type: "search", id: "settings-q", value: ui.q || "", autocomplete: "off", spellcheck: "false",
          "aria-describedby": "settings-q-result",
          oninput: (e) => { ui.q = e.target.value; ctx.rerender(); },
          onkeydown: (e) => { if (e.key === "Escape" && ui.q) { e.preventDefault(); ui.q = ""; ctx.rerender({ focusId: "settings-q" }); } },
        }),
        h("p", { class: "rs-micro", id: "settings-q-result", role: "status", "aria-live": "polite" },
          q ? (matched ? t("settings.search_count", { n: matched }) : t("settings.search_none")) : ""))),
    managedLine(ctx),
    sections);
}

/** Brings the section someone asked for to the top, once it is on the page. */
function showSection(ui) {
  const head = document.getElementById(`sg-${ui.tab}`);
  if (!head) return;
  ui.tab = null;
  head.scrollIntoView();
  head.focus({ preventScroll: true });
}

/** Organisation policy in force: one line at the top, details under Advanced. */
function managedLine(ctx) {
  const m = ctx.m.status?.managed;
  if (!m?.locked?.length) return null;
  return h("div", { class: "row", role: "note" }, icon("lock"),
    h("span", { class: "grow" }, t("managed.body", { n: m.locked.length })),
    h("button", { class: "link", type: "button", dataset: { key: "set-managed-more" }, onclick: () => openSettings(ctx, "advanced") }, t("settings.managed_details")));
}

// ------------------------------------------------------------------ General

function languagePanel(ctx) {
  return panel("sp-language", t("settings.sub.language"),
    setRow({ id: "s-lang", label: t("settings.language"), control: choice("s-lang", langOptions(), ctx.prefs.lang, (v) => ctx.setPref("lang", v)) }),
    rtl() ? setRow({ id: "s-digits", label: t("settings.digits"), desc: t("settings.digits_note"),
      control: choice("s-digits", [["latin", t("settings.digits_latin"), { dir: "ltr" }], ["eastern", t("settings.digits_eastern")]],
        ctx.prefs.digits, (v) => ctx.setPref("digits", v)) }) : null,
    rtl() ? setRow({ id: "s-calendar", label: t("settings.calendar"),
      control: choice("s-calendar", [["solar", t("settings.calendar_solar")], ["gregorian", t("settings.calendar_gregorian")]],
        ctx.prefs.calendar || "solar", (v) => ctx.setPref("calendar", v)) }) : null);
}

function appearancePanel(ctx) {
  const expert = isExpert(ctx);
  return panel("sp-look", t("settings.sub.appearance"),
    setRow({ id: "s-mode", label: t("settings.mode"), desc: t(expert ? "settings.mode_note_expert" : "settings.mode_note_simple"),
      control: choice("s-mode", [["simple", t("settings.mode_simple")], ["expert", t("settings.mode_expert")]],
        expert ? "expert" : "simple", (v) => ctx.setPref("mode", v)) }),
    setRow({ id: "s-theme", label: t("settings.theme"),
      control: choice("s-theme", [["system", t("settings.theme_system")], ["light", t("settings.theme_light")], ["dark", t("settings.theme_dark")]],
        ctx.prefs.theme, (v) => ctx.setPref("theme", v)) }),
    setRow({ id: "s-motion", label: t("settings.motion"), desc: t("settings.motion_note"),
      control: choice("s-motion", [["system", t("settings.motion_system")], ["reduce", t("settings.motion_reduce")]],
        ctx.prefs.motion, (v) => ctx.setPref("motion", v)) }));
}

function soundPanel(ctx) {
  // 5C: volume and preview (sound.js), as a label and its controls.
  const [label, controls] = soundControls((n) => ctx.setPref("soundVolume", n, false)).children;
  return panel("sp-sound", t("settings.sound"),
    setRow({ id: "s-sound", label: t("settings.sound"), desc: t("settings.sound_note"),
      control: choice("s-sound", [["off", t("settings.sound_off")], ["important", t("settings.sound_important")], ["all", t("settings.sound_all")]],
        ctx.prefs.sound, (v) => ctx.setPref("sound", v)) }),
    setRow({ id: "s-volume-l", label: label.textContent, labelFor: "s-volume", control: controls }));
}

// ------------------------------------------------------------ Notifications

/**
 * What the tray toasts about, quiet hours and presentation mode. Saved to
 * notify.json, which the tray re-reads at every check, so it works while
 * this window is closed. Held toasts show when the hold ends; critical ones
 * always show.
 */
function notificationsPanel(ctx) {
  const p = ctx.notifyPrefs;
  if (!p) {
    getNotifyPrefs().then((v) => { ctx.notifyPrefs = v; ctx.rerender(); }).catch(() => {});
    return panel("sp-notify", null, h("p", { class: "rs-muted" }, t("updates.loading")));
  }
  const save = async (next) => {
    ctx.notifyPrefs = next;
    ctx.rerender();
    try { await setNotifyPrefs(next); } catch (e) { toast(errorText(e), "bad"); }
  };
  const snoozing = p.snooze_until && new Date(p.snooze_until) > new Date();
  const time = (id, value, key) => h("label", { for: id }, h("span", {}, t(key)),
    h("input", { type: "time", id, value, dir: "ltr", onchange: (e) => e.target.value && save({ ...p, quiet: { ...p.quiet, [key.endsWith("from") ? "from" : "to"]: e.target.value } }) }));
  const tomorrow = () => { const d = new Date(); d.setDate(d.getDate() + 1); d.setHours(8, 0, 0, 0); return d.toISOString(); };
  const levelLocked = isManaged(ctx, "notifications.level");
  return panel("sp-notify", null,
    setRow({ id: "s-level", label: t("settings.notify_level"), desc: t("settings.level_note"), locked: levelLocked,
      control: choice("s-level", lockable([["critical", t("settings.level_critical")], ["important", t("settings.level_important")], ["all", t("settings.level_all")]], levelLocked),
        p.level, (v) => save({ ...p, level: v })) }),
    setRow({ id: "s-quiet", label: t("settings.quiet"), desc: t("settings.quiet_note"),
      control: toggle("s-quiet", !!p.quiet, (on) => save({ ...p, quiet: on ? (p.quiet || { from: "22:00", to: "07:00" }) : null })),
      below: p.quiet ? h("div", { class: "line wrap gap-4 quiet" }, night(p.quiet), time("q-from", p.quiet.from, "settings.quiet_from"), time("q-to", p.quiet.to, "settings.quiet_to")) : null }),
    setRow({ id: "s-snooze", label: t("settings.snooze"),
      desc: snoozing ? t("settings.snooze_until", { time: clock(p.snooze_until) }) : null,
      control: choice("s-snooze", [["off", t("settings.snooze_off")], ["hour", t("settings.snooze_hour")], ["tomorrow", t("settings.snooze_tomorrow")]],
        !snoozing ? "off" : new Date(p.snooze_until) - Date.now() <= 3660000 ? "hour" : "tomorrow",
        (v) => save({ ...p, snooze_until: v === "off" ? null : v === "hour" ? new Date(Date.now() + 3600000).toISOString() : tomorrow() })) }));
}

/** The day as a line that dips while it is quiet; the two times beside it say the same. */
function night({ from, to }) {
  const x = (time) => { const [hour, min] = time.split(":").map(Number); return 1 + (hour + min / 60) * 10; };
  const [a, b] = [x(from), x(to)];
  const dip = (start, end) => `H${start}V18H${end}V6`;
  return drawing("0 0 242 24", "night", `<path d="${a < b ? `M1 6${dip(a, b)}H241` : `M1 18H${b}V6H${a}V18H241`}"/>`);
}

// ------------------------------------------------------------------ Privacy

/** What the agent reports about privacy; read once per app session. */
const privacyState = { loading: false, data: null };

export function loadPrivacy(ctx) {
  if (privacyState.loading || privacyState.data) return privacyState.data;
  privacyState.loading = true;
  call({ cmd: "privacy" }).then((d) => { privacyState.data = d; ctx.rerender(); }).catch(() => {}).finally(() => { privacyState.loading = false; });
  return null;
}

/** Saves the choice (an administrator's), then scans so the result shows it. */
export async function savePrivacy(ctx, change) {
  const settings = { ...(privacyState.data || {}), ...change };
  try {
    const saved = await asAdminIfNeeded({ cmd: "set_privacy", settings }, "privacy", settings);
    privacyState.data = saved && typeof saved === "object" ? saved : settings;
    toast(t("privacy.saved"), "ok");
    call({ cmd: "scan_now" }).catch(() => {});
  } catch (e) {
    toast(errorText(e), "bad");
  }
  ctx.rerender();
}

/** Where data goes: the first-run notice and Settings show the same list. */
export function privacyList() {
  return h("ul", { class: "rs-muted" },
    ["updates", "feeds", "nvd", "optional"].map((k) => h("li", {}, t(`privacy.dest.${k}`))));
}

function privacyPanel(ctx) {
  const p = loadPrivacy(ctx);
  const redact = p?.redact_identifiers ? "on" : "off";
  return panel("sp-privacy", t("privacy.title"),
    h("p", {}, t("privacy.intro")),
    privacyList(),
    h("p", {}, h("button", { class: "link", type: "button", onclick: () => ctx.nav("privacy") }, t("privacy.screen.open"), icon("arrow", true))),
    setRow({ id: "s-privacy-nvd", label: t("privacy.nvd"), desc: t("privacy.nvd_hint"), locked: !!p?.nvd_managed, lockText: t("privacy.managed"),
      control: toggle("s-privacy-nvd", p?.nvd_lookups === true, (on) => savePrivacy(ctx, { nvd_lookups: on }), !!p?.nvd_managed) }),
    setRow({ id: "s-privacy-redact", label: t("privacy.redact"), desc: t("privacy.redact_hint"), locked: !!p?.redact_managed, lockText: t("privacy.managed"),
      control: choice("s-privacy-redact", lockable([["off", t("privacy.redact_off")], ["on", t("privacy.redact_on")]], !!p?.redact_managed),
        redact, (v) => savePrivacy(ctx, { redact_identifiers: v === "on" })) }));
}

/**
 * Opt-in breach check (Have I Been Pwned). Off until the person turns it on.
 * The password is hashed in the app process and only the first 5 characters
 * of its SHA-1 go out; the field is cleared after each check and nothing is
 * stored. The address check needs the person's own (paid) HIBP API key, which
 * is used for that one request and not kept.
 */
function breachPanel(ctx) {
  const on = ctx.prefs.breach === "on";
  const toggleRow = setRow({ id: "s-breach-on", label: t("breach.title"), desc: t("breach.intro"),
    control: toggle("s-breach-on", on, (v) => ctx.setPref("breach", v ? "on" : "off")) });
  if (!on) return panel("sp-breach", null, toggleRow);

  const status = h("p", { role: "status", "aria-live": "polite" });
  const pw = h("input", { type: "password", id: "breach-pw", autocomplete: "off", spellcheck: "false", dir: "ltr" });
  const button = h("button", { class: "rs-btn", type: "button" }, t("breach.check"));
  button.onclick = async () => {
    const value = pw.value;
    pw.value = "";
    if (!value) return;
    button.disabled = true;
    status.textContent = t("breach.checking");
    try {
      const r = await breachPassword(value);
      status.textContent = (r.count > 0 ? t("breach.pwned", { n: r.count.toLocaleString() }) : t("breach.clean")) + " " + t("breach.sent", { prefix: r.prefix_sent });
    } catch (e) {
      status.textContent = t("breach.error", { error: (e && e.message) || String(e) });
    } finally {
      button.disabled = false;
    }
  };

  const email = h("input", { type: "email", id: "breach-email", autocomplete: "off", dir: "ltr" });
  const key = h("input", { type: "password", id: "breach-key", autocomplete: "off", dir: "ltr" });
  const emailStatus = h("p", { role: "status", "aria-live": "polite" });
  const emailButton = h("button", { class: "rs-btn", type: "button" }, t("breach.email_check"));
  emailButton.onclick = async () => {
    const k = key.value;
    key.value = "";
    if (!email.value || !k) return;
    emailButton.disabled = true;
    emailStatus.textContent = t("breach.checking");
    try {
      const r = await breachAccount(email.value, k);
      emailStatus.textContent = r.breaches.length
        ? t("breach.email_found", { n: r.breaches.length, list: r.breaches.map((b) => `${b.title || b.name} (${b.breach_date})`).join(", ") })
        : t("breach.email_none");
    } catch (e) {
      emailStatus.textContent = t("breach.error", { error: (e && e.message) || String(e) });
    } finally {
      emailButton.disabled = false;
    }
  };

  const field = (id, label, ...control) => h("div", { class: "row field" }, h("label", { for: id }, label), ...control);
  return panel("sp-breach", null, toggleRow,
    h("p", { class: "rs-muted" }, t("breach.how")),
    field("breach-pw", t("breach.password_label"), pw, button),
    status,
    h("h4", {}, t("breach.email_title")),
    h("p", { class: "rs-muted" }, t("breach.email_note")),
    field("breach-email", t("breach.email_label"), email),
    field("breach-key", t("breach.key_label"), key, emailButton),
    emailStatus,
    h("p", { class: "rs-muted" }, t("breach.attribution")));
}

// ----------------------------------------------------------------- Advanced

/** Organisation policy in force on this computer (Group Policy, Intune, policy.d). */
function managedPanel(ctx) {
  const m = ctx.m.status?.managed;
  if (!m) return null;
  return panel("s-managed", t("managed.title"),
    h("p", {}, t("managed.body", { n: m.locked.length }), " ", t("managed.note")),
    isExpert(ctx) ? h("ul", { class: "rows" }, m.locked.map((k) => h("li", { class: "pg-path", dir: "ltr" }, k))) : null,
    m.sources.length ? h("p", { class: "rs-muted" }, t("managed.sources", { list: m.sources.join(" · ") })) : null,
    (m.problems || []).map((p) => note("warn", p)));
}

/** Diagnostics for support, the welcome screen again, and resetting this app's preferences. */
function supportPanel(ctx) {
  const said = h("p", { role: "status", "aria-live": "polite" });
  const diag = h("button", { class: "rs-btn", type: "button", disabled: !!ctx.info.demo, dataset: { key: "s-diag-btn" } }, t("settings.diagnostics_collect"));
  diag.onclick = async () => {
    diag.disabled = true;
    said.textContent = t("settings.diagnostics_working");
    try {
      const path = await collectDiagnostics();
      said.textContent = t("settings.diagnostics_saved", { path });
      toast(t("settings.diagnostics_saved", { path }));
    } catch (e) {
      said.textContent = e && e.code === "declined" ? "" : errorText(e);
    } finally {
      diag.disabled = false;
    }
  };
  return panel("sp-support", null,
    setRow({ id: "s-diag", label: t("settings.diagnostics"), desc: t("settings.diagnostics_note"), control: diag, below: said }),
    setRow({ id: "s-first-run", label: t("settings.first_run"), desc: t("settings.first_run_note"),
      control: h("button", { class: "rs-btn", type: "button", onclick: () => ctx.setPref("firstRunDone", false) }, t("settings.show_first_run")) }),
    setRow({ id: "s-reset", label: t("settings.reset"), desc: t("settings.reset_note"),
      control: h("button", { class: "rs-btn rs-btn-danger", type: "button", dataset: { key: "s-reset-btn" }, onclick: () => confirmReset(ctx) }, t("settings.reset_button")) }));
}

/** This app's own preferences as a new install has them; language and detail level stay. */
const RESET = { theme: "system", motion: "system", sound: "important", soundVolume: 70, digits: "latin", calendar: "solar", breach: "off" };

/** Asks first: "Reset app preferences?" Reset / Cancel. */
function confirmReset(ctx) {
  const yes = h("button", { class: "rs-btn rs-btn-primary", type: "submit" }, t("settings.reset_confirm"));
  const dialog = h("dialog", { class: "sheet", "aria-labelledby": "reset-h", "aria-describedby": "reset-d" },
    h("form", { method: "dialog" },
      h("h2", { id: "reset-h" }, t("settings.reset_confirm_title")),
      h("p", { id: "reset-d" }, t("settings.reset_note")),
      h("div", { class: "line" }, yes,
        h("button", { class: "rs-btn", type: "button", autofocus: true, onclick: () => closeDialog(dialog) }, t("action.cancel")))));
  wireDialog(dialog);
  dialog.addEventListener("close", () => dialog.remove());
  dialog.querySelector("form").addEventListener("submit", async (e) => {
    e.preventDefault();
    closeDialog(dialog);
    for (const [k, v] of Object.entries(RESET)) await ctx.setPref(k, v, false);
    ctx.rerender({ focusKey: "s-reset-btn" });
    toast(t("settings.reset_done"), "ok");
  });
  document.body.append(dialog);
  dialog.showModal();
}

// -------------------------------------------------------------------- About

/** The agent this app talks to. Address, protocol and monitors show in expert mode only. */
function servicePanel(ctx) {
  const info = ctx.info;
  const m = ctx.m;
  const expert = isExpert(ctx);
  return panel("s-agent", t("settings.agent"),
    h("dl", { class: "kq-kv" },
      h("dt", {}, t("settings.connection")), h("dd", {}, info.demo ? t("settings.demo") : m.online ? t("state.online") : t("state.offline")),
      expert ? [h("dt", {}, t("settings.endpoint")), h("dd", {}, info.endpoint)] : null,
      h("dt", {}, t("settings.agent_version")), h("dd", {}, m.status?.agent_version || "—"),
      expert ? [h("dt", {}, t("settings.protocol")), h("dd", {}, "2")] : null,
      expert ? [h("dt", {}, t("settings.monitors")), h("dd", {}, m.status?.monitors?.length ? m.status.monitors.join(", ") : t("settings.none"))] : null,
      h("dt", {}, t("settings.app_version")), h("dd", {}, info.version)));
}

function helpPanel(ctx) {
  return panel("s-about", null,
    setRow({ id: "s-about-l", label: t("tray.about"), desc: t("about.tagline"),
      control: h("button", { class: "rs-btn", type: "button", onclick: () => ctx.nav("about") }, t("settings.open")) }),
    setRow({ id: "s-keys", label: t("settings.keyboard"), desc: t("settings.shortcuts") }));
}
