// Settings, in sections with their own navigation:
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
// Styles: ui/settings.css.
import { breachAccount, breachPassword, call, collectDiagnostics, getNotifyPrefs, setNotifyPrefs } from "../api.js";
import { h, icon } from "../dom.js";
import { asAdminIfNeeded, errorText, toast } from "../flows.js";
import { clock } from "../format.js";
import { LANGS, rtl, t, withoutIsolates } from "../i18n.js";
import { isExpert } from "../mode.js";
import { closeDialog, wireDialog } from "../motion.js";
import { isManaged } from "./common.js";
import { licenceCard } from "./licence.js";
import { selfUpdateCard } from "./selfupdate.js";
import { soundControls } from "../sound.js";
import { rovingRadio } from "./findings.js";

// ------------------------------------------------------------------ controls

/** A row of radio buttons (one choice of a few), labelled by element `id`. */
function choice(id, options, value, onPick) {
  const group = h("div", { class: "rs-seg", role: "radiogroup", "aria-labelledby": id },
    options.map(([v, text, attrs]) => h("button", {
      type: "button", role: "radio", "aria-checked": String(v === value), tabindex: v === value ? "0" : "-1",
      dataset: { key: `seg:${id}:${v}` }, onclick: () => onPick(v), ...(attrs || {}),
    }, text)));
  rovingRadio(group);
  return group;
}

/** Label and choice as one set-row (the Privacy screen uses this too). */
export function seg(label, id, options, value, onPick) {
  return h("div", { class: "set-row" }, h("span", { id }, label), h("div", {}, choice(id, options, value, onPick)));
}

/** An on/off switch, labelled by element `id`. */
function toggle(id, on, onChange, disabled = false) {
  return h("button", {
    type: "button", class: "sx-switch", role: "switch", "aria-checked": String(on), "aria-labelledby": id,
    disabled, title: disabled ? t("managed.locked") : null, dataset: { key: `sw:${id}` }, onclick: () => onChange(!on),
  }, h("span", { class: "sx-knob", "aria-hidden": "true" }));
}

/** Choices of a setting the organisation may lock: disabled, with the reason. */
const lockable = (options, locked) => locked
  ? options.map(([v, text, attrs]) => [v, text, { ...(attrs || {}), disabled: true, title: t("managed.locked") }])
  : options;

/**
 * One setting: name, lock, one-line description, control; `below` holds
 * anything that needs the full width (time fields, a check form).
 */
function row({ id, label, desc, control, below, locked = false, lockText, labelFor }) {
  const descId = desc ? `${id}-d` : null;
  if (descId && control?.setAttribute && !control.hasAttribute("aria-describedby")) control.setAttribute("aria-describedby", descId);
  return h("div", { class: `sx-row${locked ? " is-locked" : ""}`, dataset: { key: `row:${id}` } },
    h("div", { class: "sx-text" },
      h("div", { class: "sx-name" },
        h(labelFor ? "label" : "span", { class: "sx-label", id, for: labelFor || null }, label),
        locked ? h("span", { class: "sx-lock" }, icon("lock"), h("span", {}, lockText || t("managed.locked"))) : null),
      desc ? h("p", { class: "sx-desc", id: descId }, desc) : null),
    control ? h("div", { class: "sx-control" }, control) : null,
    below ? h("div", { class: "sx-below" }, below) : null);
}

/** A card of rows under an optional small heading. */
function panel(id, title, ...children) {
  return h("section", { class: "kq-card sx-panel", "aria-labelledby": title ? id : null, dataset: { key: `sp:${id}` } },
    title ? h("h3", { class: "sx-panel-title", id }, title) : null,
    children);
}

/** English · پښتو · دری, each in its own language and direction. */
export function langOptions() {
  return LANGS.map(([code, name]) => [code, name, { lang: code, dir: code === "en" ? "ltr" : "rtl", class: code === "en" ? null : "lang-rtl-btn" }]);
}

// ------------------------------------------------------------------ screen

/**
 * The sections, in order: [id, panels(ctx)]. Each panel function returns a
 * panel or null. Both modes show every section; expert mode adds details
 * inside them and the search box.
 */
const SECTIONS = [
  ["general", (ctx) => [languagePanel(ctx), appearancePanel(ctx), soundPanel(ctx)]],
  ["notifications", (ctx) => [notificationsPanel(ctx)]],
  ["privacy", (ctx) => [privacyPanel(ctx), breachPanel(ctx)]],
  ["updates", (ctx) => [selfUpdateCard(ctx)]],
  ["licence", (ctx) => [licenceCard(ctx)]],
  ["advanced", (ctx) => [managedPanel(ctx), supportPanel(ctx)]],
  ["about", (ctx) => [servicePanel(ctx), helpPanel(ctx)]],
];
const IDS = SECTIONS.map(([id]) => id);

/** Opens Settings at section `id` (Home's update line, the licence strip, Privacy's back button). */
export function openSettings(ctx, id) {
  const ui = ctx.ui.settings || (ctx.ui.settings = { q: "" });
  if (IDS.includes(id)) ui.tab = id;
  ui.q = "";
  ctx.nav("settings");
}

/** Text a search compares: lower case, without bidi isolates or runs of spaces. */
const searchable = (text) => withoutIsolates(text).toLocaleLowerCase().replace(/\s+/g, " ").trim();

export function settings(ctx) {
  const ui = ctx.ui.settings || (ctx.ui.settings = { q: "" });
  if (!IDS.includes(ui.tab)) ui.tab = "general";
  const expert = isExpert(ctx);
  const q = expert ? searchable(ui.q || "") : "";

  const pick = (id) => {
    ui.tab = id;
    ui.q = "";
    ctx.rerender({ focusKey: `sx-tab:${id}` });
    // A new section starts at its top.
    const page = document.querySelector(".sx-page");
    if (page) page.scrollTop = 0;
  };
  const nav = h("nav", { class: "sx-nav", "aria-label": t("settings.sections") },
    h("ul", { class: "plain" }, IDS.map((id) => h("li", {},
      h("button", {
        type: "button", class: "sx-tab", "aria-current": !q && id === ui.tab ? "page" : null,
        dataset: { key: `sx-tab:${id}` }, onclick: () => pick(id),
      }, t(`settings.section.${id}`))))));

  let matched = 0;
  const groups = (q ? SECTIONS : SECTIONS.filter(([id]) => id === ui.tab)).map(([id, panels]) => {
    const name = t(`settings.section.${id}`);
    const all = panels(ctx).filter(Boolean);
    // A section whose name matches shows whole; otherwise only its matching panels.
    const shown = !q || searchable(name).includes(q) ? all : all.filter((p) => searchable(p.textContent).includes(q));
    matched += shown.length;
    if (!shown.length) return null;
    // Card titles are h2 in their own files; under the section heading they are level 3.
    for (const p of shown) for (const head of p.querySelectorAll("h2")) head.setAttribute("aria-level", "3");
    return h("section", { class: "set-group sx-section", "aria-labelledby": `sg-${id}`, dataset: { key: `sg:${id}` } },
      h("header", { class: "sx-head" },
        h("h2", { class: "sx-title", id: `sg-${id}` }, name),
        h("p", { class: "sx-note" }, t(`settings.section.${id}_note`))),
      shown);
  });

  const search = expert ? h("div", { class: "set-search sx-search", role: "search" },
    h("label", { for: "settings-q", class: "small" }, t("settings.search")),
    h("input", {
      type: "search", id: "settings-q", value: ui.q || "", autocomplete: "off", spellcheck: "false",
      "aria-describedby": "settings-q-result",
      oninput: (e) => { ui.q = e.target.value; ctx.rerender(); },
      onkeydown: (e) => { if (e.key === "Escape" && ui.q) { e.preventDefault(); ui.q = ""; ctx.rerender({ focusId: "settings-q" }); } },
    }),
    h("p", { class: "tiny muted", id: "settings-q-result", role: "status", "aria-live": "polite" },
      q ? (matched ? t("settings.search_count", { n: matched }) : t("settings.search_none")) : "")) : null;

  return h("div", { class: "page one sx-page" },
    h("div", { class: "col" },
      h("div", { class: "sx-top" }, h("h1", { class: "display" }, t("nav.settings")), search),
      managedBanner(ctx, ui),
      h("div", { class: `sx-layout${q ? " is-search" : ""}` }, nav, h("div", { class: "sx-body" }, groups))));
}

/** Organisation policy in force: one line at the top, details under Advanced. */
function managedBanner(ctx, ui) {
  const m = ctx.m.status?.managed;
  if (!m?.locked?.length || (ui.tab === "advanced" && !ui.q)) return null;
  return h("div", { class: "rs-banner rs-solid sx-managed", role: "note" }, icon("lock"),
    h("span", {}, t("managed.body", { n: m.locked.length })),
    h("button", { class: "rs-btn rs-btn-ghost small", type: "button", dataset: { key: "sx-managed-more" },
      onclick: () => { ui.tab = "advanced"; ui.q = ""; ctx.rerender({ focusKey: "sx-tab:advanced" }); } }, t("settings.managed_details")));
}

// ------------------------------------------------------------------ General

function languagePanel(ctx) {
  return panel("sp-language", t("settings.sub.language"),
    row({ id: "s-lang", label: t("settings.language"), control: choice("s-lang", langOptions(), ctx.prefs.lang, (v) => ctx.setPref("lang", v)) }),
    rtl() ? row({ id: "s-digits", label: t("settings.digits"), desc: t("settings.digits_note"),
      control: choice("s-digits", [["latin", t("settings.digits_latin"), { dir: "ltr" }], ["eastern", t("settings.digits_eastern")]],
        ctx.prefs.digits, (v) => ctx.setPref("digits", v)) }) : null,
    rtl() ? row({ id: "s-calendar", label: t("settings.calendar"),
      control: choice("s-calendar", [["solar", t("settings.calendar_solar")], ["gregorian", t("settings.calendar_gregorian")]],
        ctx.prefs.calendar || "solar", (v) => ctx.setPref("calendar", v)) }) : null);
}

function appearancePanel(ctx) {
  const expert = isExpert(ctx);
  return panel("sp-look", t("settings.sub.appearance"),
    row({ id: "s-mode", label: t("settings.mode"), desc: t(expert ? "settings.mode_note_expert" : "settings.mode_note_simple"),
      control: choice("s-mode", [["simple", t("settings.mode_simple")], ["expert", t("settings.mode_expert")]],
        expert ? "expert" : "simple", (v) => ctx.setPref("mode", v)) }),
    row({ id: "s-theme", label: t("settings.theme"),
      control: choice("s-theme", [["system", t("settings.theme_system")], ["light", t("settings.theme_light")], ["dark", t("settings.theme_dark")]],
        ctx.prefs.theme, (v) => ctx.setPref("theme", v)) }),
    row({ id: "s-motion", label: t("settings.motion"), desc: t("settings.motion_note"),
      control: choice("s-motion", [["system", t("settings.motion_system")], ["reduce", t("settings.motion_reduce")]],
        ctx.prefs.motion, (v) => ctx.setPref("motion", v)) }));
}

function soundPanel(ctx) {
  // 5C: volume and preview (sound.js), as a label and its controls.
  const [label, controls] = soundControls((n) => ctx.setPref("soundVolume", n, false)).children;
  return panel("sp-sound", t("settings.sound"),
    row({ id: "s-sound", label: t("settings.sound"), desc: t("settings.sound_note"),
      control: choice("s-sound", [["off", t("settings.sound_off")], ["important", t("settings.sound_important")], ["all", t("settings.sound_all")]],
        ctx.prefs.sound, (v) => ctx.setPref("sound", v)) }),
    row({ id: "s-volume-l", label: label.textContent, labelFor: "s-volume", control: controls }));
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
    return panel("sp-notify", null, h("p", { class: "sx-loading small muted" }, t("updates.loading")));
  }
  const save = async (next) => {
    ctx.notifyPrefs = next;
    ctx.rerender();
    try { await setNotifyPrefs(next); } catch (e) { toast(errorText(e), "bad"); }
  };
  const snoozing = p.snooze_until && new Date(p.snooze_until) > new Date();
  const time = (id, value, key) => h("label", { class: "line small", for: id }, h("span", {}, t(key)),
    h("input", { type: "time", id, value, dir: "ltr", onchange: (e) => e.target.value && save({ ...p, quiet: { ...p.quiet, [key.endsWith("from") ? "from" : "to"]: e.target.value } }) }));
  const tomorrow = () => { const d = new Date(); d.setDate(d.getDate() + 1); d.setHours(8, 0, 0, 0); return d.toISOString(); };
  const levelLocked = isManaged(ctx, "notifications.level");
  return panel("sp-notify", null,
    row({ id: "s-level", label: t("settings.notify_level"), desc: t("settings.level_note"), locked: levelLocked,
      control: choice("s-level", lockable([["critical", t("settings.level_critical")], ["important", t("settings.level_important")], ["all", t("settings.level_all")]], levelLocked),
        p.level, (v) => save({ ...p, level: v })) }),
    row({ id: "s-quiet", label: t("settings.quiet"), desc: t("settings.quiet_note"),
      control: toggle("s-quiet", !!p.quiet, (on) => save({ ...p, quiet: on ? (p.quiet || { from: "22:00", to: "07:00" }) : null })),
      below: p.quiet ? h("div", { class: "line wrap gap-4" }, time("q-from", p.quiet.from, "settings.quiet_from"), time("q-to", p.quiet.to, "settings.quiet_to")) : null }),
    row({ id: "s-snooze", label: t("settings.snooze"),
      desc: snoozing ? t("settings.snooze_until", { time: clock(p.snooze_until) }) : null,
      control: choice("s-snooze", [["off", t("settings.snooze_off")], ["hour", t("settings.snooze_hour")], ["tomorrow", t("settings.snooze_tomorrow")]],
        !snoozing ? "off" : new Date(p.snooze_until) - Date.now() <= 3660000 ? "hour" : "tomorrow",
        (v) => save({ ...p, snooze_until: v === "off" ? null : v === "hour" ? new Date(Date.now() + 3600000).toISOString() : tomorrow() })) }));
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
  return h("ul", { class: "plain small muted" },
    ["updates", "feeds", "nvd", "optional"].map((k) => h("li", {}, t(`privacy.dest.${k}`))));
}

function privacyPanel(ctx) {
  const p = loadPrivacy(ctx);
  const redact = p?.redact_identifiers ? "on" : "off";
  return panel("sp-privacy", t("privacy.title"),
    h("div", { class: "sx-pad sx-where" },
      h("p", { class: "small" }, t("privacy.intro")),
      privacyList(),
      // 5B: the Privacy screen, every connection with its switch.
      h("div", {}, h("button", { class: "rs-btn", type: "button", onclick: () => ctx.nav("privacy") }, t("privacy.screen.open")))),
    row({ id: "s-privacy-nvd", label: t("privacy.nvd"), desc: t("privacy.nvd_hint"), locked: !!p?.nvd_managed, lockText: t("privacy.managed"),
      control: toggle("s-privacy-nvd", p?.nvd_lookups === true, (on) => savePrivacy(ctx, { nvd_lookups: on }), !!p?.nvd_managed) }),
    row({ id: "s-privacy-redact", label: t("privacy.redact"), desc: t("privacy.redact_hint"), locked: !!p?.redact_managed, lockText: t("privacy.managed"),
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
  const toggleRow = row({ id: "s-breach-on", label: t("breach.title"), desc: t("breach.intro"),
    control: toggle("s-breach-on", on, (v) => ctx.setPref("breach", v ? "on" : "off")) });
  if (!on) return panel("sp-breach", null, toggleRow);

  const status = h("p", { class: "small", role: "status", "aria-live": "polite" });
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
  const emailStatus = h("p", { class: "small", role: "status", "aria-live": "polite" });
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

  const field = (id, label, ...control) => h("div", { class: "sx-field" }, h("label", { for: id, class: "small" }, label), h("div", { class: "line gap-2" }, ...control));
  return panel("sp-breach", null, toggleRow,
    h("div", { class: "sx-sub" },
      h("p", { class: "sx-desc" }, t("breach.how")),
      field("breach-pw", t("breach.password_label"), pw, button),
      status),
    h("div", { class: "sx-sub" },
      h("h4", { class: "sx-sub-title" }, t("breach.email_title")),
      h("p", { class: "sx-desc" }, t("breach.email_note")),
      field("breach-email", t("breach.email_label"), email),
      field("breach-key", t("breach.key_label"), key, emailButton),
      emailStatus,
      h("p", { class: "sx-desc" }, t("breach.attribution"))));
}

// ----------------------------------------------------------------- Advanced

/** Organisation policy in force on this computer (Group Policy, Intune, policy.d). */
function managedPanel(ctx) {
  const m = ctx.m.status?.managed;
  if (!m) return null;
  return h("section", { class: "kq-card sx-panel", "aria-labelledby": "s-managed", dataset: { key: "sp:s-managed" } },
    h("h3", { class: "sx-panel-title line gap-2", id: "s-managed" }, icon("lock"), h("span", {}, t("managed.title"))),
    h("div", { class: "sx-pad stack gap-2" },
      h("p", { class: "small" }, t("managed.body", { n: m.locked.length }), " ", t("managed.note")),
      isExpert(ctx) ? h("ul", { class: "plain line wrap gap-2" }, m.locked.map((k) => h("li", {}, h("span", { class: "rs-mono tiny rs-chip" }, k)))) : null,
      m.sources.length ? h("p", { class: "tiny muted" }, t("managed.sources", { list: m.sources.join(" · ") })) : null,
      (m.problems || []).length ? h("ul", { class: "plain stack gap-1" }, m.problems.map((p) => h("li", { class: "warn-line tiny" }, p))) : null));
}

/** Diagnostics for support, the welcome screen again, and resetting this app's preferences. */
function supportPanel(ctx) {
  const note = h("p", { class: "small", role: "status", "aria-live": "polite" });
  const diag = h("button", { class: "rs-btn", type: "button", disabled: !!ctx.info.demo, dataset: { key: "s-diag-btn" } }, t("settings.diagnostics_collect"));
  diag.onclick = async () => {
    diag.disabled = true;
    note.textContent = t("settings.diagnostics_working");
    try {
      const path = await collectDiagnostics();
      note.textContent = t("settings.diagnostics_saved", { path });
      toast(t("settings.diagnostics_saved", { path }));
    } catch (e) {
      note.textContent = e && e.code === "declined" ? "" : errorText(e);
    } finally {
      diag.disabled = false;
    }
  };
  return panel("sp-support", null,
    row({ id: "s-diag", label: t("settings.diagnostics"), desc: t("settings.diagnostics_note"), control: diag, below: note }),
    row({ id: "s-first-run", label: t("settings.first_run"), desc: t("settings.first_run_note"),
      control: h("button", { class: "rs-btn", type: "button", onclick: () => ctx.setPref("firstRunDone", false) }, t("settings.show_first_run")) }),
    row({ id: "s-reset", label: t("settings.reset"), desc: t("settings.reset_note"),
      control: h("button", { class: "rs-btn sx-danger", type: "button", dataset: { key: "s-reset-btn" }, onclick: () => confirmReset(ctx) }, t("settings.reset_button")) }));
}

/** This app's own preferences as a new install has them; language and detail level stay. */
const RESET = { theme: "system", motion: "system", sound: "important", soundVolume: 70, digits: "latin", calendar: "solar", breach: "off" };

/** Asks first: "Reset app preferences?" Reset / Cancel. */
function confirmReset(ctx) {
  const yes = h("button", { class: "rs-btn rs-btn-primary", type: "submit" }, t("settings.reset_confirm"));
  const dialog = h("dialog", { class: "sheet", "aria-labelledby": "reset-h", "aria-describedby": "reset-d" },
    h("form", { method: "dialog" },
      h("h2", { class: "title", id: "reset-h" }, t("settings.reset_confirm_title")),
      h("p", { class: "small", id: "reset-d" }, t("settings.reset_note")),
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
  return h("section", { class: "kq-card sx-panel", "aria-labelledby": "s-agent", dataset: { key: "sp:s-agent" } },
    h("h3", { class: "sx-panel-title", id: "s-agent" }, t("settings.agent")),
    h("div", { class: "sx-pad" },
      h("dl", { class: "kq-kv" },
        h("dt", {}, t("settings.connection")), h("dd", {}, info.demo ? t("settings.demo") : m.online ? t("state.online") : t("state.offline")),
        expert ? [h("dt", {}, t("settings.endpoint")), h("dd", {}, info.endpoint)] : null,
        h("dt", {}, t("settings.agent_version")), h("dd", {}, m.status?.agent_version || "—"),
        expert ? [h("dt", {}, t("settings.protocol")), h("dd", {}, "2")] : null,
        expert ? [h("dt", {}, t("settings.monitors")), h("dd", {}, m.status?.monitors?.length ? m.status.monitors.join(", ") : t("settings.none"))] : null,
        h("dt", {}, t("settings.app_version")), h("dd", {}, info.version))));
}

function helpPanel(ctx) {
  return panel("s-about", null,
    row({ id: "s-about-l", label: t("tray.about"), desc: t("about.tagline"),
      control: h("button", { class: "rs-btn", type: "button", onclick: () => ctx.nav("about") }, t("settings.open")) }),
    row({ id: "s-keys", label: t("settings.keyboard"), desc: t("settings.shortcuts") }));
}
