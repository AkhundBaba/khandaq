// Settings → Privacy: every place Al-Khandaq connects to, from the registry
// (khandaq-core/src/privacy/connections.rs, through the app's
// `privacy_connections`), with what each receives and, where the app can
// change it, a switch that sets the real setting:
//
// - NVD, EPSS, OSV.dev: "Send my program list" (`set_privacy` nvd_lookups),
//   one switch for all three;
// - CIRCL hash lookup and the YARA Forge download: the antivirus settings
//   (`known_good_online`, `auto_install_rules`), through the audited
//   `av.settings.set` plan like Protection;
// - Pwned Passwords and the HIBP account check: the breach check in Settings
//   (this app's own preference; nothing is sent until a person asks).
//
// Everything else has no switch of its own (it follows its feature, the
// operating system, or agent.toml), and the row says where it is set.
// When the service is not running the list is the built-in one with its
// default states, and the switches wait for the service.
import { call, privacyConnections } from "../api.js";
import { h } from "../dom.js";
import { runFix } from "../flows.js";
import { known, t } from "../i18n.js";
import { loadPrivacy, openSettings, savePrivacy, seg } from "./settings.js";

/** The registry as last read, and for which agent state. */
const reg = { data: null, loading: false, for: null };
/** The antivirus settings, for the two switches that change them. */
const av = { settings: null, loading: false, for: null };

const GROUPS = [
  ["default", (c) => c.default_on && c.switch !== "operating_system"],
  ["os", (c) => c.switch === "operating_system"],
  ["off", (c) => !c.default_on],
];

/** The connections for this computer's system ("Windows, Linux, macOS", "Linux (Ubuntu)"...). */
export function forThisSystem(list, os) {
  const word = os === "linux" ? "Linux" : os === "macos" ? "macOS" : "Windows";
  return list.filter((c) => String(c.platforms || "").includes(word));
}

/** Reads the registry when the agent's state changes (it came up, or answered anew). */
export function loadConnections(ctx, force = false) {
  const stamp = `${!!ctx.m.online}|${ctx.m.receivedAt || ""}`;
  if (reg.loading || (!force && reg.for === stamp)) return reg.data;
  reg.loading = true;
  privacyConnections().then(
    (d) => { reg.data = d; },
    () => { /* keep what was shown */ },
  ).finally(() => {
    reg.loading = false;
    reg.for = stamp;
    ctx.rerender?.();
  });
  return reg.data;
}

function loadAv(ctx) {
  const stamp = ctx.m.receivedAt || "";
  if (av.loading || av.for === stamp || !ctx.m.online) return av.settings;
  av.loading = true;
  call({ cmd: "av_state" }).then((s) => { av.settings = s?.settings || null; }, () => { av.settings = null; })
    .finally(() => { av.loading = false; av.for = stamp; ctx.rerender?.(); });
  return av.settings;
}

/** A registry text in the reader's language, else the registry's English. */
const text = (c, field, english) => known(`privacy.conn.${c.id}.${field}`) ?? english ?? "";

/** The switch for a destination, or null where the app cannot change it. */
function control(ctx, c, live) {
  const id = `pc-${c.id}`;
  const onoff = [["off", t("privacy.screen.off")], ["on", t("privacy.screen.on")]];
  if (c.switch === "software_lookups") {
    const p = live ? loadPrivacy(ctx) : null;
    if (p?.nvd_managed) return h("p", { class: "tiny muted" }, t("privacy.managed"));
    if (!live) return null;
    return seg(t("privacy.screen.switch_lookups"), id, onoff, c.state === "on" ? "on" : "off",
      (v) => savePrivacy(ctx, { nvd_lookups: v === "on" }).then(() => loadConnections(ctx, true)));
  }
  const avKey = c.id === "hashlookup" ? "known_good_online" : c.id === "yara_forge" ? "auto_install_rules" : null;
  if (avKey) {
    if (!live || !ctx.actions?.has?.("av.settings.set")) return null;
    const s = loadAv(ctx);
    if (!s) return null;
    return seg(t(`privacy.screen.switch_${c.id}`), id, onoff, s[avKey] ? "on" : "off",
      (v) => runFix(ctx, "av.settings.set", { settings: JSON.stringify({ ...s, [avKey]: v === "on" }) }));
  }
  if (c.id === "pwned_passwords" || c.id === "hibp_account") {
    return seg(t("privacy.screen.switch_breach"), id, onoff, ctx.prefs.breach === "on" ? "on" : "off", (v) => ctx.setPref("breach", v));
  }
  return null;
}

/** One destination: name, state, address, what it receives; the rest folded. */
function row(ctx, c, live, toggles) {
  const hosts = (c.hosts || []).join(", ");
  return h("li", { class: "pc-row", dataset: { key: `pc:${c.id}` } },
    h("div", { class: "pc-head" },
      h("span", { class: "pc-name" }, text(c, "name", c.name)),
      h("span", { class: `rs-chip pc-state pc-${c.state}` }, t(`privacy.state.${c.state}`)),
      c.machine_data ? h("span", { class: "rs-chip pc-machine" }, t("privacy.screen.machine_data")) : null),
    hosts ? h("span", { class: "rs-mono tiny muted pc-hosts", dir: "ltr" }, hosts) : null,
    h("p", { class: "small" }, text(c, "purpose", c.purpose)),
    h("details", { class: "small pc-more", dataset: { key: `pc-more:${c.id}` } },
      h("summary", {}, t("privacy.screen.more")),
      h("dl", { class: "kq-kv" },
        h("dt", {}, t("privacy.field.data")), h("dd", {}, text(c, "data", c.data_sent)),
        h("dt", {}, t("privacy.field.frequency")), h("dd", {}, text(c, "frequency", c.frequency)),
        h("dt", {}, t("privacy.field.operator")), h("dd", {}, text(c, "operator", c.operator)),
        h("dt", {}, t("privacy.field.setting")), h("dd", {}, text(c, "setting", c.setting)))),
    toggles ? control(ctx, c, live) : null);
}

/**
 * Every connection for this computer, grouped as the document groups them.
 * `toggles: false` for the first run's read-only "see every connection".
 */
export function connectionList(ctx, { toggles = true } = {}) {
  const d = loadConnections(ctx);
  if (!d) return h("p", { class: "small muted", role: "status" }, t("privacy.screen.loading"));
  const list = forThisSystem(d.connections || [], ctx.info.os);
  return h("div", { class: "pc-list stack gap-3" },
    d.live ? null : h("p", { class: "rs-state small", role: "note" }, t(toggles ? "privacy.screen.not_live" : "privacy.screen.defaults")),
    GROUPS.map(([g, inGroup]) => {
      const items = list.filter(inGroup);
      if (!items.length) return null;
      return h("section", { class: "pc-group", "aria-labelledby": `pc-g-${g}` },
        h("h3", { class: "small pc-group-h", id: `pc-g-${g}` }, t(`privacy.group.${g}`)),
        h("ul", { class: "plain" }, items.map((c) => row(ctx, c, d.live, toggles))));
    }));
}

/** The page itself (route "privacy", reached from Settings). */
export function privacy(ctx) {
  return h("div", { class: "page one privacy-page" },
    h("div", { class: "col" },
      h("div", { class: "line" },
        h("button", { class: "rs-btn rs-btn-ghost small", type: "button", onclick: () => openSettings(ctx, "privacy") }, t("privacy.screen.back"))),
      h("h1", { class: "display" }, t("nav.privacy")),
      h("p", { class: "lede" }, t("privacy.screen.intro")),
      h("section", { class: "kq-card card-pad", "aria-label": t("privacy.screen.list") }, connectionList(ctx))));
}

/** For tests: forget what was loaded. */
export function resetPrivacyScreen() {
  reg.data = null; reg.loading = false; reg.for = null;
  av.settings = null; av.loading = false; av.for = null;
}
