// Licence card (Settings) and the topbar strip.
//
// Al-Khandaq is free for personal use: scans, fixes, profiles and undo need
// no key, and nothing here ever says otherwise. A key only adds organisation
// features (`status.licence.org_features`). The agent decides everything:
// this shows `status.licence` and sends `install_licence`, which needs an
// administrator, so a refusal goes through the elevated helper (`--licence`).
import { call, elevate, errorOf, openUrl } from "../api.js";
import { glyph, h, mono } from "../dom.js";
import { errorText, toast } from "../flows.js";
import { date } from "../format.js";
import { t } from "../i18n.js";

/**
 * The organisation features a key can carry, as the agent names them.
 * `built: false` ones are announced, not in this version yet: the card says
 * so instead of promising them.
 */
export const ORG_FEATURES = [
  { id: "org.fleet", label: "licence.feature_fleet", built: false },
  { id: "org.reports", label: "licence.feature_reports", built: true },
  { id: "org.policy", label: "licence.feature_policy", built: false },
  { id: "org.mirror", label: "licence.feature_mirror", built: false },
];

/** Whether the installed key grants organisation feature `id` now. */
export const hasOrgFeature = (ctx, id) => !!ctx.m.status?.licence?.org_features?.includes(id);

/** The key in a pasted .lic file: comment lines and whitespace dropped (as the agent does). */
export const normalizeKey = (text) =>
  String(text).split(/\r?\n/).filter((l) => !l.trim().startsWith("#")).join("").replace(/\s+/g, "");

const daysLeft = (iso) => Math.max(0, Math.ceil((new Date(iso).getTime() - Date.now()) / 86400000));

/** A key is installed (whatever its state); without one there is nothing to report. */
const hasKey = (lic) => !!lic && lic.state !== "missing";

/**
 * Topbar strip while an organisation key is in its grace period; `null`
 * otherwise. Never shown without a key: free use has nothing to warn about.
 */
export function licenceStrip(ctx) {
  const lic = ctx.m.status?.licence;
  if (!lic || lic.state !== "grace") return null;
  return h("button", { class: "rs-strip", type: "button", onclick: () => { ctx.ui.settings = { q: "", tab: "licence" }; ctx.nav("settings"); } }, glyph("warn"),
    t("strip.org_key_grace", { date: date(lic.grace_until) }));
}

async function install(ctx, button) {
  const key = normalizeKey(ctx.ui.licenceKey || "");
  if (!key) return;
  button.disabled = true;
  try {
    try {
      await call({ cmd: "install_licence", key });
    } catch (e) {
      if (errorOf(e).code !== "needs_admin") throw e;
      await elevate("licence", key);
    }
    ctx.ui.licenceKey = "";
    ctx.ui.licenceOpen = false;
    toast(t("licence.installed"));
    ctx.rerender();
  } catch (e) {
    if (errorOf(e).code !== "declined") toast(errorText(e), "bad");
  } finally {
    button.disabled = false;
  }
}

/** The installed organisation key. */
function details(lic) {
  const usable = lic.state === "valid" || lic.state === "grace";
  const rows = [h("dt", {}, t("licence.status")), h("dd", {}, glyph(usable ? (lic.state === "grace" ? "warn" : "ok") : "bad"), " ",
    t(`licence.state_${lic.state}`))];
  if (lic.licensee) rows.push(h("dt", {}, t("licence.licensee")), h("dd", {}, lic.licensee));
  if (lic.licence_id) rows.push(h("dt", {}, t("licence.licence_id")), h("dd", {}, mono(lic.licence_id, "mono-ltr")));
  if (lic.expires) {
    rows.push(h("dt", {}, t("licence.expires")), h("dd", {}, date(lic.expires),
      lic.state === "valid" ? h("span", { class: "muted" }, ` · ${t("licence.days_left", { n: daysLeft(lic.expires) })}`) : null));
  }
  if (lic.state === "grace" && lic.grace_until) rows.push(h("dt", {}, t("licence.org_stop")), h("dd", {}, date(lic.grace_until)));
  return h("dl", { class: "kq-kv" }, rows);
}

/** Each organisation feature and whether this computer's key includes it. */
function features(ctx) {
  return h("ul", { class: "stack gap-1 small" }, ORG_FEATURES.map((f) => {
    const on = hasOrgFeature(ctx, f.id);
    const note = !f.built ? t("licence.feature_planned") : on ? t("licence.feature_on") : t("licence.feature_off");
    return h("li", { class: "line" }, glyph(on && f.built ? "ok" : "info"), h("span", {}, t(f.label)),
      h("span", { class: "muted" }, ` · ${note}`));
  }));
}

/** The "Enter organisation key" path: closed until asked for. */
function keyEntry(ctx) {
  if (!ctx.ui.licenceOpen) {
    return h("div", { class: "line" },
      h("button", { class: "rs-btn", type: "button", "aria-expanded": "false",
        // The redraw replaces this button: move focus to the field it opened.
        onclick: () => { ctx.ui.licenceOpen = true; ctx.rerender(); document.getElementById("lic-key")?.focus(); } },
        t("licence.org_enter")));
  }
  const input = h("textarea", { id: "lic-key", dir: "ltr", spellcheck: "false", autocomplete: "off", rows: 3,
    "aria-describedby": "lic-hint", value: ctx.ui.licenceKey || "",
    oninput: (e) => { ctx.ui.licenceKey = e.target.value; button.disabled = !normalizeKey(e.target.value) || !ctx.m.online; } });
  const button = h("button", { class: "rs-btn", type: "button", disabled: !normalizeKey(ctx.ui.licenceKey || "") || !ctx.m.online,
    title: ctx.m.online ? null : t("scan.disabled_offline"), "aria-describedby": "lic-hint" },
    t("licence.install"));
  button.addEventListener("click", () => install(ctx, button));
  return h("div", { class: "stack gap-2" },
    h("label", { for: "lic-key", class: "small" }, t("licence.install_label")),
    input,
    h("p", { class: "tiny muted", id: "lic-hint" }, t("licence.install_hint")),
    h("div", { class: "line" }, button));
}

export function licenceCard(ctx) {
  const lic = ctx.m.status?.licence;
  const key = hasKey(lic);
  return h("section", { class: "kq-card", "aria-labelledby": "s-licence" },
    h("div", { class: "card-head" }, h("h2", { class: "title", id: "s-licence" }, t("licence.title"))),
    h("div", { class: "card-pad stack gap-2" },
      // Personal use: free, whatever the rest of this card says.
      h("div", { class: "line" }, glyph("ok"), h("b", {}, t("licence.free_title"))),
      h("p", { class: "small" }, t("licence.free_body")),
      h("p", { class: "small muted" }, t("licence.donate_hint")),
      h("div", { class: "line" },
        h("button", { class: "rs-btn rs-btn-primary", type: "button", onclick: () => openUrl("donate") }, t("licence.donate"))),
      // Organisations: optional.
      h("h3", { class: "small", id: "s-licence-org" }, t("licence.org_title")),
      h("p", { class: "small muted" }, t("licence.org_body")),
      features(ctx),
      key ? details(lic) : null,
      lic?.development_key ? h("div", { class: "warn-line" }, glyph("warn"), h("span", {}, t("licence.development"))) : null,
      key && lic.problem && lic.state !== "valid" ? mono(lic.problem, "tiny muted mono-ltr") : null,
      keyEntry(ctx),
      h("div", { class: "line wrap gap-2 lic-links" },
        h("button", { class: "rs-btn rs-btn-ghost", type: "button", onclick: () => openUrl("contact") }, t("licence.contact"))),
      lic?.machine_code
        ? h("p", { class: "tiny muted" }, t("licence.machine"), " ", mono(lic.machine_code, "mono-ltr"), " · ", t("licence.machine_hint"))
        : null,
      h("p", { class: "tiny muted" }, t("licence.contact_hint", { email: "info@akhundbaba.af", web: "https://akhundbaba.af" }))));
}
