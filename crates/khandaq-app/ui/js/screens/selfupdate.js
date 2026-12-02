// Al-Khandaq's own updates, from the agent's read-only `self_update_status`
// (loaded once per snapshot): the "Update Al-Khandaq" card in Settings and
// About, a line on Home when a version is waiting, and the antivirus content
// freshness block on Protection.
//
// Checking is open to everyone. Installing, cancelling and rolling content
// back are administrator changes: when the agent answers `needs_admin` they
// go through the elevated helper (`--self-update now|tonight|cancel`,
// `--content rollback`; see src/elevate.rs).
import { call } from "../api.js";
import { glyph, h, mono } from "../dom.js";
import { asAdminIfNeeded, errorText, toast } from "../flows.js";
import { ago, clock, date } from "../format.js";
import { t } from "../i18n.js";
import { licenceName } from "../model.js";

/** Loads `self_update_status` once per snapshot; redraws when it arrives. */
export function ensureSelfUpdate(ctx) {
  const u = (ctx.ui.su ||= { for: null });
  const stamp = ctx.m.receivedAt || "none";
  if (u.for === stamp || u.loading || !ctx.m.online) return u;
  u.loading = true;
  call({ cmd: "self_update_status" }).then(
    (s) => { u.state = s; u.error = null; },
    (e) => { u.error = errorText(e); },
  ).finally(() => {
    u.loading = false;
    u.for = stamp;
    if (!document.querySelector("dialog[open]") && document.getElementById("layer")?.hidden !== false) ctx.rerender();
  });
  return u;
}

/** Forget the loaded status so the next draw asks again. */
function reload(ctx) {
  if (ctx.ui.su) ctx.ui.su.for = null;
  ctx.rerender();
}

/** "19.4 MB" */
export function size(bytes) {
  if (!Number.isFinite(bytes) || bytes <= 0) return "—";
  if (bytes < 1e6) return `${Math.max(1, Math.round(bytes / 1e3))} KB`;
  return `${(bytes / 1e6).toFixed(1)} MB`;
}

const at = (v) => `${date(v)} ${clock(v)}`;

/** Asks the agent to check both channels now, then reads the status again. */
function checkNow(ctx, button) {
  if (button) button.disabled = true;
  call({ cmd: "check_for_updates" })
    .then(() => {
      toast(t("su.checking"), "info");
      // The check runs in the background; read the result a little later.
      setTimeout(() => reload(ctx), 4000);
    })
    .catch((e) => toast(errorText(e), "bad"))
    .finally(() => { if (button) button.disabled = false; });
}

function install(ctx, whenValue, version) {
  asAdminIfNeeded({ cmd: "install_self_update", when: whenValue }, "self-update", whenValue)
    .then(() => {
      toast(t(whenValue === "now" ? "su.installing_toast" : "su.scheduled_toast", { version }), "info");
      reload(ctx);
    })
    .catch((e) => toast(errorText(e), "bad"));
}

function cancel(ctx) {
  asAdminIfNeeded({ cmd: "cancel_self_update" }, "self-update", "cancel")
    .then((r) => {
      toast(r && r.cancelled === false ? t("su.not_cancelled") : t("su.cancelled_toast"), "info");
      reload(ctx);
    })
    .catch((e) => toast(errorText(e), "bad"));
}

function rollbackContent(ctx, previous) {
  asAdminIfNeeded({ cmd: "rollback_content" }, "content", "rollback")
    .then((c) => {
      toast(t("content.rolled_back", { version: (c && c.version) || previous }), "info");
      reload(ctx);
      ctx.refresh?.();
    })
    .catch((e) => toast(errorText(e), "bad"));
}

/** What the agent is doing about the update, in one sentence. */
function phaseLine(s) {
  const version = s.available?.version || "";
  switch (s.phase) {
    case "available": return [glyph("info"), t("su.phase.available", { version })];
    case "downloading": return [glyph("info"), t("su.phase.downloading", { version })];
    case "scheduled": return [glyph("info"), s.scheduled_for ? t("su.phase.scheduled_at", { version, when: at(s.scheduled_for) }) : t("su.phase.scheduled", { version })];
    case "installing": return [glyph("info"), t("su.phase.installing", { version })];
    case "failed": return [glyph("bad"), t("su.phase.failed")];
    case "up_to_date": return [glyph("ok"), t("su.phase.up_to_date")];
    default: return [glyph("unknown"), t("su.phase.idle")];
  }
}

function resultLine(r) {
  if (!r) return null;
  const vars = { from: r.from, to: r.to, when: at(r.finished_at) };
  const key = r.ok ? "su.result_ok" : r.rolled_back ? "su.result_rolled_back" : "su.result_failed";
  return h("div", { class: "stack gap-1" },
    h("span", { class: "line small" }, glyph(r.ok ? "ok" : r.rolled_back ? "warn" : "bad"), h("span", {}, t(key, vars))),
    !r.ok && r.detail ? h("span", { class: "tiny muted" }, r.detail) : null);
}

/** The "Update Al-Khandaq" card: version, what is offered, and the buttons. */
export function selfUpdateCard(ctx, id = "su-h") {
  const u = ensureSelfUpdate(ctx);
  const s = u.state;
  const head = h("div", { class: "card-head" }, h("h2", { class: "title", id }, t("su.title")));
  if (!s) {
    return h("section", { class: "kq-card", "aria-labelledby": id }, head,
      h("p", { class: "card-pad small muted" }, u.error ? t("su.unavailable", { message: u.error }) : t("updates.loading")));
  }
  const a = s.available;
  const busy = s.phase === "downloading" || s.phase === "installing";
  const checkBtn = h("button", { class: "rs-btn rs-btn-ghost", type: "button" }, t("su.check"));
  checkBtn.onclick = () => checkNow(ctx, checkBtn);
  const canInstall = a && !s.disabled && !busy;
  const buttons = h("div", { class: "line wrap" },
    canInstall && s.phase !== "scheduled" ? [
      h("button", { class: "rs-btn rs-btn-primary", type: "button", onclick: () => install(ctx, "now", a.version) }, t("su.install_now")),
      h("button", { class: "rs-btn", type: "button", onclick: () => install(ctx, "tonight", a.version) }, t("su.install_tonight")),
    ] : null,
    s.phase === "scheduled" ? [
      h("button", { class: "rs-btn rs-btn-primary", type: "button", onclick: () => install(ctx, "now", a?.version || "") }, t("su.install_now")),
      h("button", { class: "rs-btn", type: "button", onclick: () => cancel(ctx) }, t("su.cancel")),
    ] : null,
    checkBtn);

  return h("section", { class: "kq-card", "aria-labelledby": id },
    head,
    h("div", { class: "card-pad stack gap-2 su-body" },
      h("p", { class: "line" }, ...phaseLine(s)),
      s.disabled ? h("div", { class: "rs-banner rs-solid", role: "note" }, glyph("warn"), h("span", {}, s.disabled.startsWith("this copy of Al-Khandaq was built without") ? t("su.disabled_no_key") : t("su.disabled", { reason: s.disabled }))) : null,
      s.hold && !s.disabled ? h("p", { class: "line small" }, glyph("warn"), h("span", {}, t("su.hold", { reason: s.hold }))) : null,
      s.stale_since && !s.disabled ? h("div", { class: "rs-banner rs-solid", role: "note" }, glyph("warn"), h("span", {}, t("su.stale", { when: date(s.stale_since) }))) : null,
      h("dl", { class: "kq-kv" },
        h("dt", {}, t("su.running")), h("dd", {}, mono(s.running_version, "mono-ltr")),
        a ? [h("dt", {}, t("su.available")), h("dd", {}, mono(a.version, "mono-ltr"))] : null,
        a ? [h("dt", {}, t("su.size")), h("dd", {}, mono(size(a.size_bytes), "mono-ltr"))] : null,
        a ? [h("dt", {}, t("su.published")), h("dd", {}, date(a.published_at))] : null,
        s.scheduled_for ? [h("dt", {}, t("su.scheduled_for")), h("dd", {}, at(s.scheduled_for))] : null,
        h("dt", {}, t("su.channel")), h("dd", {}, mono(`${s.channel} · ${s.mode}`, "mono-ltr")),
        h("dt", {}, t("su.last_check")), h("dd", {}, s.last_check ? ago(s.last_check) : t("su.never_checked"))),
      a?.notes ? h("div", { class: "stack gap-1" }, h("h3", { class: "small" }, t("su.notes")), h("p", { class: "small", dir: "auto" }, a.notes)) : null,
      // The release notes address comes from the signed manifest; it is shown, not opened.
      a?.notes_url ? h("p", { class: "small stack gap-1" }, h("span", {}, t("su.notes_link")), mono(a.notes_url, "mono-ltr tiny")) : null,
      a?.rollback_available ? h("p", { class: "tiny muted" }, t("su.rollback_note")) : null,
      s.last_error ? h("p", { class: "line small" }, glyph("bad"), h("span", {}, t("su.last_error", { message: s.last_error }))) : null,
      resultLine(s.last_result),
      buttons,
      a && !s.disabled ? h("p", { class: "tiny muted" }, t("su.admin_note")) : null));
}

/** A line on Home when a newer Al-Khandaq is waiting; nothing otherwise. */
export function homeUpdateLine(ctx) {
  const s = ensureSelfUpdate(ctx).state;
  if (!s?.available || s.disabled || s.phase === "up_to_date") return null;
  // Told once per version and phase in a session, as a toast over the window's
  // corner with a way to Settings: it never takes a row of Home. Settings and
  // the bell keep it after the toast goes.
  const scheduled = s.phase === "scheduled" && s.scheduled_for;
  const id = `${s.available.version}:${scheduled ? "scheduled" : "available"}`;
  const offered = (ctx.ui.updateOffered ||= new Set());
  if (offered.has(id)) return null;
  offered.add(id);
  toast(scheduled ? t("su.phase.scheduled_at", { version: s.available.version, when: at(s.scheduled_for) }) : t("su.phase.available", { version: s.available.version }),
    "info", { label: t("su.open"), run: () => { ctx.ui.settings = { q: "", tab: "updates" }; ctx.nav("settings"); } });
  return null;
}

/** "today", "1 day ago", "12 days ago" */
function ageText(days) {
  return days <= 0 ? t("content.age_today") : t("content.age_days", { n: days });
}

const STALE_DAYS = 7;

function originText(origin) {
  const o = String(origin || "");
  if (o.startsWith("online")) return t("content.origin_online");
  if (o.startsWith("import")) return t("content.origin_import");
  return o || "—";
}

function roleText(role) {
  if (!role) return null;
  const key = `content.role.${role}`;
  const text = t(key);
  return text === key ? role : text;
}

/** Protection: how fresh the antivirus content is, and its files. */
export function contentCard(ctx) {
  const u = ensureSelfUpdate(ctx);
  const c = u.state?.content;
  const id = "content-h";
  const checkBtn = h("button", { class: "rs-btn rs-btn-ghost", type: "button" }, t("content.check"));
  checkBtn.onclick = () => checkNow(ctx, checkBtn);
  const head = h("div", { class: "card-head" }, h("h2", { class: "title", id }, t("content.title")), h("span", { class: "rs-spacer" }),
    c?.last_check ? mono(t("content.checked", { ago: ago(c.last_check) }), "rs-muted tiny") : null);
  if (!c) {
    return h("section", { class: "kq-card", "aria-labelledby": id }, head,
      h("p", { class: "card-pad small muted" }, u.error ? t("su.unavailable", { message: u.error }) : t("updates.loading")));
  }
  const age = c.age_days ?? (c.issued_at ? Math.floor((Date.now() - new Date(c.issued_at)) / 86400000) : null);
  const stale = age !== null && age > STALE_DAYS;
  return h("section", { class: "kq-card", "aria-labelledby": id },
    head,
    h("div", { class: "card-pad stack gap-2 su-body" },
      !c.enabled ? h("p", { class: "line small" }, glyph("unknown"), h("span", {}, t("content.disabled"))) : null,
      !c.version ? h("p", { class: "line small" }, glyph("unknown"), h("span", {}, t("content.none"))) : null,
      stale ? h("div", { class: "rs-banner rs-solid", role: "note" }, glyph("warn"), h("span", {}, t("content.stale", { n: age }))) : null,
      c.version ? h("dl", { class: "kq-kv" },
        h("dt", {}, t("content.version")), h("dd", {}, mono(c.version, "mono-ltr"), c.sequence != null ? mono(` #${c.sequence}`, "mono-ltr muted") : null),
        age !== null ? [h("dt", {}, t("content.published")), h("dd", {}, h("span", { class: stale ? "line content-stale" : "line" }, stale ? glyph("warn") : glyph("ok"), h("span", {}, ageText(age))))] : null,
        c.applied_at ? [h("dt", {}, t("content.applied")), h("dd", {}, at(c.applied_at))] : null,
        h("dt", {}, t("content.origin")), h("dd", {}, originText(c.origin)),
        h("dt", {}, t("content.rules")), h("dd", {}, mono(String(c.rules), "mono-ltr")),
        h("dt", {}, t("content.previous")), h("dd", {}, c.previous ? mono(c.previous, "mono-ltr") : t("content.previous_none"))) : null,
      c.files?.length ? h("details", { class: "small" },
        h("summary", {}, t("content.files", { n: c.files.length })),
        h("ul", { class: "plain stack gap-1 content-files" }, c.files.map((f) => h("li", { class: "line wrap" },
          mono(f.path, "mono-ltr tiny"),
          f.role ? h("span", { class: "rs-chip" }, roleText(f.role)) : null,
          f.license ? h("span", { class: "tiny muted" }, t("content.license", { license: licenceName(f.license) })) : null,
          f.source ? h("span", { class: "tiny muted", dir: "ltr" }, f.source) : null)))) : null,
      c.hold ? h("p", { class: "line small" }, glyph("warn"), h("span", {}, t("content.hold", { reason: c.hold }))) : null,
      c.last_error ? h("p", { class: "line small" }, glyph("bad"), h("span", {}, t("content.last_error", { message: c.last_error }))) : null,
      h("div", { class: "line wrap" },
        c.previous ? h("button", { class: "rs-btn", type: "button", onclick: () => rollbackContent(ctx, c.previous) }, t("content.rollback")) : null,
        checkBtn),
      c.previous ? h("p", { class: "tiny muted" }, t("content.rollback_note", { version: c.previous })) : null));
}

/** History titles for the agent's own update steps (audit `agent.*` ids). */
export function auditTitle(id) {
  const key = `audit.${id}`;
  const text = t(key);
  return text === key ? null : text;
}

