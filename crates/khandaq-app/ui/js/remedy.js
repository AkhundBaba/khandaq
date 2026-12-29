// A finding's structured fix (Finding.remedy): its steps as an ordered
// list of sentences, "Open …" buttons, commands with a Copy button and the
// Fix buttons, plus "Fix all safe" and the restart choices.
//
// Places to open are ids from the app's fixed opener table (open_target in
// src/opener.rs); `app:<section>` ids move inside the app. Restarts ask
// first, here and again in Rust.
import { openTarget } from "./api.js";
import { glyph, h, icon } from "./dom.js";
import { errorText, runFix, toast } from "./flows.js";
import { t } from "./i18n.js";
import { closeDialog, wireDialog } from "./motion.js";

const RESTARTS = new Set(["restart_now", "restart_10min", "firmware"]);

/** t(key, args), or `fallback` when the string table has no such key. */
function text(key, args, fallback) {
  const s = t(key, args || {});
  return s === key ? fallback : s;
}

/** Whether a finding can be fixed in one approved plan. */
export const autoFixable = (f) => f.remedy?.tier === "auto" && !!fixOf(f) && (f.status === "fail" || f.status === "warn");

/** The first Fix step, or the check's own fix. */
export function fixOf(f) {
  const step = (f.remedy?.steps || []).find((s) => s.kind === "fix");
  return step ? { action_id: step.action_id, args: step.args || {} } : f.fix || null;
}

/** The button label for a fix step: the setting's or action's name. */
export function fixLabel(ctx, fix) {
  if (fix.action_id === "fix.setting" && fix.args?.setting) {
    const plain = text(`setting.${fix.args.setting}`, {}, ctx.actions.get(fix.action_id)?.title || t("action.fix"));
    return fix.args.group ? text(`setting.${fix.args.setting}.group`, {}, plain) : plain;
  }
  return text(`fix.${fix.action_id}`, {}, ctx.actions.get(fix.action_id)?.title || t("action.fix"));
}

/** How it is fixed, in a word: Auto-fixable, Guided, Manual. */
export function tierChip(f) {
  const tier = f.remedy?.tier;
  if (!tier || tier === "none") return null;
  return h("span", { class: "rs-chip", title: t(`remedy.tier.${tier}.what`) }, tier === "auto" ? icon("tick") : null, t(`remedy.tier.${tier}`));
}

/**
 * The step list and buttons for a finding's detail. Returns
 * { items: [nodes for <li>], buttons: [nodes], command }; the caller adds its
 * own "Check again". The first button is the main one, and `command` is the
 * same by hand, folded unless it is the only way. Without a remedy, the
 * English remediation text is used.
 */
export function remedyParts(ctx, f) {
  const r = f.remedy;
  const items = [];
  const buttons = [];
  if (!r) {
    if (f.remediation) items.push(h("span", {}, f.remediation));
    return { items, buttons, fixes: f.fix ? [f.fix] : [] };
  }
  const fixes = r.steps.filter((s) => s.kind === "fix").map((s) => ({ action_id: s.action_id, args: s.args || {} }));
  // The check's own action, when the remedy table has no button for it.
  if (!fixes.length && f.fix) fixes.push({ action_id: f.fix.action_id, args: f.fix.args || {} });
  const opens = r.steps.filter((s) => s.kind === "open" && canOpen(ctx, s.target_id));
  const commands = r.steps.filter((s) => s.kind === "command");
  for (const s of r.steps.filter((s) => s.kind === "text")) {
    items.push(h("span", {}, text(s.key, s.args, f.remediation || t("detail.no_remediation"))));
  }
  if (fixes.length) {
    // Undo is promised only for actions that have one: installing updates does not.
    const auto = ctx.actions.get(fixes[0].action_id)?.reversible === false ? "remedy.step_fix_final" : "remedy.step_fix";
    items.push(h("span", {}, t(r.tier === "auto" ? auto : "remedy.step_fix_guided", { action: fixLabel(ctx, fixes[0]) })));
  }
  fixes.forEach((fix) => {
    if (!ctx.actions.has(fix.action_id)) return;
    buttons.push(h("button", { class: "rs-btn", type: "button", onclick: () => runFix(ctx, fix.action_id, fix.args) }, fixLabel(ctx, fix)));
  });
  buttons.push(...opens.map((s) => openButton(ctx, s.target_id)));
  buttons[0]?.classList.add("rs-btn-primary");
  const command = commands.length ? h("details", { class: "fold by-hand", open: !buttons.length, dataset: { key: `cmd:${f.key}` } },
    h("summary", {}, t(buttons.length ? "remedy.or_command" : "remedy.command")), h("div", { class: "stack gap-2" }, commands.map((c) => commandBlock(c)))) : null;
  return { items, buttons, fixes, command };
}

function canOpen(ctx, id) {
  if (id.startsWith("app:")) return true;
  const list = ctx.info.open_targets;
  // The browser preview has no list: show the Windows buttons.
  return Array.isArray(list) ? list.includes(id) : ctx.info.os !== "linux";
}

/** "Open Windows Security" and friends; restarts ask first. */
export function openButton(ctx, id) {
  const label = text(`open.${id}`, {}, id);
  const b = h("button", { class: "rs-btn", type: "button" }, icon(RESTARTS.has(id) ? "power" : "external"), label);
  b.addEventListener("click", async () => {
    if (id.startsWith("app:")) return ctx.nav(id.slice(4));
    if (RESTARTS.has(id) && !(await confirmRestart(id, ctx.info.os))) return;
    b.disabled = true;
    try {
      await openTarget(id, RESTARTS.has(id));
      if (id === "restart_10min") toast(t("restart.scheduled"), "info");
    } catch (e) {
      toast(e?.code === "declined" ? t("plan.admin_declined") : errorText(e), "bad");
    }
    b.disabled = false;
  });
  return b;
}

/** A command with Copy; marked when it needs an administrator terminal. */
export function commandBlock(c) {
  const copy = h("button", { class: "rs-btn rs-btn-ghost small", type: "button", "aria-label": t("remedy.copy_aria") }, icon("copy"), t("remedy.copy"));
  copy.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(c.text);
    } catch {
      const area = h("textarea", { class: "sr-only" }, c.text);
      document.body.append(area);
      area.select();
      document.execCommand("copy");
      area.remove();
    }
    copy.dispatchEvent(new Event("kq-copied", { bubbles: true })); // "Copied", then back (motion.js)
  });
  return h("div", { class: "cmd-block" },
    h("div", { class: "line" },
      h("span", { class: "rs-micro" }, c.shell === "powershell" ? "PowerShell" : c.shell === "sh" ? "Terminal" : "Command Prompt"),
      c.needs_admin ? h("span", { class: "rs-muted line" }, icon("shield"), t("remedy.needs_admin")) : null,
      h("span", { class: "rs-spacer" }), copy),
    h("code", { class: "cmd mono-ltr", dir: "ltr" }, c.text));
}

/** Asks before any restart. Resolves true on yes. */
export function confirmRestart(id, os) {
  return new Promise((resolve) => {
    const yes = h("button", { class: "rs-btn rs-btn-primary", type: "button" }, t(id === "firmware" ? "restart.firmware_yes" : "restart.yes"));
    const no = h("button", { class: "rs-btn", type: "button" }, t("action.cancel"));
    const dialog = h("dialog", { class: "sheet", "aria-labelledby": "rs-h" },
      h("h2", { class: "title", id: "rs-h" }, t(id === "firmware" ? "restart.firmware_title" : "restart.title")),
      h("p", {}, t(id === "firmware" ? (os === "linux" ? "restart.firmware_body_linux" : "restart.firmware_body") : id === "restart_10min" ? "restart.later_body" : "restart.body")),
      h("div", { class: "warn-line" }, glyph("warn"), h("span", {}, t("restart.save"))),
      h("div", { class: "line wrap gap-3" }, yes, no));
    let answer = false;
    yes.addEventListener("click", () => { answer = true; closeDialog(dialog); });
    no.addEventListener("click", () => closeDialog(dialog));
    wireDialog(dialog);
    dialog.addEventListener("close", () => { dialog.remove(); resolve(answer); });
    document.body.append(dialog);
    dialog.showModal();
    no.focus();
  });
}

/** "Fix all safe (n)": one plan, one approval, one Undo. Null when nothing qualifies. */
export function fixAllButton(ctx, findings, cls = "rs-btn") {
  if (!ctx.actions.has("fix.batch")) return null;
  // Only the fixes the agent marked as part of "Fix all safe" (no known compatibility
  // cost, no review needed): the planner takes the same ones, so the number is honest.
  const n = findings.filter((f) => autoFixable(f) && !f.accepted && fixOf(f)?.action_id === "fix.setting" && fixOf(f)?.args?.batch === "1").length;
  if (!n) return null;
  return h("button", { class: cls, type: "button", title: t("remedy.fix_all_what"), onclick: () => runFix(ctx, "fix.batch", {}) }, icon("shield"), t("remedy.fix_all", { n }));
}

/** The restart choices after a run that needs one. */
export function restartChoices(ctx, done) {
  const now = openButton(ctx, "restart_now");
  const later = openButton(ctx, "restart_10min");
  now.classList.add("rs-btn-primary");
  const skip = h("button", { class: "rs-btn rs-btn-ghost", type: "button", onclick: done }, t("restart.not_now"));
  return h("div", { class: "stack gap-2" },
    h("p", { class: "rs-muted" }, t("restart.reverify")),
    h("div", { class: "line wrap gap-2" }, now, later, skip));
}
