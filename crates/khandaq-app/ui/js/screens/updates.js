// Updates: what is waiting, per source, from the agent's structured
// `pending_updates` list (never from finding evidence). Each program is a line
// from the version here to the newest one: tick it, skip that version, or pin
// the app. Runs that are going show their progress on those lines; per-user
// apps go through the helper in this session. "When to install" edits the
// update settings. Styles: ui/css/pages.css.
import { call, userUpdates } from "../api.js";
import { h, icon, mono } from "../dom.js";
import { asAdminIfNeeded, errorText, followUserRun, reattach, runFix, toast } from "../flows.js";
import { ago, clock, date } from "../format.js";
import { t } from "../i18n.js";
import { choice, toggle } from "../parts.js";
import { isManaged, managedNote, offlineState } from "./common.js";
import { approver, checkRows, group, heading, note, track } from "./sections.js";
import { draft, lockable, saveButton, setRow } from "./settings.js";

const UPDATE_ACTIONS = ["os.update.install", "sw.package.upgrade"];
const SYSTEM = ["wua", "apt", "softwareupdate"];
const APPS = ["winget", "snap", "flatpak", "brew", "mas"];
const keyOf = (i) => `${i.source}:${i.id}`;
const held = (i) => i.ignored || i.pinned;

/** Loads the list and settings once per snapshot; redraws when they arrive. */
function ensureLoaded(ctx) {
  const u = (ctx.ui.upd ||= { sel: {}, for: null });
  const stamp = ctx.m.receivedAt || "none";
  if (u.for === stamp || u.loading) return u;
  u.loading = true;
  Promise.allSettled([call({ cmd: "pending_updates" }), call({ cmd: "update_settings" })]).then(([list, settings]) => {
    u.loading = false;
    u.for = stamp;
    u.list = list.status === "fulfilled" ? list.value : null;
    u.error = list.status === "rejected" ? errorText(list.reason) : null;
    u.settings = settings.status === "fulfilled" ? settings.value : u.settings || null;
    if (!document.querySelector("dialog[open]") && document.getElementById("layer")?.hidden !== false) ctx.rerender();
  });
  return u;
}

// Ticked unless the person unticked it; a new major version (CMake 3 → 4) starts unticked.
const selected = (u, i) => !held(i) && (u.sel[keyOf(i)] ?? !i.major);

export function updates(ctx) {
  const m = ctx.m;
  if (!m.online && !m.report) return offlineState(ctx);
  const u = ensureLoaded(ctx);
  const list = u.list;
  const items = list?.items || [];
  const waiting = items.filter((i) => !held(i));
  const running = (m.running || []).filter((r) => UPDATE_ACTIONS.includes(r.action_id));
  const os = ctx.info.os === "linux" ? "linux" : ctx.info.os === "macos" ? "macos" : "windows";
  const system = items.filter((i) => SYSTEM.includes(i.source));
  const apps = items.filter((i) => APPS.includes(i.source) && i.scope !== "user");
  const mine = items.filter((i) => i.scope === "user");
  const osFindings = m.section("updates").filter((f) => !f.check_id.startsWith("os.update.pending") && f.check_id !== "sw.winget.upgrades");
  const pastRuns = ctx.audit.filter((o) => /update|upgrade/.test(o.action_id));

  const title = !list ? t("updates.loading") : waiting.length ? t("updates.title", { n: waiting.length }) : t("updates.title_none");
  // What runs now, by name: its row's line fills with the agent's own numbers.
  const going = new Map(running.flatMap((r) => (r.items || []).map((i) => [i.name, i])));
  // One main button: the first list with something ticked gets it.
  const main = [system, apps, mine].find((l) => l.some((i) => selected(u, i)));
  return h("div", { class: "page flat pg" },
    heading(title, listedLine(list)),
    u.error ? h("div", { role: "alert" }, note("bad", u.error)) : null,
    running.map((r) => runningRow(ctx, r)),
    restartRow(ctx, list),
    sourceGroup(ctx, u, { id: "sys", title: t(`updates.system_${os}`), all: system, states: sourcesOf(list, SYSTEM, "machine"), actionId: "os.update.install", arg: "only", main: main === system, going }),
    sourceGroup(ctx, u, { id: "apps", title: t("updates.apps"), all: apps, states: sourcesOf(list, APPS, "machine"), actionId: "sw.package.upgrade", arg: "package", main: main === apps, going }),
    os === "windows" ? mineGroup(ctx, u, mine, sourcesOf(list, ["winget"], "user"), main === mine, going) : null,
    heldGroup(ctx, u, items.filter(held)),
    h("div", { class: "two" },
      policy(ctx, u),
      h("div", {},
        osFindings.length ? group("os-h", t("updates.support"), "os", checkRows(ctx, osFindings, "updates")) : null,
        group("hist-h", t("updates.past"), "history",
          pastRuns.length ? h("ul", { class: "rows" }, pastRuns.slice(0, 4).map((o) => h("li", { class: "row" },
            h("span", { class: "grow" }, t("updates.past_line", { n: o.items.length, status: t(`outcome.${o.status}`) }), h("small", {}, approver(o))),
            h("small", {}, date(o.finished_at, false)))))
            : h("p", { class: "rs-muted" }, t("updates.past_none")),
          h("button", { class: "link", type: "button", onclick: () => ctx.nav("history") }, t("nav.history"), icon("arrow", true))))));
}

function sourcesOf(list, sources, scope) {
  return (list?.sources || []).filter((s) => sources.includes(s.source) && (s.scope || "machine") === scope);
}

/** "Lists read 12 min ago." */
function listedLine(list) {
  const times = (list?.sources || []).map((s) => s.listed_at).filter(Boolean).sort();
  return times.length ? t("updates.lede_listed", { ago: ago(times[0]) }) : t("updates.lede_waiting");
}

function runningRow(ctx, r) {
  const what = ctx.actions.get(r.action_id)?.title || r.action_id;
  return h("div", { class: "row", role: "status", dataset: { key: `run:${r.run_id}` } }, icon("updates"),
    h("span", { class: "grow" }, t(r.state === "queued" ? "updates.run_queued" : r.stopping ? "updates.run_stopping" : "updates.run_running", { what })),
    h("button", { class: "link", type: "button", onclick: () => reattach(ctx, r) }, t("updates.show_progress")));
}

function restartRow(ctx, list) {
  if (!list?.reboot_pending && !list?.restart_at) return null;
  const restart = (minutes) => asAdminIfNeeded(minutes ? { cmd: "schedule_restart", in_minutes: minutes } : { cmd: "cancel_restart" }, "restart", minutes)
    .then(() => { toast(minutes ? t("updates.restart_set", { n: minutes }) : t("updates.restart_cancelled"), "info"); ctx.ui.upd.for = null; ctx.rerender(); })
    .catch((e) => toast(errorText(e), "bad"));
  const button = (minutes, label) => h("button", { class: "link", type: "button", onclick: () => restart(minutes) }, label);
  return h("div", { class: "row", role: "status" }, icon("power"),
    h("span", { class: "grow" }, list.restart_at ? t("updates.restart_at", { time: clock(list.restart_at) }) : t("updates.restart_needed")),
    list.restart_at ? button(0, t("updates.restart_cancel")) : [10, 120].map((n) => button(n, t("updates.restart_in", { n }))));
}

/** How a source's list was read: when, how fresh, and anything wrong. */
function sourceNotes(states) {
  return states.map((s) => h("div", { class: "upd-src" },
    h("p", { class: "rs-muted" }, t(`updates.src.${s.source}`), " · ", s.listed_at ? t("updates.listed_ago", { ago: ago(s.listed_at) }) : t("updates.not_listed"),
      s.refreshed_at ? [" · ", t("updates.refreshed_ago", { ago: ago(s.refreshed_at) })] : null),
    s.managed_by ? note("info", t("updates.managed", { by: s.managed_by })) : null,
    s.stale ? note("unknown", t("updates.stale")) : null,
    s.error ? note("bad", t("updates.list_error", { message: s.error })) : null,
    (s.unreadable || []).length ? note("unknown", t("updates.unreadable", { names: s.unreadable.join(", ") })) : null));
}

const tags = (i) => [i.pinned ? "updates.pinned" : i.ignored ? "updates.ignored" : null, i.security ? "updates.tag_security" : null, i.reboot ? "updates.tag_restart" : null, i.major ? "updates.major" : null]
  .filter(Boolean).map((k) => t(k)).join(" · ");

/** From the version here to the newest one. A Windows update has no version here, only its KB. */
function way(i, run) {
  const done = run ? (run.state === "succeeded" ? 100 : run.percent || 0) : 0;
  return h("span", { class: "upd-way" },
    i.source === "wua" ? null : mono(i.from || t("plan.version_unknown"), "mono-ltr"),
    track(done, 100, run ? i.name : null),
    mono(i.to || (i.source === "wua" ? "" : "?"), "mono-ltr"));
}

/** One pending item: select/skip, name, versions, and ignore/pin. */
function itemRow(ctx, u, i, disabled, going) {
  const box = h("input", { type: "checkbox", checked: selected(u, i), disabled, "aria-label": t("updates.select", { name: i.name }), dataset: { key: `upd:${keyOf(i)}` },
    onchange: (e) => { u.sel[keyOf(i)] = e.target.checked; ctx.rerender(); } });
  return h("li", { class: "row upd" },
    h("label", {}, box, h("span", {}, h("b", {}, i.name), h("small", {}, tags(i)))),
    way(i, going.get(i.name)),
    h("span", { class: "upd-acts" },
      i.source === "wua" ? null : h("button", { class: "link", type: "button", title: t("updates.ignore_hint"), "aria-label": `${t("updates.ignore")}: ${i.name}`, onclick: () => hold(ctx, u, i, "ignore") }, t("updates.ignore")),
      h("button", { class: "link", type: "button", title: t("updates.pin_hint"), "aria-label": `${t("updates.pin")}: ${i.name}`, onclick: () => hold(ctx, u, i, "pin") }, t("updates.pin"))));
}

const installButton = (main, n, disabled, onclick) => h("button", { class: `rs-btn${main ? " rs-btn-primary" : ""}`, type: "button", disabled, onclick }, icon("download"), t("updates.install_selected", { n }));

function sourceGroup(ctx, u, { id, title, all, states, actionId, arg, main, going }) {
  if (!all.length && !states.length) return null;
  const items = all.filter((i) => !held(i));
  const managed = states.some((s) => s.managed_by);
  const chosen = items.filter((i) => selected(u, i));
  const showAll = u[`all_${id}`];
  const action = ctx.actions.has(actionId);
  return group(`${id}-h`, title, id === "sys" ? "os" : "software",
    items.length ? h("ul", { class: "rows" }, (showAll ? items : items.slice(0, 12)).map((i) => itemRow(ctx, u, i, managed, going))) : h("p", {}, t("updates.none_here")),
    items.length ? h("div", { class: "row" },
      // Always the named updates, never "everything": what is ticked here is what gets planned.
      installButton(main, chosen.length, !action || managed || !chosen.length, () => runFix(ctx, actionId, { [arg]: chosen.map((i) => i.id).join(",") })),
      items.length > 12 ? h("button", { class: "link", type: "button", "aria-expanded": String(!!showAll),
        onclick: () => { u[`all_${id}`] = !showAll; ctx.rerender(); } }, showAll ? t("updates.fewer") : t("updates.more", { n: items.length - 12 })) : null) : null,
    action ? null : h("p", {}, t("updates.no_action")),
    sourceNotes(states));
}

/** Apps in this person's own profile: updated by the helper in this session. */
function mineGroup(ctx, u, all, states, main, going) {
  const items = all.filter((i) => !held(i));
  const chosen = items.filter((i) => selected(u, i));
  const check = h("button", { class: "link", type: "button", onclick: async () => {
    check.disabled = true;
    try { await userUpdates.refresh(); u.for = null; ctx.rerender(); } catch (e) { toast(errorText(e), "bad"); check.disabled = false; }
  } }, t("updates.mine_check"));
  const install = installButton(main, chosen.length, !chosen.length, async () => {
    install.disabled = true;
    try {
      // The helper installs exactly what it listed itself.
      await userUpdates.refresh();
      await userUpdates.apply(chosen.map((i) => i.id));
      followUserRun(ctx, t("updates.mine_run", { n: chosen.length }));
    } catch (e) {
      toast(errorText(e), "bad");
      install.disabled = false;
    }
  });
  return group("mine-h", t("updates.mine"), "software",
    h("p", { class: "rs-muted" }, t("updates.mine_lede")),
    items.length ? h("ul", { class: "rows" }, items.map((i) => itemRow(ctx, u, i, false, going))) : null,
    h("div", { class: "row" }, items.length ? install : null, check),
    sourceNotes(states));
}

function heldGroup(ctx, u, items) {
  if (!items.length) return null;
  return h("details", { class: "fold upd-held", dataset: { key: "upd-held" } },
    h("summary", {}, t("updates.held", { n: items.length })),
    h("ul", { class: "rows" }, items.map((i) => h("li", { class: "row upd" },
      h("span", {}, h("b", {}, i.name), h("small", {}, tags(i))), way(i),
      h("span", { class: "upd-acts" }, h("button", { class: "link", type: "button", "aria-label": `${t("updates.unhold")}: ${i.name}`, onclick: () => hold(ctx, u, i, "release") }, t("updates.unhold")))))));
}

/** Saves settings; the agent wants an administrator for that. */
async function saveSettings(ctx, u, settings, done) {
  try {
    const saved = await asAdminIfNeeded({ cmd: "set_update_settings", settings }, "update-settings", settings);
    u.settings = saved && typeof saved === "object" ? saved : settings;
    u.for = null;
    toast(done, "ok");
    ctx.rerender();
  } catch (e) {
    toast(errorText(e), "bad");
  }
}

/** Ignore this version, pin the app, or take either back. */
function hold(ctx, u, i, what) {
  const s = structuredClone(u.settings || {});
  s.ignored ||= {};
  s.pinned = new Set(s.pinned || []);
  const key = keyOf(i);
  if (what === "ignore") s.ignored[key] = i.to || "*";
  if (what === "pin") s.pinned.add(key);
  if (what === "release") { delete s.ignored[key]; s.pinned.delete(key); }
  s.pinned = [...s.pinned];
  saveSettings(ctx, u, s, t(`updates.held_${what}`, { name: i.name }));
}

/** "When to install": the update settings, saved together. */
function policy(ctx, u) {
  const s = u.settings;
  if (!s) return group("pol-h", t("updates.when"), "history", h("p", { class: "rs-muted" }, t("updates.loading")));
  const d = draft((ctx.ui.updDraft ||= {}), s);
  const put = (path, value) => { d.set(path, value); ctx.rerender(); };
  // Organisation policy (docs/policy.md): those fields show the managed value, locked.
  const MANAGED = { security: "updates.security", other: "updates.other", window: "updates.window", defer_days: "updates.defer_days",
    "restart.mode": "updates.restart_mode", "restart.never_between": "updates.restart_never_between", "restart.deadline_days": "updates.restart_deadline_days" };
  const locked = (path) => !!MANAGED[path] && isManaged(ctx, MANAGED[path]);
  const mode = (id, path, label) => setRow({ id, label, locked: locked(path),
    control: choice(id, lockable(["ask", "automatic"].map((v) => [v, t(`updates.mode_${v}`)]), locked(path)), d.get(path) || "ask", (v) => put(path, v)) });
  const on = (id, path, label) => setRow({ id, label, control: toggle(id, !!d.get(path), (v) => put(path, v)) });
  const between = (id, path, label, start, end) => {
    const v = d.get(path);
    const time = (k) => h("input", { type: "time", id: `${id}-${k}`, value: v[k], dir: "ltr", disabled: locked(path), "aria-label": `${label}: ${t(k === "start" ? "settings.quiet_from" : "settings.quiet_to")}`,
      onchange: (e) => e.target.value && put(path, { ...v, [k]: e.target.value }) });
    return setRow({ id, label, locked: locked(path), control: toggle(id, !!v, (yes) => put(path, yes ? { start, end } : null), locked(path)),
      below: v ? h("div", { class: "line gap-3" }, time("start"), "–", time("end")) : null });
  };
  const days = (id, path, label, max) => setRow({ id: `${id}-l`, label, labelFor: id, locked: locked(path),
    control: h("input", { type: "number", id, min: "0", max: String(max), value: d.get(path) ?? "", disabled: locked(path),
      onchange: (e) => put(path, e.target.value === "" ? null : Math.max(0, Math.min(max, Math.round(Number(e.target.value) || 0)))) }) });
  const save = () => {
    const next = d.merged();
    next.defer_days ||= 0;
    if (next.restart) next.restart.deadline_days ||= null;
    saveSettings(ctx, u, next, t("updates.policy_saved"));
  };
  return group("pol-h", t("updates.when"), "history",
    h("p", {}, s.security === "automatic" || s.other === "automatic" ? t("updates.policy_on") : t("updates.policy_off")),
    managedNote(ctx, Object.values(MANAGED)),
    mode("pol-sec", "security", t("updates.policy_security")),
    mode("pol-other", "other", t("updates.policy_other")),
    mode("pol-restart", "restart.mode", t("updates.policy_restart")),
    h("details", { class: "fold", dataset: { key: "pol-more" } }, h("summary", {}, t("updates.policy_rules")), h("div", {},
    between("pol-win", "window", t("updates.policy_window"), "02:00", "05:00"),
    days("pol-defer", "defer_days", t("updates.policy_defer"), 60),
    on("pol-metered", "on_metered", t("updates.policy_metered")),
    on("pol-battery", "on_battery", t("updates.policy_battery")),
    between("pol-quiet", "restart.never_between", t("updates.policy_quiet"), "08:00", "18:00"),
    days("pol-deadline", "restart.deadline_days", t("updates.policy_deadline"), 30))),
    h("p", { class: "rs-muted" }, t("updates.policy_note")),
    saveButton(d, "pol-save", t("updates.policy_save"), save));
}
