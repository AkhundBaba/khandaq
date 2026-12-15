// Protection: real-time protection, the antivirus at work, and its settings.
//
// Findings come from the snapshot like every screen; the rest comes from the
// agent's read-only `av_state` (settings, scan history, quarantine, recent
// detections, the last self-test), loaded once per snapshot. Every change
// goes through an action plan the person approves: scans, quarantine,
// restore and delete, the self-test, and `av.settings.set` for the schedule,
// the automatic response and exclusions (audited by the agent).
import { call, pickPath } from "../api.js";
import { diamond, glyph, h, icon, mono, sev } from "../dom.js";
import { errorText, reattach, runFix, toast } from "../flows.js";
import { ago, clock, date } from "../format.js";
import { t, withoutIsolates } from "../i18n.js";
import { groupDetections } from "../noise.js";
import { licenceName, localText, worst } from "../model.js";
import { findingRow, levelWord, lockIfManaged, managedNote, offlineState, sectionHero, unknownCard } from "./common.js";
import { contentCard } from "./selfupdate.js";

const problemsOf = (list) => list.filter((f) => f.counted);
const heroLevel = (list) => {
  const p = problemsOf(list);
  return p.length ? worst(p.map((f) => f.level)) : list.some((f) => f.level === "ok") ? "ok" : "unknown";
};

/** Behaviour detection states, as `bh.state.*` keys. */
const BH_ACTIVE = new Set(["alerted", "learning", "failed"]);
const BH_RANSOM = new Set(["ransomware", "canary", "recovery"]);
const BH_MANAGED = { on: "av.behaviour_enabled", learn: "av.behaviour_learning_days", canaries: "av.behaviour_canaries",
  stop: "av.behaviour_stop_ransomware", rules: "av.behaviour_stop_on_rules", mem: "av.behaviour_memory_scan", net: "av.behaviour_network_iocs", block: "av.behaviour_block_c2" };

/** Actions whose runs show as live progress here. */
const AV_RUNS = /^(av\.scan\.|av\.defender\.scan|av\.selftest|av\.rules\.update|av\.iocs\.update|av\.persistence)/;
/** Buttons in "Scan now", in order, when the agent has them. */
const SCANS = ["av.scan.quick", "av.scan.full", "av.defender.scan", "av.defender.scan.full", "av.defender.scan.offline"];
const UPKEEP = ["os.defender.update_signatures", "av.rules.update", "av.iocs.update"];

function ensureLoaded(ctx) {
  const a = (ctx.ui.av ||= { for: null });
  const stamp = ctx.m.receivedAt || "none";
  if (a.for === stamp || a.loading || !ctx.m.online) return a;
  a.loading = true;
  call({ cmd: "av_state" }).then(
    (s) => { a.state = s; a.error = null; },
    (e) => { a.error = errorText(e); },
  ).finally(() => {
    a.loading = false;
    a.for = stamp;
    if (!document.querySelector("dialog[open]") && document.getElementById("layer")?.hidden !== false) ctx.rerender();
  });
  return a;
}

/** Saves the whole settings object through the audited action. */
const saveSettings = (ctx, settings) => runFix(ctx, "av.settings.set", { settings: JSON.stringify(settings) });

const tierChip = (c) => h("span", { class: `rs-chip tier-${c || "malicious"}` }, t(`av.tier.${c || "malicious"}`));
const fileName = (p) => String(p || "").split(/[\\/]/).pop();

export function protection(ctx) {
  const m = ctx.m;
  if (!m.report) return offlineState(ctx);
  const a = ensureLoaded(ctx);
  const s = a.state;
  const all = m.section("protection");
  const defender = all.filter((f) => f.check_id.startsWith("os.defender."));
  const realtime = defender.find((f) => f.check_id === "os.defender.realtime");
  const other = all.filter((f) => f.check_id.startsWith("av.") && !defender.includes(f) && f.check_id !== "av.scan.detections" && f.check_id !== "av.quarantine.items");
  const lvl = heroLevel(all);
  const problems = problemsOf(all);
  const title = !all.length ? t("protection.title_none")
    : problems.length ? t("protection.title_problems", { n: problems.length })
      : ctx.info.os === "linux" ? t("protection.title_ok_linux") : realtime?.level === "ok" ? t("protection.title_ok") : t("protection.title_partial");
  const running = (m.running || []).filter((r) => AV_RUNS.test(r.action_id));

  return h("div", { class: "page" },
    h("div", { class: "col" },
      sectionHero("p-title", sev(lvl, lvl === "ok" ? t("protection.protected") : levelWord(lvl)), title,
        t("protection.lede", { time: clock(m.report.started_at) })),
      running.map((r) => progressBanner(ctx, r)),
      a.error && !s ? h("div", { class: "rs-banner rs-solid", role: "alert" }, glyph("warn"), h("span", {}, t("av.state_error", { message: a.error }))) : null,
      h("section", { class: "kq-card", "aria-labelledby": "rt-h" },
        h("div", { class: "card-head" }, h("h2", { class: "title", id: "rt-h" }, t("protection.realtime")), h("span", { class: "rs-spacer" }),
          mono(t("common.checked", { time: clock(m.report.started_at) }), "rs-muted tiny")),
        defender.length ? defender.map((f) => findingRow(ctx, f)) : h("p", { class: "card-foot" }, t("protection.no_defender")),
        h("p", { class: "card-foot line" }, icon("info"), h("span", {}, t(ctx.info.os === "linux" ? "protection.note_linux" : "protection.note_windows")))),
      detectionsCard(ctx, s, all),
      s ? behaviourCard(ctx, s) : null,
      quarantineCard(ctx, s),
      historyCard(ctx, s),
      other.length ? h("section", { class: "kq-card", "aria-labelledby": "av-o-h" },
        h("div", { class: "card-head" }, h("h2", { class: "title", id: "av-o-h" }, t("av.checks"))),
        other.map((f) => findingRow(ctx, f))) : null),
    h("aside", { class: "col" },
      scanCard(ctx, running),
      selfTestCard(ctx, s),
      s ? responseCard(ctx, s) : null,
      s ? exclusionsCard(ctx, s) : null,
      contentCard(ctx),
      s ? engineCard(s) : null,
      unknownCard(ctx, all.filter((f) => f.level === "unknown"), t("protection.cant"))));
}

/** A scan or test that is running: what, how far, and the run's panel. */
function progressBanner(ctx, r) {
  const title = ctx.actions.get(r.action_id)?.title || r.action_id;
  const p = r.progress;
  const pct = p && p.total ? Math.min(100, Math.round((p.done / p.total) * 100)) : null;
  return h("div", { class: "rs-banner rs-solid av-progress", role: "status" },
    glyph("info"),
    h("div", { class: "stack gap-1 grow" },
      h("span", {}, r.state === "queued" ? t("av.run_queued", { what: title }) : t("av.run_running", { what: title })),
      p ? h("span", { class: "tiny muted av-current", dir: "ltr" }, p.total ? t("av.run_count", { done: p.done, total: p.total }) : "", " ", p.current || "") : null,
      pct !== null ? h("span", { class: "progress", "aria-hidden": "true" }, h("span", { style: `width:${pct}%` })) : null),
    h("button", { class: "rs-btn", type: "button", onclick: () => reattach(ctx, r) }, t("updates.show_progress")));
}

/** Recent detections: tier, what found it, what happened, and what to do. */
function detectionsCard(ctx, s, all) {
  const open = all.filter((f) => f.check_id === "av.scan.detections" && f.status !== "pass");
  const recent = s?.detections || [];
  const quarantined = new Set((s?.quarantine || []).map((q) => q.sha256));
  const rows = groupDetections(recent).slice(0, 12).map((d) => {
    const status = d.handled_by ? t(d.handled_by.startsWith("policy:") ? "av.det.auto" : "av.det.handled", { by: d.handled_by })
      : quarantined.has(d.sha256) ? t("av.det.quarantined") : open.some((f) => f.evidence?.sha256 === d.sha256) ? t("av.det.waiting") : t("av.det.gone");
    const waiting = !d.handled_by && !quarantined.has(d.sha256) && open.some((f) => f.evidence?.sha256 === d.sha256);
    return h("div", { class: "upd-row" },
      h("div", { class: "stack gap-1" },
        h("span", { class: "line" }, glyph(d.detection.confidence === "pua" ? "warn" : "bad"), h("b", {}, fileName(d.path)), tierChip(d.detection.confidence)),
        h("span", { class: "small" }, d.detection.description || d.detection.rule),
        h("span", { class: "tiny muted", dir: "ltr" }, d.path, d.detection.member ? ` → ${d.detection.member}` : ""),
        d.rules.map((r) => h("span", { class: "tiny muted" }, t("av.det.rule", { rule: r.rule, author: r.author, license: licenceName(r.license) }))),
        h("span", { class: "tiny muted" }, t(`av.found_by.${d.found_by}`, {}), " · ", ago(d.found_at), " · ", status),
        opinions(d).length ? h("span", { class: "tiny muted" }, opinions(d).join(" · ")) : null),
      waiting ? h("div", { class: "line" },
        h("button", { class: "rs-btn rs-btn-primary", type: "button", onclick: () => runFix(ctx, "av.quarantine", { path: d.path, sha256: d.sha256, rule: d.detection.rule, detected_by: d.found_by, kill: "1" }) }, t("av.quarantine")),
        h("button", { class: "rs-btn rs-btn-ghost", type: "button", onclick: () => addExclusion(ctx, s, { kind: "hash", value: d.sha256, reason: withoutIsolates(t("av.exclude_reason_default", { rule: d.detection.rule })), reason_key: { key: "av.exclude_reason_default", args: { rule: d.detection.rule } } }) }, t("av.exclude"))) : null);
  });
  return h("section", { class: "kq-card", "aria-labelledby": "det-h" },
    h("div", { class: "card-head" }, h("h2", { class: "title", id: "det-h" }, t("av.detections"))),
    rows.length ? rows : h("p", { class: "card-pad small muted" }, s ? t("av.detections_none") : t("updates.loading")),
    h("p", { class: "card-foot tiny muted" }, t("av.tiers_note")));
}

/** The quarantine browser: restore or delete each item. */
function quarantineCard(ctx, s) {
  const items = s?.quarantine || [];
  return h("section", { class: "kq-card", "aria-labelledby": "q-h" },
    h("div", { class: "card-head" }, h("h2", { class: "title", id: "q-h" }, t("protection.quarantine")), h("span", { class: "rs-spacer" }),
      s ? mono(t("av.q_count", { n: items.length }), "rs-muted tiny") : null),
    s?.quarantine_error ? h("p", { class: "card-pad small muted" }, t("av.q_error")) : null,
    items.length ? items.map((q) => h("div", { class: "upd-row" },
      h("div", { class: "stack gap-1" },
        h("span", { class: "line" }, glyph("ok"), h("b", {}, fileName(q.original_path)), q.rule ? mono(q.rule, "tiny") : null),
        h("span", { class: "tiny muted", dir: "ltr" }, q.original_path),
        h("span", { class: "tiny muted" }, t("av.q_when", { date: date(q.quarantined_at), by: q.detected_by || "—" }))),
      h("div", { class: "line" },
        h("button", { class: "rs-btn", type: "button", onclick: () => runFix(ctx, "av.restore", { id: q.id }) }, t("av.restore")),
        h("button", { class: "rs-btn rs-btn-ghost", type: "button", onclick: () => runFix(ctx, "av.delete", { id: q.id }) }, t("av.delete")))))
      : h("p", { class: "card-pad small muted" }, s ? t("av.q_empty") : t("updates.loading")));
}

function historyCard(ctx, s) {
  const list = s?.history || [];
  return h("section", { class: "kq-card", "aria-labelledby": "sh-h" },
    h("div", { class: "card-head" }, h("h2", { class: "title", id: "sh-h" }, t("av.history"))),
    list.length ? h("ul", { class: "plain av-history" }, list.slice(0, 10).map((e) => h("li", { class: "upd-row" },
      h("div", { class: "stack gap-1" },
        h("span", { class: "line" }, glyph(e.infected ? "bad" : e.cancelled ? "warn" : "ok"), h("b", {}, t(`av.kind.${e.kind}`)), h("span", { class: "tiny muted" }, t(`av.trigger.${e.trigger}`))),
        h("span", { class: "tiny muted" }, t("av.history_line", { when: `${date(e.started_at)} ${clock(e.started_at)}`, scanned: e.scanned, cached: e.cached, trusted: e.trusted, infected: e.infected })),
        e.cancelled ? h("span", { class: "tiny muted" }, t("av.history_stopped")) : null))))
      : h("p", { class: "card-pad small muted" }, s ? t("av.history_none") : t("updates.loading")));
}

/** Scan now: quick and full scans, a chosen folder or file, Defender scans, upkeep. */
function scanCard(ctx, running) {
  const busy = (id) => running.some((r) => r.action_id === id);
  const btn = (id, primary) => {
    const a = ctx.actions.get(id);
    if (!a) return null;
    return h("button", { class: `rs-btn${primary ? " rs-btn-primary" : ""} kq-btn-lg self-start`, type: "button", disabled: busy(id), onclick: () => runFix(ctx, id, {}) }, a.title);
  };
  const ui = (ctx.ui.avPath ||= { value: "" });
  const input = h("input", { type: "text", id: "av-path", dir: "ltr", value: ui.value, placeholder: ctx.info.os === "linux" ? "/home/…" : "C:\\Users\\…", oninput: (e) => { ui.value = e.target.value; } });
  const browse = (folder) => pickPath(folder).then((p) => { if (p) { ui.value = p; input.value = p; } }).catch((e) => toast(errorText(e), "bad"));
  const scanPath = (id) => {
    const p = input.value.trim();
    if (!p) return toast(t("av.path_needed"), "info");
    runFix(ctx, id, { path: p });
  };
  const pathCard = ctx.actions.has("av.scan.path") ? h("div", { class: "stack gap-2" },
    h("label", { class: "field", for: "av-path" }, h("span", {}, t("av.path_label")), input),
    h("div", { class: "line wrap" },
      h("button", { class: "rs-btn", type: "button", onclick: () => browse(true) }, t("av.pick_folder")),
      h("button", { class: "rs-btn rs-btn-ghost", type: "button", onclick: () => browse(false) }, t("av.pick_file"))),
    h("div", { class: "line wrap" },
      h("button", { class: "rs-btn rs-btn-primary", type: "button", onclick: () => scanPath("av.scan.path") }, t("av.scan_path")),
      ctx.actions.has("av.defender.scan.path") ? h("button", { class: "rs-btn", type: "button", onclick: () => scanPath("av.defender.scan.path") }, t("av.scan_path_defender")) : null)) : null;
  const scans = SCANS.map((id, i) => btn(id, i === 0)).filter(Boolean);
  const upkeep = UPKEEP.map((id) => btn(id, false)).filter(Boolean);
  // An agent without the scanner offers none of these: no card, rather than an empty one.
  if (!scans.length && !pathCard && !upkeep.length) return null;
  return h("section", { class: "kq-card card-pad stack gap-2", "aria-labelledby": "scan-h" },
    h("h2", { class: "title", id: "scan-h" }, t("protection.on_demand")),
    scans,
    pathCard,
    upkeep.length ? h("h3", { class: "small" }, t("av.upkeep")) : null,
    upkeep);
}

/** What the second opinions said, in the reader's language when the agent sent keys. */
const opinions = (d) => (d.second_opinion_keys?.length ? d.second_opinion_keys.map((m, i) => localText(m, d.second_opinion?.[i] ?? m.key)) : d.second_opinion || []);

function selfTestCard(ctx, s) {
  const r = s?.selftest;
  const line = (who, v, how) => h("li", { class: "line" }, glyph(v === "detected" ? "ok" : v === "missed" ? "bad" : "unknown"), h("span", {}, t(`av.st.${who}`), ": ", t(`av.st.${v}`), how ? ` (${how})` : ""));
  const defenderHow = r ? localText(r.defender_how_key, r.defender_how) : "";
  return h("section", { class: "kq-card card-pad stack gap-2", "aria-labelledby": "st-h" },
    h("h2", { class: "title", id: "st-h" }, t("av.selftest")),
    h("p", { class: "small muted" }, t("av.selftest_lede")),
    r ? h("ul", { class: "plain glyph-list small" },
      line("khandaq", r.khandaq),
      s.defender || r.defender !== "not_available" ? line("defender", r.defender, defenderHow) : null,
      r.caught_by && r.caught_by !== "nobody" ? h("li", { class: "small" }, t("av.st.caught_by"), ": ", t(`av.st.caught.${r.caught_by}`)) : null,
      h("li", { class: "tiny muted" }, t("av.selftest_when", { when: ago(r.at) }))) : null,
    ctx.actions.has("av.selftest")
      ? h("button", { class: "rs-btn rs-btn-primary self-start", type: "button", onclick: () => runFix(ctx, "av.selftest", {}) }, t("av.selftest_run"))
      : null);
}

/** Schedule and automatic response, saved as one `av.settings.set` plan. */
/** Behaviour protection: on/off, learning, canaries, and what it caught
 * (process tree, the rule and its author, what was done). */
function behaviourCard(ctx, s) {
  const b = s.behaviour || { status: {}, detections: [] };
  const st = b.status || {};
  const c = s.settings.behaviour || {};
  const check = (id, v) => h("input", { type: "checkbox", id, checked: !!v });
  const learning = !!st.learning_until && (c.learning_days || 0) > 0;
  const f = {
    on: check("bh-on", c.enabled), learn: check("bh-learn", learning), canaries: check("bh-can", c.canaries), decoys: check("bh-decoys", c.decoys),
    stop: check("bh-stop", c.stop_ransomware), rules: check("bh-rules", c.stop_on_rules), mem: check("bh-mem", c.memory_scan),
    net: check("bh-net", c.network_iocs), block: check("bh-block", c.block_c2),
  };
  for (const [k, key] of Object.entries(BH_MANAGED)) lockIfManaged(ctx, f[k], key);
  const inline = (box, label) => h("label", { class: "line small" }, box, h("span", {}, label));
  const canaries = st.canaries || [];
  const okCanaries = canaries.filter((x) => x.state === "ok").length;
  const statusLine = !c.enabled ? t("bh.off")
    : st.running ? t("bh.running", { sources: (st.sources || []).filter((x) => !x.startsWith("dropped")).join(", "), rules: st.rules || 0 })
      : t("bh.not_running");
  const rows = (b.detections || []).slice(0, 10).map((d) => {
    const name = fileName(d.image) || t("bh.unknown_process");
    const tree = (d.tree || []).map((n) => `${fileName(n.image) || "?"} (${n.pid})`).join(" › ");
    const actions = [];
    if (BH_ACTIVE.has(d.state) && d.kind !== "network") {
      actions.push(h("button", { class: "rs-btn rs-btn-primary", type: "button", onclick: () => runFix(ctx, "av.behaviour.contain", { id: d.id }) }, t("bh.contain")));
    }
    if (d.state === "suspended" || d.state === "contained" || d.state === "learning") {
      actions.push(h("button", { class: "rs-btn rs-btn-ghost", type: "button", onclick: () => runFix(ctx, "av.behaviour.release", { id: d.id, allow: "1" }) }, t("bh.release")));
    }
    if (d.kind === "network" && d.evidence?.ip) {
      actions.push(h("button", { class: "rs-btn", type: "button", onclick: () => runFix(ctx, "av.net.block", { ip: d.evidence.ip, id: d.id }) }, t("bh.block_ip", { ip: d.evidence.ip })));
    }
    if (BH_RANSOM.has(d.kind) && ctx.info.os === "windows") {
      actions.push(h("button", { class: "rs-btn rs-btn-ghost", type: "button", onclick: () => runFix(ctx, "fix.setting", { setting: "win.defender_cfa" }) }, t("bh.cfa")));
    }
    return h("div", { class: "upd-row" },
      h("div", { class: "stack gap-1" },
        h("span", { class: "line" }, glyph(d.level === "critical" || d.level === "high" ? "bad" : "warn"), h("b", {}, d.title),
          h("span", { class: "rs-chip" }, t(`bh.kind.${d.kind}`)), d.simulated ? h("span", { class: "rs-chip" }, t("bh.simulated")) : null),
        h("span", { class: "small" }, t("bh.summary", { process: name, pid: d.pid, summary: localText(d.summary_key, d.summary) })),
        tree ? h("span", { class: "tiny muted", dir: "ltr" }, t("bh.tree"), " ", tree) : null,
        h("span", { class: "tiny muted" }, t("bh.rule_by", { author: d.rule_author || "?", license: d.rule_license ? licenceName(d.rule_license) : "?" }),
          (d.attack || []).length ? ` · ATT&CK ${d.attack.join(", ")}` : ""),
        h("span", { class: "tiny muted" }, ago(d.at), " · ", t(`bh.state.${d.state}`))),
      actions.length ? h("div", { class: "line" }, actions) : null);
  });
  const form = h("form", { class: "stack gap-2" },
    managedNote(ctx, Object.values(BH_MANAGED)),
    inline(f.on, t("bh.enabled")), inline(f.learn, t("bh.learning", { days: Math.max(c.learning_days || 0, 3) })),
    inline(f.canaries, t("bh.canaries_on")), inline(f.decoys, t("bh.decoys_on")), h("span", { class: "tiny muted" }, t("bh.decoys_note")), inline(f.stop, t("bh.stop_ransomware")), inline(f.rules, t("bh.stop_rules")),
    inline(f.mem, t("bh.memory")), inline(f.net, t("bh.network")), inline(f.block, t("bh.block_c2")),
    h("button", { class: "rs-btn rs-btn-primary self-start", type: "submit" }, t("av.settings_save"), " ", diamond()));
  form.addEventListener("submit", (e) => {
    e.preventDefault();
    const wasLearning = (c.learning_days || 0) > 0;
    saveSettings(ctx, {
      ...s.settings,
      behaviour: {
        ...c, enabled: f.on.checked, canaries: f.canaries.checked, decoys: f.decoys.checked, stop_ransomware: f.stop.checked, stop_on_rules: f.rules.checked,
        memory_scan: f.mem.checked, network_iocs: f.net.checked, block_c2: f.block.checked,
        learning_days: f.learn.checked ? Math.max(c.learning_days || 0, 3) : 0,
        // Turning learning back on starts a new period.
        learning_started: f.learn.checked && !learning ? new Date().toISOString() : (wasLearning || !f.learn.checked ? c.learning_started : null),
      },
    });
  });
  return h("section", { class: "kq-card", "aria-labelledby": "bh-h" },
    h("div", { class: "card-head" }, h("h2", { class: "title", id: "bh-h" }, t("bh.title")), h("span", { class: "rs-spacer" }),
      st.running && c.enabled ? sev("ok", t("bh.on")) : sev("warn", t("bh.off_short"))),
    h("div", { class: "card-pad stack gap-1" },
      h("p", { class: "small" }, statusLine),
      c.enabled ? h("p", { class: "tiny muted" },
        t("bh.canaries", { ok: okCanaries, total: canaries.length }),
        learning ? ` · ${t("bh.learning_until", { when: date(st.learning_until) })}` : "",
        st.cpu_percent != null && st.running ? ` · ${t("bh.cpu", { pct: Number(st.cpu_percent).toFixed(2) })}` : "") : null,
      st.sysmon === "not_installed" && ctx.info.os === "windows" ? h("div", { class: "line" }, h("p", { class: "tiny muted line grow" }, icon("info"), h("span", {}, t("bh.sysmon_tip"))),
        ctx.actions.get("av.sysmon.enable") ? h("button", { class: "rs-btn", type: "button", onclick: () => runFix(ctx, "av.sysmon.enable", {}) }, t("bh.sysmon_enable")) : null) : null),
    rows.length ? rows : h("p", { class: "card-pad small muted" }, t("bh.none")),
    h("div", { class: "card-pad" }, h("h3", { class: "small" }, t("bh.settings")), form),
    h("p", { class: "card-foot tiny muted" }, t("bh.note")));
}

function responseCard(ctx, s) {
  const c = s.settings;
  const sch = c.schedule;
  const check = (id, v) => h("input", { type: "checkbox", id, checked: !!v });
  const f = {
    mal: check("av-mal", c.auto_response.quarantine_malicious),
    sus: check("av-sus", c.auto_response.quarantine_suspicious),
    kill: check("av-kill", c.auto_response.kill_processes),
    on: check("av-sch-on", sch.enabled),
    every: h("select", { id: "av-sch-every" }, [1, 3, 7, 14, 30].map((d) => h("option", { value: String(d), selected: sch.every_days === d }, t("av.every_days", { n: d })))),
    day: h("select", { id: "av-sch-day" }, [h("option", { value: "", selected: sch.weekday == null }, t("av.any_day"))].concat([0, 1, 2, 3, 4, 5, 6].map((d) => h("option", { value: String(d), selected: sch.weekday === d }, t(`av.day.${d}`))))),
    hour: h("input", { type: "number", id: "av-sch-hour", min: "0", max: "23", value: String(sch.hour) }),
    idle: check("av-sch-idle", sch.only_when_idle),
    battery: check("av-sch-batt", sch.skip_on_battery),
    wide: check("av-wide", c.watch_wide),
    usb: check("av-usb", c.scan_removable),
    archives: check("av-arch", c.scan_archives),
    trusted: check("av-trust", c.skip_trusted_signed),
    defender: check("av-def", c.defender_second_opinion),
    online: check("av-online", c.known_good_online),
  };
  const inline = (box, label) => h("label", { class: "line small" }, box, h("span", {}, label));
  const field = (label, input) => h("label", { class: "field" }, h("span", {}, label), input);
  const MANAGED = { mal: "av.quarantine_malicious", sus: "av.quarantine_suspicious", kill: "av.kill_processes", on: "av.schedule_enabled",
    every: "av.schedule_every_days", day: "av.schedule_weekday", hour: "av.schedule_hour" };
  for (const [k, key] of Object.entries(MANAGED)) lockIfManaged(ctx, f[k], key);
  const form = h("form", { class: "stack gap-2" },
    managedNote(ctx, Object.values(MANAGED)),
    h("h3", { class: "small" }, t("av.response")),
    inline(f.mal, t("av.auto_malicious")), inline(f.sus, t("av.auto_suspicious")), inline(f.kill, t("av.auto_kill")),
    h("h3", { class: "small" }, t("av.schedule")),
    inline(f.on, t("av.schedule_on")),
    field(t("av.schedule_every"), f.every), field(t("av.schedule_day"), f.day), field(t("av.schedule_hour"), f.hour),
    inline(f.idle, t("av.schedule_idle")), inline(f.battery, t("av.schedule_battery")),
    h("p", { class: "tiny muted" }, scheduleLine(s.schedule, sch),
      s.schedule.last_finished ? ` · ${t("av.schedule_last", { when: ago(s.schedule.last_finished) })}` : ""),
    h("h3", { class: "small" }, t("av.scanning")),
    inline(f.wide, t("av.watch_wide")), inline(f.usb, t("av.scan_usb")), inline(f.archives, t("av.scan_archives")),
    inline(f.trusted, t("av.skip_trusted")), inline(f.defender, t("av.second_opinion")), inline(f.online, t("av.known_good_online")),
    h("button", { class: "rs-btn rs-btn-primary self-start", type: "submit" }, t("av.settings_save"), " ", diamond()));
  form.addEventListener("submit", (e) => {
    e.preventDefault();
    const hour = Math.max(0, Math.min(23, Math.round(Number(f.hour.value) || 0)));
    saveSettings(ctx, {
      ...c,
      auto_response: { quarantine_malicious: f.mal.checked, quarantine_suspicious: f.sus.checked, kill_processes: f.kill.checked },
      schedule: { ...sch, enabled: f.on.checked, every_days: Number(f.every.value), weekday: f.day.value === "" ? null : Number(f.day.value), hour, only_when_idle: f.idle.checked, skip_on_battery: f.battery.checked },
      watch_wide: f.wide.checked, scan_removable: f.usb.checked, scan_archives: f.archives.checked,
      skip_trusted_signed: f.trusted.checked, defender_second_opinion: f.defender.checked, known_good_online: f.online.checked,
    });
  });
  return h("section", { class: "kq-card card-pad", "aria-labelledby": "resp-h" }, h("h2", { class: "title", id: "resp-h" }, t("av.settings")), form);
}

function addExclusion(ctx, s, ex) {
  const c = s.settings;
  saveSettings(ctx, { ...c, exclusions: [...c.exclusions, { kind: ex.kind, value: ex.value, reason: ex.reason || "", ...(ex.reason_key ? { reason_key: ex.reason_key } : {}) }] });
}

/** Path, hash and rule exclusions: who added each, when, why; add and remove. */
function exclusionsCard(ctx, s) {
  const c = s.settings;
  const kind = h("select", { id: "av-ex-kind" }, ["path", "hash", "rule"].map((k) => h("option", { value: k }, t(`av.ex.${k}`))));
  const value = h("input", { type: "text", id: "av-ex-value", dir: "ltr", required: true });
  const reason = h("input", { type: "text", id: "av-ex-reason" });
  const form = h("form", { class: "stack gap-2" },
    h("label", { class: "field" }, h("span", {}, t("av.ex.kind")), kind),
    h("label", { class: "field" }, h("span", {}, t("av.ex.value")), value),
    h("label", { class: "field" }, h("span", {}, t("av.ex.reason")), reason),
    h("button", { class: "rs-btn self-start", type: "submit" }, t("av.ex.add"), " ", diamond()));
  form.addEventListener("submit", (e) => {
    e.preventDefault();
    if (!value.value.trim()) return;
    addExclusion(ctx, s, { kind: kind.value, value: value.value.trim(), reason: reason.value.trim() });
  });
  const remove = (x) => saveSettings(ctx, { ...c, exclusions: c.exclusions.filter((e) => !(e.kind === x.kind && e.value === x.value)) });
  return h("section", { class: "kq-card card-pad stack gap-2", "aria-labelledby": "ex-h" },
    h("h2", { class: "title", id: "ex-h" }, t("av.exclusions")),
    h("p", { class: "small muted" }, t("av.exclusions_lede")),
    c.exclusions.length ? h("ul", { class: "plain stack gap-2" }, c.exclusions.map((x) => h("li", { class: "upd-row" },
      h("div", { class: "stack gap-1" },
        h("span", { class: "line" }, h("span", { class: "rs-chip" }, t(`av.ex.${x.kind}`)), mono(x.value, "mono-ltr small")),
        x.reason ? h("span", { class: "tiny muted" }, localText(x.reason_key, x.reason)) : null,
        h("span", { class: "tiny muted" }, t("av.ex.added", { by: x.added_by || "—", when: x.added_at ? date(x.added_at) : "—" }))),
      h("button", { class: "rs-btn rs-btn-ghost", type: "button", onclick: () => remove(x) }, t("av.ex.remove")))))
      : h("p", { class: "small muted" }, t("av.exclusions_none")),
    form);
}

function engineCard(s) {
  const e = s.engine;
  return h("section", { class: "kq-card card-pad stack gap-1", "aria-labelledby": "eng-h" },
    h("h2", { class: "title", id: "eng-h" }, t("av.engine")),
    e ? [
      h("p", { class: "small" }, t("av.engine_rules", { n: e.rules }), e.pack ? ` · ${t("av.engine_pack", { tag: e.pack })}` : ` · ${t("av.engine_own_only")}`),
      h("p", { class: "small" }, t("av.engine_iocs", { certs: e.iocs.cert_sha1, ips: e.iocs.c2_ips, hashes: e.iocs.file_sha256 })),
      e.clamd ? h("p", { class: "small" }, t("av.engine_clamd")) : null,
      h("p", { class: "tiny muted" }, t("av.engine_cache", { n: s.cache.entries })),
      h("p", { class: "tiny muted" }, (e.iocs.sources || []).join(" · ")),
    ] : h("p", { class: "small muted" }, t("av.engine_error")));
}

/**
 * When the scheduled scan runs next. A time already past is not shown as if it
 * were coming: the scan is overdue and the agent runs it at its next chance.
 */
function scheduleLine(state, config) {
  if (!state.next) return t("av.schedule_off");
  if (new Date(state.next).getTime() < Date.now()) return t(config?.only_when_idle ? "av.schedule_overdue_idle" : "av.schedule_overdue");
  return t("av.schedule_next", { when: `${date(state.next)} ${clock(state.next)}` });
}
