// Turns a snapshot (StatusData + acceptances) into what the screens draw.
// Every number shown on screen is counted here from the agent's report.

import { known, lang, t } from "./i18n.js";

/** The summary in the reader's language when the check gave a key for it and the string table has it; the English summary otherwise. */
export function said(f) {
  const m = f.summary_key;
  if (!m || !m.key) return f.summary;
  // A change names its check by the check's title, which has a translation of its own.
  const args = f.check_id === "agent.drift" ? { ...m.args, title: checkTitle(f.evidence?.check, m.args?.title) } : m.args || {};
  const text = t(m.key, args);
  return text === m.key ? f.summary : text;
}

/** What a finding says on its own: a check that could not run by its title, and a sentence many checks share after its check's title. */
export const headline = (f) => (f.level === "unknown" ? f.title : f.summary_key?.key?.startsWith("sum.common.") ? `${f.title}: ${f.summary}` : f.summary);

/** Agent text that came with a `{ key, args }` message: the reader's language when the table has the key, else the English. */
export const localText = (m, english) => (m?.key ? known(m.key, m.args || {}) ?? english : english);

/** Licence names the agent sends as identifiers ("Proprietary", "FIRST EPSS terms"), in the reader's language. */
const LICENCE_KEYS = { Proprietary: "licence.name.proprietary", "LicenseRef-Al-Khandaq": "licence.name.proprietary", "FIRST EPSS terms": "licence.name.first_epss" };
export const licenceName = (name) => (LICENCE_KEYS[name] ? t(LICENCE_KEYS[name]) : name);

/**
 * A check's title in the reader's language: `check.<id>`, or `check.<id>.on_<family>`
 * where that platform names the check differently; the agent's English title otherwise.
 */
export function checkTitle(id, english, family) {
  return (family ? known(`check.${id}.on_${family}`) : null) ?? known(`check.${id}`) ?? english;
}

/**
 * What to do, in the reader's language: the first sentence of the structured
 * remedy the string table has, else the agent's English `remediation`.
 */
export function advice(f) {
  for (const s of f.remedy?.steps || []) {
    if (s.kind !== "text") continue;
    const text = known(s.key, s.args || {});
    if (text !== null) return text;
  }
  return f.remediation ?? null;
}

/** A Fix-first row in the reader's language: the agent ranks by English text, the finding has the key. */
export const prioritySummary = (m, p) => {
  const f = m.findings.find((x) => x.check_id === p.check_id && x.english === p.summary);
  return f ? headline(f) : p.summary;
};

/** An action from the agent whose title reads in the current language (the agent's title is English). */
export const localAction = (a) => ({
  ...a,
  get title() { return known(`actiontitle.${a.id}`) ?? a.title; },
  get description() { return lang() === "en" ? a.description : ""; },
});

const WHY = ["timeout", "still_running", "too_many_stuck", "not_elevated", "empty_result", "panic", "read_failed", "security_center_unreadable", "winget_not_provisioned_for_system"];

/**
 * The true reason a check could not run, as a string key (`why.<code>`), from the
 * agent's evidence `reason`. A read-only check is never "run it as administrator":
 * the service is the one that holds those rights, so a missing right is the service's.
 */
export function whyKey(f) {
  const r = (f.evidence || {}).reason;
  return `why.${WHY.includes(r) ? r : "failed"}`;
}

/**
 * Which of a check's problems `f` is: FNV-1a over its id and its subject, or its
 * English summary without one. khandaq-tray writes the same into its links (`notify::mark`).
 */
export function markOf(f) {
  let x = 0x811c9dc5;
  for (const b of new TextEncoder().encode(`${f.check_id}|${f.evidence?.subject ?? f.english ?? f.summary}`)) x = Math.imul(x ^ b, 0x01000193);
  return (x >>> 0).toString(16).padStart(8, "0");
}

/** What names a problem from one scan to the next, and across a restart: a finding's `key` is only its place in one report. */
export const refOf = (f) => ({ check_id: f.check_id, mark: markOf(f) });

/** What a monitor saw between scans, as a finding: `live`, so there is no check to run again and nothing to accept. */
const liveFinding = (e, i) => ({
  ...e, summary: said(e), english: e.summary, remediation: advice(e), key: `live.${i}`, title: checkTitle(e.check_id, said(e)),
  domain: e.domain || PREFIX_DOMAIN[e.check_id.split(".")[0]] || "os", level: level(e), live: true,
});

/**
 * The problems a link or a notice names, as they are now: {found, gone}. A
 * check with one result answers for its old one too ("21 updates" that are 22
 * now, or passed). `events`: what the monitors saw, newest first. A ref from
 * an old link has a subject, or nothing: then it means all the check's problems.
 */
export function resolve(m, events, refs) {
  const live = [...m.newProblems, ...events];
  const found = new Map();
  const gone = [];
  for (const r of refs) {
    const same = m.findings.filter((f) => f.check_id === r.check_id);
    let hits = same.filter((f) => (r.mark ? markOf(f) === r.mark : r.subject != null ? f.evidence?.subject === r.subject : f.counted));
    if (r.mark) hits = hits.slice(0, 1);
    if (!hits.length && r.mark) {
      const i = live.findIndex((e) => e.check_id === r.check_id && markOf(e) === r.mark);
      if (i >= 0) hits = [liveFinding(live[i], i)];
    }
    if (!hits.length && same.length === 1) hits = same;
    hits.forEach((f) => found.set(f.key, f));
    if (!hits.length) gone.push({ title: m.runs.some((x) => x.check_id === r.check_id) ? same[0]?.title : null, now: same.find((f) => f.counted) });
  }
  return { found: [...found.values()].sort((a, b) => rank(b.level) - rank(a.level) || order(a) - order(b)), gone };
}

/** The Protection entry that waits for an answer, when that is what `refs` name: a program frozen until a person decides. */
export function questionOf(m, events, refs) {
  const f = refs.length === 1 && refs[0].check_id === "av.behaviour" ? resolve(m, events, refs).found[0] : null;
  return f?.evidence?.response === "held" ? f.evidence.detection_id : null;
}

/** Strata order, top to bottom: most exposed first, the floor last. */
export const DOMAINS = ["network", "software", "os", "hardware"];

const PREFIX_DOMAIN = { hw: "hardware", os: "os", sw: "software", net: "network" };

/** Glyph level of a finding: ok | info | warn | bad | crit | unknown | na. */
export function level(f) {
  switch (f.status) {
    case "pass": return "ok";
    case "error": return "unknown";
    case "not_applicable": return "na";
    case "warn": return f.severity === "info" ? "info" : "warn";
    default:
      return { critical: "crit", high: "bad", medium: "warn", low: "warn", info: "info" }[f.severity] || "warn";
  }
}

const RANK = { crit: 5, bad: 4, warn: 3, info: 2, unknown: 1, ok: 0, na: -1 };
export const rank = (lvl) => RANK[lvl] ?? -1;
export const worst = (levels) => levels.reduce((a, b) => (rank(b) > rank(a) ? b : a), "ok");

// Same rule as `Acceptance::covers` in the agent: from its review date (UTC)
// an acceptance lapses and the finding counts again.
export function covers(acceptance, f, today = new Date().toISOString().slice(0, 10)) {
  return (acceptance.review_on == null || today < acceptance.review_on) &&
    acceptance.check_id === f.check_id &&
    (acceptance.subject == null || (f.evidence || {}).subject === acceptance.subject);
}

/** Section membership by check id. Backends not merged yet simply add ids here. */
export const SECTIONS = {
  protection: (id) => id.startsWith("os.defender.") || id.startsWith("av."),
  updates: (id) => /^(os\.update\.|os\.lifecycle\.|sw\.winget\.|sw\.package\.|sw\.apt|sw\.snap|sw\.flatpak|sw\.updates|os\.apt)/.test(id),
  devices: (id) => /^(dev\.|privacy\.|hw\.usb|hw\.bluetooth|os\.privacy)/.test(id),
  remote: (id) => /^(net\.remote\.|sw\.remote|ra\.)/.test(id) || id === "net.firewall.remote_rules",
};

export function build(snapshot) {
  const status = snapshot?.status || null;
  const report = status?.report || null;
  const acceptances = Array.isArray(snapshot?.acceptances) ? snapshot.acceptances : [];
  const runs = report?.runs || [];
  const findings = [];
  // The agent says which findings are the problems (score.counted): one per
  // item, never info, never accepted. A report from before it did falls back
  // to the same rule, without the once-per-item part.
  const score = report?.score;
  const countedRows = Array.isArray(score?.counted) ? new Set(score.counted) : null;
  const decidedRows = Array.isArray(score?.counted_accepted) ? new Set(score.counted_accepted) : null;
  const isProblem = (f) => (f.status === "fail" || f.status === "warn");
  let row = 0;
  const family = report?.platform?.family;
  runs.forEach((run, ri) => {
    const title = checkTitle(run.check_id, run.title, family);
    run.findings.forEach((f, fi) => {
      const index = row++;
      const domain = f.domain || PREFIX_DOMAIN[f.check_id.split(".")[0]] || "os";
      const accepted = acceptances.find((a) => covers(a, f)) || null;
      const counted = countedRows ? countedRows.has(index) : isProblem(f) && f.severity !== "info" && !accepted;
      const decided = decidedRows ? decidedRows.has(index) : isProblem(f) && !!accepted;
      findings.push({ ...f, summary: said(f), english: f.summary, remediation: advice(f), englishRemediation: f.remediation ?? null, key: `${ri}.${fi}`, title, domain, level: level(f), accepted, counted, decided });
    });
  });
  const problems = findings.filter((f) => f.counted)
    .sort((a, b) => rank(b.level) - rank(a.level) || order(a) - order(b));
  const acceptedList = findings.filter((f) => f.decided);
  const unknown = findings.filter((f) => f.level === "unknown");

  const domains = DOMAINS.map((d) => {
    const dRuns = runs.filter((r) => runDomain(r) === d);
    const dFindings = findings.filter((f) => f.domain === d);
    const dProblems = problems.filter((f) => f.domain === d);
    const dUnknown = unknown.filter((f) => f.domain === d);
    return {
      domain: d,
      checks: dRuns.length,
      level: dProblems.length ? worst(dProblems.map((f) => f.level)) : dUnknown.length ? "unknown" : "ok",
      problems: dProblems,
      unknown: dUnknown,
      unknownChecks: checksIn(dUnknown),
      passed: dFindings.filter((f) => f.level === "ok"),
    };
  });

  const counts = {
    crit: problems.filter((f) => f.level === "crit").length,
    bad: problems.filter((f) => f.level === "bad").length,
    warn: problems.filter((f) => f.level === "warn").length,
    info: findings.filter((f) => f.level === "info" && !f.accepted).length,
  };

  return {
    online: !!snapshot?.online,
    demo: !!snapshot?.demo,
    error: snapshot?.error || null,
    receivedAt: snapshot?.received_at || null,
    status,
    report,
    score: report?.score || null,
    platform: report?.platform || null,
    elevated: !!report?.elevated,
    scanning: !!status?.scanning,
    runs,
    findings,
    problems,
    accepted: acceptedList,
    acceptances,
    unknown,
    // Checks, not results: one check can leave several results that couldn't be read.
    unknownChecks: checksIn(unknown),
    domains,
    counts,
    scan: lastScan(status, report),
    newProblems: status?.new_problems || [],
    running: status?.running_actions || [],
    byKey: (key) => findings.find((f) => f.key === key),
    section: (name) => findings.filter((f) => SECTIONS[name](f.check_id)),
  };
}

/**
 * THE last scan, as `khandaq status` reports it: the last full pass when there
 * is one, otherwise the last pass with how many checks it covered.
 */
function lastScan(status, report) {
  if (!report) return null;
  const s = status?.scan;
  if (s?.last_full_at) return { at: s.last_full_at, ms: s.last_full_duration_ms, run: s.checks_total, total: s.checks_total };
  if (s) return { at: s.last_started_at, ms: s.last_duration_ms, run: s.last_checks_run, total: s.checks_total };
  return { at: report.started_at, ms: report.duration_ms, run: report.runs.length, total: report.runs.length };
}

/**
 * Whether the scan running now covers every check. A scheduled pass runs only
 * the checks that are due, so what is on screen stays true while it runs.
 */
export const fullScan = (m) => m.online && m.scanning && (!m.report || (m.status.scan_progress?.total ?? 0) >= m.runs.length);

/** The verdict's light (data-tone, css/tokens.css); "" is the neutral ground: offline, or never scanned. */
export const toneOf = (m) => (fullScan(m) ? "scan" : m.online && m.score ? m.score.verdict : "");

/** How many distinct checks a list of findings comes from. */
const checksIn = (list) => new Set(list.map((f) => f.check_id)).size;

/** The layer a check belongs to. */
export function runDomain(run) {
  return run.findings[0]?.domain || PREFIX_DOMAIN[run.check_id.split(".")[0]] || "os";
}

// Fail before warn within one level, so a high failure leads a high warning.
const order = (f) => (f.status === "fail" ? 0 : 1);

/** Subject of a finding for accept/expected decisions, when the check names one. */
export const subjectOf = (f) => (f.evidence || {}).subject ?? null;

/** Parses winget-style evidence values: "Microsoft Edge 1.2 -> 1.3". */
export function upgradeLine(value) {
  const [left, to = ""] = value.split(" -> ");
  const i = left.lastIndexOf(" ");
  return i > 0 ? { name: left.slice(0, i), from: left.slice(i + 1), to } : { name: left, from: "", to };
}
