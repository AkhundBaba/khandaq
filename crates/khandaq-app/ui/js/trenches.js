// From the agent's report to the four lines: one trench per check with
// problems, one dotted stretch per layer for the checks that could not run.
// Every number is the agent's: the cost of a problem follows score.rs, and the
// points a fix gives back show only where they are certain.
import { PENALTY, gainIfFixed } from "./mode.js";
import { headline, runDomain, subjectOf } from "./model.js";

/** What one finding costs, before softening: a warning costs half (score.rs). */
const costOf = (f) => (PENALTY[f.severity] || 0) / (f.status === "warn" ? 2 : 1);

const sum = (list, of) => list.reduce((n, x) => n + of(x), 0);

/** Problems by check: the check's findings, worst first, and what the check costs (its worst finding, once). */
function byCheck(problems) {
  const checks = new Map();
  for (const f of problems) {
    if (!checks.has(f.check_id)) checks.set(f.check_id, []);
    checks.get(f.check_id).push(f);
  }
  return [...checks].map(([id, findings]) => ({ id, findings, cost: Math.max(...findings.map(costOf)) }));
}

/**
 * The four layers, top to bottom, each `{ domain, d, items }`. An item is
 *   { id, findings, cost, gain, at }          a trench: one check's problems
 *   { id: "more:<domain>", more: n, ... }     the smaller ones that did not fit, n problems, as deep as the worst of them
 *   { id: "unknown:<domain>", unknown: true } checks that could not run
 * `at` (0..1) is the check's place among its layer's checks. `room`: the most
 * items a line can hold. `gain` is null when the score does not say.
 */
export function trenches(m, insights = null, room = 4) {
  const all = m.domains.flatMap((d) => byCheck(d.problems));
  // The agent has rules this file does not repeat (a file that is gone, one
  // update counted once). When our costs add up to its loss, each one is right;
  // otherwise only the checks it names itself (score.drivers) have a known gain.
  const exact = sum(all, (c) => c.cost) === m.score?.lost;
  const driver = (id) => m.score?.drivers?.find((d) => d.check_id === id)?.cost;
  const rank = new Map((insights?.priorities || []).map((p, i) => [p.check_id, i]));
  const place = (c) => rank.get(c.id) ?? Infinity;

  return m.domains.map((d) => {
    const order = m.runs.filter((r) => runDomain(r) === d.domain).map((r) => r.check_id);
    const at = (id) => (Math.max(0, order.indexOf(id)) + 0.5) / Math.max(1, order.length);
    const found = byCheck(d.problems).map((c) => {
      const cost = driver(c.id) ?? c.cost;
      const known = exact || driver(c.id) != null;
      return { ...c, cost, gain: known ? gainIfFixed(m.score, cost) || null : null, at: at(c.id) };
    }).sort((a, b) => b.cost - a.cost || (place(a) > place(b) ? 1 : place(a) < place(b) ? -1 : 0));

    const free = Math.max(1, room - (d.unknown.length ? 1 : 0));
    const items = found.length > free ? found.slice(0, free - 1) : found;
    const rest = found.slice(items.length);
    if (rest.length) {
      const findings = rest.flatMap((c) => c.findings);
      items.push({ id: `more:${d.domain}`, more: findings.length, findings, cost: Math.max(...rest.map((c) => c.cost)), gain: null, at: sum(rest, (c) => c.at) / rest.length });
    }
    if (d.unknown.length) items.push({ id: `unknown:${d.domain}`, unknown: true, findings: d.unknown, cost: 0, gain: null, at: at(d.unknown[0].check_id) });
    return { domain: d.domain, d, items: items.sort((a, b) => a.at - b.at) };
  });
}

const SHORT = 30;
/** English titles that name the wanted state ("LLMNR disabled"): over a problem they would say the opposite. */
const WANTED = /\b(enabled|disabled|activated|required|refused|enforced|managed|blocked|restricted|removed|logged|locked|locks|stored|off|present)\b|\b(running|active|available|2\.0)$|^BitLocker on\b/i;

/**
 * The few words under a trench: what the finding is about, else its sentence
 * when that is short, else the check's title; the whole sentence (cut by the
 * page) when none is short. A subject counts only when the sentence itself
 * names it: some are ids for the agent (a SID, a user and a path).
 */
export function shortName(f, englishTitle) {
  const { product, group, app } = f.summary_key?.args || {};
  const subject = [subjectOf(f), product, group, app].find((s) => s && f.summary.includes(s));
  const title = WANTED.test(englishTitle) ? null : f.title;
  return [subject, headline(f), title].find((s) => s && s.length <= SHORT)
    // Cut at the left, a long Latin name in a Pashto or Dari sentence would lose its first letters.
    ?? (/^[\u200f\u2068]/.test(f.summary) && title ? title : headline(f));
}

/**
 * How wide each centred label may be: its own width, or what is free up to its
 * neighbours' words and the line's ends. Two that collide share the space, and
 * a short one leaves the rest to the other.
 */
export function labelWidths(xs, wants, lo, hi, gap = 12) {
  const side = (i, j) => {
    const free = Math.abs(xs[j] - xs[i]) - gap;
    return Math.max(free / 2, free - wants[j] / 2);
  };
  return xs.map((x, i) => Math.floor(Math.min(wants[i],
    2 * (i ? side(i, i - 1) : x - lo), 2 * (i < xs.length - 1 ? side(i, i + 1) : hi - x))));
}
