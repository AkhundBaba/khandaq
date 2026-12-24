// Problems as the way up to Safe: which causes Safe needs, which take one
// approval, which are done by hand, and the score after each one in turn. The
// rules are the agent's (khandaq-core/src/score.rs); a step is drawn only where
// what it costs is certain (trenches.js says when).
import { soften } from "./mode.js";
import { autoFixable, fixOf } from "./remedy.js";
import { trenches } from "./trenches.js";

/** The score Safe asks for. */
export const SAFE = 80;

const said = (f, key) => String((f.evidence || {})[key]) === "true";

/** High or critical, as the score weighs it: a detected file that is gone and never ran counts as medium. */
const serious = (f) => ["critical", "high"].includes(f.severity) && !(said(f, "file_gone") && !said(f, "did_execute"));

/** A check that could not run and by that keeps the verdict from Safe. */
const missing = (f) => ["critical", "high"].includes(f.severity) || (f.evidence || {}).reason === "not_elevated";

const sum = (list) => list.reduce((n, x) => n + x.cost, 0);

/**
 * `{ needed, one, hand, unknown, steps, then }`. The first three are causes (one
 * check's problems, as trenches.js groups them) in the agent's Fix-first order.
 * `unknown`: the checks Safe waits for. `steps`: `{ id, from, to }`, the score
 * before and after each cause when they are fixed in this order. `then`: the
 * score once everything needed is fixed, null when that is not certain.
 */
export function climb(m, insights, actions) {
  const place = new Map((insights?.priorities || []).map((p, i) => [p.check_id, i]));
  const priority = (x) => insights?.priorities?.[place.get(x.id)];
  const causes = trenches(m, insights, Infinity).flatMap((l) => l.items).filter((x) => !x.unknown)
    .sort((a, b) => (place.get(a.id) ?? 1e9) - (place.get(b.id) ?? 1e9) || b.cost - a.cost);
  const lost = m.score?.lost;
  const exact = sum(causes) === lost;
  const certain = (x) => exact || !!m.score?.drivers?.some((d) => d.check_id === x.id);
  const after = (list) => soften(Math.max(0, lost - sum(list)));

  const needed = causes.filter((x) => x.findings.some(serious));
  // Nothing serious left and still under 80: the fewest others that get there.
  if (exact) {
    for (const x of causes.filter((c) => !needed.includes(c)).sort((a, b) => b.cost - a.cost)) {
      if (after(needed) >= SAFE) break;
      needed.push(x);
    }
  }
  // Accepting a serious problem gives its points back, never the verdict.
  const accepted = new Map();
  for (const f of m.accepted.filter(serious)) accepted.set(f.check_id, [...(accepted.get(f.check_id) || []), f]);

  const hosted = (fix) => !!fix && actions.has(fix.action_id);
  const oneApproval = (x) => (priority(x)?.effort === "one_click" && hosted(priority(x).fix))
    || x.findings.every((f) => (autoFixable(f) && hosted(fixOf(f))) || (!f.remedy && hosted(f.fix)));
  const rest = causes.filter((x) => !needed.includes(x));
  const one = rest.filter(oneApproval);
  const hand = rest.filter((x) => !one.includes(x));

  const known = lost == null ? [] : [...needed, ...one, ...hand].filter((x) => x.cost && certain(x));
  const steps = known.map((x, i) => ({ id: x.id, from: after(known.slice(0, i)), to: after(known.slice(0, i + 1)) }));
  return {
    needed: [...needed, ...[...accepted].map(([id, findings]) => ({ id: `accepted:${id}`, findings, cost: 0, gain: null }))],
    one, hand, unknown: m.unknown.filter(missing), steps,
    then: lost != null && needed.length && needed.every(certain) ? after(needed) : null,
  };
}
