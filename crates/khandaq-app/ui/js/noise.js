// Fewer, truer rows: repeated events and per-rule detections collapse into one.
// Pure functions over what the agent sent; screens decide how to draw them.

const isUsbEvent = (e) => e.evidence?.event === "arrived" || e.evidence?.event === "removed";

/**
 * Collapses a device's connect/disconnect churn into one row: newest first,
 * `{ event, count, last }` per device. Everything that is not a plain
 * connect/disconnect (a BadUSB warning, say) keeps a row of its own.
 */
export function collapseUsb(events) {
  const out = [];
  const byDevice = new Map();
  for (const e of events) {
    const name = isUsbEvent(e) ? e.evidence?.subject : null;
    if (!name) {
      out.push({ event: e, count: 1, last: e.observed_at });
      continue;
    }
    const row = byDevice.get(name);
    if (row) {
      row.count += 1;
      continue;
    }
    const added = { event: e, count: 1, last: e.observed_at, device: name };
    byDevice.set(name, added);
    out.push(added);
  }
  return out;
}

/** One row per file: the newest detection, with every rule that matched it. */
export function groupDetections(detections) {
  const groups = new Map();
  for (const d of detections) {
    const key = `${d.path}|${d.sha256}`;
    const g = groups.get(key);
    if (!g) {
      groups.set(key, { ...d, rules: [d.detection], second_opinion: [...(d.second_opinion || [])], second_opinion_keys: [...(d.second_opinion_keys || [])] });
      continue;
    }
    if (!g.rules.some((r) => r.rule === d.detection.rule)) g.rules.push(d.detection);
    for (const s of d.second_opinion || []) if (!g.second_opinion.includes(s)) g.second_opinion.push(s);
    for (const m of d.second_opinion_keys || []) if (!g.second_opinion_keys.some((k) => k.key === m.key)) g.second_opinion_keys.push(m);
  }
  return [...groups.values()];
}
