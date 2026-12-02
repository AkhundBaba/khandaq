// The evidence panel for normal readers: keys with a plain-language name come
// first; everything else stays available, under "technical details", by its raw key.
import { t } from "./i18n.js";

// The agent's own bookkeeping, never evidence for a person.
const INTERNAL = new Set(["public_summary", "private_keys"]);

/** The plain-language name of an evidence key, or null when it has none. */
export function evidenceLabel(key) {
  const k = `ev.${key}`;
  const label = t(k);
  return label === k ? null : label;
}

/** Splits evidence into `named` (at most `max`) and `technical` entries. */
export function splitEvidence(evidence, max = 10) {
  const entries = Object.entries(evidence || {}).filter(([k]) => !INTERNAL.has(k));
  const named = entries.filter(([k]) => evidenceLabel(k));
  const raw = entries.filter(([k]) => !evidenceLabel(k));
  return { named: named.slice(0, max), technical: [...named.slice(max), ...raw] };
}
