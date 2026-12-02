// Glossary: jargon (LLMNR, TPM, BitLocker, KEV, ...) explained in plain words.
//
// A term in running text becomes a toggletip: a button carrying the term.
// Click, Enter or Space opens a short definition next to it; Esc, a second
// press, or a click elsewhere closes it. The definition is written into a
// role="status" region when it opens, so a screen reader reads it out; the
// button says whether it is open (aria-expanded). Nothing depends on hover.
//
// The terms are product and protocol names, written in Latin script in all
// three languages, so one list finds them in English, Pashto and Dari text.
// The definitions are `glossary.<id>` in the string tables.
import { h } from "./dom.js";
import { t } from "./i18n.js";

/** [id, pattern]: the forms a term is written in, longest first. */
export const TERMS = [
  ["llmnr", "LLMNR"],
  ["netbios", "NetBIOS"],
  ["tpm", "TPM"],
  ["bitlocker", "BitLocker"],
  ["secure_boot", "Secure Boot"],
  ["uefi", "UEFI"],
  ["kev", "KEV"],
  ["cve", "CVEs?"],
  ["smb", "SMBv1|SMB1|SMB"],
  ["uac", "UAC"],
  ["rdp", "RDP|Remote Desktop"],
  ["ntlm", "NTLMv1|NTLMv2|NTLM"],
  ["wdigest", "WDigest"],
  ["lsa", "LSASS|LSA"],
  ["credential_guard", "Credential Guard"],
  ["asr", "ASR"],
  ["hvci", "HVCI|VBS"],
  ["autoplay", "AutoPlay|AutoRun"],
  ["essential_eight", "Essential Eight"],
  ["attack", "ATT&CK"],
];

// A term counts only as a whole word: not inside a longer name, an id like
// CVE-2024-1234, or a path.
const FIND = new RegExp(`(?<![\\w&/\\\\.-])(${TERMS.map(([, p]) => p).join("|")})(?![\\w&/\\\\-])`, "g");
const idOf = (word) => TERMS.find(([, p]) => new RegExp(`^(?:${p})$`).test(word))?.[0] || null;

/** The glossary ids that occur in `text`, in order, each once. */
export function termsIn(text) {
  const out = [];
  for (const m of String(text || "").matchAll(FIND)) {
    const id = idOf(m[1]);
    if (id && !out.includes(id)) out.push(id);
  }
  return out;
}

// The one toggletip open at a time, by key; a redraw draws it open again.
let openKey = null;

const tipId = (key) => `tip-${key.replace(/[^\w-]/g, "-")}`;

/**
 * One term as a toggletip: { button, tip }. The button goes where the word
 * is; the tip goes after the sentence, so an open definition never splits
 * it. `key` must be unique on the screen.
 */
export function term(id, label, key) {
  const open = openKey === key;
  const tip = h("span", { class: "kq-tip", id: tipId(key), role: "status" },
    open ? definition(id, label) : null);
  const button = h("button", {
    type: "button", class: "kq-term", "aria-expanded": String(open), "aria-controls": tipId(key),
    dataset: { key, term: id },
    onclick: () => (openKey === key ? close() : show(button, tip, id, label, key)),
  }, label);
  return { button, tip };
}

const definition = (id, label) => [h("b", {}, label), " ", t(`glossary.${id}`)];

function show(button, tip, id, label, key) {
  close();
  openKey = key;
  button.setAttribute("aria-expanded", "true");
  tip.append(...definition(id, label));
}

/** Closes the open toggletip, if any. Returns whether one was open. */
export function close() {
  if (!openKey) return false;
  const key = openKey;
  openKey = null;
  const button = document.querySelector(`.kq-term[data-key="${CSS.escape(key)}"]`);
  if (button) button.setAttribute("aria-expanded", "false");
  const tip = document.getElementById(tipId(key));
  if (tip) for (const n of [...tip.childNodes]) n.remove();
  return true;
}

/**
 * Splits `text` into strings and term buttons (each term the first time it
 * occurs and is not in `seen`), plus the tips for those buttons.
 */
function split(text, scope, seen) {
  const s = String(text ?? "");
  const parts = [];
  const tips = [];
  let at = 0;
  for (const m of s.matchAll(FIND)) {
    const id = idOf(m[1]);
    if (!id || seen.has(id)) continue;
    seen.add(id);
    if (m.index > at) parts.push(s.slice(at, m.index));
    const { button, tip } = term(id, m[1], `gl:${scope}:${id}`);
    parts.push(button);
    tips.push(tip);
    at = m.index + m[1].length;
  }
  if (at < s.length) parts.push(s.slice(at));
  return { parts, tips };
}

/**
 * `text` with its glossary terms as toggletips (the first time each occurs),
 * as children for h(): the text with term buttons, then their definitions.
 * Keys are `gl:<scope>:<id>`.
 */
export function glossed(text, scope) {
  const { parts, tips } = split(text, scope, new Set());
  return [...parts, ...tips];
}

// Text inside these stays as it is: commands, ids, and controls of their own.
const SKIP = "button, a, input, textarea, select, code, pre, .rs-mono, .kq-tip";

/**
 * Glosses the text under `root` in place, each term once per call. A term's
 * definition goes at the end of the element holding its text. Returns `root`.
 */
export function glossTree(root, scope) {
  if (!root) return root;
  const seen = new Set();
  const walk = (el) => {
    for (const n of [...el.childNodes]) {
      if (n instanceof Element) {
        if (!n.matches(SKIP)) walk(n);
        continue;
      }
      const { parts, tips } = split(n.textContent, scope, seen);
      if (!tips.length) continue;
      n.replaceWith(...parts);
      el.append(...tips);
    }
  };
  if (!root.matches?.(SKIP)) walk(root);
  return root;
}

// Esc closes the open one (focus stays on its button); so does a press elsewhere.
if (typeof document !== "undefined") {
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape" && openKey && close()) e.stopPropagation();
  });
  document.addEventListener("pointerdown", (e) => {
    if (openKey && !e.target?.closest?.(".kq-term, .kq-tip")) close();
  });
}
