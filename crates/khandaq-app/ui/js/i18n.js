// Strings live in i18n/<lang>.json, one flat map per language; the tray
// (Rust) reads the same files. A key with an `n` value may have plural forms
// named by Intl.PluralRules (key_one, key_two, key_few, ...); the bare key is
// the form used when the language has no specific one.

// English, Pashto (RTL) and Dari (RTL). Names are shown in their own language.
export const LANGS = [["en", "English"], ["ps", "پښتو"], ["fa-AF", "دری"]];

let current = "en";
let strings = {};
let fallback = {};
let easternDigits = false;

// A UI code from a UI or system locale code: ps-*, fa-* or prs-* (Dari), else English.
export function pick(code) {
  const base = String(code || "").toLowerCase().split(/[-_.@]/)[0];
  if (base === "ps") return "ps";
  if (base === "fa" || base === "prs") return "fa-AF";
  return "en";
}

async function load(code) {
  const res = await fetch(`i18n/${code}.json`);
  return res.json();
}

export async function setLang(code) {
  current = pick(code);
  if (!Object.keys(fallback).length) fallback = await load("en");
  strings = current === "en" ? fallback : await load(current);
  document.documentElement.lang = current;
  document.documentElement.dir = rtl() ? "rtl" : "ltr";
}

export const lang = () => current;
export const rtl = () => current !== "en";

/**
 * The product's name in the UI's language, one name at a time: "Al-Khandaq" in
 * English, "الخندق" in Pashto and Dari. Never both side by side. OS-level names
 * (the window and installer title, the boot skeleton's label) keep the Latin
 * product identifier.
 */
export const productName = (code = current) => (code === "en" ? "Al-Khandaq" : "الخندق");

/**
 * Eastern Arabic digits (۰–۹) in running text, for ps and fa-AF only, when the
 * person picks them in Settings. Scores, times and ids are set with mono()
 * outside t() and keep 0–9 whatever this says.
 */
export function setDigits(eastern) {
  easternDigits = !!eastern;
}

const EASTERN = "۰۱۲۳۴۵۶۷۸۹";
const localDigits = (v) => (easternDigits && rtl() ? String(v).replace(/[0-9]/g, (d) => EASTERN[d]) : String(v));

const WHOLE = /^\d+$/;

/** The number a plural form depends on. The agent's `args` are strings ("4"). */
function countOf(vars) {
  const v = vars.n ?? vars.days;
  if (typeof v === "number") return v;
  return typeof v === "string" && WHOLE.test(v) ? Number(v) : null;
}

/**
 * Latin text set into a Pashto or Dari sentence goes in a first-strong isolate,
 * so quotes and word order around it cannot be scrambled (the text form of <bdi>,
 * which also works in tooltips and aria-labels).
 */
const isolated = (v) => (rtl() && /[A-Za-z]/.test(v) && !v.startsWith("\u2068") ? `\u2068${v}\u2069` : v);

/** `text` without bidi isolates and marks, for values saved outside the screen. */
export const withoutIsolates = (text) => String(text).replace(/[\u200f\u2066-\u2069]/g, "");

function value(v) {
  if (typeof v === "number") return localDigits(v);
  const text = String(v);
  return WHOLE.test(text) ? localDigits(text) : isolated(text);
}

/** The string for `key` when the table has one, else null. */
export const known = (key, vars) => (key in strings || key in fallback ? t(key, vars) : null);

// Text that follows its first strong letter (unicode-bidi: plaintext) would run left
// to right in a Pashto or Dari sentence that starts with a Latin name ("LLMNR فعال دی").
const LATIN_FIRST = /^[^\p{L}\u200e\u200f\u2066-\u2069]*\p{Script=Latin}.*\p{Script=Arabic}/su;
const rightToLeft = (text) => (rtl() && LATIN_FIRST.test(text) ? `\u200f${text}` : text);

export function t(key, vars = {}) {
  let k = key;
  const count = countOf(vars);
  if (count !== null) {
    const form = new Intl.PluralRules(current).select(count);
    // Only the current language's own plural forms; the bare key is the default.
    if (`${key}_${form}` in strings) k = `${key}_${form}`;
  }
  const template = strings[k] ?? fallback[k] ?? key;
  return rightToLeft(template.replace(/\{(\w+)\}/g, (m, name) => (name in vars ? value(vars[name]) : m)));
}

/** Like t(), but splits the template so values can be DOM nodes (e.g. mono numbers). */
export function tNodes(key, vars = {}) {
  const text = t(key, Object.fromEntries(Object.entries(vars).filter(([, v]) => !(v instanceof Node))));
  const parts = [];
  let last = 0;
  for (const m of text.matchAll(/\{(\w+)\}/g)) {
    parts.push(text.slice(last, m.index));
    parts.push(vars[m[1]] ?? m[0]);
    last = m.index + m[0].length;
  }
  parts.push(text.slice(last));
  return parts.filter((p) => p !== "");
}
