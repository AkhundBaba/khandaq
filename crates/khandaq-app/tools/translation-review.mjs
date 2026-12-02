// Exports one review spreadsheet (CSV, UTF-8 with BOM so Excel shows the
// script) per language for the native Pashto and Dari reviewers:
//
//   node tools/translation-review.mjs [--out <dir>] [--since <git ref>]
//
// Columns: priority, key, English, current translation, context, keep as is
// (placeholders and `code` that must survive unchanged), status. Rows are
// sorted by priority, then in string-table order. Status is "new" for strings
// added or changed since <git ref> (default: the merge base with main), else
// "unreviewed" (nothing has had a native review yet, see ui/i18n/REVIEW.md).
// The reviewer edits the translation column and sends the file back.
import { execFileSync } from "node:child_process";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const repo = path.resolve(root, "../..");
const args = process.argv.slice(2);
const opt = (name, dflt) => (args.includes(name) ? args[args.indexOf(name) + 1] : dflt);
const out = path.resolve(opt("--out", path.join(repo, "reports/translation-review")));
const git = (...a) => execFileSync("git", a, { cwd: repo, encoding: "utf8" }).trim();
const since = opt("--since", null) ?? git("merge-base", "HEAD", "main");

const read = (lang) => JSON.parse(readFileSync(path.join(root, "ui/i18n", `${lang}.json`), "utf8"));
const readAt = (ref, lang) => {
  try {
    return JSON.parse(git("show", `${ref}:crates/khandaq-app/ui/i18n/${lang}.json`));
  } catch {
    return {};
  }
};

const FAMILY = { on_linux: "Linux", on_macos: "macOS", on_windows: "Windows" };
const plural = (k) => (k.endsWith("_one") ? " Singular form, used when the count is 1." : "");
const checkOf = (k, prefix) => k.slice(prefix.length).replace(/_one$/, "");

/** Priority (1 = read first) and a sentence of context for a key. */
function about(k) {
  if (k.startsWith("ir.step")) return [1, "Incident steps: read by someone who may be frightened that the computer is compromised."];
  if (k.startsWith("setting.") && k.endsWith(".compat")) return [1, "Compatibility warning, read just before approving a change to the computer."];
  if (k.startsWith("check.")) {
    const m = k.slice(6).match(/^(.*?)(?:\.(on_linux|on_macos|on_windows))?$/);
    return [2, `Check title (a short heading) for check ${m[1]}${m[2] ? ` on ${FAMILY[m[2]]}` : ""}.`];
  }
  if (k.startsWith("rem.")) return [2, `What the person should do about a problem found by ${checkOf(k, "rem.")}. Commands in \`backticks\` are copied as they are.${plural(k)}`];
  if (k.startsWith("sum.")) return [3, `Finding summary: one sentence about this computer, from ${checkOf(k, "sum.")}.${plural(k)}`];
  if (k.startsWith("cal.sh.")) return [2, `Solar Hijri month ${k.slice(7)} in dates ("22 <month> 1405").`];
  if (/^(overview|nav|firstrun|verdict|strip|scan|action|detail|findings|decide|remedy)\./.test(k)) return [2, `Main screens: ${k.split(".")[0]}.`];
  return [4, `App screen or message: ${k.split(".")[0]}.${plural(k)}`];
}

const keep = (s) => [...new Set([...(s.match(/\{\w+\}/g) || []), ...(s.match(/`[^`]+`/g) || [])])].join(" ");
const cell = (v) => (/[",\n\r]/.test(v) ? `"${String(v).replace(/"/g, '""')}"` : String(v));

const en = read("en");
const enThen = readAt(since, "en");
mkdirSync(out, { recursive: true });
for (const [lang, name] of [["ps", "pashto"], ["fa-AF", "dari"]]) {
  const now = read(lang);
  const then = readAt(since, lang);
  const rows = Object.keys(en).map((k, i) => {
    const [priority, context] = about(k);
    const changed = !(k in then) || then[k] !== now[k] || enThen[k] !== en[k];
    return { i, priority, k, en: en[k], tr: now[k] ?? "", context, keep: keep(en[k]), status: changed ? "new" : "unreviewed" };
  });
  rows.sort((a, b) => a.priority - b.priority || a.i - b.i);
  const header = ["priority", "key", "english", "translation", "context", "keep_as_is", "status"];
  const lines = [header.join(","), ...rows.map((r) => [r.priority, r.k, r.en, r.tr, r.context, r.keep, r.status].map(cell).join(","))];
  const file = path.join(out, `${lang}-${name}-review.csv`);
  writeFileSync(file, "﻿" + lines.join("\r\n") + "\r\n", "utf8");
  const fresh = rows.filter((r) => r.status === "new").length;
  console.log(`${path.relative(repo, file)}: ${rows.length} strings, ${fresh} new since ${since.slice(0, 7)}`);
}
