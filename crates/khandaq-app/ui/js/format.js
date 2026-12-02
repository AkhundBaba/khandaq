// Formatting for the UI; mirrors src/format.rs (which the tests cover).
import { solarHijriOf } from "./calendar.js";
import { lang, t } from "./i18n.js";

const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
const pad = (n) => String(n).padStart(2, "0");
const asDate = (v) => (v instanceof Date ? v : new Date(v));

/** "10:42" */
export const clock = (v) => {
  const d = asDate(v);
  return `${pad(d.getHours())}:${pad(d.getMinutes())}`;
};

let calendar = "solar";

/**
 * The calendar of Pashto and Dari dates: "solar" (Solar Hijri, the default,
 * REVIEW.md decision 6) or "gregorian". English is always Gregorian.
 */
export function setCalendar(value) {
  calendar = value === "gregorian" ? "gregorian" : "solar";
}

const solar = () => lang() !== "en" && calendar === "solar";

/** The year a date is in, on the calendar dates are shown in. */
const yearOf = (d) => (solar() ? solarHijriOf(d).year : d.getFullYear());

/**
 * "31 Oct 2026". Pashto and Dari get their own month names, on the Solar
 * Hijri calendar ("22 عقرب 1405") unless Gregorian is chosen, with Latin digits.
 */
export function date(v, withYear = true) {
  const d = asDate(v);
  if (solar()) {
    const s = solarHijriOf(d);
    return `${s.day} ${t(`cal.sh.${s.month}`)}${withYear ? ` ${s.year}` : ""}`;
  }
  if (lang() !== "en") {
    // Month names from the string table: not every engine's ICU has Pashto ones.
    return `${d.getDate()} ${t(`cal.g.${d.getMonth() + 1}`)}${withYear ? ` ${d.getFullYear()}` : ""}`;
  }
  return `${d.getDate()} ${MONTHS[d.getMonth()]}${withYear ? ` ${d.getFullYear()}` : ""}`;
}

/** "10:42" today, "30 Oct 14:02" otherwise. */
export function when(v) {
  const d = asDate(v);
  const now = new Date();
  return d.toDateString() === now.toDateString() ? clock(d) : `${date(d, yearOf(d) !== yearOf(now))} ${clock(d)}`;
}

/** "7.0 s", "2 min 5 s", "2 h 14 min". */
export function duration(ms) {
  const s = Math.floor(ms / 1000);
  if (s < 60) return `${(ms / 1000).toFixed(1)} s`;
  if (s < 3600) return `${Math.floor(s / 60)} min ${s % 60} s`;
  return `${Math.floor(s / 3600)} h ${Math.floor((s % 3600) / 60)} min`;
}

/** "just now", "4 min ago", "3 h ago", "2 days ago". */
export function ago(v) {
  const s = Math.max(0, Math.floor((Date.now() - asDate(v).getTime()) / 1000));
  if (s < 60) return t("time.just_now");
  if (s < 3600) return t("time.min_ago", { n: Math.floor(s / 60) });
  if (s < 86400) return t("time.h_ago", { n: Math.floor(s / 3600) });
  return t("time.days_ago", { n: Math.floor(s / 86400) });
}

export const STALE_AFTER_MS = 2 * 3600 * 1000;

/** Whether the model's report is older than a scan should be (the top bar's "Last scan …" and the dimmed score). */
export const isStale = (m) => !!m.report && Date.now() - asDate(m.report.started_at).getTime() > STALE_AFTER_MS;

/** YYYY-MM-DD for <input type=date>, `days` from today. */
export function isoDay(days = 0) {
  const d = new Date(Date.now() + days * 86400000);
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
}
