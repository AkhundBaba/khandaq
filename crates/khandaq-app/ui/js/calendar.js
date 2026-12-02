// The Solar Hijri calendar (هجری شمسی), as used in Afghanistan: the year
// starts at Nowruz (1 Hamal / Wray, the March equinox) and has six months of
// 31 days, five of 30 and a last month of 29 or 30 days.
//
// No engine calendar is used: WebView2 and WebKitGTK ship different ICU data,
// and the Afghan month names (Hamal, Sawr ... / Wray, Ghwayay ...) come from
// the app's own string tables (`cal.sh.<1-12>`). The arithmetic is Kazimierz
// Borkowski's, as in the widely used jalaali-js, valid for years -61..3177
// (Gregorian 560..3798); tests in ../ui-tests/ compare it day by day with ICU.

/** Gregorian-anchored years in which the 33-year leap cycle breaks. */
const BREAKS = [-61, 9, 38, 199, 426, 686, 756, 818, 1111, 1181, 1210, 1635, 2060, 2097, 2192, 2262, 2324, 2394, 2456, 3178];

const div = (a, b) => Math.trunc(a / b);
const mod = (a, b) => a - Math.trunc(a / b) * b;

/** Leap state of Solar Hijri year `jy`, its Gregorian year, and the March day of its Nowruz. */
function yearInfo(jy) {
  if (jy < BREAKS[0] || jy >= BREAKS[BREAKS.length - 1]) throw new RangeError(`Solar Hijri year out of range: ${jy}`);
  const gy = jy + 621;
  let leapJ = -14;
  let jp = BREAKS[0];
  let jump = 0;
  for (let i = 1; i < BREAKS.length; i += 1) {
    const jm = BREAKS[i];
    jump = jm - jp;
    if (jy < jm) break;
    leapJ += div(jump, 33) * 8 + div(mod(jump, 33), 4);
    jp = jm;
  }
  let n = jy - jp;
  leapJ += div(n, 33) * 8 + div(mod(n, 33) + 3, 4);
  if (mod(jump, 33) === 4 && jump - n === 4) leapJ += 1;
  const leapG = div(gy, 4) - div((div(gy, 100) + 1) * 3, 4) - 150;
  const march = 20 + leapJ - leapG;
  if (jump - n < 6) n = n - jump + div(jump + 4, 33) * 33;
  let leap = mod(mod(n + 1, 33) - 1, 4);
  if (leap === -1) leap = 4;
  return { leap, gy, march };
}

/** Julian day number of a Gregorian date. */
function g2d(gy, gm, gd) {
  const d = div((gy + div(gm - 8, 6) + 100100) * 1461, 4) + div(153 * mod(gm + 9, 12) + 2, 5) + gd - 34840408;
  return d - div(div(gy + 100100 + div(gm - 8, 6), 100) * 3, 4) + 752;
}

/** Gregorian date of a Julian day number. */
function d2g(jdn) {
  let j = 4 * jdn + 139361631;
  j += div(div(4 * jdn + 183187720, 146097) * 3, 4) * 4 - 3908;
  const i = div(mod(j, 1461), 4) * 5 + 308;
  const gd = div(mod(i, 153), 5) + 1;
  const gm = mod(div(i, 153), 12) + 1;
  const gy = div(j, 1461) - 100100 + div(8 - gm, 6);
  return { gy, gm, gd };
}

/** Solar Hijri { year, month (1-12), day } of a Gregorian date (month 1-12). */
export function toSolarHijri(gy, gm, gd) {
  const jdn = g2d(gy, gm, gd);
  const year0 = d2g(jdn).gy - 621;
  const info = yearInfo(year0);
  let k = jdn - g2d(info.gy, 3, info.march);
  let year = year0;
  if (k >= 0) {
    if (k <= 185) return { year, month: 1 + div(k, 31), day: mod(k, 31) + 1 };
    k -= 186;
  } else {
    year -= 1;
    k += 179;
    if (info.leap === 1) k += 1;
  }
  return { year, month: 7 + div(k, 30), day: mod(k, 30) + 1 };
}

/** Gregorian { year, month (1-12), day } of a Solar Hijri date. */
export function fromSolarHijri(year, month, day) {
  const info = yearInfo(year);
  const jdn = g2d(info.gy, 3, info.march) + (month - 1) * 31 - div(month, 7) * (month - 7) + day - 1;
  const g = d2g(jdn);
  return { year: g.gy, month: g.gm, day: g.gd };
}

/** Whether Solar Hijri year `year` has a 30th of Hut (366 days). */
export const isLeapSolarHijri = (year) => yearInfo(year).leap === 0;

/** The Solar Hijri date of a JS Date, on the local calendar day (as the clock shows it). */
export const solarHijriOf = (d) => toSolarHijri(d.getFullYear(), d.getMonth() + 1, d.getDate());
