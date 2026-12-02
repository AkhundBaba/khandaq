// Solar Hijri conversion (ui/js/calendar.js). Run: node --test crates/khandaq-app/tests-js/
import assert from "node:assert/strict";
import test from "node:test";

import { fromSolarHijri, isLeapSolarHijri, toSolarHijri } from "../ui/js/calendar.js";

const sh = (y, m, d) => toSolarHijri(y, m, d);

test("Nowruz falls on the right Gregorian day", () => {
  // 1 Hamal of each year, from Afghan and Iranian published calendars.
  const nowruz = [
    [1354, 1975, 21], [1379, 2000, 20], [1395, 2016, 20], [1399, 2020, 20], [1400, 2021, 21], [1401, 2022, 21],
    [1402, 2023, 21], [1403, 2024, 20], [1404, 2025, 21], [1405, 2026, 21], [1406, 2027, 21], [1407, 2028, 20],
  ];
  for (const [jy, gy, day] of nowruz) {
    assert.deepEqual(sh(gy, 3, day), { year: jy, month: 1, day: 1 }, `Nowruz ${jy}`);
    // The day before is the last day of the previous year: 30 Hut in a leap year, else 29.
    const last = isLeapSolarHijri(jy - 1) ? 30 : 29;
    assert.deepEqual(sh(gy, 3, day - 1), { year: jy - 1, month: 12, day: last }, `eve of Nowruz ${jy}`);
  }
});

test("leap years follow the 33-year cycle", () => {
  for (const y of [1370, 1375, 1379, 1383, 1387, 1391, 1395, 1399, 1403, 1408]) assert.ok(isLeapSolarHijri(y), `${y} is leap`);
  for (const y of [1400, 1401, 1402, 1404, 1405, 1406, 1407]) assert.ok(!isLeapSolarHijri(y), `${y} is not leap`);
});

test("month lengths: six of 31, five of 30, Hut 29 or 30", () => {
  assert.deepEqual(sh(2026, 4, 20), { year: 1405, month: 1, day: 31 });
  assert.deepEqual(sh(2026, 4, 21), { year: 1405, month: 2, day: 1 });
  assert.deepEqual(sh(2026, 9, 22), { year: 1405, month: 6, day: 31 });
  assert.deepEqual(sh(2026, 9, 23), { year: 1405, month: 7, day: 1 });
  assert.deepEqual(sh(2026, 10, 22), { year: 1405, month: 7, day: 30 });
  assert.deepEqual(sh(2026, 10, 23), { year: 1405, month: 8, day: 1 });
});

test("known dates", () => {
  assert.deepEqual(sh(2026, 11, 13), { year: 1405, month: 8, day: 22 }); // 22 Aqrab 1405
  assert.deepEqual(sh(2021, 8, 15), { year: 1400, month: 5, day: 24 }); // 24 Asad 1400
  assert.deepEqual(sh(2000, 1, 1), { year: 1378, month: 10, day: 11 });
  assert.deepEqual(sh(2026, 12, 31), { year: 1405, month: 10, day: 10 });
  assert.deepEqual(sh(2027, 1, 1), { year: 1405, month: 10, day: 11 });
});

test("round trip and agreement with ICU's Persian calendar, 1925-2123", () => {
  const icu = new Intl.DateTimeFormat("en-u-ca-persian-nu-latn", { year: "numeric", month: "numeric", day: "numeric", timeZone: "UTC" });
  const persianIcu = icu.resolvedOptions().calendar === "persian";
  let checked = 0;
  for (let t = Date.UTC(1925, 0, 1); t < Date.UTC(2124, 0, 1); t += 86400000) {
    const d = new Date(t);
    const g = { year: d.getUTCFullYear(), month: d.getUTCMonth() + 1, day: d.getUTCDate() };
    const s = toSolarHijri(g.year, g.month, g.day);
    assert.deepEqual(fromSolarHijri(s.year, s.month, s.day), g);
    if (persianIcu) {
      const p = Object.fromEntries(icu.formatToParts(d).map((x) => [x.type, x.value]));
      assert.deepEqual({ year: +p.year, month: +p.month, day: +p.day }, s, d.toISOString());
    }
    checked += 1;
  }
  assert.ok(checked > 72000);
});
