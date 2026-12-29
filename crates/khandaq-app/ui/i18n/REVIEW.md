# Translations: native review needed

`ps.json` (Pashto) and `fa-AF.json` (Dari) were **machine-translated** on
2026-10-31 and have not been read by a native speaker. Treat both as drafts.
Before a release, a Pashto speaker and a Dari speaker from Afghanistan should
read every string in the running app (`khandaq-app --demo`, Settings → Language),
not just the JSON, because word order around `{placeholders}` only shows in context.

**For the reviewers:** generate one spreadsheet per language locally
(`ps-pashto-review.csv`, `fa-AF-dari-review.csv`; UTF-8, opens in Excel). Columns:
priority (1 = read first), key, English, current translation, context, what to keep
as is (placeholders and `code`), and status (`new` = written by session 4C on
2026-11-13, `unreviewed` = older machine translation). Edit the translation column
and send the file back. Regenerate with `node crates/khandaq-app/tools/translation-review.mjs`.

The same applies to the other surfaces translated in the same pass:

| Surface | Files |
|---|---|
| Desktop app, its tray menu, the elevated approval confirm box | `crates/khandaq-app/ui/i18n/{ps,fa-AF}.json` |
| Standalone tray (Windows menu + toasts, Linux notifications, report page) | `crates/khandaq-tray/src/i18n.rs` |
| Fleet console | `crates/khandaq-fleet/assets/i18n/{ps,fa-AF}.json` |
| polkit prompt (Linux) | `crates/khandaq-app/packaging/linux/af.akhundbaba.khandaq.policy` |

Automated checks (`cargo test -p khandaq-app`): every key present, same
`{placeholders}` as English, no Arabic kaf (ك) in either file, no Arabic yeh (ي)
in Dari, no Persian gaf (گ) in Pashto, no bidi control characters. They catch
typos, not wrong words.

Finding summaries, remedies and the breach-check screen added on 2026-11-05
(594 strings) are listed with all three languages in `docs/translation-review.md`.

## Do not re-translate

Akhund Baba's strings are fixed by its brand architecture; copy them as they are:
"A product of Akhund Baba" = `د آخند بابا محصول` (ps) / `محصولی از آخند بابا` (fa-AF);
"© 2026 Akhund Baba" = `© ۲۰۲۶ آخند بابا` (both). The product is `الخندق` in
running text, `Al-Khandaq` as a Latin label.

## Decisions to confirm

1. **Dari vs Iranian Farsi.** Afghan words were preferred: کمپیوتر (not رایانه),
   پروگرام, فهرست, فولدر (not پوشه), قرنطین (not قرنطینه), انترنت.
   ⚠ Still possibly Iranian-sounding: نرم‌افزار / سخت‌افزار (alt. سافت‌ویر / هاردویر),
   امن (we used مصون), لحظه‌ای (we used همزمان), کاربر.
2. **"Windows" in Latin or ویندوز** inside Dari and Pashto sentences. Currently Latin.
3. **Key verdict words.** ps: خوندي / په خطر کې / بحراني ⚠; fa-AF: مصون ⚠ / در خطر / بحرانی.
   "High" severity: ps لوړ, fa-AF جدی ⚠ (alt. بلند، شدید).
4. **scan / update.** ps سکن, اپډیټ; fa-AF سکن/بررسی, آپدیت. Alternatives: پلټنه, تازه‌کول / تازه‌سازی.
5. **administrator.** ps اداره‌کوونکی ⚠ (alt. مدیر, اډمین); fa-AF مدیر سیستم.
6. **Dates.** Decided 2026-11-13 (session 4C): Pashto and Dari dates use the
   **Solar Hijri** calendar by default ("22 عقرب 1405" / "22 لړم 1405"), with a
   Settings → Calendar switch to Gregorian; English is always Gregorian. Month
   names come from the string tables (`cal.sh.1`–`12` Solar Hijri, `cal.g.1`–`12`
   Gregorian), not from the engine. Dari uses the zodiac names (حمل … حوت), Pashto
   its own (وری … کب) ⚠ confirm; Gregorian months are transliterated (جنوری …) ⚠.
   Latin digits as before.
7. **Digits.** Latin 0–9 by default. Settings offers ۰–۹ for running text in ps/fa-AF;
   scores, times, ids and versions always stay 0–9.

## Terms marked uncertain (⚠)

Pashto (`ps.json`):
- background service → د شالید سرویس ⚠ (شالید may read as Dari; alt. د شا سرویس)
- real-time → د ریښتیني وخت ⚠ (calque; alt. ژوندۍ / سمدستي ساتنه)
- app → پروګرام ⚠ (alt. اپلیکېشن)
- Pass → سم ⚠ (alt. بریالی); Critical → بحراني ⚠ (alt. ډېر جدي)
- layers → پوړونه ⚠ (alt. طبقې); expected → د تمې وړ ⚠ (alt. معمول)
- `firstrun.layer.software` "Known exploited flaws" — long ⚠
- `firstrun.layer.hardware_linux` "CPU mitigations" → د CPU د زیانمننیو مخنیوی ⚠
- kernel hardening → د کرنل ټینګول ⚠; memory integrity → د حافظې بشپړتیا ⚠
- `decide.review` "Ask again on" → بیا پوښتنه په دې نېټه ⚠
- `overview.new` / `overview.same` badges: gender agreement with موندنه ⚠
- privacy → حریم خصوصی ⚠ (alt. شخصي حریم)
- tray "connecting" → نښلېږي ⚠ (alt. وصلېږي); severity column کچه vs شدت ⚠

Dari (`fa-AF.json`):
- "needs you" → به توجه شما نیاز دارد ⚠ (long; alt. باید به آن رسیدگی کنید)
- monitors → ناظرها ⚠ (مانیتور would mean a screen)
- `updates.major` "New major version" → نسخه بزرگ جدید ⚠
- decision → تصمیم ⚠ (alt. فیصله, more Afghan)
- `edition.workstation` → کمپیوتر کاری ⚠
- "start the service" → فعال کردن ⚠ (alt. روشن / اجرا کردن)
- `overview.same` → بدون تغییر ⚠ (two words on a badge)
- `detail.found`, `protection.lede`, `updates.lede`: word order around `{time}` ⚠

Strings written by hand after the bulk translation (About, approval, digits;
keys `about.*`, `elevate.*`, `plan.needs_admin*`, `plan.*admin*`,
`settings.digits*`, `tray.about`, `error.needs_admin`, `about.tagline`; malware wording: بدافزار (ps/fa-AF) ⚠) need the same review ⚠.

Fleet console: machine → کمپیوټر / کمپیوتر ⚠, verdict → ارزونه / ارزیابی ⚠,
owner → مسؤل / مسئول ⚠, agent → ایجنت (fa-AF) ⚠, "pin a certificate" ⚠.
Fleet dates in ps/fa-AF are ISO (`2026-10-31`).

Since 2026-11-13 (session 4C) check titles (`check.*`), finding summaries
(`sum.*`) and what-to-do sentences (`rem.*`) are all translated: the agent sends a
key and named values, the app renders the sentence. Values inside a sentence that
come from the computer (program and device names, paths, versions, some English
phrases such as an update age "3 hours" or a date "12 Oct") stay as they are, in a
bidi isolate so they cannot scramble the right-to-left text. Plan summaries and
platform names are still English.

Expert layer (2026-11-01, keys `nav.expert`, `nav.triage`, `expert.*`, `role.*`,
`prio.*`, `e8.*`, `profile.*`, `setting.*`, `drift.*`, `fw.*`, `ir.*`,
`overview.fix_first*`): machine-written, same review needed ⚠. Most urgent are
the incident steps (`ir.step.*`), read by someone who may be frightened, and
the compatibility warnings (`setting.*.compat`), read before approving a
change. "Expert view" = ماهر لید (ps) / نمای متخصص (fa-AF) ⚠; "hardening" =
ټینګښت / سخت‌سازی ⚠; the Essential Eight strategy names were translated
rather than left in English ⚠ (the brand stays "Essential Eight").

## Changed 2026-11-03 (machine-translated, needs the same review)

`detail.unknown_admin`, `about.privacy_body` (now names the outbound lookups:
CISA KEV, OSV.dev, Windows Update, GitHub rules), `plan.needs_admin_linux`,
`protection.note_linux`, `decide.risk.body` (the acceptance now lapses on its
review date).

## Added 2026-11-12 (free licence model): translated 2026-11-13 by 4C, unreviewed

Personal use is free; a key only adds organisation features. These keys held
the English text until session 4C machine-translated them: `licence.free_title`, `licence.free_body`, `licence.donate`,
`licence.donate_hint`, `licence.org_title`, `licence.org_body`,
`licence.feature_fleet`, `licence.feature_reports`, `licence.feature_policy`,
`licence.feature_mirror`, `licence.feature_on`, `licence.feature_off`,
`licence.feature_planned`, `licence.org_enter`, `licence.org_stop`,
`strip.org_key_grace`, `error.needs_org_key`, `notices.org_key_detail`,
`export.sign_org`.

English changed, translation still says "licence" where English now says
"organisation key" (accurate, but re-check) ⚠: `licence.machine_hint`,
`licence.contact_hint`, `licence.install_label`, `licence.install_hint`,
`licence.install`, `licence.installed`, `elevate.confirm_licence`,
`notices.licence_days`, `notices.licence_tomorrow`.

Removed from all three files (they said fixes need a licence, or are unused):
`strip.licence_off`, `strip.licence_grace`, `error.needs_licence`,
`licence.fixes`, `licence.fixes_on`, `licence.fixes_off`, `licence.fixes_stop`,
`licence.state_missing`, `licence.not_reported`, `licence.buy`,
`notices.licence_detail`.

## Added 2026-11-12 (offline vulnerability data, session 3C): translated 2026-11-13 by 4C, unreviewed

`sw.vuln.apps` now says why a program comes first and how old its data is.
These keys held the English text until session 4C machine-translated them: `sum.sw.vuln.apps.update_kev`,
`sum.sw.vuln.apps.update_likely`, `sum.sw.vuln.apps.update_critical`,
`sum.sw.vuln.apps.stale`, `sum.sw.vuln.apps.partial`, `ev.data_age_days`,
`ev.data_warning`, `ev.exploited_now`, `ev.exploit_chance_30d`,
`ev.worst_severity`, `ev.ranking`, `ev.epss_age_days`.

`sum.sw.vuln.apps.update_exploited` and `_one` (no longer emitted, replaced by
`update_kev`) were removed by 4C.

## Added 2026-11-13 (session 4C, full localisation of findings): machine-translated, unreviewed

Everything below is marked `new` in the review spreadsheets.

- **Check titles** `check.<id>` (and `check.<id>.on_linux` / `.on_macos` where a
  platform names the check differently). Descriptive feature names are
  translated with the name kept in Latin ("User Account Control" → کنترول حساب
  کاربر (UAC)); pure product and file names stay as they are (AppArmor,
  Gatekeeper, rc.local, Ubuntu Pro / ESM, Find My Mac …). ⚠ Several Pashto titles
  are long calques (`check.hw.cpu.speculation`, `check.sw.vuln.kev`,
  `check.os.identity.restrict_anonymous`).
- **Finding summaries** for macOS, Bluetooth/USB/camera/microphone/location,
  pending updates per source, remote-access apps, the antivirus and the agent's
  own checks. Many are combinations of fixed parts (e.g.
  `sum.os.update.pending.wua.security.busy.stale.managed`); the parts were
  translated once and reused, so a correction to one part should be applied to
  every combination. ⚠ English values inside them: `{age}` ("3 hours"),
  `{checked}`, `{date}` ("12 Oct"), `{cap}` ("camera"), `{kind}`.
- **What to do** (`rem.*`) for 19 Linux checks that had English advice only.
  Commands in `backticks` must stay exactly as they are.
- **Plural forms**: every `_one` key English has (38 were missing in Dari, 26 in
  Pashto). Pashto uses the singular noun; Dari usually equals the bare form.
- **Strings left in English** by earlier sessions (licence/org key, vulnerability
  data, `su.stale`, `ev.*`, `av.*`): translated.
- **Calendar** (`settings.calendar*`, `cal.*`): see decision 6.

Terms to confirm ⚠ (ask the maintainers for the current review sheets and alternatives):

Pashto: organisation key → د سازمان کیلي (older strings: جواز); Calendar → جنتري
(alt. کلیز); Solar Hijri → لمریز هجري; ransomware → رینسم‌ویر; sandboxed worker →
جلا شوې (sandbox) کاري پروسه; safe scanner → خوندي سکنر; discoverable → د موندلو وړ;
paired → جوړه شوې; "now blocked" → اوس بند شوی (gender agreement); audit trail →
د پلټنې لړۍ; Windows Update "busy" → بوخت; update → اپډیټ throughout.

Dari: organisation key → کلید سازمانی (alt. کلید اداره); agent → ایجنت (elsewhere
سرویس الخندق); Fleet → مدیریت گروهی; sandboxed worker → پروسهٔ جداگانه و محصور;
sealed system volume → حجم سیستم مهرشده; busy → مصروف (alt. مشغول); discoverable →
قابل دیدن; pair → جفت شدن; audit trail → سابقهٔ بازرسی; certificate → سرتیفیکیت
(older strings mix گواهی‌نامه); Donate → کمک مالی; check titles use the noun
phrase «فعال بودن X».

The Ubuntu installer option "Encrypt the new Ubuntu installation" is quoted in
English in both languages on purpose: it is the label the user sees.

## Added 2026-11-13 (no dead ends, session 4B): machine-translated by 4C, unreviewed

"Start protection" when the service is down (overview card, top bar). Session 4C
machine-translated these after 4B merged; they are marked `new` in the review
spreadsheets: `offline.start`, `offline.restart`, `offline.repair`,
`offline.start_hint.windows`, `offline.start_hint.linux`, `offline.starting`,
`offline.started`, `offline.declined`, `offline.not_started`,
`offline.failed`, `offline.reinstall_title`, `offline.reinstall_body`,
`offline.reinstall_button`, `offline.reinstall_started`,
`offline.reinstall_download`, `offline.reinstall_linux`,
`offline.reinstall_linux_cmd` (a command: keep as is), `offline.website`,
`offline.details`, `offline.details_error`.

Removed from all three files (unused placeholders): `na.antivirus.title`,
`na.antivirus.body`, `na.scan.title`, `na.scan.body`, `na.update_policy.title`,
`na.update_policy.body`, `na.policy.title`, `na.policy.body`,
`state.not_available`.

## Added 2026-11-13 (simple mode, session 5A): machine-translated by 5A, unreviewed

58 keys, in the review CSVs with status `new`:

- `nav.home`, `nav.problems`: the simple-mode rail names for Overview and Findings.
- `settings.mode*`: the Simple / Expert switch. Pashto uses ماهر, matching `nav.expert` (ماهر لید);
  Dari uses متخصص, matching نمای متخصص.
- `settings.group.*`, `settings.search*`: the four Settings sections in expert mode and the search box.
- `overview.next_best*`, `score.*`: the next best step and "What does 71 mean?". `score.how` gives the
  real point values (critical 30, high 15, medium 6, low 2); keep the numbers. `score.gain` is "+N
  points": check that the plus sign reads right in RTL.
- `glossary.*`: 20 plain-language definitions shown when someone presses a technical word.
  **Keep the term names in Latin script** (LLMNR, TPM, BitLocker, Secure Boot, ...): the app finds
  them in the text by those spellings in every language. Definitions should stay one or two short
  sentences a non-technical reader understands.
## Added 2026-11-13 (first run and Privacy screen, session 5B): machine-translated, unreviewed

The new three-step first run (`firstrun.check.*`, `firstrun.privacy.*`,
`firstrun.result.*`, `firstrun.plain.*`, `firstrun.layer_state.*` and a few
single keys), the Settings → Privacy screen (`nav.privacy`, `privacy.screen.*`,
`privacy.state.*`, `privacy.field.*`, `privacy.group.*`), and the texts of
every connection in the registry (`privacy.conn.<id>.name|purpose|data|frequency|setting|operator`,
108 keys). All are marked `new` in the review spreadsheets.

- The first run is the first thing a new user reads: plain words matter more
  than precision there. "PC" is rendered کمپیوټر / کمپیوتر.
- `privacy.conn.*` English must stay word for word what
  `crates/khandaq-core/src/privacy/connections.rs` says (a test compares them);
  the translations may be freer. Keep `agent.toml: [...]` settings, host names,
  `SHA-256`, `User-Agent`, `CVE`, `API` and product names as they are.
- Terms to confirm: "connection" اړیکه / اتصال; "switch" سویچ / کلید;
  "breach check" kept as in `breach.title`.

Removed from all three files (the old first run no longer uses them):
`firstrun.first_scan`, `firstrun.scan_meta`, `firstrun.waiting`,
`firstrun.in_progress`, `firstrun.done`, `firstrun.queued`,
`firstrun.layer.*` (8), `firstrun.no_change`, `firstrun.offline_note`,
`firstrun.how_run`, `firstrun.mode_*` (6), `firstrun.recommended`,
`firstrun.continue`.

## Added 2026-11-18 (launch round, agent text and digits): machine-written, unreviewed ⚠

Agent text the app used to show in English now arrives as a key with named values.
Please read these in the running app (Protection screen):

- `sum.core.not_elevated`: a check skipped for lack of administrator rights.
- `av.opinion.*`: the second opinion on a detection (Microsoft Defender, CIRCL hashlookup).
- `bh.sum.rule`, `bh.sum.canary`, `bh.sum.encryption`, `bh.sum.encryption_renamed`:
  what a process did, shown after its name ("{process} (process {pid}) …"), so they
  start lower-case in English and read as a predicate. ⚠ word order after `bh.summary`;
  `{op}` stays English ("write", "rename"), `{path}` and `{rule}` stay as they are.
- `av.st.how.*`: how Microsoft Defender reacted in the self-test. "Real-time protection"
  follows the existing terms ژوندۍ ساتنه / محافظت لحظه‌ای.
- `av.ex.reason_demo`: the demo's exclusion reason. A reason the app writes when you mark
  a detection safe is now stored with its key (`av.exclude_reason_default`), so it reads
  in the current language; a person's own words are shown as typed.
- `licence.name.proprietary` (ملکیتي / اختصاصی ⚠), `licence.name.first_epss`: licence
  names the agent sends as identifiers. `LicenseRef-Al-Khandaq` shows as "Proprietary" too.

Digits: commit `5f72b40` had written ۰–۹ into 28 Pashto and 40 Dari strings and into the
fleet tables. They are Latin again (the Digits setting converts them on screen), and the
`_one` plural forms take the number from `{n}`, because the Dari "one" form is also used
for 0. Only `settings.digits_eastern` and the brand's `about.copyright` keep ۰–۹;
`tests-js/i18n-digits.test.mjs` enforces this. Pashto `nav.overview` stays لنډیز (the
fleet e2e test now reads it from the table).

## Open-source release copy — 2026-12-02

The settings licence note and `licence.free_title` / `licence.free_body` now
reflect GPLv3 personal and commercial-use rights for the endpoint. Pashto and
Dari wording was updated with the English source; native review remains needed.

## Added 2026-12-11 (AI agent checks, `sw.ai.*`): machine-translated, unreviewed

51 keys: `check.sw.ai.*`, `sum.sw.ai.*` (with `_one` forms) and `rem.sw.ai.*`.
First "AI" term in the tables; please confirm:
- artificial intelligence → Dari هوش مصنوعی ⚠, Pashto مصنوعي ځیرکتیا ⚠
- agent (an AI coding agent) → Dari ایجنت ⚠, Pashto اجنټ ⚠
- "MCP", "hook", product names (Claude Code, Codex, Grok Build, Kiro…) are left in English.
- `open.app:findings` "Open Findings" → باز کردن یافته‌ها / موندنې پرانیزئ (same pattern as `open.app:protection`)

## Added 2026-12-14 (AI agent checks, wave 2: `sw.ai.rules`, `sw.ai.extensions`, `sw.ai.models`): machine-translated, unreviewed ⚠

24 keys: `check.*`, `sum.*` (with `_one` forms) and `rem.*` for the three checks.
New terms; please confirm:
- instruction file (an agent's rules file) → Dari فایل دستور ⚠, Pashto لارښوونو فایل ⚠
- hidden / invisible character → Dari حرف پنهان / حروف نامرئی ⚠, Pashto پټ توری / نالیدونکي توري ⚠
- editor extension → Dari اکستنشن (as for browser extensions) ⚠, Pashto غځونه ⚠; marketplace → مارکیت / مارکېټ ⚠
- model file → Dari فایل مدل ⚠, Pashto د ماډل فایل ⚠; load (a model) → بار کردن / لوډ کول ⚠
- `safetensors`, `GGUF` and `.vsix` are left in English.
## Added 2026-12-14 (AI network checks, `net.ai.*`): machine-translated, unreviewed ⚠

32 keys: `check.net.ai.*`, `sum.net.ai.*` (with the `_one` form of `env.none`) and `rem.net.ai.*`.
New terms; please confirm:
- listen (a server waiting for connections) → Dari گوش‌به‌زنگ ⚠, Pashto اورېدونکی ⚠
- accepts connections → Dari اتصال می‌پذیرد ⚠, Pashto اړیکې مني ⚠
- login (no login) → Dari ورود ⚠, Pashto ننوتل ⚠
- gateway → Dari گیت‌وی ⚠, Pashto ګېټوې ⚠
- tunnel → Dari تونل ⚠, Pashto تونل ⚠; started (a tunnel) → روشن کرده / چالان کړی ⚠
- environment (variables) → Dari محیط / منبع محیطی ⚠, Pashto چاپېریال / چاپېریالي سرچینه ⚠
- unencrypted → Dari بدون رمزگذاری, Pashto بې کوډه (as in `sw.ai.config.base_url_http`)
- `MCP`, `API`, `loopback`, `bind`, `https`, `127.0.0.1` and product names (Ollama, OpenClaw, ngrok…) are left in English.

## Added 2026-12-14 (developer, Docker and browser checks): machine-translated, unreviewed

- `check.*`, `sum.*` and `rem.*` for `sw.dev.git_credentials`, `sw.dev.pip_index`, `net.docker.tcp`,
  `os.identity.docker_access`, `sw.browser.notifications`, and `sum.sw.browser.extensions.unsigned` / `.sideloaded`.
- notification → Dari اطلاعیه, Pashto خبرتیا (as in `settings.notifications`); notification spam → اطلاعیه‌های مزاحم / ځوروونکې خبرتیاوې ⚠
- client certificate → Dari سرتفیکت کلاینت ⚠, Pashto د پیرودونکي سند ⚠; socket → ساکت / ساکټ ⚠
- package (pip) → Dari بسته, Pashto کڅوړه ⚠; package index → فهرست بسته / د کڅوړو لړلیک ⚠
- Git, pip, Docker, `credential.helper store`, `docker-users`, `tlsverify` and menu paths stay in English.

## Added 2026-12-14 (storage reports, `os.storage.dev`, `os.storage.ai`, `os.storage.dumps`): machine-translated, unreviewed ⚠

20 keys: `check.*`, `sum.*` and `rem.*` for the three checks.
New terms; please confirm:
- build folder → Dari فولدر ساخت ⚠, Pashto د جوړونې فولډر ⚠; developer → برنامه‌نویسی / پروګرامونکي ⚠
- could come back (space freed) → Dari می‌تواند آزاد شود ⚠, Pashto بېرته خلاصېدای شي ⚠
- memory dump → kept as `dump` in both (فایل dump / dump فایل) ⚠; hibernation and worktree stay in English ⚠
- transcript (an agent's saved chat) → Dari گفتگوی ثبت‌شده ⚠, Pashto ثبت شوې خبرې اترې ⚠
- retention setting → Dari تنظیم نگهداری ⚠, Pashto د ساتنې تنظیم ⚠
- cache uses the existing حافظهٔ نهان / کیش; commands (`cargo clean`, `powercfg /hibernate off`...), menu paths and `cleanupPeriodDays` stay in English.

## Added 2026-12-14 (AI agent behaviour, decoy credentials, `sw.ai.changes`): machine-translated, unreviewed ⚠

14 keys: `bh.sum.rule_agent`, `bh.sum.decoy`, `bh.kind.decoy`, `bh.decoys_on`, `sum.sw.ai.changes.*` and `rem.sw.ai.changes.*`
(`rem.sw.ai.changes.tunnel_agent` repeats `rem.net.ai.tunnels.agent`). New terms; please confirm:
- decoy (a fake file set as a trap) → Dari فریبنده ⚠ (alt. طعمه), Pashto غولوونکی ⚠
- credentials → Dari اعتبارنامه ⚠, Pashto پېژند / پېژندنې ⚠
- safety setting → Dari تنظیم مصونیتی ⚠, Pashto د خوندیتوب تنظیم ⚠; turned off → غیرفعال شد / بند شو
- home folder → Dari فولدر خانه ⚠, Pashto کور فولدر ⚠
- `AWS`, `.env`, `MCP` and agent and product names are left in English.
- Later the same day, `bh.decoys_note` (the decoy AWS profile, tools that use every profile, not on macOS):
  profile → Dari پروفایل ⚠, Pashto پروفایل ⚠; sign-in error → خطای ورود / د ننوتلو تېروتنه ⚠; watched (file reads) →
  دیده نمی‌شود / نه څارل کېږي ⚠. `prod-admin-backup`, `profile = '*'`, Steampipe and CloudQuery stay in English.

## Added 2026-12-15 (self-protection, `agent.self.alerts`): machine-translated, unreviewed ⚠

4 keys: `history.self_reported`, `sum.agent.self.alerts.tray_missing`, `sum.agent.self.alerts.muted_by`,
`sum.agent.self.alerts.muted`. Terms; please confirm:
- muted (alerts) → Dari خاموش شدند ⚠, Pashto چوپې شوې ⚠
- tray (Al-Khandaq's tray icon) → Dari نوار سیستم (as in `settings.sound_note`), Pashto ټری (as there)
- session (a person's sign-in) → Dari نشست ⚠, Pashto ناسته ⚠
- reported by / not seen by the service → Dari گزارش‌شده توسط … (سرویس آن را ندیده است) ⚠, Pashto د … له خوا راپور شوی (سرویس نه دی لیدلی) ⚠

## Added 2026-12-15 (AI agent fixes and "My AI agent did something"): machine-translated, unreviewed ⚠

34 keys: `ir.card_agent`, `ir.agent.*` (with `ir.agent.files_note`, added after review), `actiontitle.sw.ai.fix`, `actiontitle.sw.ai.fix.undo`, `fix.sw.ai.fix`,
`setting.win.ai_ollama_host` and its `.compat`. New terms; please confirm:
- AI agent check → Dari بررسی ایجنت هوش مصنوعی ⚠, Pashto د مصنوعي ځیرکتیا د اجنټ کتنه ⚠
- rotate keys → Dari کلیدها را عوض کنید ⚠, Pashto کلیلونه بدل کړئ ⚠; provider → فراهم‌کننده / برابروونکی ⚠
- start-up item → Dari آیتم آغاز خودکار ⚠, Pashto د پیل توکی ⚠
- "Risky now" → حالا خطرناک / اوس خطرناک ⚠
- The quoted button name in `ir.agent.step.pause.how` must match `actiontitle.av.behaviour.contain`.
- `MCP`, `Ollama`, `127.0.0.1:11434` and agent names stay in English.

## Added 2026-12-15 (approved AI tools `sw.ai.approved`, fleet AI tools page, ADMX `[ai]`): machine-translated, unreviewed ⚠

App: 10 keys (`check.sw.ai.approved`, `sum.sw.ai.approved.*` with the `_one` form of `ok`, `rem.sw.ai.approved.*`; `.invalid` added after review the same day).
Fleet console (`crates/khandaq-fleet/assets/i18n`): 17 keys (`nav.ai`, `ai.*`). ADMX (`packaging/windows/admx/make_adml.py`):
3 policies, their help texts, 3 severity words and 3 labels. New terms; please confirm:
- approved (on the organisation's list) → Dari تأییدشده ⚠, Pashto تایید شوی ⚠; not approved → تأییدنشده / نه دی تایید شوی ⚠
- IT team → kept as "IT" (تیم IT / IT ټیم), as in `role.note.rdp_personal`
- user profile (count of profiles) → Dari پروفایل کاربر ⚠, Pashto د کارن پروفایل ⚠
- open to the network → Dari باز به روی شبکه ⚠, Pashto شبکې ته پرانیستی ⚠; risky setting → تنظیم پرخطر / خطرناک تنظیم ⚠
- severity words in the ADMX → Dari کم / متوسط / زیاد ⚠, Pashto ټیټ / منځنی / لوړ ⚠
- `MCP`, check ids, catalogue ids (`claude-code`, `codex`) and product names stay in English.

## Added 2026-12-16 (machine health: `os.health.startup`, `.memory`, `.leftovers`, `.footprint`): machine-translated, unreviewed ⚠

67 keys: `check.os.health.*` (3; `os.health.footprint` is hosted by the agent and, like its other own checks, has no title key), `sum.os.health.*` and `rem.os.health.*`. New terms; please confirm:
- start-up / boot (how long the computer takes to start) → Dari راه‌اندازی ⚠, Pashto پیل ⚠; start-up item → آیتم آغاز خودکار / د پیل توکی (as before)
- middle of the last boots (median) → Dari میانهٔ ⚠, Pashto منځنی ⚠
- delayed start-up → به تأخیر انداخت / وځنډاوه ⚠
- leftover process → Dari پروسهٔ باقی‌مانده ⚠, Pashto پاتې شوې پروسه ⚠; runaway (heavy use) → پرمصرف / ډېر لګښت لرونکې ⚠
- footprint (what Al-Khandaq itself uses) → Dari مصرف منابع ⚠, Pashto لګښت ⚠
- processor core → Dari هستهٔ پروسسور ⚠, Pashto د پروسسر هسته ⚠; memory leak → نشت حافظه / د حافظې لیک ⚠
- installed package (Linux) → Dari بستهٔ نصب‌شده ⚠, Pashto نصب شوې بسته ⚠
- `commit`, `swap`, `page file`, `crash dump`, `zram`, `MCP`, `[retention]` settings, Windows menu paths and `Activity Monitor` stay in English.

## Added 2026-12-16 (machine health: `hw.disk.*`, `os.power.*`, `os.search.dev_folders`, `os.defender.dev_load`, `sw.browser.bloat`): machine-translated, unreviewed ⚠

77 keys: `check.*`, `sum.*` and `rem.*` for the seven checks, and `setting.win.trim`, `setting.win.trim_refs`, `setting.win.power_balanced`, `setting.win.search_exclude`.
New terms; please confirm:
- drive health → Dari سلامت درایو ⚠, Pashto د ډرایو روغتیا ⚠; rated life (NVMe "percentage used") → Dari عمر اسمی ⚠, Pashto ټاکلی عمر ⚠; spare → Dari ظرفیت ذخیره ⚠, Pashto زېرمه ⚠
- reallocated / pending sectors → Dari سکتور جابه‌جا شده / در انتظار ⚠, Pashto بیا ځای پر ځای شوي / په تمه سکټورونه ⚠
- power plan → Dari پلان برق ⚠, Pashto د برېښنا پلان ⚠; power saving → صرفه‌جویی برق / د برېښنا سپما ⚠; mains power → برق شهری / ښاري برېښنا ⚠
- slow-down (throttling) → Dari کُند شدن ⚠, Pashto ورو کېدل ⚠; fan → Dari پکه ⚠, Pashto پکه ⚠
- index (Windows Search) → Dari فهرست‌سازی ⚠, Pashto فهرست کول ⚠; exclusion rule → قاعدهٔ استثنا / د استثنا قاعده ⚠
- `TRIM`, `SSD`, `SMART`, `Dev Drive`, `performance mode`, `Low Power Mode`, `Balanced` and menu paths stay in English, like other product names.

## Added 2026-12-19 (profiles reached through a link, per-user path readers): machine-translated, unreviewed ⚠

3 keys: `sum.common.profiles_linked.one`, `sum.common.profiles_linked.many`, `rem.common.profiles_linked`. New terms; please confirm:
- reached through a link → Dari از راه لینک به آن می‌رسد ⚠, Pashto د لینک له لارې ورته رسېږي ⚠ (link as in `setting.linux.protected_symlinks`)
- real folder → Dari فولدر اصلی ⚠, Pashto اصلي فولډر ⚠
- `AppData` and "junction" stay in English (Windows names).

## Added 2026-12-26 (Controlled folder access and Al-Khandaq: `av.folder_access`): machine-translated, unreviewed ⚠

6 keys: `fix.av.folder_access.allow`, `check.av.folder_access`, `sum.av.folder_access.off`, `.ok`, `.blocked`, `rem.av.folder_access`. "Controlled folder access" as in `check.os.defender.cfa`; `Windows Security` stays in English.

2 action titles: `actiontitle.av.folder_access.allow` and `.undo`.

## Added 2026-12-26 (a signed program is frozen until a person decides): machine-translated, unreviewed ⚠

11 keys: `bh.state.held`, `.ended`, `.continued`, `.stopped`, `.stopped_closing`, `bh.ask_title`, `bh.ask_what`, `bh.ask_answers`, `bh.continue`, `bh.stop`, `sum.av.behaviour.held`. And 3 in `crates/khandaq-tray/src/i18n.rs`: `notify.title_held`, `notify.body_held`, `notify.decide`. Please confirm "frozen" → Dari منجمد, Pashto کنګل (as in `bh.state.suspended`).

## Added 2026-12-26 (changes that name the item): machine-translated, unreviewed ⚠

9 keys: `drift.after`, `sum.drift.added`, `.removed`, `.altered`, `rem.drift.network`, `.roots`, `.other`, `ev.items`, `ev.reachable_because`. Reworded: `drift.how`. Please confirm "trusted root" → Dari گواهی ریشهٔ مورد اعتماد, Pashto باوري ریښه.

Linux fix sentences added on 2026-12-29 for 1.2.0 (`rem.*.linux`,
`rem.net.firewall.profiles.ipv6`, `rem.sw.vuln.osv.unfixed`,
`restart.firmware_body_linux`, `protection.cant_other`, `bh.note_other`) are
machine translations too, and not reviewed yet.
