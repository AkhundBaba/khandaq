//! User-visible strings in English, Pashto and Dari, and the language choice.
//!
//! Language, in order: the `language` file the desktop app writes into the
//! user dir (`en`, `ps` or `fa-AF`), the system locale, English. The file is
//! re-read on every poll so a change in the app shows without a restart.
//!
//! Keys shared with the desktop app (`verdict.*`, `action.scan_now`,
//! `tray.quit`, ...) use the same wording as `khandaq-app/ui/i18n/*.json`.
//! Numbers go in through `{name}` placeholders and stay in Latin digits.

use std::fmt::Display;
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Lang {
    #[default]
    En,
    /// Pashto.
    Ps,
    /// Dari (Afghan Persian).
    FaAf,
}

impl Lang {
    pub const ALL: [Lang; 3] = [Lang::En, Lang::Ps, Lang::FaAf];

    /// BCP 47 tag, as written in the `language` file and in `<html lang>`.
    pub fn code(self) -> &'static str {
        match self {
            Lang::En => "en",
            Lang::Ps => "ps",
            Lang::FaAf => "fa-AF",
        }
    }

    pub fn is_rtl(self) -> bool {
        matches!(self, Lang::Ps | Lang::FaAf)
    }

    /// Contents of the `language` file: exactly `en`, `ps` or `fa-AF` after
    /// trimming whitespace. Anything else is ignored.
    pub fn from_file_contents(s: &str) -> Option<Lang> {
        Lang::ALL.into_iter().find(|l| l.code() == s.trim())
    }

    /// A Windows locale name (`ps-AF`, `prs-AF`, `fa-IR`) or a POSIX locale
    /// (`ps_AF.UTF-8`, `fa_AF`, `prs_AF@latin`). `None` for anything else,
    /// including `C` and `POSIX`.
    pub fn from_locale(s: &str) -> Option<Lang> {
        let tag = s.split(['.', '@']).next().unwrap_or("");
        let primary = tag.split(['_', '-']).next().unwrap_or("").to_ascii_lowercase();
        match primary.as_str() {
            "en" => Some(Lang::En),
            "ps" => Some(Lang::Ps),
            "prs" | "fa" => Some(Lang::FaAf),
            _ => None,
        }
    }
}

/// The effective POSIX message locale: the first of `LC_ALL`, `LC_MESSAGES`,
/// `LANG` that is set and non-empty.
#[cfg_attr(windows, allow(dead_code))]
pub fn posix_message_locale<'a>(lc_all: Option<&'a str>, lc_messages: Option<&'a str>, lang: Option<&'a str>) -> Option<&'a str> {
    [lc_all, lc_messages, lang].into_iter().flatten().find(|s| !s.is_empty())
}

/// Pure resolution: `file` is the `language` file's contents (if readable),
/// `locale` the system locale name (if known).
pub fn resolve(file: Option<&str>, locale: Option<&str>) -> Lang {
    file.and_then(Lang::from_file_contents).or_else(|| locale.and_then(Lang::from_locale)).unwrap_or(Lang::En)
}

/// Reads the `language` file in `user_dir` and the system locale.
pub fn current(user_dir: &Path) -> Lang {
    let file = std::fs::read_to_string(user_dir.join("language")).ok();
    let locale = system_locale();
    resolve(file.as_deref(), locale.as_deref())
}

#[cfg(windows)]
fn system_locale() -> Option<String> {
    use windows::Win32::Globalization::GetUserDefaultLocaleName;
    // LOCALE_NAME_MAX_LENGTH is 85.
    let mut buf = [0u16; 85];
    // SAFETY: the buffer is valid for its whole length.
    let n = unsafe { GetUserDefaultLocaleName(&mut buf) };
    // `n` counts the terminating NUL; 0 means failure.
    (n > 1).then(|| String::from_utf16_lossy(&buf[..n as usize - 1]))
}

#[cfg(not(windows))]
fn system_locale() -> Option<String> {
    let var = |k: &str| std::env::var(k).ok();
    let (all, msgs, lang) = (var("LC_ALL"), var("LC_MESSAGES"), var("LANG"));
    posix_message_locale(all.as_deref(), msgs.as_deref(), lang.as_deref()).map(str::to_owned)
}

/// The string for `key` in `lang`, falling back to English, then to the key.
pub fn t(lang: Lang, key: &str) -> &'static str {
    let lookup = |table: &'static [(&'static str, &'static str)]| table.iter().find(|(k, _)| *k == key).map(|(_, v)| *v);
    lookup(table(lang)).or_else(|| lookup(EN)).unwrap_or_else(|| {
        debug_assert!(false, "missing i18n key {key}");
        "?"
    })
}

/// `t` with every `{name}` replaced by its value.
pub fn tf(lang: Lang, key: &str, args: &[(&str, &dyn Display)]) -> String {
    let mut out = t(lang, key).to_owned();
    for (name, value) in args {
        out = out.replace(&format!("{{{name}}}"), &value.to_string());
    }
    out
}

fn table(lang: Lang) -> &'static [(&'static str, &'static str)] {
    match lang {
        Lang::En => EN,
        Lang::Ps => PS,
        Lang::FaAf => FA_AF,
    }
}

const EN: &[(&str, &str)] = &[
    // Shared with the desktop app.
    ("verdict.safe", "Safe"),
    ("verdict.at_risk", "At risk"),
    ("verdict.critical", "Critical"),
    ("verdict.incomplete", "Incomplete"),
    ("action.scan_now", "Scan now"),
    ("tray.quit", "Quit"),
    // Tray menu and tooltip (Windows).
    ("tray.about", "About Al-Khandaq"),
    ("tray.open_report", "Open last report"),
    ("tray.connecting", "Al-Khandaq: connecting…"),
    ("tray.tooltip_connecting", "Al-Khandaq: connecting to agent"),
    ("tray.tooltip_offline", "Al-Khandaq: protection is not running"),
    ("tray.offline", "Protection is not running"),
    ("tray.silent_title", "Protection is not running"),
    (
        "tray.silent_body",
        "The Al-Khandaq service has not answered for {minutes} minutes: it was stopped, or it crashed. Until it runs again, Al-Khandaq is not checking this computer and its antivirus is not watching files.",
    ),
    ("tray.silent_back", "Protection is running again"),
    ("tray.silent_back_body", "The Al-Khandaq service answers again. Check the audit log for who stopped it."),
    ("tray.unverified", "Al-Khandaq can't verify the agent"),
    ("tray.unverified_hint", "Restart the Al-Khandaq service"),
    ("tray.start_service", "Start the Al-Khandaq service"),
    ("tray.tooltip_first_scan", "Al-Khandaq: first scan in progress"),
    ("tray.first_scan", "First scan in progress…"),
    ("tray.scan_requested", "Scan requested…"),
    ("tray.tooltip", "Al-Khandaq: {verdict} ({score}/100)"),
    ("tray.status", "Score {score}/100 — {verdict}"),
    ("tray.status_scanning", "Score {score}/100 — {verdict}  (scanning…)"),
    ("tray.accepted", "{n} accepted ◆"),
    ("tray.counts", "{failed} failed · {warnings} warnings · {passed} passed · {unknown} couldn't run"),
    // Toasts and desktop notifications.
    ("notify.title_critical", "Critical security problem"),
    ("notify.title_at_risk", "Your computer is at risk"),
    ("notify.title_new", "New security problem"),
    ("notify.title_incomplete", "Some security checks couldn't run"),
    ("notify.body_incomplete", "{unknown} checks couldn't run. Security score {score}/100."),
    ("notify.body_dropped", "Security score dropped to {score}/100 ({failed} failed, {warnings} warnings)."),
    ("notify.body_more", "{summary} (and {n} more new problems)"),
    ("notify.title_safe", "Your computer is safe"),
    ("notify.body_safe", "Security score {score}/100, {passed} checks passed."),
    ("notify.open_report", "Open report"),
    ("notify.title_problem", "{glyph} {level}: {summary}"),
    ("notify.title_dropped", "{glyph} {verdict}: your score dropped from {from} to {to}"),
    ("notify.title_verdict", "{glyph} {verdict}: score {to}/100"),
    ("notify.title_reminder", "{glyph} {level}: {n} problems still open"),
    ("notify.body_fix_hint", "Open Al-Khandaq to see how to fix it."),
    ("notify.body_found", "Found {time}."),
    ("notify.body_and_more", "And {n} more new problems."),
    ("notify.body_safe_at", "{passed} checks passed at {time}."),
    ("notify.body_counts", "{failed} failed, {warnings} warnings."),
    ("notify.body_reminder", "The most serious: {summary}"),
    ("notify.body_event", "Seen by live monitoring at {time}."),
    ("notify.title_held", "{glyph} {process} is frozen. Let it continue?"),
    ("notify.body_held", "It changed many files the way ransomware does. It stays frozen until you decide in Al-Khandaq. Seen at {time}."),
    ("notify.decide", "Decide"),
    ("notify.fix", "Fix it"),
    ("notify.details", "Details"),
    ("notify.see_all", "See problems"),
    ("notify.see_changed", "See what changed"),
    ("tray.open_app", "Open Al-Khandaq"),
    ("notify.test_title", "● Al-Khandaq notifications are on"),
    ("notify.test_body", "New problems will look like this. Select it to open Settings."),
    // HTML report.
    ("report.title", "Al-Khandaq report"),
    ("report.heading", "Score {score}/100 — {verdict}"),
    (
        "report.summary",
        "{failed} failed, {warnings} warnings, {passed} passed, {unknown} could not be checked. Scan started {started} ({elevated}).",
    ),
    ("report.elevated", "elevated"),
    ("report.not_elevated", "not elevated"),
    ("report.col_status", "Status"),
    ("report.col_severity", "Severity"),
    ("report.col_check", "Check"),
    ("report.col_finding", "Finding"),
    ("report.fix", "Fix: {fix}"),
    ("status.fail", "FAIL"),
    ("status.warn", "WARN"),
    ("status.pass", "PASS"),
    ("status.unknown", "UNKNOWN"),
    ("status.na", "N/A"),
    ("severity.info", "Info"),
    ("severity.low", "Low"),
    ("severity.medium", "Medium"),
    ("severity.high", "High"),
    ("severity.critical", "Critical"),
];

const PS: &[(&str, &str)] = &[
    ("verdict.safe", "خوندي"),
    ("verdict.at_risk", "په خطر کې"),
    ("verdict.critical", "بحراني"),
    ("verdict.incomplete", "نیمګړی"),
    ("action.scan_now", "اوس سکن کړئ"),
    ("tray.quit", "وتل"),
    ("tray.about", "د الخندق په اړه"),
    ("tray.open_report", "وروستی راپور پرانیزئ"),
    ("tray.connecting", "الخندق: نښلېږي…"),
    ("tray.tooltip_connecting", "الخندق: له سرویس سره نښلېږي"),
    ("tray.tooltip_offline", "الخندق: ساتنه نه چلېږي"),
    ("tray.offline", "ساتنه نه چلېږي"),
    ("tray.silent_title", "ساتنه نه چلېږي"),
    (
        "tray.silent_body",
        "د الخندق سرویس له {minutes} دقیقو راهیسې ځواب نه دی ورکړی؛ ښايي درول شوی یا خراب شوی وي. تر بېرته چلېدو پورې، الخندق دا کمپیوټر نه ګوري او انټي‌ویروس یې فایلونه نه څاري.",
    ),
    ("tray.silent_back", "ساتنه بیا چلېږي"),
    ("tray.silent_back_body", "د الخندق سرویس بېرته ځواب ورکوي. د پلټنې په ثبت کې وګورئ چې چا درولی و."),
    ("tray.unverified", "الخندق د سرویس هویت نه شي تاییدولای"),
    ("tray.unverified_hint", "د الخندق سرویس بیا پیل کړئ"),
    ("tray.start_service", "د الخندق سرویس پیل کړئ"),
    ("tray.tooltip_first_scan", "الخندق: لومړی سکن روان دی"),
    ("tray.first_scan", "لومړی سکن روان دی…"),
    ("tray.scan_requested", "سکن وغوښتل شو…"),
    ("tray.tooltip", "الخندق: {verdict} ({score}/100)"),
    ("tray.status", "نمره {score}/100 — {verdict}"),
    ("tray.status_scanning", "نمره {score}/100 — {verdict} (سکن روان دی…)"),
    ("tray.accepted", "{n} منل شوې ◆"),
    ("tray.counts", "{failed} ناکامې · {warnings} خبرداري · {passed} بریالۍ · {unknown} ونه کتل شوې"),
    ("notify.title_critical", "بحراني امنیتي ستونزه"),
    ("notify.title_at_risk", "ستاسو کمپیوټر په خطر کې دی"),
    ("notify.title_new", "نوې امنیتي ستونزه"),
    ("notify.title_incomplete", "ځینې امنیتي کتنې ترسره نه شوې"),
    ("notify.body_incomplete", "{unknown} کتنې ترسره نه شوې. امنیتي نمره {score}/100 ده."),
    ("notify.body_dropped", "امنیتي نمره {score}/100 ته ټیټه شوه ({failed} ناکامې، {warnings} خبرداري)."),
    ("notify.body_more", "{summary} (او {n} نورې نوې ستونزې)"),
    ("notify.title_safe", "ستاسو کمپیوټر خوندي دی"),
    ("notify.body_safe", "امنیتي نمره {score}/100 ده؛ {passed} کتنې بریالۍ شوې."),
    ("notify.open_report", "راپور پرانیزئ"),
    ("notify.title_problem", "{glyph} {level}: {summary}"),
    ("notify.title_dropped", "{glyph} {verdict}: ستاسو نمره له {from} څخه {to} ته راټیټه شوه"),
    ("notify.title_verdict", "{glyph} {verdict}: نمره {to}/100"),
    ("notify.title_reminder", "{glyph} {level}: {n} ستونزې لا هم پاتې دي"),
    ("notify.body_fix_hint", "د ستونزې د سمولو د لارې د لیدو لپاره الخندق پرانیزئ."),
    ("notify.body_found", "د موندلو وخت: {time}."),
    ("notify.body_and_more", "او {n} نورې نوې ستونزې."),
    ("notify.body_safe_at", "په {time} کې {passed} کتنې بریالۍ شوې."),
    ("notify.body_counts", "{failed} ناکام، {warnings} خبرداري."),
    ("notify.body_reminder", "تر ټولو جدي: {summary}"),
    ("notify.body_event", "ژوندۍ څارنې دا په {time} کې ولیده."),
    ("notify.title_held", "{glyph} {process} کنګل شوی. دوام دې وکړي؟"),
    (
        "notify.body_held",
        "ډېر فایلونه یې د باج‌افزار په څېر بدل کړل. تر هغو کنګل پاتې کېږي چې تاسو په الخندق کې پرېکړه وکړئ. په {time} کې ولیدل شو.",
    ),
    ("notify.decide", "پرېکړه وکړئ"),
    ("notify.fix", "حل یې کړئ"),
    ("notify.details", "جزئیات"),
    ("notify.see_all", "ستونزې وګورئ"),
    ("notify.see_changed", "وګورئ څه بدل شول"),
    ("tray.open_app", "الخندق پرانیزئ"),
    ("notify.test_title", "● د الخندق خبرتیاوې روانې دي"),
    ("notify.test_body", "نوې ستونزې به همداسې ښکاري. د تنظیماتو د پرانیستلو لپاره یې وټاکئ."),
    ("report.title", "د الخندق راپور"),
    ("report.heading", "نمره {score}/100 — {verdict}"),
    (
        "report.summary",
        "{failed} ناکامې، {warnings} خبرداري، {passed} بریالۍ، {unknown} ونه کتل شوې. سکن په {started} پیل شو ({elevated}).",
    ),
    ("report.elevated", "د اداره‌کوونکي په اجازه"),
    ("report.not_elevated", "د عادي کارن په توګه"),
    ("report.col_status", "حالت"),
    ("report.col_severity", "کچه"),
    ("report.col_check", "کتنه"),
    ("report.col_finding", "موندنه"),
    ("report.fix", "سمون: {fix}"),
    ("status.fail", "ناکام"),
    ("status.warn", "خبرداری"),
    ("status.pass", "سم"),
    ("status.unknown", "نامعلوم"),
    ("status.na", "نه پلي کېږي"),
    ("severity.info", "معلومات"),
    ("severity.low", "ټیټ"),
    ("severity.medium", "منځنی"),
    ("severity.high", "لوړ"),
    ("severity.critical", "بحراني"),
];

const FA_AF: &[(&str, &str)] = &[
    ("verdict.safe", "مصون"),
    ("verdict.at_risk", "در خطر"),
    ("verdict.critical", "بحرانی"),
    ("verdict.incomplete", "ناتمام"),
    ("action.scan_now", "اکنون سکن کنید"),
    ("tray.quit", "خروج"),
    ("tray.about", "درباره الخندق"),
    ("tray.open_report", "باز کردن آخرین گزارش"),
    ("tray.connecting", "الخندق: در حال وصل شدن…"),
    ("tray.tooltip_connecting", "الخندق: در حال اتصال به سرویس"),
    ("tray.tooltip_offline", "الخندق: محافظت فعال نیست"),
    ("tray.offline", "محافظت فعال نیست"),
    ("tray.silent_title", "محافظت فعال نیست"),
    (
        "tray.silent_body",
        "سرویس الخندق {minutes} دقیقه است پاسخ نداده است: متوقف شده یا از کار افتاده است. تا دوباره فعال نشود، الخندق این کمپیوتر را بررسی نمی‌کند و آنتی‌ویروس آن فایل‌ها را زیر نظر ندارد.",
    ),
    ("tray.silent_back", "محافظت دوباره فعال است"),
    ("tray.silent_back_body", "سرویس الخندق دوباره پاسخ می‌دهد. در سابقهٔ بررسی ببینید چه کسی آن را متوقف کرده بود."),
    ("tray.unverified", "الخندق نمی‌تواند هویت سرویس را تأیید کند"),
    ("tray.unverified_hint", "سرویس الخندق را دوباره راه‌اندازی کنید"),
    ("tray.start_service", "سرویس الخندق را راه‌اندازی کنید"),
    ("tray.tooltip_first_scan", "الخندق: اولین سکن در جریان است"),
    ("tray.first_scan", "اولین سکن در جریان است…"),
    ("tray.scan_requested", "سکن درخواست شد…"),
    ("tray.tooltip", "الخندق: {verdict} ({score}/100)"),
    ("tray.status", "نمره {score}/100 — {verdict}"),
    ("tray.status_scanning", "نمره {score}/100 — {verdict}  (در حال سکن…)"),
    ("tray.accepted", "{n} پذیرفته‌شده ◆"),
    ("tray.counts", "{failed} ناموفق · {warnings} هشدار · {passed} موفق · {unknown} بررسی نشد"),
    ("notify.title_critical", "مشکل امنیتی بحرانی"),
    ("notify.title_at_risk", "کمپیوتر شما در خطر است"),
    ("notify.title_new", "مشکل امنیتی جدید"),
    ("notify.title_incomplete", "برخی بررسی‌های امنیتی انجام نشد"),
    ("notify.body_incomplete", "{unknown} بررسی انجام نشد. نمرهٔ امنیتی {score}/100 است."),
    ("notify.body_dropped", "نمرهٔ امنیتی به {score}/100 کاهش یافت ({failed} ناموفق، {warnings} هشدار)."),
    ("notify.body_more", "{summary} (و {n} مشکل جدید دیگر)"),
    ("notify.title_safe", "کمپیوتر شما مصون است"),
    ("notify.body_safe", "نمرهٔ امنیتی {score}/100 است؛ {passed} بررسی موفق بود."),
    ("notify.open_report", "باز کردن گزارش"),
    ("notify.title_problem", "{glyph} {level}: {summary}"),
    ("notify.title_dropped", "{glyph} {verdict}: نمره شما از {from} به {to} پایین آمد"),
    ("notify.title_verdict", "{glyph} {verdict}: نمره {to}/100"),
    ("notify.title_reminder", "{glyph} {level}: {n} مشکل هنوز باز است"),
    ("notify.body_fix_hint", "برای دیدن راه‌حل، الخندق را باز کنید."),
    ("notify.body_found", "زمان پیدا شدن: {time}."),
    ("notify.body_and_more", "و {n} مشکل جدید دیگر."),
    ("notify.body_safe_at", "در {time}، {passed} بررسی موفق بود."),
    ("notify.body_counts", "{failed} ناموفق، {warnings} هشدار."),
    ("notify.body_reminder", "جدی‌ترین: {summary}"),
    ("notify.body_event", "ناظر لحظه‌ای این مورد را در {time} دید."),
    ("notify.title_held", "{glyph} {process} منجمد شد. ادامه بدهد؟"),
    ("notify.body_held", "فایل‌های زیادی را مثل باج‌افزار تغییر داد. تا وقتی در الخندق تصمیم نگیرید، منجمد می‌ماند. در {time} دیده شد."),
    ("notify.decide", "تصمیم بگیرید"),
    ("notify.fix", "رفع کنید"),
    ("notify.details", "جزئیات"),
    ("notify.see_all", "دیدن مشکلات"),
    ("notify.see_changed", "ببینید چه تغییر کرد"),
    ("tray.open_app", "باز کردن الخندق"),
    ("notify.test_title", "● اطلاعیه‌های الخندق فعال است"),
    ("notify.test_body", "مشکلات جدید این‌گونه دیده می‌شوند. برای باز کردن تنظیمات آن را انتخاب کنید."),
    ("report.title", "گزارش الخندق"),
    ("report.heading", "نمره {score}/100 — {verdict}"),
    ("report.summary", "{failed} ناموفق، {warnings} هشدار، {passed} موفق و {unknown} بررسی‌نشده. اسکن در {started} آغاز شد ({elevated})."),
    ("report.elevated", "با صلاحیت مدیر سیستم"),
    ("report.not_elevated", "بدون دسترسی مدیر سیستم"),
    ("report.col_status", "حالت"),
    ("report.col_severity", "شدت"),
    ("report.col_check", "بررسی"),
    ("report.col_finding", "یافته"),
    ("report.fix", "رفع مشکل: {fix}"),
    ("status.fail", "ناموفق"),
    ("status.warn", "هشدار"),
    ("status.pass", "موفق"),
    ("status.unknown", "نامعلوم"),
    ("status.na", "کاربرد ندارد"),
    ("severity.info", "معلومات"),
    ("severity.low", "پایین"),
    ("severity.medium", "متوسط"),
    ("severity.high", "شدید"),
    ("severity.critical", "بحرانی"),
];

#[cfg(test)]
mod tests {
    use super::*;

    fn placeholders(s: &str) -> Vec<&str> {
        let mut out: Vec<&str> = s.split('{').skip(1).filter_map(|p| p.split_once('}').map(|(name, _)| name)).collect();
        out.sort_unstable();
        out
    }

    #[test]
    fn file_contents() {
        assert_eq!(Lang::from_file_contents("en"), Some(Lang::En));
        assert_eq!(Lang::from_file_contents("ps\n"), Some(Lang::Ps));
        assert_eq!(Lang::from_file_contents("  fa-AF \r\n"), Some(Lang::FaAf));
        for bad in ["", "fa", "fa-af", "FA-AF", "prs", "ps-AF", "de", "en ps"] {
            assert_eq!(Lang::from_file_contents(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn locale_strings() {
        let cases = [
            // Windows locale names.
            ("ps-AF", Some(Lang::Ps)),
            ("prs-AF", Some(Lang::FaAf)),
            ("fa-IR", Some(Lang::FaAf)),
            ("fa-AF", Some(Lang::FaAf)),
            ("en-US", Some(Lang::En)),
            ("de-DE", None),
            ("", None),
            // POSIX locales.
            ("ps_AF.UTF-8", Some(Lang::Ps)),
            ("fa_AF", Some(Lang::FaAf)),
            ("fa_AF.UTF-8@calendar", Some(Lang::FaAf)),
            ("prs_AF", Some(Lang::FaAf)),
            ("en_GB.UTF-8", Some(Lang::En)),
            ("C", None),
            ("C.UTF-8", None),
            ("POSIX", None),
            ("pt_BR.UTF-8", None),
        ];
        for (s, want) in cases {
            assert_eq!(Lang::from_locale(s), want, "{s:?}");
        }
    }

    #[test]
    fn posix_precedence() {
        assert_eq!(posix_message_locale(Some("ps_AF"), Some("en_US"), Some("de_DE")), Some("ps_AF"));
        assert_eq!(posix_message_locale(Some(""), Some("fa_AF"), Some("en_US")), Some("fa_AF"));
        assert_eq!(posix_message_locale(None, None, Some("ps_AF.UTF-8")), Some("ps_AF.UTF-8"));
        assert_eq!(posix_message_locale(None, Some(""), None), None);
    }

    #[test]
    fn resolution_order() {
        assert_eq!(resolve(Some("ps"), Some("fa-AF")), Lang::Ps, "file wins over locale");
        assert_eq!(resolve(Some("en"), Some("ps-AF")), Lang::En, "file can force English");
        assert_eq!(resolve(Some("klingon"), Some("prs-AF")), Lang::FaAf, "bad file falls back to locale");
        assert_eq!(resolve(None, Some("ps_AF.UTF-8")), Lang::Ps);
        assert_eq!(resolve(None, Some("de-DE")), Lang::En);
        assert_eq!(resolve(None, None), Lang::En);
    }

    #[test]
    fn current_reads_the_language_file() {
        let dir = std::env::temp_dir().join(format!("khandaq-tray-i18n-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("language"), "fa-AF\n").unwrap();
        assert_eq!(current(&dir), Lang::FaAf);
        std::fs::write(dir.join("language"), "ps").unwrap();
        assert_eq!(current(&dir), Lang::Ps, "re-read on every call");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn every_key_in_every_language_with_the_same_placeholders() {
        for lang in [Lang::Ps, Lang::FaAf] {
            let tbl = table(lang);
            assert_eq!(tbl.len(), EN.len(), "{lang:?} has a different number of strings");
            for (key, en) in EN {
                let Some((_, v)) = tbl.iter().find(|(k, _)| k == key) else { panic!("{lang:?} lacks {key}") };
                assert!(!v.trim().is_empty(), "{lang:?} {key} is empty");
                assert_eq!(placeholders(v), placeholders(en), "{lang:?} {key} placeholders");
            }
        }
        for tbl in [EN, PS, FA_AF] {
            let mut keys: Vec<_> = tbl.iter().map(|(k, _)| k).collect();
            keys.sort_unstable();
            keys.dedup();
            assert_eq!(keys.len(), tbl.len(), "duplicate key");
        }
    }

    #[test]
    fn translations_use_afghan_letters_and_words() {
        for (key, v) in PS {
            assert!(!v.contains('گ'), "ps {key}: use ګ, not Persian گ");
            // Pashto keeps Arabic yeh ي (ma'rufa ye) alongside ی ې ۍ ئ; only kaf is wrong.
            assert!(!v.contains('ك'), "ps {key}: Arabic kaf");
        }
        for (key, v) in FA_AF {
            assert!(!v.contains("رایانه"), "fa-AF {key}: Dari says کمپیوتر");
            assert!(!v.contains('ي') && !v.contains('ك'), "fa-AF {key}: Arabic yeh/kaf");
        }
        for (key, v) in PS.iter().chain(FA_AF) {
            assert!(
                !v.chars().any(|c| ('\u{0660}'..='\u{0669}').contains(&c) || ('\u{06F0}'..='\u{06F9}').contains(&c)),
                "{key}: Latin digits only"
            );
            assert!(!v.contains("Akhund"), "{key}: no company name in the tray");
        }
    }

    #[test]
    fn substitution() {
        assert_eq!(tf(Lang::En, "tray.tooltip", &[("verdict", &"Safe"), ("score", &97)]), "Al-Khandaq: Safe (97/100)");
        assert_eq!(tf(Lang::En, "notify.body_more", &[("summary", &"a"), ("n", &2)]), "a (and 2 more new problems)");
    }
}
