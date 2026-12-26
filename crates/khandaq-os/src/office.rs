//! Microsoft Office macro settings (Essential Eight "Configure Microsoft
//! Office macro settings", ML1) for Office 2016 and later, Microsoft 365
//! Apps included.
//!
//! Macro settings are per user: Group Policy and the Office cloud policy
//! service write them to each user's `Software\Policies` hive, and the
//! Trust Center writes the user's own choice next to it. So, like the other
//! per-user checks, an elevated or service scan reads every signed-in user's
//! hive and a standard scan reads its own user only, labelled as such.

use khandaq_core::{Check, CheckMeta, Finding, Severity};

use crate::users::{self, Coverage};
use crate::util::{Spec, probe, with_severity};

const MACRO_DOCS: &str = "https://learn.microsoft.com/microsoft-365-apps/security/internet-macros-blocked";

pub fn checks() -> Vec<Box<dyn Check>> {
    vec![
        Spec {
            id: "os.office.macros",
            title: "Office macro settings",
            severity: Severity::Medium,
            description: "Macros in documents from the internet are a common way in; Office should block them and users should not be able to switch macros back on.",
            requires_admin: false,
            interval_mins: 6 * 60,
        }
        .build(probe!(live::macros)),
    ]
}

/// The Office applications with VBA macro settings, by registry key name
/// and the executable `App Paths` lists when it is installed.
pub const MACRO_APPS: &[(&str, &str)] =
    &[("Word", "WINWORD.EXE"), ("Excel", "EXCEL.EXE"), ("PowerPoint", "POWERPNT.EXE"), ("Access", "MSACCESS.EXE"), ("Visio", "VISIO.EXE")];

/// One application's macro settings for one user.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AppMacros {
    pub app: String,
    /// `blockcontentexecutionfrominternet` from policy: 1 blocks macros in files from the internet.
    pub block_internet: Option<u32>,
    /// `vbawarnings` from policy: 1 enable all, 2 disable with notification,
    /// 3 disable except digitally signed, 4 disable all without notification.
    pub vba_policy: Option<u32>,
    /// The user's own Trust Center `VBAWarnings`, used when no policy sets it.
    pub vba_user: Option<u32>,
}

/// One user's Office macro settings.
#[derive(Debug, Clone, Default)]
pub struct UserMacros {
    pub user: String,
    /// The user's SID when known; a per-user fix names the hive by it.
    pub sid: Option<String>,
    /// The hive shows Office was opened or is managed for this account.
    /// Service accounts such as `postgres` have neither.
    pub uses_office: bool,
    pub apps: Vec<AppMacros>,
    /// `Common\Security\macroruntimescanscope` from policy: 0 turns macro antivirus scanning off.
    pub runtime_scan_scope: Option<u32>,
}

/// One problem in a user's settings.
struct Problem {
    /// A failure rather than a warning.
    fail: bool,
    /// The summary key variant (`sum.os.office.macros.<fail|warn>.<id>`).
    id: &'static str,
    /// The Office apps it applies to, comma-separated (empty when it is not per app).
    apps: String,
    text: String,
}

/// Problems in one user's settings, worst first.
fn problems(u: &UserMacros) -> Vec<Problem> {
    let mut out = Vec::new();
    let apps = |pred: &dyn Fn(&AppMacros) -> bool| u.apps.iter().filter(|a| pred(a)).map(|a| a.app.clone()).collect::<Vec<_>>().join(", ");
    let off = apps(&|a| a.block_internet == Some(0));
    if !off.is_empty() {
        let text = format!("macros in files from the internet are allowed by policy in {off}");
        out.push(Problem { fail: true, id: "internet_allowed", apps: off, text });
    }
    let all = apps(&|a| a.vba_policy.or(a.vba_user) == Some(1));
    if !all.is_empty() {
        let text = format!("all macros are enabled in {all}");
        out.push(Problem { fail: true, id: "all_enabled", apps: all, text });
    }
    if u.runtime_scan_scope == Some(0) {
        out.push(Problem { fail: true, id: "scan_off", apps: String::new(), text: "macro antivirus scanning is turned off".to_string() });
    }
    let default_block = apps(&|a| a.block_internet.is_none());
    if !default_block.is_empty() {
        let text = format!("blocking macros from the internet is left to Office's default in {default_block}");
        out.push(Problem { fail: false, id: "default_block", apps: default_block, text });
    }
    let user_choice = apps(&|a| a.vba_policy.is_none() && a.vba_user != Some(1));
    if !user_choice.is_empty() {
        let text = format!("users can turn macros on in {user_choice}");
        out.push(Problem { fail: false, id: "user_choice", apps: user_choice, text });
    }
    out
}

fn describe(a: &AppMacros) -> String {
    let v = |v: Option<u32>| v.map_or("unset".into(), |v| v.to_string());
    format!("{}: internet block {}, VBA warnings policy {} / user {}", a.app, v(a.block_internet), v(a.vba_policy), v(a.vba_user))
}

pub fn evaluate_user(meta: &CheckMeta, u: &UserMacros) -> Finding {
    let found = problems(u);
    let fix = "Set Group Policy (or Intune / the Office cloud policy service) for each Office app: Trust Center > \
               'Block macros from running in Office files from the Internet' Enabled, and 'VBA Macro Notification Settings' \
               to 'Disable all except digitally signed macros' or 'Disable all without notification'.";
    let f = match found.iter().find(|p| p.fail) {
        Some(p) => meta
            .fail(format!("Office: {} for user {}", p.text, u.user))
            .key(format!("sum.os.office.macros.fail.{}", p.id), &[("user", &u.user), ("apps", &p.apps)])
            .remediation(fix),
        None if !found.is_empty() => {
            let p = &found[0];
            with_severity(
                meta.warn(format!("Office macro settings are not enforced by policy for user {}: {}", u.user, p.text))
                    .key(format!("sum.os.office.macros.warn.{}", p.id), &[("user", &u.user), ("apps", &p.apps)]),
                Severity::Low,
            )
            .remediation(fix)
        }
        None => meta
            .pass(format!("Office macro settings are enforced by policy for user {}", u.user))
            .key("sum.os.office.macros.ok", &[("user", &u.user)]),
    };
    let all: Vec<String> = found.iter().map(|p| p.text.clone()).collect();
    let f = if all.len() > 1 { f.evidence("problems", all.join("; ")) } else { f };
    let f = match &u.sid {
        Some(sid) => f.evidence("sid", sid),
        None => f,
    };
    f.evidence("apps", u.apps.iter().map(describe).collect::<Vec<_>>().join("; "))
        .evidence("macroruntimescanscope", u.runtime_scan_scope.map_or("unset".into(), |v| v.to_string()))
        .evidence("user", &u.user)
        .evidence("subject", users::subject(&u.user, "Office macros"))
        .reference(MACRO_DOCS)
}

/// All users the scan could read; `installed` lists the Office apps found.
pub fn evaluate(meta: &CheckMeta, installed: &[String], users_read: &[UserMacros], coverage: &Coverage) -> Vec<Finding> {
    if installed.is_empty() {
        return vec![
            meta.not_applicable("Microsoft Office (2016 or later) is not installed").key("sum.os.office.macros.not_installed", &[]),
        ];
    }
    if users_read.is_empty() {
        let f = meta
            .error("Could not read any user's Office macro settings (no user is signed in)")
            .key("sum.os.office.macros.no_users", &[])
            .evidence("installed", installed.join(", "));
        return vec![coverage.annotate(f)];
    }
    let office_users: Vec<&UserMacros> = users_read.iter().filter(|u| u.uses_office).collect();
    if office_users.is_empty() {
        let f = meta
            .not_applicable("No signed-in user has used Microsoft Office")
            .key("sum.os.office.macros.no_office_users", &[])
            .evidence("installed", installed.join(", "));
        return coverage.report_gap(meta, vec![coverage.annotate(f)]);
    }
    let findings =
        office_users.iter().map(|u| coverage.annotate(evaluate_user(meta, u).evidence("installed", installed.join(", ")))).collect();
    coverage.report_gap(meta, findings)
}

/// True when every finding passed; used by tests.
#[cfg(test)]
fn all_pass(f: &[Finding]) -> bool {
    f.iter().all(|f| f.status == khandaq_core::Status::Pass)
}

#[cfg(windows)]
pub(crate) mod live {
    use khandaq_core::{CheckContext, CheckError, CheckMeta, Finding};
    use winreg::RegKey;

    use super::*;
    use crate::util::win;

    /// Office apps with VBA installed, as (registry key name, Office version key such as `16.0`).
    pub fn installed_apps() -> Vec<(&'static str, &'static str)> {
        MACRO_APPS
            .iter()
            .filter_map(|(app, exe)| {
                let path = win::app_path(exe)?.to_string_lossy().to_ascii_lowercase();
                // Office 2013 and older are out of support and use other keys.
                if path.contains(r"\office15\") || path.contains(r"\office14\") {
                    return None;
                }
                Some((*app, "16.0"))
            })
            .collect()
    }

    /// The cloud policy service's value wins over Group Policy's.
    fn policy(hive: &RegKey, version: &str, sub: &str, name: &str) -> Option<u32> {
        win::dword(hive, &format!(r"Software\Policies\Microsoft\Cloud\Office\{version}\{sub}"), name)
            .or_else(|| win::dword(hive, &format!(r"Software\Policies\Microsoft\Office\{version}\{sub}"), name))
    }

    fn read_user(name: &str, sid: Option<&str>, hive: &RegKey, apps: &[(&str, &str)]) -> UserMacros {
        let version = apps.first().map_or("16.0", |(_, v)| *v);
        UserMacros {
            user: name.to_string(),
            sid: sid.map(str::to_owned),
            // Office writes its version key on first start; policy keys arrive without it.
            uses_office: [
                format!(r"Software\Microsoft\Office\{version}"),
                r"Software\Policies\Microsoft\Office".to_owned(),
                r"Software\Policies\Microsoft\Cloud\Office".to_owned(),
            ]
            .iter()
            .any(|k| hive.open_subkey(k).is_ok()),
            apps: apps
                .iter()
                .map(|(app, version)| {
                    let sec = format!(r"{}\Security", app.to_ascii_lowercase());
                    AppMacros {
                        app: app.to_string(),
                        block_internet: policy(hive, version, &sec, "blockcontentexecutionfrominternet"),
                        vba_policy: policy(hive, version, &sec, "vbawarnings"),
                        vba_user: win::dword(hive, &format!(r"Software\Microsoft\Office\{version}\{app}\Security"), "VBAWarnings"),
                    }
                })
                .collect(),
            runtime_scan_scope: policy(hive, version, r"common\security", "macroruntimescanscope"),
        }
    }

    pub fn macros(meta: &CheckMeta, ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let apps = installed_apps();
        let installed: Vec<String> = apps.iter().map(|(a, _)| a.to_string()).collect();
        if apps.is_empty() {
            return Ok(evaluate(meta, &installed, &[], &Coverage::current_user_only()));
        }
        let (people, coverage) = crate::users::users(ctx.is_elevated);
        let read: Vec<UserMacros> =
            people.iter().filter_map(|u| Some(read_user(&u.name, u.sid.as_deref(), u.hive.as_ref()?, &apps))).collect();
        Ok(evaluate(meta, &installed, &read, &coverage))
    }
}

#[cfg(test)]
mod tests {
    use khandaq_core::Status;

    use super::*;

    fn meta() -> CheckMeta {
        checks().remove(0).meta().clone()
    }

    fn app(name: &str, block: Option<u32>, policy: Option<u32>, user: Option<u32>) -> AppMacros {
        AppMacros { app: name.into(), block_internet: block, vba_policy: policy, vba_user: user }
    }

    fn user(apps: Vec<AppMacros>, scan: Option<u32>) -> UserMacros {
        UserMacros { user: "bob".into(), sid: None, uses_office: true, apps, runtime_scan_scope: scan }
    }

    /// Full scan, 2026-11-09: `postgres` was told to fix Office macros.
    #[test]
    fn accounts_that_never_used_office_are_skipped() {
        let m = meta();
        let installed = vec!["Word".to_string()];
        let unset = user(vec![app("Word", None, None, None)], None);
        let service = UserMacros { user: "postgres".into(), uses_office: false, ..unset.clone() };
        let f = evaluate(&m, &installed, &[service.clone(), unset], &Coverage::current_user_only());
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].evidence["user"], "bob");

        let f = evaluate(&m, &installed, std::slice::from_ref(&service), &Coverage::current_user_only());
        assert_eq!((f.len(), f[0].status), (1, Status::NotApplicable));
        // A profile that went unread still counts.
        let gap = Coverage { all_users: true, hives_not_loaded: vec!["carol".into()], ..Default::default() };
        let f = evaluate(&m, &installed, &[service], &gap);
        assert_eq!(f.iter().map(|f| f.status).collect::<Vec<_>>(), [Status::NotApplicable, Status::Warn]);
    }

    #[test]
    fn enforced_policy_passes() {
        let m = meta();
        let u = user(vec![app("Word", Some(1), Some(4), None), app("Excel", Some(1), Some(3), Some(1))], None);
        let f = evaluate_user(&m, &u);
        assert_eq!(f.status, Status::Pass, "{}", f.summary);
        assert_eq!(f.evidence["subject"], r"bob\Office macros");
    }

    #[test]
    fn unmanaged_office_is_a_low_warning() {
        let m = meta();
        // Microsoft 365 out of the box: nothing set, Office's own default blocks internet macros.
        let f = evaluate_user(&m, &user(vec![app("Word", None, None, None), app("Excel", None, None, None)], None));
        assert_eq!((f.status, f.severity), (Status::Warn, Severity::Low));
        assert!(f.summary.contains("Office's default in Word, Excel"), "{}", f.summary);
        assert!(f.evidence["problems"].contains("users can turn macros on in Word, Excel"));
    }

    #[test]
    fn unsafe_settings_fail() {
        let m = meta();
        let s = |u: UserMacros| {
            let f = evaluate_user(&m, &u);
            (f.status, f.summary)
        };
        let (st, text) = s(user(vec![app("Word", Some(0), Some(4), None)], None));
        assert_eq!(st, Status::Fail);
        assert!(text.contains("allowed by policy in Word"));
        // The user's own "Enable all macros" counts when no policy overrides it.
        let (st, text) = s(user(vec![app("Excel", Some(1), None, Some(1))], None));
        assert_eq!(st, Status::Fail);
        assert!(text.contains("all macros are enabled in Excel"));
        assert_eq!(s(user(vec![app("Excel", Some(1), Some(4), Some(1))], None)).0, Status::Pass, "policy overrides the user");
        assert_eq!(s(user(vec![app("Word", Some(1), Some(4), None)], Some(0))).0, Status::Fail);
    }

    #[test]
    fn per_user_coverage() {
        let m = meta();
        let installed = vec!["Word".to_string()];
        assert_eq!(evaluate(&m, &[], &[], &Coverage::current_user_only())[0].status, Status::NotApplicable);
        assert_eq!(evaluate(&m, &installed, &[], &Coverage::current_user_only())[0].status, Status::Error);
        let ok = user(vec![app("Word", Some(1), Some(4), None)], None);
        let f = evaluate(&m, &installed, std::slice::from_ref(&ok), &Coverage::current_user_only());
        assert!(all_pass(&f));
        assert_eq!(f[0].evidence["scope"], "current user only");
        // Signed-out users are never a silent pass.
        let gap = Coverage { all_users: true, hives_not_loaded: vec!["carol".into()], ..Default::default() };
        let f = evaluate(&m, &installed, &[ok], &gap);
        assert_eq!(f[0].status, Status::Warn);
    }
}
