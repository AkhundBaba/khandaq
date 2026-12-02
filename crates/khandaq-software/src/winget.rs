//! `sw.winget.upgrades` (best-effort): programs with an update available
//! according to `winget upgrade`. The table is read with
//! [`khandaq_core::winget`], which works in any display language; output it
//! cannot read is reported as `Error`, not guessed at.

use std::path::PathBuf;
use std::process::Command;
use std::time::Duration;

use khandaq_core::winget::{self as table, Listing, RawList, Upgrade};
use khandaq_core::{Check, CheckContext, CheckError, CheckMeta, Domain, Finding, Severity};

/// A cold winget refreshes its source cache first, which took about 23 s on
/// a fast link. Kept under [`CHECK_TIMEOUT`], this check's own runner limit,
/// so a slow refresh gives winget's own error rather than "took too long".
const TIMEOUT: Duration = Duration::from_secs(35);
/// The per-check runner limit for the two checks that wait on winget
/// (this one and `os.update.pending`), above the runner's default 30 s.
pub const CHECK_TIMEOUT: Duration = Duration::from_secs(60);

/// The signature-checked `winget.exe` of App Installer under
/// `%ProgramFiles%\WindowsApps`. A bare `winget` would be looked up through
/// `PATH`, where any user-writable folder could plant one that runs as SYSTEM.
fn winget_exe() -> Result<Option<PathBuf>, String> {
    #[cfg(windows)]
    return khandaq_core::safe::windows::winget_path();
    #[cfg(not(windows))]
    Ok(None)
}

/// Arguments for listing upgrades, the same as khandaq-patch's so the output
/// can be shared. As SYSTEM only machine-wide installs are listed: per-user
/// installs belong to someone else's profile.
fn list_args(as_system: bool) -> Vec<&'static str> {
    let mut args = table::LIST_ARGS.to_vec();
    if as_system {
        args.extend(["--scope", "machine"]);
    }
    args
}

fn as_system() -> bool {
    #[cfg(windows)]
    return khandaq_core::safe::windows::is_local_system();
    #[cfg(not(windows))]
    false
}

/// Runs winget with a time limit, once per scan for both update checks.
/// `Ok(None)` when winget is not installed.
fn run_winget() -> Listing {
    khandaq_core::runner::shared(table::SHARED_KEY, || {
        let listing = (|| {
            let Some(exe) = winget_exe()? else { return Ok(None) };
            let mut command = Command::new(&exe);
            command.args(list_args(as_system()));
            Ok(crate::process::output_with_code(&mut command, table::wait_for(table::last_good_key(as_system()), TIMEOUT))?
                .map(|(code, stdout)| RawList::new(code, stdout)))
        })();
        // A timeout or failure shows the last good list, marked stale, not a vanished finding.
        table::remember(table::last_good_key(as_system()), listing)
    })
}

pub struct WingetUpgrades {
    meta: CheckMeta,
}

impl WingetUpgrades {
    pub fn new() -> Self {
        Self {
            meta: CheckMeta {
                id: "sw.winget.upgrades",
                title: "Available app updates (winget)",
                domain: Domain::Software,
                targets: khandaq_core::Targets::WINDOWS,
                severity: Severity::Low,
                description: "Best-effort: counts installed programs that winget can update.",
                requires_admin: false,
                // Rescanned after every app update the agent installs.
                interval: Duration::from_secs(24 * 60 * 60),
            },
        }
    }

    /// No signed winget.exe found. As the service (LocalSystem) that is not
    /// "not applicable": App Installer is a per-user package that may not be
    /// provisioned machine-wide, so app updates go unchecked.
    fn absent(&self, as_system: bool) -> Finding {
        if as_system {
            self.meta
                .error("winget is not available to the service account (LocalSystem), so app updates were not checked")
                .key("sum.sw.winget.upgrades.no_winget_system", &[])
                .evidence("reason", "winget_not_provisioned_for_system")
                .remediation(
                    "Install or update App Installer for all users (Microsoft Store or `Add-AppxProvisionedPackage`), \
                     or run Al-Khandaq's scan as a signed-in user.",
                )
        } else {
            self.meta.not_applicable("winget is not available for this account").key("sum.sw.winget.upgrades.no_winget", &[])
        }
    }

    /// The count only: the list itself is the agent's `pending_updates`.
    /// A note (severity Info), not a problem: `os.update.pending` reports the
    /// same winget list with its fix, and one list is one problem (launch
    /// audit S3: the same 32 updates were listed twice).
    fn finding(&self, upgrades: &[Upgrade]) -> Finding {
        if upgrades.is_empty() {
            return self.meta.pass("winget reports no available updates").key("sum.sw.winget.upgrades.none", &[]);
        }
        let mut f = self
            .meta
            .warn(format!(
                "{} {} updates available",
                khandaq_core::count(upgrades.len(), "installed program", "installed programs"),
                khandaq_core::plural(upgrades.len(), "has", "have")
            ))
            .key("sum.sw.winget.upgrades.available", &[("n", &upgrades.len().to_string())])
            .evidence("count", upgrades.len())
            .evidence("subject", "winget")
            .evidence("counted_in", "os.update.pending")
            .remediation("Open Updates in Al-Khandaq to install them, or run `winget upgrade --all`.");
        f.severity = Severity::Info;
        f
    }

    /// [`Self::finding`] for a listing that may be the last good one: the
    /// finding keeps its text (so it is not a new problem) and says in the
    /// evidence that winget did not answer this time. The summary names it
    /// only when the list is empty, where "nothing waiting" would mislead.
    fn finding_of(&self, t: &table::Table) -> Finding {
        let mut f = self.finding(&t.upgrades);
        if let Some(secs) = t.stale_secs {
            f = f.evidence("stale", "true").evidence("listed_secs_ago", secs);
            if let Some(why) = &t.stale_why {
                f = f.evidence("winget_error", why);
            }
            if t.upgrades.is_empty() {
                f.summary = format!(
                    "winget reports no available updates ({})",
                    khandaq_core::lastgood::stale_note(std::time::Duration::from_secs(secs), "winget did not answer this time")
                );
            }
        }
        f
    }
}

impl Check for WingetUpgrades {
    fn meta(&self) -> &CheckMeta {
        &self.meta
    }

    fn timeout(&self) -> Option<Duration> {
        Some(CHECK_TIMEOUT)
    }

    fn run(&self, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        if !cfg!(windows) {
            return Ok(vec![self.meta.not_applicable("Windows-only check").key("sum.common.windows_only", &[])]);
        }
        let raw = match run_winget() {
            Ok(Some(raw)) => raw,
            Ok(None) => return Ok(vec![self.absent(as_system())]),
            Err(err) => {
                return Ok(vec![
                    self.meta
                        .error(format!("Could not run winget: {err}"))
                        .key("sum.sw.winget.upgrades.run_failed", &[("error", &err.to_string())]),
                ]);
            }
        };
        Ok(vec![match table::read(&raw) {
            Ok(t) if as_system() => {
                self.finding_of(&t).evidence("scope", "machine-wide installs only; per-user installs are not checked from the service")
            }
            Ok(t) => self.finding_of(&t),
            Err(e) => self
                .meta
                .error(format!("Could not read winget's list: {e}"))
                .key("sum.sw.winget.upgrades.parse_failed", &[("error", &e.to_string())]),
        }])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn up(id: &str) -> Upgrade {
        Upgrade { name: id.into(), id: id.into(), installed: "1".into(), available: "2".into(), source: String::new() }
    }

    /// The finding carries the count only; the Updates screen gets the list
    /// from `pending_updates` (it used to parse ids out of this evidence).
    #[test]
    fn finding_has_a_count_and_no_per_app_evidence() {
        let f = WingetUpgrades::new().finding(&[up("Git.Git"), up("7zip.7zip")]);
        assert_eq!(f.evidence.len(), 3, "the count, the subject and where it is counted; no per-app list");
        assert_eq!(f.evidence["count"], "2");
        // Launch audit S3: os.update.pending lists the same updates as the problem; this is a note.
        assert_eq!((f.status, f.severity), (khandaq_core::Status::Warn, Severity::Info));
        assert!(!f.counts_as_problem());
        assert_eq!(WingetUpgrades::new().finding(&[]).status, khandaq_core::Status::Pass);
    }

    /// Second re-review: winget missing for the LocalSystem service read as
    /// NotApplicable, hiding that app updates were never checked.
    #[test]
    fn winget_missing_for_the_service_is_an_error() {
        let c = WingetUpgrades::new();
        let f = c.absent(true);
        assert_eq!(f.status, khandaq_core::Status::Error);
        assert_eq!(f.evidence["reason"], "winget_not_provisioned_for_system");
        assert_eq!(c.absent(false).status, khandaq_core::Status::NotApplicable);
    }

    /// Second re-review: a cold winget source refresh (about 23 s) came close
    /// to the 25 s inner limit and the runner's 30 s one.
    #[test]
    fn winget_gets_time_to_refresh_its_source() {
        let c = WingetUpgrades::new();
        assert_eq!(c.timeout(), Some(CHECK_TIMEOUT));
        assert!(CHECK_TIMEOUT > khandaq_core::runner::CHECK_TIMEOUT);
        assert!(TIMEOUT >= Duration::from_secs(35) && TIMEOUT < CHECK_TIMEOUT);
    }

    #[test]
    fn lists_the_winget_source_and_machine_scope_as_system() {
        assert!(!list_args(false).contains(&"--scope"));
        assert!(list_args(true).ends_with(&["--scope", "machine"]));
        assert!(list_args(false).windows(2).any(|w| w == ["--source", "winget"]));
    }

    /// Regression for P0-4: winget is never run by bare name (a PATH lookup).
    #[test]
    #[cfg(windows)]
    fn winget_is_an_absolute_signed_path() {
        if let Some(exe) = winget_exe().unwrap() {
            assert!(exe.is_absolute());
            assert!(exe.to_string_lossy().contains(r"\WindowsApps\Microsoft.DesktopAppInstaller_"));
        }
    }
}
