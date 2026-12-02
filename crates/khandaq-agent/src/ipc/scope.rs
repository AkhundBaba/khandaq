//! Per-user visibility of what IPC reads return.
//!
//! On a shared PC the agent sees every user's per-user state: which apps
//! used whose camera, microphone and location, per-user apps and browser
//! extensions, per-user registry settings, per-user update lists. An
//! administrator sees all of it. Anyone else sees system-wide items and
//! their own, never another person's.
//!
//! A finding belongs to a user when its evidence names one: `user_sid`
//! (exact match against the caller's SID) or, failing that, `user`
//! (account name, compared without the `DOMAIN\` part and ignoring case).
//! Everything else is system-wide. Checks that read per-user data set
//! `user` (and `user_sid` where they have it); see `khandaq_os::users`.

use khandaq_core::updates::PendingList;
use khandaq_core::{Finding, Report};

use crate::acl::Peer;

/// Who is asking, as far as visibility goes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Viewer {
    pub all: bool,
    sid: Option<String>,
    name: Option<String>,
}

/// `DOMAIN\user` or `user@domain` → `user`, lowercased.
fn bare(name: &str) -> String {
    let n = name.rsplit('\\').next().unwrap_or(name);
    n.split('@').next().unwrap_or(n).trim().to_lowercase()
}

impl Viewer {
    pub fn of(peer: &Peer) -> Self {
        Self {
            all: peer.admin,
            sid: peer.id.clone().filter(|id| id.starts_with("S-1-")),
            name: peer.account.as_deref().map(bare).filter(|n| !n.is_empty()),
        }
    }

    /// Whether this person may see an item owned by (`sid`, `user`).
    pub fn may_see(&self, sid: Option<&str>, user: Option<&str>) -> bool {
        if self.all {
            return true;
        }
        match (sid, user) {
            (None, None) => true,
            (Some(sid), _) if self.sid.is_some() => self.sid.as_deref().is_some_and(|me| me.eq_ignore_ascii_case(sid)),
            (_, Some(user)) => self.name.as_deref().is_some_and(|me| me == bare(user)),
            // A SID-only item and a caller whose SID is unknown: not theirs to see.
            (Some(_), None) => false,
        }
    }

    pub fn may_see_finding(&self, f: &Finding) -> bool {
        self.may_see(f.evidence.get("user_sid").map(String::as_str), f.evidence.get("user").map(String::as_str))
    }

    pub fn findings(&self, findings: &mut Vec<Finding>) {
        if !self.all {
            findings.retain(|f| self.may_see_finding(f));
        }
    }

    pub fn report(&self, report: &mut Report) {
        for run in &mut report.runs {
            self.findings(&mut run.findings);
        }
    }

    pub fn pending(&self, list: &mut PendingList) {
        if self.all {
            return;
        }
        list.items.retain(|i| self.may_see(None, i.user.as_deref()));
        list.sources.retain(|s| self.may_see(None, s.user.as_deref()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use khandaq_core::{Domain, Severity, Status};

    fn peer(account: &str, sid: Option<&str>, admin: bool) -> Peer {
        Peer { account: Some(account.into()), admin, same_account: false, id: sid.map(str::to_string) }
    }

    fn camera(user: Option<&str>, sid: Option<&str>) -> Finding {
        let mut f = Finding::new("dev.privacy.camera", Domain::Software, Severity::Medium, Status::Warn, "app used the camera");
        if let Some(u) = user {
            f = f.evidence("user", u);
        }
        if let Some(s) = sid {
            f = f.evidence("user_sid", s);
        }
        f
    }

    const AMR: &str = "S-1-5-21-1-2-3-1001";
    const BOB: &str = "S-1-5-21-1-2-3-1002";

    #[test]
    fn users_see_their_own_and_system_wide_items_only() {
        let amr = Viewer::of(&peer("PC\\amr", Some(AMR), false));
        let mut list = vec![
            camera(Some("amr"), Some(AMR)),
            camera(Some("bob"), Some(BOB)),
            camera(None, None),
            camera(Some("PC\\Amr"), None),
            camera(Some("bob"), None),
            camera(None, Some(BOB)),
            // A SID wins over a name that happens to match.
            camera(Some("amr"), Some(BOB)),
        ];
        amr.findings(&mut list);
        let kept: Vec<_> = list.iter().map(|f| (f.evidence.get("user").cloned(), f.evidence.get("user_sid").cloned())).collect();
        assert_eq!(kept, [(Some("amr".into()), Some(AMR.into())), (None, None), (Some("PC\\Amr".into()), None)]);
    }

    #[test]
    fn administrators_see_everything() {
        let admin = Viewer::of(&peer("PC\\admin", Some("S-1-5-21-1-2-3-500"), true));
        let mut list = vec![camera(Some("bob"), Some(BOB)), camera(None, Some(AMR))];
        admin.findings(&mut list);
        assert_eq!(list.len(), 2);
    }

    #[test]
    fn linux_callers_match_by_name() {
        let me = Viewer::of(&peer("amr", Some("uid:1000"), false));
        assert!(me.may_see(None, Some("amr")));
        assert!(!me.may_see(None, Some("bob")));
        // No SID to compare: an item known only by SID is not shown.
        assert!(!me.may_see(Some(BOB), None));
    }

    #[test]
    fn an_unknown_caller_sees_system_wide_items_only() {
        let nobody = Viewer::of(&Peer::default());
        assert!(nobody.may_see(None, None));
        assert!(!nobody.may_see(None, Some("amr")));
        assert!(!nobody.may_see(Some(AMR), Some("amr")));
    }

    #[test]
    fn pending_updates_are_filtered_per_profile() {
        use khandaq_core::updates::{PendingUpdate, Source};
        let item = |user: Option<&str>| PendingUpdate {
            user: user.map(str::to_string),
            ..serde_json::from_value(serde_json::json!({"source":"winget","id":"x","name":"x","from":"1","to":"2"})).unwrap()
        };
        let mut list = PendingList { items: vec![item(Some("PC\\amr")), item(Some("PC\\bob")), item(None)], ..Default::default() };
        Viewer::of(&peer("PC\\amr", Some(AMR), false)).pending(&mut list);
        assert_eq!(list.items.iter().map(|i| i.user.clone()).collect::<Vec<_>>(), [Some("PC\\amr".into()), None]);
        let _ = Source::Winget;
    }
}
