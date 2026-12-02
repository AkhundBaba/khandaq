//! Removing a vulnerable driver's package from the driver store.
//!
//! Disabling the driver's service is an ordinary catalogue setting
//! (`win.driver_service_off`, journalled and undoable); this is the other
//! half: `pnputil /delete-driver <oemNN.inf> /uninstall`. It cannot be
//! undone from here (only the vendor's installer brings the package back),
//! so the plan says so, and the agent only plans it for a package the latest
//! `sw.drivers.vulnerable` finding named (see `actions::plan`).

use std::collections::BTreeMap;

use khandaq_core::remedies::{REMOVE_DRIVER_PACKAGE, is_oem_inf};
use khandaq_core::{
    Action, ActionMeta, ActionOutcome, ActionPlan, CheckContext, CheckError, Domain, ItemOutcome, PlanItem, Progress, Targets,
};
use khandaq_time::UtcTimestamp;

pub fn actions() -> Vec<Box<dyn Action>> {
    vec![Box::new(RemovePackage {
        meta: ActionMeta {
            id: REMOVE_DRIVER_PACKAGE,
            title: "Remove the driver package",
            domain: Domain::Software,
            targets: Targets::WINDOWS,
            description: "Removes one vulnerable driver's package from the Windows driver store with pnputil. This cannot be undone here; the program that installed it can add it back.",
            requires_admin: true,
            reversible: false,
        },
        store: Box::new(System),
    })]
}

/// What the action needs from the machine; a fake in tests.
trait Store: Send + Sync {
    fn exists(&self, inf: &str) -> bool;
    fn delete(&self, inf: &str) -> Result<String, String>;
}

struct System;

#[cfg(windows)]
impl Store for System {
    fn exists(&self, inf: &str) -> bool {
        crate::settings_win::driver_package_exists(inf)
    }
    fn delete(&self, inf: &str) -> Result<String, String> {
        crate::settings_win::delete_driver_package(inf)
    }
}

#[cfg(not(windows))]
impl Store for System {
    fn exists(&self, _: &str) -> bool {
        false
    }
    fn delete(&self, _: &str) -> Result<String, String> {
        Err("Windows only".into())
    }
}

struct RemovePackage {
    meta: ActionMeta,
    store: Box<dyn Store>,
}

fn inf_arg(args: &BTreeMap<String, String>) -> Result<&str, CheckError> {
    let inf = args.get("inf").map(String::as_str).ok_or_else(|| CheckError::Other("missing argument `inf`".into()))?;
    if is_oem_inf(inf) { Ok(inf) } else { Err(CheckError::Other("that is not a published driver package name (oemNN.inf)".into())) }
}

impl Action for RemovePackage {
    fn meta(&self) -> &ActionMeta {
        &self.meta
    }

    fn plan(&self, _ctx: &CheckContext, args: &BTreeMap<String, String>) -> Result<ActionPlan, CheckError> {
        let inf = inf_arg(args)?.to_ascii_lowercase();
        let present = self.store.exists(&inf);
        let items = if present {
            vec![PlanItem {
                name: inf.clone(),
                from: Some("in the driver store".into()),
                to: Some("removed (cannot be undone here)".into()),
            }]
        } else {
            Vec::new()
        };
        let summary = if present { format!("Remove driver package {inf}") } else { format!("Remove driver package {inf}: already gone") };
        let warnings = if present {
            vec![
                "This is permanent. Only the program that installed the driver can add it back; check that program (for example the ASUS app) first.".to_owned(),
                "Windows refuses if a device still uses the package; nothing is forced.".to_owned(),
            ]
        } else {
            Vec::new()
        };
        let preview = serde_json::json!([{ "change": format!("pnputil /delete-driver {inf} /uninstall"), "reboot": false }]).to_string();
        let args = BTreeMap::from([
            ("inf".to_owned(), inf),
            ("rescan".to_owned(), "sw.drivers.vulnerable".to_owned()),
            ("preview".to_owned(), preview),
        ]);
        Ok(ActionPlan {
            action_id: self.meta.id.into(),
            args,
            summary,
            items,
            reboot_may_be_required: false,
            warnings,
            planned_at: UtcTimestamp::now(),
        })
    }

    fn apply(
        &self,
        _ctx: &CheckContext,
        plan: &ActionPlan,
        approved_by: &str,
        progress: &dyn Fn(Progress),
        _cancelled: &dyn Fn() -> bool,
    ) -> Result<ActionOutcome, CheckError> {
        let started_at = UtcTimestamp::now();
        let inf = inf_arg(&plan.args)?.to_ascii_lowercase();
        let mut items = Vec::new();
        if !plan.items.is_empty() {
            progress(Progress { current: inf.clone(), done: 0, total: 1 });
            let r = self.store.delete(&inf);
            items.push(ItemOutcome { name: inf, succeeded: r.is_ok(), detail: Some(r.unwrap_or_else(|e| e)).filter(|d| !d.is_empty()) });
        }
        Ok(ActionOutcome {
            action_id: self.meta.id.into(),
            status: ActionOutcome::status_from(&items),
            started_at,
            finished_at: UtcTimestamp::now(),
            items,
            reboot_required: false,
            approved_by: approved_by.into(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use khandaq_core::OutcomeStatus;
    use std::sync::Mutex;

    #[derive(Default)]
    struct Fake {
        present: bool,
        refuse: bool,
        deleted: Mutex<Vec<String>>,
    }

    impl Store for std::sync::Arc<Fake> {
        fn exists(&self, _: &str) -> bool {
            self.present
        }
        fn delete(&self, inf: &str) -> Result<String, String> {
            self.deleted.lock().unwrap().push(inf.into());
            if self.refuse { Err("in use".into()) } else { Ok("Driver package deleted successfully.".into()) }
        }
    }

    fn action(f: &std::sync::Arc<Fake>) -> RemovePackage {
        RemovePackage { meta: actions()[0].meta().clone(), store: Box::new(f.clone()) }
    }

    fn ctx() -> CheckContext {
        CheckContext { is_elevated: true, platform: khandaq_core::PlatformInfo::detect() }
    }

    fn args(inf: &str) -> BTreeMap<String, String> {
        BTreeMap::from([("inf".to_owned(), inf.to_owned())])
    }

    #[test]
    fn plans_and_applies_one_package_only() {
        let fake = std::sync::Arc::new(Fake { present: true, ..Fake::default() });
        let a = action(&fake);
        let plan = a.plan(&ctx(), &args("OEM276.inf")).unwrap();
        assert_eq!(plan.items.len(), 1);
        assert!(plan.args["preview"].contains("pnputil /delete-driver oem276.inf /uninstall"));
        assert!(plan.warnings[0].contains("permanent"));
        assert!(!a.meta().reversible);
        assert!(fake.deleted.lock().unwrap().is_empty(), "planning changes nothing");
        let out = a.apply(&ctx(), &plan, "PC\\admin", &|_| {}, &|| false).unwrap();
        assert_eq!(out.status, OutcomeStatus::Succeeded);
        assert_eq!(*fake.deleted.lock().unwrap(), vec!["oem276.inf"]);
    }

    #[test]
    fn refuses_other_names_and_reports_failures() {
        let fake = std::sync::Arc::new(Fake { present: true, refuse: true, ..Fake::default() });
        let a = action(&fake);
        for bad in ["acpi.inf", "oem1.inf /force", "..\\oem1.inf", "", "oem.inf"] {
            assert!(a.plan(&ctx(), &args(bad)).is_err(), "{bad}");
        }
        let mut tampered = a.plan(&ctx(), &args("oem5.inf")).unwrap();
        tampered.args.insert("inf".into(), "tcpip.inf".into());
        assert!(a.apply(&ctx(), &tampered, "x", &|_| {}, &|| false).is_err());
        let plan = a.plan(&ctx(), &args("oem5.inf")).unwrap();
        let out = a.apply(&ctx(), &plan, "x", &|_| {}, &|| false).unwrap();
        assert_eq!(out.status, OutcomeStatus::Failed);
        assert_eq!(out.items[0].detail.as_deref(), Some("in use"));
    }

    #[test]
    fn nothing_to_do_when_already_gone() {
        let fake = std::sync::Arc::new(Fake::default());
        let a = action(&fake);
        let plan = a.plan(&ctx(), &args("oem9.inf")).unwrap();
        assert!(plan.items.is_empty());
        assert!(a.apply(&ctx(), &plan, "x", &|_| {}, &|| false).unwrap().items.is_empty());
        assert!(fake.deleted.lock().unwrap().is_empty());
    }
}
