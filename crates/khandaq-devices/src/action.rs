//! Fixes: block/allow an app's camera, microphone or location access, block
//! or allow USB storage, and remove a Bluetooth pairing. Each plans first
//! (read-only) and applies only what the plan lists.

use std::collections::BTreeMap;

use khandaq_core::{
    Action, ActionMeta, ActionOutcome, ActionPlan, CheckContext, CheckError, Domain, ItemOutcome, PlanItem, Progress, Targets,
};
use khandaq_time::UtcTimestamp;

use crate::bluetooth::normalise_address;
use crate::privacy::{self, Capability};
use crate::{linux, win};

pub(crate) fn all() -> Vec<Box<dyn Action>> {
    vec![
        Box::new(AppConsent {
            meta: ActionMeta {
                id: "hw.privacy.block_app",
                title: "Block this app's access",
                domain: Domain::Hardware,
                targets: Targets::ALL,
                description: "Sets the app's camera, microphone or location permission to Deny for the user. \
                              Undo with hw.privacy.allow_app. Not supported on Ubuntu.",
                requires_admin: false,
                reversible: true,
            },
            value: "Deny",
        }),
        Box::new(AppConsent {
            meta: ActionMeta {
                id: "hw.privacy.allow_app",
                title: "Allow this app's access again",
                domain: Domain::Hardware,
                targets: Targets::ALL,
                description: "Sets the app's camera, microphone or location permission back to Allow. Not supported on Ubuntu.",
                requires_admin: false,
                reversible: true,
            },
            value: "Allow",
        }),
        Box::new(StoragePolicy {
            meta: ActionMeta {
                id: "hw.usb.block_storage",
                title: "Block USB storage",
                domain: Domain::Hardware,
                targets: Targets::WINDOWS,
                description: "Sets the RemovableStorageDevices Deny_All policy so USB drives cannot be opened. \
                              Undo with hw.usb.allow_storage.",
                requires_admin: true,
                reversible: true,
            },
            block: true,
        }),
        Box::new(StoragePolicy {
            meta: ActionMeta {
                id: "hw.usb.allow_storage",
                title: "Allow USB storage again",
                domain: Domain::Hardware,
                targets: Targets::WINDOWS,
                description: "Removes the RemovableStorageDevices Deny_All policy.",
                requires_admin: true,
                reversible: true,
            },
            block: false,
        }),
        Box::new(RemoveBluetooth {
            meta: ActionMeta {
                id: "hw.bluetooth.remove_device",
                title: "Remove Bluetooth pairing",
                domain: Domain::Hardware,
                targets: Targets::ALL,
                description: "Unpairs a Bluetooth device (BluetoothRemoveDevice on Windows, bluetoothctl on Ubuntu). \
                              Pairing again needs the device in hand.",
                requires_admin: false,
                reversible: false,
            },
        }),
    ]
}

fn arg<'a>(args: &'a BTreeMap<String, String>, name: &str) -> Result<&'a str, CheckError> {
    args.get(name)
        .map(String::as_str)
        .filter(|v| !v.trim().is_empty())
        .ok_or_else(|| CheckError::Other(format!("missing argument `{name}`")))
}

fn plan(meta: &ActionMeta, args: &BTreeMap<String, String>, summary: String, items: Vec<PlanItem>, warnings: Vec<String>) -> ActionPlan {
    ActionPlan {
        action_id: meta.id.to_string(),
        args: args.clone(),
        summary,
        items,
        reboot_may_be_required: false,
        warnings,
        planned_at: UtcTimestamp::now(),
    }
}

/// Runs each plan item through `f`, honouring cancellation and reporting progress.
fn apply_items(
    meta: &ActionMeta,
    plan: &ActionPlan,
    approved_by: &str,
    progress: &dyn Fn(Progress),
    cancelled: &dyn Fn() -> bool,
    mut f: impl FnMut(&PlanItem) -> Result<(), String>,
) -> ActionOutcome {
    let started_at = UtcTimestamp::now();
    let mut items = Vec::new();
    let mut was_cancelled = false;
    for (i, item) in plan.items.iter().enumerate() {
        if cancelled() {
            was_cancelled = true;
            break;
        }
        progress(Progress { current: item.name.clone(), done: i, total: plan.items.len() });
        let r = f(item);
        items.push(ItemOutcome { name: item.name.clone(), succeeded: r.is_ok(), detail: r.err() });
    }
    ActionOutcome {
        action_id: meta.id.to_string(),
        status: if was_cancelled { khandaq_core::OutcomeStatus::Cancelled } else { ActionOutcome::status_from(&items) },
        started_at,
        finished_at: UtcTimestamp::now(),
        items,
        reboot_required: false,
        approved_by: approved_by.to_string(),
    }
}

/// Sets the per-app ConsentStore `Value`.
struct AppConsent {
    meta: ActionMeta,
    value: &'static str,
}

impl Action for AppConsent {
    fn meta(&self) -> &ActionMeta {
        &self.meta
    }

    fn plan(&self, ctx: &CheckContext, args: &BTreeMap<String, String>) -> Result<ActionPlan, CheckError> {
        if !cfg!(windows) || ctx.platform.is_linux() {
            return Err(CheckError::Other(
                "Not supported on Ubuntu: Linux has no per-app camera/microphone permission store. Close the app, \
                 or remove the user from the `video` group to deny all camera access."
                    .into(),
            ));
        }
        let cap_arg = arg(args, "capability")?;
        let cap = Capability::parse(cap_arg).ok_or_else(|| CheckError::Other(format!("unknown capability `{cap_arg}`")))?;
        let app = arg(args, "app")?;
        let sid = args.get("user_sid").map(String::as_str);
        let current = win::app_value(cap, app, sid)?;
        let display = if app.contains('#') {
            privacy::file_name(&privacy::decode_nonpackaged(app)).to_string()
        } else {
            privacy::package_display_name(app)
        };
        let verb = if self.value == "Deny" { "Block" } else { "Allow" };
        let already = current.as_deref().is_some_and(|c| c.eq_ignore_ascii_case(self.value));

        let mut warnings = Vec::new();
        if app.contains('#') {
            warnings.push(format!(
                "{display} is a desktop app. Windows enforces a per-app setting for desktop apps only on recent \
                 Windows 11 builds; elsewhere turn off \"Let desktop apps access your {}\" to stop it.",
                cap.label()
            ));
        }
        if !win::can_set_app_value(cap, app, sid) {
            warnings.push("This setting belongs to another user: changing it needs administrator rights.".into());
        }
        let items = if already {
            Vec::new()
        } else {
            vec![PlanItem {
                name: format!("{display} · {}", cap.label()),
                from: Some(current.unwrap_or_else(|| "Allow (not set)".into())),
                to: Some(self.value.to_string()),
            }]
        };
        let summary = if already {
            format!("{display} is already set to {} for the {}", self.value, cap.label())
        } else {
            format!("{verb} {display} from using the {}", cap.label())
        };
        Ok(plan(&self.meta, args, summary, items, warnings))
    }

    fn apply(
        &self,
        _ctx: &CheckContext,
        plan: &ActionPlan,
        approved_by: &str,
        progress: &dyn Fn(Progress),
        cancelled: &dyn Fn() -> bool,
    ) -> Result<ActionOutcome, CheckError> {
        let cap = Capability::parse(arg(&plan.args, "capability")?).ok_or_else(|| CheckError::Other("bad capability".into()))?;
        let app = arg(&plan.args, "app")?.to_string();
        let sid = plan.args.get("user_sid").cloned();
        Ok(apply_items(&self.meta, plan, approved_by, progress, cancelled, |_| {
            win::set_app_value(cap, &app, sid.as_deref(), self.value).map_err(|e| e.to_string())
        }))
    }
}

/// Sets or removes `RemovableStorageDevices\Deny_All`.
struct StoragePolicy {
    meta: ActionMeta,
    block: bool,
}

const POLICY_ITEM: &str = "Removable storage policy (Deny_All)";

impl Action for StoragePolicy {
    fn meta(&self) -> &ActionMeta {
        &self.meta
    }

    fn plan(&self, ctx: &CheckContext, args: &BTreeMap<String, String>) -> Result<ActionPlan, CheckError> {
        if !cfg!(windows) {
            return Err(CheckError::Other("Windows only".into()));
        }
        let current = win::deny_all();
        let label = |v: Option<u32>| match v {
            Some(1) => "1 (USB storage blocked)".to_string(),
            Some(v) => format!("{v} (allowed)"),
            None => "not set (allowed)".to_string(),
        };
        let (target, done) = if self.block { (Some(1), current == Some(1)) } else { (None, current != Some(1)) };
        let items = if done {
            Vec::new()
        } else {
            vec![PlanItem { name: POLICY_ITEM.into(), from: Some(label(current)), to: Some(label(target)) }]
        };
        let mut warnings = vec![
            "Applies to drives connected after the change; unplug and reconnect drives that are already connected.".to_string(),
            "A domain Group Policy may overwrite this setting at the next refresh.".to_string(),
        ];
        if !ctx.is_elevated {
            warnings.push("Needs administrator rights.".into());
        }
        let summary = match (self.block, done) {
            (true, true) => "USB storage is already blocked".to_string(),
            (true, false) => "Block USB drives on this PC".to_string(),
            (false, true) => "USB storage is not blocked by this policy".to_string(),
            (false, false) => "Allow USB drives on this PC again".to_string(),
        };
        Ok(plan(&self.meta, args, summary, items, warnings))
    }

    fn apply(
        &self,
        ctx: &CheckContext,
        plan: &ActionPlan,
        approved_by: &str,
        progress: &dyn Fn(Progress),
        cancelled: &dyn Fn() -> bool,
    ) -> Result<ActionOutcome, CheckError> {
        if !ctx.is_elevated {
            return Err(CheckError::Other("Blocking USB storage needs administrator rights".into()));
        }
        let value = if self.block { Some(1) } else { None };
        Ok(apply_items(&self.meta, plan, approved_by, progress, cancelled, |_| win::set_deny_all(value).map_err(|e| e.to_string())))
    }
}

struct RemoveBluetooth {
    meta: ActionMeta,
}

fn manual_steps(name: &str) -> String {
    if cfg!(windows) {
        format!("Manual: Settings > Bluetooth & devices > Devices > {name} > ⋯ > Remove device.")
    } else {
        format!("Manual: Settings > Bluetooth > {name} > Remove Device, or `bluetoothctl remove <address>`.")
    }
}

impl Action for RemoveBluetooth {
    fn meta(&self) -> &ActionMeta {
        &self.meta
    }

    fn plan(&self, _ctx: &CheckContext, args: &BTreeMap<String, String>) -> Result<ActionPlan, CheckError> {
        let raw = arg(args, "address")?;
        let address = normalise_address(raw).ok_or_else(|| CheckError::Other(format!("not a Bluetooth address: {raw}")))?;
        let (_, paired) = if cfg!(windows) { win::bluetooth()? } else { linux::bluetooth()? };
        let Some(device) = paired.iter().find(|d| d.address == address) else {
            let mut args = args.clone();
            args.insert("address".into(), address.clone());
            return Ok(plan(&self.meta, &args, format!("{address} is not paired"), Vec::new(), Vec::new()));
        };
        let name = device.name.clone().unwrap_or_else(|| format!("Unknown device {address}"));
        let mut warnings = vec![manual_steps(&name)];
        if cfg!(windows) && device.low_energy {
            warnings.insert(
                0,
                "This is a Bluetooth Low Energy device; the Win32 API may not remove it. If it fails, use the manual steps.".into(),
            );
        }
        let mut args = args.clone();
        args.insert("address".into(), address.clone());
        let items = vec![PlanItem { name: format!("{name} ({address})"), from: Some("paired".into()), to: Some("removed".into()) }];
        Ok(plan(&self.meta, &args, format!("Remove the pairing with {name}"), items, warnings))
    }

    fn apply(
        &self,
        _ctx: &CheckContext,
        plan: &ActionPlan,
        approved_by: &str,
        progress: &dyn Fn(Progress),
        cancelled: &dyn Fn() -> bool,
    ) -> Result<ActionOutcome, CheckError> {
        let address = arg(&plan.args, "address")?.to_string();
        Ok(apply_items(&self.meta, plan, approved_by, progress, cancelled, |item| {
            let r = if cfg!(windows) { win::remove_device(&address) } else { linux::remove_device(&address) };
            r.map_err(|e| format!("{e}. {}", manual_steps(&item.name)))
        }))
    }
}

#[cfg(test)]
mod tests {
    use khandaq_core::{Edition, OsFamily, PlatformInfo};

    use super::*;

    fn ctx(family: OsFamily) -> CheckContext {
        CheckContext {
            is_elevated: false,
            platform: PlatformInfo {
                family,
                edition: Edition::Workstation,
                name: String::new(),
                version: String::new(),
                build: None,
                distro: None,
                wsl: false,
            },
        }
    }

    fn action(id: &str) -> Box<dyn Action> {
        all().into_iter().find(|a| a.meta().id == id).unwrap()
    }

    #[test]
    fn block_app_validates_arguments() {
        let a = action("hw.privacy.block_app");
        let mut args = BTreeMap::new();
        if cfg!(windows) {
            assert!(a.plan(&ctx(OsFamily::Windows), &args).is_err());
            args.insert("capability".into(), "contacts".into());
            args.insert("app".into(), "x".into());
            assert!(a.plan(&ctx(OsFamily::Windows), &args).unwrap_err().to_string().contains("unknown capability"));
            args.insert("capability".into(), "microphone".into());
            args.insert("app".into(), "Not.A.Real.Package_0000000000000".into());
            assert!(a.plan(&ctx(OsFamily::Windows), &args).unwrap_err().to_string().contains("no microphone entry"));
        }
        let e = a.plan(&ctx(OsFamily::Linux), &args).unwrap_err().to_string();
        assert!(e.contains("Not supported on Ubuntu"), "{e}");
    }

    #[test]
    fn apply_items_reports_cancel_and_failures() {
        let meta = action("hw.usb.block_storage").meta().clone();
        let items = vec![PlanItem { name: "a".into(), from: None, to: None }, PlanItem { name: "b".into(), from: None, to: None }];
        let p = plan(&meta, &BTreeMap::new(), "s".into(), items, Vec::new());
        let o = apply_items(&meta, &p, "amr", &|_| {}, &|| false, |i| if i.name == "a" { Ok(()) } else { Err("no".into()) });
        assert_eq!(o.status, khandaq_core::OutcomeStatus::Partial);
        assert_eq!(o.items[1].detail.as_deref(), Some("no"));
        let o = apply_items(&meta, &p, "amr", &|_| {}, &|| true, |_| Ok(()));
        assert_eq!(o.status, khandaq_core::OutcomeStatus::Cancelled);
    }

    #[test]
    fn storage_and_bluetooth_plans_are_read_only() {
        if cfg!(windows) {
            let p = action("hw.usb.block_storage").plan(&ctx(OsFamily::Windows), &BTreeMap::new()).unwrap();
            assert!(p.warnings.iter().any(|w| w.contains("administrator")));
        }
        let mut args = BTreeMap::new();
        args.insert("address".into(), "zz".into());
        assert!(action("hw.bluetooth.remove_device").plan(&ctx(OsFamily::Windows), &args).is_err());
    }
}
