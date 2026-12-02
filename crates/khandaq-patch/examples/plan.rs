//! Prints the plans (never applies them) and the pending-updates check:
//! `cargo run -p khandaq-patch --example plan [os|sw|check] [key=value…]`.

use std::collections::BTreeMap;

use khandaq_core::CheckContext;

fn main() {
    let ctx = CheckContext::detect();
    let mut argv = std::env::args().skip(1);
    let which = argv.next().unwrap_or_else(|| "os".into());
    let args: BTreeMap<String, String> = argv.filter_map(|a| a.split_once('=').map(|(k, v)| (k.to_string(), v.to_string()))).collect();
    if which == "check" {
        for c in khandaq_patch::checks() {
            println!("{}", serde_json::to_string_pretty(&c.run(&ctx).unwrap()).unwrap());
        }
        return;
    }
    let id = if which == "sw" { "sw.package.upgrade" } else { "os.update.install" };
    let action = khandaq_patch::actions().into_iter().find(|a| a.meta().id == id).unwrap();
    match action.plan(&ctx, &args) {
        Ok(mut plan) => {
            plan.args.remove(khandaq_patch::update::ITEMS_ARG);
            println!("{}", serde_json::to_string_pretty(&plan).unwrap());
        }
        Err(e) => eprintln!("plan failed: {e}"),
    }
}
