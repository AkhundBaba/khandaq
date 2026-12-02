//! Every place Al-Khandaq connects to, for Settings → Privacy and the first
//! run's "see every connection" (session 5B).
//!
//! The agent answers `connections` with the registry and what this machine's
//! configuration says about each entry. When it cannot answer (the service is
//! stopped, not installed yet, or too old to know the request), the app still
//! shows the list: the registry is compiled into the app too, so the person
//! can read where data would go before protection ever runs. Those states are
//! the defaults, and `live: false` says so.

use khandaq_core::privacy::connections;
use serde::Serialize;
use serde_json::Value;

use crate::client::ClientError;

#[derive(Debug, Serialize)]
pub struct Registry {
    /// The states come from the running agent (true), or are the defaults
    /// built into this app (false).
    pub live: bool,
    /// `Vec<khandaq_core::privacy::Connection>` as JSON.
    pub connections: Value,
}

/// The registry this app was built with, in its default states.
fn built_in() -> Value {
    serde_json::to_value(connections::connections()).unwrap_or_else(|_| Value::Array(Vec::new()))
}

/// The agent's answer when it gave a list, else the built-in registry.
pub fn registry(agent: Result<Value, ClientError>) -> Registry {
    match agent {
        Ok(list @ Value::Array(_)) => Registry { live: true, connections: list },
        Ok(_) | Err(_) => Registry { live: false, connections: built_in() },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn ids(v: &Value) -> Vec<String> {
        v.as_array().unwrap().iter().map(|c| c["id"].as_str().unwrap().to_owned()).collect()
    }

    #[test]
    fn the_agents_answer_is_passed_through() {
        let answer = json!([{ "id": "updates", "state": "off" }]);
        let r = registry(Ok(answer.clone()));
        assert!(r.live);
        assert_eq!(r.connections, answer);
    }

    #[test]
    fn without_the_agent_every_destination_is_still_listed() {
        for failure in [
            ClientError::Offline(std::io::Error::from(std::io::ErrorKind::NotFound)),
            ClientError::Agent("unknown request".into()),
            ClientError::OldAgent(1),
            ClientError::Timeout,
        ] {
            let r = registry(Err(failure));
            assert!(!r.live);
            let want: Vec<String> = connections::DESTINATIONS.iter().map(|d| d.id.to_owned()).collect();
            assert_eq!(ids(&r.connections), want);
        }
        // A reply that is not a list (an agent that answers something else).
        assert!(!registry(Ok(json!({ "queued": true }))).live);
    }

    /// The browser preview and the JS tests read `fixtures/connections.json`;
    /// it is the built-in registry. Regenerate with
    /// `KHANDAQ_BLESS=1 cargo test -p khandaq-app connections`.
    #[test]
    fn the_preview_fixture_is_the_registry() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/connections.json");
        let want = serde_json::to_string_pretty(&built_in()).unwrap() + "\n";
        if std::env::var_os("KHANDAQ_BLESS").is_some() {
            std::fs::write(&path, &want).unwrap();
        }
        let have = std::fs::read_to_string(&path).unwrap_or_default();
        // Each entry's "state" is this machine's live setting: it differs by
        // platform and with what other tests switch on, so it is not compared.
        let stateless = |text: &str| -> Value {
            let mut v: Value = serde_json::from_str(text).unwrap_or(Value::Null);
            for c in v.as_array_mut().into_iter().flatten() {
                if let Some(o) = c.as_object_mut() {
                    o.remove("state");
                }
            }
            v
        };
        assert!(stateless(&have) == stateless(&want), "{} is out of date: run with KHANDAQ_BLESS=1", path.display());
    }

    #[test]
    fn the_built_in_list_carries_what_the_screen_draws() {
        let r = registry(Err(ClientError::Timeout));
        for c in r.connections.as_array().unwrap() {
            for field in ["id", "hosts", "default_on", "machine_data", "switch", "state", "platforms"] {
                assert!(c.get(field).is_some(), "{} has no {field}", c["id"]);
            }
            // Nothing that sends data about this computer is on by default.
            if c["machine_data"] == json!(true) {
                assert_ne!(c["state"], json!("on"), "{} is on without anyone turning it on", c["id"]);
            }
        }
    }
}
