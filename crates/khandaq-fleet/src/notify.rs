//! Webhook notifications: a machine turned Critical, or stopped reporting.
//!
//! The body is `{"text": "..."}`, which Slack incoming webhooks and Teams
//! connector webhooks both display as is. Redirects are not followed.

use std::sync::Arc;
use std::time::Duration;

use serde::Serialize;

#[derive(Clone)]
pub struct Notifier {
    inner: Option<Arc<Inner>>,
}

struct Inner {
    url: String,
    agent: ureq::Agent,
}

#[derive(Debug, Serialize, PartialEq)]
pub struct Payload {
    pub text: String,
}

impl Notifier {
    pub fn disabled() -> Self {
        Self { inner: None }
    }

    /// `url` must be https.
    pub fn new(url: Option<String>) -> Result<Self, String> {
        let Some(url) = url.filter(|u| !u.trim().is_empty()) else { return Ok(Self::disabled()) };
        if !url.starts_with("https://") {
            return Err("webhook URL must start with https://".into());
        }
        // ring has no post-quantum key exchange; moving to aws-lc-rs is tracked separately (planned change)
        #[allow(deprecated)]
        let tls = ureq::tls::TlsConfig::builder()
            .provider(ureq::tls::TlsProvider::Rustls)
            .root_certs(ureq::tls::RootCerts::PlatformVerifier)
            .unversioned_rustls_crypto_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .build();
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .tls_config(tls)
            .timeout_global(Some(Duration::from_secs(15)))
            .max_redirects(0)
            .https_only(true)
            .user_agent(concat!("khandaq-fleet/", env!("CARGO_PKG_VERSION")))
            .build()
            .into();
        Ok(Self { inner: Some(Arc::new(Inner { url, agent })) })
    }

    pub fn enabled(&self) -> bool {
        self.inner.is_some()
    }

    /// Host part of the webhook URL, for the UI (never the full secret URL).
    pub fn target(&self) -> Option<String> {
        let url = &self.inner.as_ref()?.url;
        url.strip_prefix("https://").and_then(|r| r.split('/').next()).map(str::to_owned)
    }

    /// Sends one message. Returns whether it was delivered.
    pub async fn send(&self, text: String) -> bool {
        let Some(inner) = self.inner.clone() else { return false };
        let result = tokio::task::spawn_blocking(move || inner.agent.post(&inner.url).send_json(&Payload { text })).await;
        match result {
            Ok(Ok(_)) => true,
            Ok(Err(e)) => {
                tracing::warn!(error = %e, "webhook delivery failed");
                false
            }
            Err(e) => {
                tracing::warn!(error = %e, "webhook task failed");
                false
            }
        }
    }
}

pub fn critical_text(host: &str, score: u8, top: Option<&str>, link: Option<&str>) -> String {
    let mut s = format!("Al-Khandaq: {host} is now Critical ({score}/100).");
    if let Some(t) = top {
        s.push_str(&format!(" Worst problem: {t}."));
    }
    if let Some(l) = link {
        s.push_str(&format!(" {l}"));
    }
    s
}

pub fn stale_text(host: &str, last: &str, link: Option<&str>) -> String {
    let mut s = format!("Al-Khandaq: {host} stopped reporting. Last report {last} UTC; its state is unknown.");
    if let Some(l) = link {
        s.push_str(&format!(" {l}"));
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn payload_is_slack_and_teams_shape() {
        let p = Payload { text: critical_text("LAP-014", 38, Some("WinRAR is older than 7.13"), None) };
        assert_eq!(
            serde_json::to_string(&p).unwrap(),
            r#"{"text":"Al-Khandaq: LAP-014 is now Critical (38/100). Worst problem: WinRAR is older than 7.13."}"#
        );
    }

    #[test]
    fn rejects_plain_http() {
        assert!(Notifier::new(Some("http://hooks.example/x".into())).is_err());
        assert!(!Notifier::new(None).unwrap().enabled());
        assert_eq!(
            Notifier::new(Some("https://hooks.slack.com/services/T/B/X".into())).unwrap().target().as_deref(),
            Some("hooks.slack.com")
        );
    }
}
