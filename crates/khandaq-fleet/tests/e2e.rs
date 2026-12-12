//! End to end: the real server (in-process, `--dev` TLS) and the real agent
//! reporter library, talking HTTPS with the server certificate pinned.

use std::sync::Arc;

use khandaq_core::Report;
use khandaq_fleet::{auth, db, i18n, server, util};
use khandaq_fleet_client::{FleetClient, FleetConfig, FleetError, SubmitOutcome, Trust};
use khandaq_fleet_proto::Command;
use khandaq_time::{Duration, UtcTimestamp};

const FIXTURE: &str = include_str!("fixtures/scan-windows.json");
const PASSWORD: &str = "a long test password";

struct Fixture {
    _dir: tempfile::TempDir,
    running: khandaq_fleet::Running,
    url: String,
}

async fn start() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let running = server::start(server::ServerOptions {
        listen: "127.0.0.1:0".parse().unwrap(),
        data_dir: dir.path().join("data"),
        tls: server::TlsSource::Dev,
        webhook_url: None,
        public_url: None,
        report_interval_secs: 900,
    })
    .await
    .unwrap();
    let url = format!("https://127.0.0.1:{}", running.addr.port());
    running.state.db.with(|c| db::create_admin(c, "amr", &auth::hash_password(PASSWORD).unwrap(), UtcTimestamp::now())).unwrap();
    Fixture { _dir: dir, running, url }
}

/// Creates an enrollment token directly in the database.
fn token(f: &Fixture, uses: i64, hours: i64) -> String {
    let t = util::random_token(auth::ENROLL_TOKEN_PREFIX, 32);
    let hash = util::sha256_hex(&t);
    let now = UtcTimestamp::now();
    f.running.state.db.with(|c| db::create_token(c, &hash, "test", uses, now + Duration::hours(hours), "test", now)).unwrap();
    t
}

fn client(f: &Fixture, state: &std::path::Path) -> FleetClient {
    FleetClient::new(FleetConfig::new(&f.url, state).trust(Trust::Fingerprint(f.running.fingerprint.clone()))).unwrap()
}

fn report() -> Report {
    serde_json::from_str(FIXTURE).unwrap()
}

/// A browser stand-in: trusts only the dev certificate, no redirects, keeps cookies by hand.
struct Browser {
    agent: ureq::Agent,
    base: String,
    cookies: Vec<(String, String)>,
}

impl Browser {
    fn new(f: &Fixture, dir: &std::path::Path) -> Self {
        let pem = std::fs::read(dir.join("data").join("dev-cert.pem")).unwrap();
        let cert = ureq::tls::Certificate::from_pem(&pem).unwrap();
        // ring has no post-quantum key exchange; moving to aws-lc-rs is tracked separately (planned change)
        #[allow(deprecated)]
        let tls = ureq::tls::TlsConfig::builder()
            .provider(ureq::tls::TlsProvider::Rustls)
            .root_certs(ureq::tls::RootCerts::new_with_certs(&[cert]))
            .unversioned_rustls_crypto_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .build();
        let agent = ureq::Agent::config_builder().tls_config(tls).max_redirects(0).http_status_as_error(false).build().into();
        Self { agent, base: f.url.clone(), cookies: Vec::new() }
    }

    fn cookie_header(&self) -> String {
        self.cookies.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join("; ")
    }

    fn absorb(&mut self, resp: &ureq::http::Response<ureq::Body>) {
        for v in resp.headers().get_all("set-cookie") {
            let first = v.to_str().unwrap().split(';').next().unwrap();
            let (k, val) = first.split_once('=').unwrap();
            self.cookies.retain(|(n, _)| n != k);
            if !val.is_empty() {
                self.cookies.push((k.to_owned(), val.to_owned()));
            }
        }
    }

    fn get(&mut self, path: &str) -> (u16, String) {
        let mut resp = self.agent.get(format!("{}{path}", self.base)).header("cookie", self.cookie_header()).call().unwrap();
        self.absorb(&resp);
        (resp.status().as_u16(), resp.body_mut().read_to_string().unwrap())
    }

    fn get_lang(&mut self, path: &str, accept_language: &str) -> (u16, String) {
        let mut resp = self
            .agent
            .get(format!("{}{path}", self.base))
            .header("cookie", self.cookie_header())
            .header("accept-language", accept_language)
            .call()
            .unwrap();
        self.absorb(&resp);
        (resp.status().as_u16(), resp.body_mut().read_to_string().unwrap())
    }

    fn post(&mut self, path: &str, form: &[(&str, &str)], extra: Option<(&str, &str)>) -> (u16, Option<String>) {
        let mut req = self.agent.post(format!("{}{path}", self.base)).header("cookie", self.cookie_header());
        if let Some((k, v)) = extra {
            req = req.header(k, v);
        }
        let resp = req.send_form(form.iter().copied()).unwrap();
        self.absorb(&resp);
        let loc = resp.headers().get("location").map(|v| v.to_str().unwrap().to_owned());
        (resp.status().as_u16(), loc)
    }

    fn sign_in(&mut self, password: &str) -> u16 {
        let (_, html) = self.get("/login");
        let csrf = hidden_csrf(&html);
        self.post("/login", &[("csrf", &csrf), ("username", "amr"), ("password", password)], None).0
    }
}

fn hidden_csrf(html: &str) -> String {
    let start = html.find("name=\"csrf\" value=\"").expect("csrf field") + "name=\"csrf\" value=\"".len();
    html[start..].split('"').next().unwrap().to_owned()
}

#[tokio::test(flavor = "multi_thread")]
async fn agent_enrolls_uploads_and_appears_in_overview() {
    let f = start().await;
    let tok = token(&f, 1, 1);
    let state = tempfile::tempdir().unwrap();
    let state_path = state.path().to_owned();
    let url = f.url.clone();
    let fp = f.running.fingerprint.clone();

    // Agent side: enroll with the pinned certificate, upload the real scan.
    let (machine_id, host) = {
        let f_url = url.clone();
        tokio::task::spawn_blocking(move || {
            let mut c = FleetClient::new(FleetConfig::new(&f_url, &state_path).trust(Trust::Fingerprint(fp))).unwrap();
            let r = report();
            c.ensure_enrolled(Some(&tok), &khandaq_fleet_client::host_name(), &r.platform, "0.1.0").unwrap();
            let id = c.credentials().unwrap().machine_id.clone();
            let upload = c.upload_for(r, vec![], vec![], vec![]).unwrap();
            let host = upload.hostname.clone();
            assert_eq!(c.submit(upload).unwrap(), SubmitOutcome::Sent);
            assert_eq!(c.queue_len(), 0);
            (id, host)
        })
        .await
        .unwrap()
    };

    // Stored report and score history.
    let expected = khandaq_fleet::model::rescore(report(), &[]).score;
    let m = f.running.state.db.with(|c| db::machine(c, &machine_id)).unwrap().unwrap();
    assert_eq!(m.score, Some(expected.value));
    assert_eq!(m.verdict, Some(expected.verdict));
    let history = f.running.state.db.with(|c| db::report_summaries(c, &machine_id, UtcTimestamp::now() - Duration::days(1))).unwrap();
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].score, expected.value);
    assert!(!history[0].problems.is_empty());

    // Admin side: sign in through the real form and read the overview.
    let dir = f._dir.path().to_owned();
    let (overview, detail) = {
        let mut b = Browser::new(&f, &dir);
        tokio::task::spawn_blocking(move || {
            assert_eq!(b.sign_in(PASSWORD), 303);
            let (status, overview) = b.get("/");
            assert_eq!(status, 200);
            let (_, detail) = b.get(&format!("/machines/{machine_id}"));
            (overview, detail)
        })
        .await
        .unwrap()
    };
    assert!(overview.contains(&host), "overview lists the machine");
    assert!(overview.contains(&format!("/machines/{}", m.id)));
    assert!(detail.contains("Score, last 7 days"));
    assert!(detail.contains(&expected.value.to_string()));
    f.running.shutdown();
}

#[tokio::test(flavor = "multi_thread")]
async fn tokens_keys_and_commands_are_enforced() {
    let f = start().await;
    let single = token(&f, 1, 1);
    let expired = token(&f, 5, 1);
    f.running
        .state
        .db
        .with(|c| c.execute("UPDATE enroll_tokens SET expires_at = 0 WHERE token_hash = ?1", [util::sha256_hex(&expired)]))
        .unwrap();
    let (a, b, cdir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let mut ca = client(&f, a.path());
    let mut cb = client(&f, b.path());
    let mut cc = client(&f, cdir.path());
    let db = f.running.state.db.clone();

    tokio::task::spawn_blocking(move || {
        let r = report();
        // Single use: the second machine is refused.
        ca.enroll(&single, "LAP-001", &r.platform, "0.1.0").unwrap();
        assert!(matches!(cb.enroll(&single, "LAP-002", &r.platform, "0.1.0"), Err(FleetError::Unauthorized(_))));
        // Expired token.
        assert!(matches!(cc.enroll(&expired, "LAP-003", &r.platform, "0.1.0"), Err(FleetError::Unauthorized(_))));
        // A made-up key is refused; so is an upload for another machine id.
        let mut forged = ca.upload_for(r.clone(), vec![], vec![], vec![]).unwrap();
        forged.machine_id = "m_0000000000000000".into();
        // 403: the key does not belong to that machine.
        assert!(matches!(ca.submit(forged), Err(FleetError::Unauthorized(_))));
        let stored: i64 = db.with(|c| c.query_row("SELECT COUNT(*) FROM reports", [], |r| r.get(0))).unwrap();
        assert_eq!(stored, 0);

        // Commands round trip.
        let id = ca.credentials().unwrap().machine_id.clone();
        db.with(|c| db::queue_command(c, &id, &Command::ScanNow, "amr", UtcTimestamp::now())).unwrap();
        let cmds = ca.poll_commands().unwrap();
        assert_eq!(cmds.len(), 1);
        assert_eq!(cmds[0].command, Command::ScanNow);
        ca.ack(&cmds[0].id, true, None).unwrap();
        assert!(ca.poll_commands().unwrap().is_empty());

        // Revoked key: the agent is told to stop.
        db.with(|c| db::revoke_machine(c, &id, UtcTimestamp::now())).unwrap();
        assert!(matches!(ca.poll_commands(), Err(FleetError::Unauthorized(_))));
    })
    .await
    .unwrap();

    // Bad bearer formats never reach the database.
    let dir = f._dir.path().to_owned();
    let br = Browser::new(&f, &dir);
    tokio::task::spawn_blocking(move || {
        let resp = br.agent.get(format!("{}/api/v1/commands", br.base)).header("authorization", "Bearer kqm_nope").call().unwrap();
        assert_eq!(resp.status().as_u16(), 401);
    })
    .await
    .unwrap();
    f.running.shutdown();
}

#[tokio::test(flavor = "multi_thread")]
async fn admin_forms_need_csrf_and_a_session() {
    let f = start().await;
    let dir = f._dir.path().to_owned();
    let mut b = Browser::new(&f, &dir);
    let db = f.running.state.db.clone();
    tokio::task::spawn_blocking(move || {
        // Not signed in: pages redirect to the sign-in form.
        assert_eq!(b.get("/").0, 303);
        // Wrong password, then the right one.
        assert_eq!(b.sign_in("wrong password here"), 401);
        assert_eq!(b.sign_in(PASSWORD), 303);
        let (_, html) = b.get("/tokens");
        let csrf = hidden_csrf(&html);

        // Missing or wrong CSRF token: refused, nothing created.
        let form = [("csrf", "kqc_wrong"), ("label", "x"), ("uses", "1"), ("hours", "1")];
        assert_eq!(b.post("/tokens", &form, None).0, 403);
        // Right token but the browser says cross-site: refused.
        let form = [("csrf", csrf.as_str()), ("label", "x"), ("uses", "1"), ("hours", "1")];
        assert_eq!(b.post("/tokens", &form, Some(("sec-fetch-site", "cross-site"))).0, 403);
        assert!(db.with(|c| db::list_tokens(c)).unwrap().is_empty());

        // Valid: created, and the secret is shown once.
        let form = [("csrf", csrf.as_str()), ("label", "Finance laptops"), ("uses", "3"), ("hours", "24")];
        assert_eq!(b.post("/tokens", &form, None).0, 200);
        let tokens = db.with(|c| db::list_tokens(c)).unwrap();
        assert_eq!((tokens.len(), tokens[0].max_uses), (1, 3));

        // Security headers on every page.
        let resp = b.agent.get(format!("{}/tokens", b.base)).header("cookie", b.cookie_header()).call().unwrap();
        let csp = resp.headers().get("content-security-policy").unwrap().to_str().unwrap();
        assert!(csp.contains("default-src 'none'") && !csp.contains("unsafe-inline"));

        // Sign out ends the session.
        assert_eq!(b.post("/logout", &[("csrf", &csrf)], None).0, 303);
        assert_eq!(b.get("/").0, 303);
    })
    .await
    .unwrap();
    f.running.shutdown();
}

#[tokio::test(flavor = "multi_thread")]
async fn language_follows_the_browser_until_chosen_and_then_persists() {
    let f = start().await;
    let dir = f._dir.path().to_owned();
    let mut b = Browser::new(&f, &dir);
    let db = f.running.state.db.clone();
    tokio::task::spawn_blocking(move || {
        // Sign-in page: Accept-Language decides, and dir follows.
        let (_, ps) = b.get_lang("/login", "ps-AF,ps;q=0.9,en;q=0.5");
        assert!(ps.contains(r#"<html lang="ps" dir="rtl">"#));
        assert!(ps.contains("د آخند بابا محصول"));
        let (_, fa) = b.get_lang("/login", "prs-AF, en;q=0.4");
        assert!(fa.contains(r#"<html lang="fa-AF" dir="rtl">"#));
        assert!(fa.contains("محصولی از آخند بابا"));
        let (_, en) = b.get_lang("/login", "de-DE,de;q=0.9");
        assert!(en.contains(r#"<html lang="en" dir="ltr">"#));
        assert!(en.contains("A product of Akhund Baba"));
        // An explicit pick on the sign-in page wins over the browser.
        let (_, picked) = b.get_lang("/login?lang=fa-AF", "en");
        assert!(picked.contains(r#"lang="fa-AF" dir="rtl""#));

        // Signed in with no choice yet: the console follows the browser too.
        assert_eq!(b.sign_in(PASSWORD), 303);
        let (_, overview) = b.get_lang("/", "fa-AF");
        assert!(overview.contains(r#"<html lang="fa-AF" dir="rtl">"#));
        assert!(overview.contains("<footer") && overview.contains("© ۲۰۲۶ آخند بابا"));

        // Choose Pashto on the account page.
        let (_, account) = b.get("/account");
        let csrf = hidden_csrf(&account);
        assert_eq!(b.post("/account/language", &[("csrf", "kqc_wrong"), ("lang", "ps")], None).0, 403);
        assert_eq!(b.post("/account/language", &[("csrf", &csrf), ("lang", "xx")], None).0, 422);
        let (status, loc) = b.post("/account/language", &[("csrf", &csrf), ("lang", "ps")], None);
        assert_eq!((status, loc.as_deref()), (303, Some("/account?done=language")));
        assert_eq!(db.with(|c| db::admin_lang(c, "amr")).unwrap().as_deref(), Some("ps"));

        // The choice beats an English browser, and survives signing out and in.
        let (_, overview) = b.get_lang("/", "en-US,en");
        assert!(overview.contains(r#"<html lang="ps" dir="rtl">"#));
        // Read from the table, so a wording change cannot break the test.
        assert!(overview.contains(i18n::Lang::Ps.t("nav.overview")));
        assert_eq!(b.post("/logout", &[("csrf", &csrf)], None).0, 303);
        assert_eq!(b.sign_in(PASSWORD), 303);
        let (_, tokens) = b.get_lang("/tokens", "en-US,en");
        assert!(tokens.contains(r#"<html lang="ps" dir="rtl">"#));
        assert!(tokens.contains("د آخند بابا محصول"));
    })
    .await
    .unwrap();
    f.running.shutdown();
}
