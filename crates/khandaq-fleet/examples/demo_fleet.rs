//! Local demo: starts the server with `--dev` TLS and fills it with a small
//! fleet through the real agent reporter, for screenshots and UI work.
//!
//! ```text
//! KQ_DEMO_PASSWORD='a long demo password' cargo run -p khandaq-fleet --example demo_fleet -- 8443 <data-dir>
//! ```
//!
//! LAP-003 carries a real `khandaq scan --json` from a Windows 11 laptop
//! (tests/fixtures/scan-windows.json). The other machines are that scan or a
//! small synthetic one with plausible changes. History is made by uploading
//! several reports and then moving their timestamps back a day each.

use std::collections::HashMap;
use std::path::PathBuf;

use khandaq_core::ipc::Acceptance;
use khandaq_core::{
    ActionOutcome, CheckRun, Domain, Edition, Finding, ItemOutcome, OsFamily, OutcomeStatus, PlatformInfo, Report, Severity, Status,
};
use khandaq_fleet::{auth, db, server, util};
use khandaq_fleet_client::{FleetClient, FleetConfig, Trust};
use khandaq_time::{Duration, UtcTimestamp};

const FIXTURE: &str = include_str!("../tests/fixtures/scan-windows.json");

fn set(r: &mut Report, id: &str, title: &str, findings: Vec<Finding>) {
    r.runs.retain(|x| x.check_id != id);
    r.runs.push(CheckRun { check_id: id.into(), title: title.into(), duration_ms: 12, findings });
}

fn f(id: &str, d: Domain, sev: Severity, st: Status, s: &str) -> Finding {
    Finding::new(id, d, sev, st, s)
}

fn windows(name: &str, version: &str, edition: Edition) -> PlatformInfo {
    PlatformInfo {
        family: OsFamily::Windows,
        edition,
        name: name.into(),
        version: version.into(),
        build: Some(20348),
        distro: None,
        wsl: false,
    }
}

fn ubuntu(version: &str) -> PlatformInfo {
    PlatformInfo {
        family: OsFamily::Linux,
        edition: Edition::Server,
        name: format!("Ubuntu {version} LTS"),
        version: version.into(),
        build: None,
        distro: Some("ubuntu".into()),
        wsl: false,
    }
}

fn base() -> Report {
    serde_json::from_str(FIXTURE).expect("fixture parses")
}

fn winrar(r: &mut Report) {
    set(
        r,
        "sw.vuln.kev",
        "Known exploited vulnerabilities",
        vec![f(
            "sw.vuln.kev",
            Domain::Software,
            Severity::Critical,
            Status::Fail,
            "WinRAR 7.01 is older than 7.13, the first version fixing actively exploited flaws (CVE-2025-8088)",
        )],
    );
}

/// A small Ubuntu server report: a passing check per layer plus `extra`.
fn linux(version: &str, extra: Vec<(&str, &str, Finding)>) -> Report {
    let mut r = base();
    r.platform = ubuntu(version);
    r.elevated = true;
    r.runs.clear();
    let pass = [
        ("hw.secureboot.enabled", "Secure Boot", Domain::Hardware, "Secure Boot is on"),
        ("hw.cpu.microcode", "CPU microcode", Domain::Hardware, "CPU vulnerabilities are mitigated"),
        ("os.updates.unattended", "Unattended upgrades", Domain::Os, "Unattended security upgrades are on"),
        ("os.ssh.root_login", "SSH root login", Domain::Os, "SSH does not allow root password login"),
        ("os.apparmor.enabled", "AppArmor", Domain::Os, "AppArmor is enforcing"),
        ("sw.apt.security", "Security updates (apt)", Domain::Software, "No security updates pending"),
        ("sw.eol", "End-of-life software", Domain::Software, "No end-of-life software found"),
        ("net.firewall.active", "Firewall", Domain::Network, "ufw is active"),
        ("net.ports.listening", "Listening network services", Domain::Network, "Only SSH and HTTPS listen"),
    ];
    for (id, title, d, s) in pass {
        set(&mut r, id, title, vec![f(id, d, Severity::Medium, Status::Pass, s)]);
    }
    for (id, title, finding) in extra {
        set(&mut r, id, title, vec![finding]);
    }
    r
}

struct Demo {
    url: String,
    fingerprint: String,
    state_root: PathBuf,
}

impl Demo {
    /// Enrolls (once) and uploads; a fresh client per upload so each one is sent.
    fn upload(&self, host: &str, token: &str, r: &Report, acc: Vec<Acceptance>, events: Vec<Finding>, audit: Vec<ActionOutcome>) -> String {
        let state = self.state_root.join(host);
        let mut c = FleetClient::new(FleetConfig::new(&self.url, &state).trust(Trust::Fingerprint(self.fingerprint.clone()))).unwrap();
        c.ensure_enrolled(Some(token), host, &r.platform, "0.1.0").unwrap();
        let mut u = c.upload_for(r.clone(), acc, events, audit).unwrap();
        u.hostname = host.into();
        c.submit(u).unwrap();
        c.credentials().unwrap().machine_id.clone()
    }
}

/// Spreads a machine's reports over the last days, newest today, and dates
/// "first seen" by the first report that had each problem.
fn backdate(db: &db::Db, machine: &str, last_age: Duration) {
    db.with(|c| {
        let ids: Vec<i64> = {
            let mut st = c.prepare("SELECT id FROM reports WHERE machine_id = ?1 ORDER BY id")?;
            st.query_map([machine], |r| r.get(0))?.collect::<Result<_, _>>()?
        };
        let n = ids.len() as i64;
        let now = UtcTimestamp::now() - last_age;
        for (i, id) in ids.iter().enumerate() {
            let at = now - Duration::days(n - 1 - i as i64) - Duration::minutes(7 * (n - 1 - i as i64));
            c.execute("UPDATE reports SET received_at = ?2, started_at = ?2 WHERE id = ?1", rusqlite::params![id, db::ts(at)])?;
        }
        c.execute("UPDATE machines SET last_seen = (SELECT MAX(received_at) FROM reports WHERE machine_id = ?1) WHERE id = ?1", [machine])?;
        let summaries = db::report_summaries(c, machine, UtcTimestamp::now() - Duration::days(400))?;
        let mut first: HashMap<String, i64> = HashMap::new();
        for s in &summaries {
            for p in &s.problems {
                first.entry(p.key.clone()).or_insert(db::ts(s.received_at));
            }
        }
        for (k, t) in first {
            c.execute(
                "UPDATE first_seen SET first_seen = ?3 WHERE machine_id = ?1 AND problem_key = ?2",
                rusqlite::params![machine, k, t - 86_400 * 3],
            )?;
        }
        Ok(())
    })
    .unwrap();
}

fn main() {
    let mut args = std::env::args().skip(1);
    let port: u16 = args.next().and_then(|p| p.parse().ok()).unwrap_or(8443);
    let data: PathBuf = args.next().map(PathBuf::from).unwrap_or_else(|| std::env::temp_dir().join("khandaq-fleet-demo"));
    let password = std::env::var("KQ_DEMO_PASSWORD").expect("set KQ_DEMO_PASSWORD (12+ characters)");
    tracing_subscriber::fmt().with_env_filter("info").init();
    let _ = std::fs::remove_file(data.join("fleet.sqlite3"));
    let _ = std::fs::remove_dir_all(data.join("agents"));

    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async move {
        let running = server::start(server::ServerOptions {
            listen: format!("127.0.0.1:{port}").parse().unwrap(),
            data_dir: data.clone(),
            tls: server::TlsSource::Dev,
            webhook_url: None,
            public_url: Some(format!("https://localhost:{port}")),
            report_interval_secs: 900,
        })
        .await
        .unwrap();
        let db = running.state.db.clone();
        let now = UtcTimestamp::now();
        db.with(|c| {
            db::create_admin(c, "amr", &auth::hash_password(&password).unwrap(), now)?;
            Ok(())
        })
        .unwrap();
        let token = util::random_token(auth::ENROLL_TOKEN_PREFIX, 32);
        db.with(|c| {
            db::create_token(c, &util::sha256_hex(&token), "Demo fleet", 50, now + Duration::days(7), "amr", now - Duration::days(30))
        })
        .unwrap();
        let spare = util::random_token(auth::ENROLL_TOKEN_PREFIX, 32);
        db.with(|c| db::create_token(c, &util::sha256_hex(&spare), "Finance laptops", 5, now + Duration::hours(20), "amr", now)).unwrap();

        let demo =
            Demo { url: format!("https://127.0.0.1:{port}"), fingerprint: running.fingerprint.clone(), state_root: data.join("agents") };
        let fp = running.fingerprint.clone();
        let db2 = db.clone();
        tokio::task::spawn_blocking(move || seed(&demo, &db2, &token)).await.unwrap();
        tracing::info!(url = %format!("https://localhost:{port}"), sha256 = %fp, "demo fleet ready; sign in as amr");
        tokio::signal::ctrl_c().await.unwrap();
        running.shutdown();
    });
}

fn seed(d: &Demo, db: &db::Db, token: &str) {
    let owner = |id: &str, o: &str| db.with(|c| db::set_owner(c, id, Some(o))).unwrap();
    let today = UtcTimestamp::now();
    let amr_accepts = |check: &str, days: i64| Acceptance {
        check_id: check.into(),
        subject: None,
        by: "Amr".into(),
        at: today - Duration::days(days),
        note: None,
        review_on: khandaq_time::date(2026, 11, 12),
    };

    // LAP-003: the real scan, plus an approved fix in its audit log.
    let real = base();
    let audit = vec![ActionOutcome {
        action_id: "sw.package.upgrade".into(),
        status: OutcomeStatus::Succeeded,
        started_at: today - Duration::hours(3),
        finished_at: today - Duration::hours(3) + Duration::minutes(4),
        items: vec![
            ItemOutcome { name: "WinRAR 7.01 → 7.13".into(), succeeded: true, detail: None },
            ItemOutcome { name: "7-Zip 24.07 → 25.01".into(), succeeded: true, detail: None },
        ],
        reboot_required: false,
        approved_by: "Amr".into(),
    }];
    let mut before = real.clone();
    winrar(&mut before);
    d.upload("LAP-003", token, &before, vec![], vec![], vec![]);
    let id = d.upload("LAP-003", token, &real, vec![], vec![], audit);
    backdate(db, &id, Duration::minutes(6));
    owner(&id, "Amr");

    // Two laptops with the same critical WinRAR flaw.
    for (host, who, age) in [("LAP-014", "Lina M.", 12), ("LAP-021", "Omar S.", 41)] {
        let mut r = base();
        winrar(&mut r);
        let id = d.upload(host, token, &r, vec![], vec![], vec![]);
        backdate(db, &id, Duration::minutes(age));
        owner(&id, who);
    }

    // SRV-DC01: a week of history ending with Print Spooler started.
    let mut dc = base();
    dc.platform = windows("Windows Server 2022 Datacenter", "21H2", Edition::DomainController);
    dc.elevated = true;
    dc.runs.retain(|r| {
        r.findings.iter().all(|f| f.status != Status::Error) && !r.check_id.starts_with("sw.") && !r.check_id.starts_with("net.wifi")
    });
    let ntlm = f("os.auth.ntlmv1", Domain::Os, Severity::High, Status::Fail, "NTLMv1 is allowed for sign-in");
    let netbios = f("os.hardening.netbios", Domain::Os, Severity::Low, Status::Warn, "NetBIOS over TCP/IP is active on 1 interface");
    let rdp = f(
        "net.firewall.rdp_public",
        Domain::Network,
        Severity::Medium,
        Status::Warn,
        "Remote Desktop (tcp/3389) is open on the Public profile",
    );
    let defender = f("os.defender.signatures", Domain::Os, Severity::Medium, Status::Warn, "Defender signatures are more than 3 days old");
    let spooler = f("os.services.spooler_dc", Domain::Os, Severity::High, Status::Fail, "Print Spooler is running on a domain controller");
    let pass = |id: &str, d: Domain, s: &str| f(id, d, Severity::High, Status::Pass, s);
    let day = |extra: &[&Finding]| {
        let mut r = dc.clone();
        set(&mut r, "os.auth.ntlmv1", "NTLM version", vec![ntlm.clone()]);
        set(&mut r, "os.hardening.netbios", "NetBIOS over TCP/IP", vec![netbios.clone()]);
        set(
            &mut r,
            "net.firewall.rdp_public",
            "Remote Desktop on public networks",
            vec![pass("net.firewall.rdp_public", Domain::Network, "Remote Desktop is closed on the Public profile")],
        );
        set(
            &mut r,
            "os.defender.signatures",
            "Defender signatures",
            vec![pass("os.defender.signatures", Domain::Os, "Defender signatures are current")],
        );
        set(
            &mut r,
            "os.services.spooler_dc",
            "Print Spooler on domain controllers",
            vec![pass("os.services.spooler_dc", Domain::Os, "Print Spooler is stopped")],
        );
        for e in extra {
            let title = r.runs.iter().find(|x| x.check_id == e.check_id).map(|x| x.title.clone()).unwrap_or_default();
            set(&mut r, &e.check_id, &title, vec![(*e).clone()]);
        }
        r
    };
    let acc = vec![amr_accepts("os.hardening.netbios", 19)];
    let event = f("os.services.spooler_dc", Domain::Os, Severity::High, Status::Fail, "Print Spooler service started");
    let days = [day(&[]), day(&[]), day(&[&rdp]), day(&[&rdp, &defender]), day(&[&rdp]), day(&[&rdp]), day(&[&rdp, &spooler])];
    let mut id = String::new();
    for (i, r) in days.iter().enumerate() {
        let events = if i == days.len() - 1 { vec![event.clone()] } else { vec![] };
        id = d.upload("SRV-DC01", token, r, acc.clone(), events, vec![]);
    }
    backdate(db, &id, Duration::minutes(4));
    owner(&id, "IT Ops");

    // LAP-009: Windows 10, out of support.
    let mut w10 = base();
    w10.platform = windows("Windows 10 Pro", "22H2", Edition::Workstation);
    set(
        &mut w10,
        "os.support.eol",
        "Operating system support",
        vec![f("os.support.eol", Domain::Os, Severity::High, Status::Fail, "Windows 10 no longer gets security updates")],
    );
    let id = d.upload("LAP-009", token, &w10, vec![], vec![], vec![]);
    backdate(db, &id, Duration::hours(2));
    owner(&id, "Hana R.");

    // Ubuntu servers.
    let ssh = f(
        "sw.apt.security",
        Domain::Software,
        Severity::High,
        Status::Fail,
        "OpenSSH security update pending (openssh-server 1:9.6p1-3ubuntu13.5 → 13.8)",
    );
    let web = linux("24.04", vec![("sw.apt.security", "Security updates (apt)", ssh.clone())]);
    let id = d.upload("UBU-WEB02", token, &web, vec![], vec![], vec![]);
    backdate(db, &id, Duration::minutes(22));
    owner(&id, "Web team");
    let ufw = f("net.firewall.active", Domain::Network, Severity::Medium, Status::Warn, "Firewall inactive (ufw)");
    let dbs = linux("22.04", vec![("net.firewall.active", "Firewall", ufw), ("sw.apt.security", "Security updates (apt)", ssh)]);
    let id = d.upload("UBU-DB01", token, &dbs, vec![], vec![], vec![]);
    backdate(db, &id, Duration::minutes(9));
    owner(&id, "Web team");
    let clean = linux("24.04", vec![]);
    let id = d.upload("UBU-CI03", token, &clean, vec![], vec![], vec![]);
    backdate(db, &id, Duration::minutes(3));
    owner(&id, "Platform team");

    // SRV-FILE01: last report 26 hours ago, so it shows as not reporting.
    let mut file = dc.clone();
    file.platform = windows("Windows Server 2022 Standard", "21H2", Edition::Server);
    let id = d.upload("SRV-FILE01", token, &file, vec![], vec![], vec![]);
    backdate(db, &id, Duration::hours(26));
    owner(&id, "IT Ops");
}
