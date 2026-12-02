-- khandaq.db as Al-Khandaq 1.0.0-rc.1 left it: the rc.1 schema (git show
-- v1.0.0-rc.1:crates/khandaq-agent/src/{store,history,profiles}.rs), no
-- user_version, auto_vacuum off, and rows in every table. Read by
-- db::tests::an_rc1_file_upgrades_without_losing_rows. Never edit: add a
-- fixture for the next release instead.
PRAGMA journal_mode = WAL;
CREATE TABLE IF NOT EXISTS events (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    observed_at TEXT    NOT NULL,
    monitor_id  TEXT    NOT NULL,
    severity    TEXT    NOT NULL,
    status      TEXT    NOT NULL,
    summary     TEXT    NOT NULL,
    finding     TEXT    NOT NULL
);
CREATE INDEX IF NOT EXISTS events_observed_at ON events(observed_at);
CREATE TABLE IF NOT EXISTS audit_log (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id      TEXT    NOT NULL UNIQUE,
    action_id   TEXT    NOT NULL,
    approved_by TEXT    NOT NULL,
    plan        TEXT    NOT NULL,
    state       TEXT    NOT NULL,
    status      TEXT,
    started_at  TEXT    NOT NULL,
    finished_at TEXT,
    outcome     TEXT
);
CREATE TABLE IF NOT EXISTS acceptances (
    check_id    TEXT    NOT NULL,
    subject     TEXT    NOT NULL,
    by          TEXT    NOT NULL,
    at          TEXT    NOT NULL,
    note        TEXT,
    review_on   TEXT,
    PRIMARY KEY (check_id, subject)
);
CREATE TABLE IF NOT EXISTS baselines (
    check_id    TEXT    PRIMARY KEY,
    baseline    TEXT    NOT NULL
);
CREATE TABLE IF NOT EXISTS runs (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    started_at  TEXT    NOT NULL,
    duration_ms INTEGER NOT NULL,
    kind        TEXT    NOT NULL,
    checks_run  INTEGER NOT NULL,
    score       INTEGER NOT NULL,
    verdict     TEXT    NOT NULL,
    failed      INTEGER NOT NULL,
    warnings    INTEGER NOT NULL,
    passed      INTEGER NOT NULL,
    unknown     INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS runs_started_at ON runs(started_at);
CREATE TABLE IF NOT EXISTS findings (
    id          INTEGER PRIMARY KEY,
    run_id      INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    check_id    TEXT    NOT NULL,
    fingerprint TEXT    NOT NULL,
    domain      TEXT    NOT NULL,
    severity    TEXT    NOT NULL,
    status      TEXT    NOT NULL,
    summary     TEXT    NOT NULL,
    remediation TEXT,
    evidence    TEXT    NOT NULL,
    observed_at TEXT    NOT NULL
);
CREATE INDEX IF NOT EXISTS findings_run ON findings(run_id);
CREATE INDEX IF NOT EXISTS findings_check_run ON findings(check_id, run_id);
CREATE TABLE IF NOT EXISTS profile_runs (
    id             TEXT PRIMARY KEY,
    applied_at     TEXT NOT NULL,
    run            TEXT NOT NULL,
    rolled_back_at TEXT
);

INSERT INTO events (observed_at, monitor_id, severity, status, summary, finding) VALUES
 ('2026-11-02T08:00:00.000Z', 'os.defender.tamper', 'high', 'fail', 'Tamper protection turned off',
  '{"check_id":"os.defender.tamper","domain":"os","severity":"high","status":"fail","summary":"Tamper protection turned off","evidence":{},"observed_at":"2026-11-02T08:00:00Z"}'),
 ('2026-11-02T09:00:00.000Z', 'net.listen.new', 'medium', 'warn', 'New listening port 8080 (python.exe)',
  '{"check_id":"net.listen.new","domain":"network","severity":"medium","status":"warn","summary":"New listening port 8080 (python.exe)","evidence":{"subject":"8080/tcp"},"observed_at":"2026-11-02T09:00:00Z"}');

INSERT INTO audit_log (run_id, action_id, approved_by, plan, state, status, started_at, finished_at, outcome) VALUES
 ('9f3c2a7e5b1d4c6a8e0f2b4d6a8c0e1f', 'os.smb1.disable', 'DESKTOP\amr',
  '{"action_id":"os.smb1.disable","args":{},"summary":"Turn off SMBv1","items":[{"name":"SMBv1","from":"on","to":"off"}],"reboot_may_be_required":true,"planned_at":"2026-11-02T10:00:00Z"}',
  'finished', 'succeeded', '2026-11-02T10:00:05.000Z', '2026-11-02T10:00:09.000Z',
  '{"action_id":"os.smb1.disable","status":"succeeded","started_at":"2026-11-02T10:00:05Z","finished_at":"2026-11-02T10:00:09Z","items":[{"name":"SMBv1","succeeded":true}],"reboot_required":true,"approved_by":"DESKTOP\\amr"}');

INSERT INTO acceptances (check_id, subject, by, at, note, review_on) VALUES
 ('sw.remote.installed', 'TeamViewer', 'DESKTOP\amr', '2026-11-02T11:00:00.000Z', 'IT support tool', NULL);

INSERT INTO baselines (check_id, baseline) VALUES
 ('os.firewall', '{"check_id":"os.firewall","digest":"3f1a","summary":"Firewall on for all profiles","at":"2026-11-01T12:00:00Z","regressed":false}');

INSERT INTO runs (started_at, duration_ms, kind, checks_run, score, verdict, failed, warnings, passed, unknown) VALUES
 ('2026-11-02T07:55:00.000Z', 41000, 'startup', 2, 88, 'at_risk', 1, 1, 0, 0),
 ('2026-11-02T08:10:00.000Z', 900, 'scheduled', 1, 88, 'at_risk', 1, 0, 0, 0);

INSERT INTO findings (run_id, check_id, fingerprint, domain, severity, status, summary, remediation, evidence, observed_at) VALUES
 (1, 'os.smb1', 'os.smb1|fail|SMBv1 is on', 'os', 'high', 'fail', 'SMBv1 is on', 'Turn off SMBv1', '{}', '2026-11-02T07:55:10.000Z'),
 (1, 'net.listen.new', 'net.listen.new|warn|New listening port 8080 (python.exe)', 'network', 'medium', 'warn', 'New listening port 8080 (python.exe)', NULL, '{"subject":"8080/tcp"}', '2026-11-02T07:55:20.000Z'),
 (2, 'os.smb1', 'os.smb1|fail|SMBv1 is on', 'os', 'high', 'fail', 'SMBv1 is on', 'Turn off SMBv1', '{}', '2026-11-02T08:10:00.000Z');

INSERT INTO profile_runs (id, applied_at, run, rolled_back_at) VALUES
 ('c0ffee00c0ffee00c0ffee00c0ffee00', '2026-11-02T10:00:09.000Z',
  '{"id":"c0ffee00c0ffee00c0ffee00c0ffee00","profile":null,"title":"Turn off SMBv1","applied_at":"2026-11-02T10:00:09Z","applied_by":"DESKTOP\\amr","priors":[{"setting_id":"win.smb1.server","stored":1}]}',
  NULL);
