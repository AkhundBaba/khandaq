# Deploying the fleet console

> **Preview in 1.0.** The fleet console ships as a preview. The Al-Khandaq
> agent does not report to it yet: reporting will be wired in a later
> release, with privacy safeguards. The UI header and sign-in page carry a
> "Preview" tag. Use it for evaluation, not to manage production machines.

`khandaq-fleet` is one binary: the HTTPS API agents report to and the admin
web console. State is one SQLite file (`fleet.sqlite3`, WAL mode) in the data
folder. TLS is always on.

```
cargo build --release -p khandaq-fleet
```

## Certificates

Use a certificate the agents' machines already trust (your internal CA or a
public one) and pass `--cert` / `--key` (PEM; chain first, leaf at the top).
The server logs the leaf certificate's SHA-256 at start-up and shows it on the
**Enroll** page.

Agents can trust the server three ways (`khandaq-fleet-client::Trust`):

| Trust | When |
|---|---|
| `System` (default) | Certificate chains to a CA in the OS store |
| `CaFile(path)` | Private CA not in the OS store |
| `Fingerprint(sha256)` | Self-signed certificate; the agent pins exactly that certificate |

`--dev` creates `dev-cert.pem`/`dev-key.pem` in the data folder for
`localhost`, `127.0.0.1`, `::1` and this host name, and reuses them on later
runs so the fingerprint stays stable. Use it for trials only.

## First run

```
khandaq-fleet admin create --username amr          # prompts for the password (12+ characters)
khandaq-fleet serve --cert cert.pem --key key.pem  # or --dev
```

There is no default account and no default password. Then sign in, open
**Enroll**, create a token (single-use, short-lived is best), and give the
agent the server URL, the token and, for a self-signed certificate, the
fingerprint. `khandaq-fleet token create --label ... --uses N --hours H` does the
same from a shell.

Options (each also reads an environment variable):

| Flag | Env | Default |
|---|---|---|
| `--listen` | `KHANDAQ_FLEET_LISTEN` | `0.0.0.0:8443` |
| `--data-dir` | `KHANDAQ_FLEET_DATA` | `%ProgramData%\Al-Khandaq\fleet` / `/var/lib/khandaq-fleet` |
| `--cert`, `--key` | `KHANDAQ_FLEET_CERT`, `KHANDAQ_FLEET_KEY` | – |
| `--webhook-url` | `KHANDAQ_FLEET_WEBHOOK_URL` | off |
| `--public-url` | `KHANDAQ_FLEET_PUBLIC_URL` | – (links in alerts) |
| `--report-interval-secs` | `KHANDAQ_FLEET_REPORT_INTERVAL` | 900 |

The webhook URL is a secret: put it in the environment file, not on the
command line where other users can see it in the process list.

## Linux (systemd)

```
sudo useradd --system --home /var/lib/khandaq-fleet --shell /usr/sbin/nologin khandaq-fleet
sudo install -m 0755 target/release/khandaq-fleet /usr/local/bin/
sudo install -d -m 0750 -o root -g khandaq-fleet /etc/khandaq-fleet
sudo install -m 0640 -o root -g khandaq-fleet cert.pem key.pem /etc/khandaq-fleet/
echo 'KHANDAQ_FLEET_WEBHOOK_URL=https://hooks.slack.com/services/...' | sudo tee /etc/khandaq-fleet/env
sudo chmod 0640 /etc/khandaq-fleet/env && sudo chgrp khandaq-fleet /etc/khandaq-fleet/env
sudo install -m 0644 crates/khandaq-fleet/deploy/khandaq-fleet.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo -u khandaq-fleet khandaq-fleet admin create --username amr --data-dir /var/lib/khandaq-fleet
sudo systemctl enable --now khandaq-fleet
journalctl -u khandaq-fleet -f
```

The unit runs as an unprivileged user with a read-only system, a private
`/tmp` and no capabilities. Logs go to the journal.

## Windows (service)

From an elevated PowerShell:

```
New-Item -ItemType Directory -Force 'C:\Program Files\Al-Khandaq', 'C:\ProgramData\Al-Khandaq\fleet'
Copy-Item target\release\khandaq-fleet.exe 'C:\Program Files\Al-Khandaq\'
# Data folder: SYSTEM and Administrators only.
icacls 'C:\ProgramData\Al-Khandaq\fleet' /inheritance:r /grant:r 'SYSTEM:(OI)(CI)F' 'Administrators:(OI)(CI)F'
& 'C:\Program Files\Al-Khandaq\khandaq-fleet.exe' admin create --username amr
sc.exe create khandaq-fleet start= auto obj= LocalSystem DisplayName= "Al-Khandaq fleet console" `
  binPath= '"C:\Program Files\Al-Khandaq\khandaq-fleet.exe" serve --service --cert "C:\ProgramData\Al-Khandaq\fleet\cert.pem" --key "C:\ProgramData\Al-Khandaq\fleet\key.pem"'
sc.exe failure khandaq-fleet reset= 86400 actions= restart/5000/restart/5000/restart/60000
New-NetFirewallRule -DisplayName 'Al-Khandaq fleet (HTTPS)' -Direction Inbound -Protocol TCP -LocalPort 8443 -Action Allow
Start-Service khandaq-fleet
```

`--service` makes the binary talk to the service control manager; Stop and
Shutdown end it gracefully. Logs go to `khandaq-fleet.log` in the data folder.
To pass the webhook URL without putting it on the command line, set
`KHANDAQ_FLEET_WEBHOOK_URL` as a service environment variable
(`HKLM\SYSTEM\CurrentControlSet\Services\khandaq-fleet`, multi-string value
`Environment`).

## Behind a reverse proxy

Supported but not needed. The login rate limiter keys on the client address,
which becomes the proxy's address; keep the proxy's own rate limiting on, and
keep TLS between proxy and server.

## Backups

Copy `fleet.sqlite3` while the server runs with `sqlite3 fleet.sqlite3 ".backup backup.sqlite3"`,
or stop the service and copy the file together with `-wal`/`-shm`.
Report summaries are kept 90 days; each machine's latest full report is always kept.

## Demo data

```
KQ_DEMO_PASSWORD='a long demo password' cargo run -p khandaq-fleet --example demo_fleet -- 18443 /tmp/kq-demo
```

Starts the server with `--dev` on `https://localhost:18443` and fills it with
nine machines through the real agent reporter (one is a real Windows 11 scan).
Screenshots in `docs/screenshots/` come from it.
