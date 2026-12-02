# Al-Khandaq privacy policy

Effective date: 19 November 2026

This policy covers the Al-Khandaq app, its background service and command-line tool, our update
server, our website and donations. It is published by Akhund Baba, Kabul, Afghanistan ("we").

## 1. In short

- Al-Khandaq checks your computer **on your computer**. Its findings, scores, history and logs stay
  there. We have no account system and no copy of them.
- It sends **no telemetry, no usage statistics and no crash reports**, to us or anyone else.
- It connects to the internet only for the reasons listed in section 3. Anything that sends data
  about your computer (program lists, file hashes, email addresses) is **off until you or your
  administrator turn it on**.
- Organisation keys are checked on the computer. Nothing is sent to us to check them.

## 2. What stays on your computer

Al-Khandaq stores in its data folder on the computer: check results and scores, scan history (90
days by default), malware-scan logs (each file scanned and its hash), quarantined files, an audit
log of every change it made and who approved it, its own logs (14 days by default) and crash
records, settings, and an organisation key if you installed one. Your administrator can change the
retention periods. Uninstalling with "remove data" deletes these; the full list of what remains is
in the admin guide, section 19.

We never receive any of this unless you send it to us yourself (section 6).

## 3. Connections the software makes

The complete, current list is in **[Every connection Al-Khandaq makes](../privacy-connections.md)**,
and the app shows it with what is on for your computer (Settings, Privacy). That list is generated
from the code, and a test fails if the code connects anywhere not on it.

**On by default.** These reveal only your IP address and the app's version, or go to services your
computer already uses:

| Service | Run by | Why |
|---|---|---|
| Al-Khandaq update server (`downloads.al-khandaq.com`) | us | New versions and the signed content bundle (detection rules, threat lists, vulnerability data). Receives your IP address, the app's version and the update channel name; no installation id. |
| CISA Known Exploited Vulnerabilities | US CISA | List of vulnerabilities being exploited. |
| LOLDrivers | LOLDrivers project | List of vulnerable drivers. |
| YARA Forge rule pack | GitHub | Malware-scan rules. |
| Your router (UPnP) and DNS server | your network | Local checks: open ports on the router, remote-access check. |
| Windows Update / WSUS, winget, apt, snap, Flatpak, macOS software update | Microsoft, Canonical and others you configured | Listing and installing updates. |

**Off by default**, turned on only by you or your administrator:

| Service | What it receives |
|---|---|
| NVD (US NIST) | Names and versions of programs Al-Khandaq recognises. |
| FIRST EPSS | Vulnerability (CVE) numbers found for your programs. |
| OSV.dev (Google) | Names and versions of installed Ubuntu packages. |
| CIRCL hashlookup | The SHA-256 hash of a file the malware scan finds mildly suspicious. |
| Have I Been Pwned: Pwned Passwords | The first 5 characters of a password's SHA-1 hash, never the password. |
| Have I Been Pwned: breached accounts | An email address you type, and your own API key. |
| abuse.ch | Nothing about the computer; downloads public lists. |
| Your webhook, syslog or SIEM | Security events, sent to a server your administrator chooses. |

Every one of these services also sees your IP address. Third-party services are run under their own
privacy policies, not ours.

## 4. Our update server

Our update server is hosted by Cloudflare. Like any web server, its logs record the
IP address, time, file requested and User-Agent (which contains the app's version) of each request.
We use these logs only to keep the service running and secure, and to count downloads in total. We
keep them for at most 30 days. Cloudflare processes them for us under its own privacy policy. We
do not combine them with any other data.

## 5. Our website

The website uses no cookies, no analytics and no tracking scripts. The host's server logs record
the IP address, time, page and browser of each request, kept for at most 30 days, for security
and operation only. The website is also hosted by Cloudflare.

## 6. When you send us something

- **Email.** If you write to us (for example info@akhundbaba.af or security@akhundbaba.af), we receive your address
  and what you write. We use it only to answer, and keep it only as long as we need it to answer you.
- **Diagnostics bundle.** Al-Khandaq can create a diagnostics zip for support. It is saved on your
  computer and **is never sent automatically**. Secrets (keys, tokens, passwords, webhook paths) are
  removed, but it contains the computer name, user names, file paths and recent logs. Read it before
  you send it. We use it only for that support case and delete it within 30 days after the case is
  closed.
- **Security reports.** See [SECURITY.md](../../SECURITY.md).

## 7. Organisation keys

If your organisation asks us for a key, we keep the organisation's name, contact details and the
key's details (dates and features) to issue and support it, and the billing records the law
requires. A key is checked offline. Nothing is sent to us when it is installed or used. A trial key
records its first use in a ledger on the computer only.

## 8. Donations

Donations are handled by the payment platform named on our Donate page. It collects your payment details; we never see them.
We receive what the platform passes on: usually your name, email address, amount, date and any
message. We use it to keep records the law requires and, if you ask, to answer you. We keep it for
as long as tax and accounting law requires. We do not publish donors' names.

## 9. Children

Al-Khandaq is a tool for computer owners and administrators. We do not knowingly collect personal
data from children.

## 10. Your rights

Because the software keeps your data on your computer, you control it: you can view it in the app
and delete it by uninstalling with "remove data". For data we hold (emails, donation records, key
records, server logs), you can ask us for a copy, a correction or deletion by writing to
info@akhundbaba.af. You may also have further rights under the data-protection law of your
country, including the right to complain to its data-protection authority.

## 11. Changes

If we change how the software handles data, we will update this policy and the connection list
before the release that makes the change, and say so in the changelog.

## 12. Contact

Akhund Baba, Kabul, Afghanistan. info@akhundbaba.af.
