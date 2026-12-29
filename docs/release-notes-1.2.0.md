# Al-Khandaq 1.2.0 — a new look, and fewer false alarms

1.2.0 is a feature release for Windows, Linux and macOS.

**A new look for the whole app.** Home draws the computer as four lines
(network, software, operating system, hardware) with a trench for each
problem: press one to see what is behind it and how to fix it. A side rail
holds Scan now, the sections and the score, and the light behind every page
follows the verdict. Problems shows which fixes lead to a safe score,
Protection shows today as one line of events, and Settings is one page with a
search box.

**Updates that show the new version.** After an automatic update on Linux, the
app and tray kept running the old version until the next sign-in, and approving
a fix failed as if the password prompt had been declined. From 1.2.0 on, both
restart themselves. On Windows the tray icon and its notifications were gone
until the next sign-in; the service now starts the tray again for everyone
signed in.

**Linux fixes on Linux.** Problems that Windows and Linux share showed
PowerShell commands, Windows settings and Fix buttons that only work on
Windows. Linux now has its own list of fixes, with commands such as `ufw`,
`apt` and `nmcli`.

**Fewer false alarms.** Findings were checked against a real personal PC and
corrected: advice meant for managed computers no longer appears on a personal
one, and blocked file sharing ports, sandbox accounts and build daemons are no
longer problems. Two checks that passed wrongly (Windows Hello and Wi-Fi) now
tell the truth. "Changed" and "New problems" count only what really changed.

**Ransomware protection asks first.** A signed program that only looks like
ransomware is frozen until you decide, instead of being closed. A browser
updating its Safe Browsing lists is no longer mistaken for ransomware. Clear
signs, unsigned programs and script hosts are still stopped at once, and so is
every such program on Linux, where programs carry no publisher's signature. If
Al-Khandaq is stopped or updated before you answer, it closes the frozen
program, and unsaved work in it is lost.

**Machine health.** New checks measure boot time and slow start-up items,
memory pressure, leftover developer processes, drive wear and errors, TRIM,
power plans, heat limits, browser bloat and Al-Khandaq's own footprint. Fixes
are offered only where they can be undone.

**Safer file reading.** Every reader of users' folders now refuses junctions
and symbolic links on the way, so a link cannot lead the background service
elsewhere. Profiles moved to another drive through a junction are reported as
not checked.

**Security fix in a library:** Wasmtime 48.0.12, which the YARA-X scanner
uses, fixes RUSTSEC-2026-0691, -0692 and -0693. The full list is in
[CHANGELOG.md](../CHANGELOG.md).

**Who should update:** everyone on 1.1.0 or earlier, and soonest anyone whose
browser was closed by ransomware protection, and everyone on Linux.

**When you update from 1.1.0 or earlier:**

- On Linux, an open Al-Khandaq app is closed: open it again to see 1.2.0. The
  old tray keeps running until you next sign in.
- On Windows, the app stays closed after the update until you open it.
- On Windows, installing 1.2.0 by hand over an older version may say that a
  restart will be required. It is not: the message comes from the old version's
  own uninstaller, and it is safe to continue.

**Known issues:** some new Dari and Pashto texts are machine translations that
a native speaker has not reviewed yet, and the approval texts of the newest
actions are English only. The limits in
[macos-parity.md](macos-parity.md) are unchanged.
