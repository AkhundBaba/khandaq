# Framework coverage

Every check maps to the ASD Essential Eight, the Microsoft security baselines (Windows) or the CIS Ubuntu benchmark (Linux), and MITRE ATT&CK. The table is `crates/khandaq-core/src/frameworks.rs`. A registry test fails the build if a check has no entry. Run `khandaq list --frameworks` to see each check's references.

Sources were checked on 2026-11-01:
- **Essential Eight:** ASD Blueprint and Microsoft Learn's E8-to-ISM tables. cyber.gov.au itself was unreachable, so the maturity model PDF is still to be checked against.
- **Microsoft baselines:** the Intune settings list for Windows 11 23H2 to 26H2. The Server and DC baselines were not verified.
- **ATT&CK:** attack.mitre.org, content v20.0.
- **Gap checks (added 2026-11-01):** levels checked against ASD's ISM-to-Essential-Eight OSCAL profiles (github.com/AustralianCyberSecurityCentre/ism-oscal, 2026.09.4) and Microsoft Learn's E8 pages; ATT&CK ids against the v20.0 STIX bundle. The two logging requirements (ISM-1623, ISM-1889) are ML2; their scope (internet-facing servers at ML2, workstations at ML3) comes from the log analysis controls.

- **Identity, persistence and legacy checks (added 2026-11-04):** baseline references come from the Microsoft security baselines, DISA STIGs and the Canonical Ubuntu Security Guide, in our own wording. CIS text is not copied; where a value matches CIS too, it is "aligned with" CIS, not quoted. ATT&CK ids are from v20.0. Persistence ids map to the technique of the location (IFEO T1546.012, AppInit T1546.010, Winlogon T1547.004, COM T1546.015, LSA T1547.002/.005 and T1556.002, netsh T1546.007, print monitors T1547.010, authorized_keys T1098.004, ld.so.preload T1574.006, shell profiles T1546.004, udev T1546.017, PAM T1556.003).

## CIS Controls v8 IG1, NIST CSF 2.0, ISO/IEC 27001:2022, Cyber Essentials

Four more frameworks map by check id prefix in `crates/khandaq-core/src/controls.rs`
(the longest matching prefix wins, so a new check under a mapped prefix is mapped
too). Only control ids come from the frameworks; every topic line is our own
short wording, not the framework's text. A mapping means a check produces
evidence **aligned with** a control. No check proves a control is met: most also
need policy, process and people. CIS and ISO text is copyrighted and not
reproduced; read the framework for the requirement.

| Framework | Controls with at least one check | Examples |
|---|---|---|
| CIS Controls v8, Implementation Group 1 | 23 safeguards: 1.1, 2.1-2.3, 3.6, 4.1, 4.3-4.7, 5.1, 5.2, 5.4, 7.3, 7.4, 8.2, 9.1, 9.2, 10.1-10.3, 11.2 | `os.update.*` aligned with 7.3; `net.firewall.*` with 4.4 and 4.5; `os.identity.screen_lock` with 4.3 |
| NIST CSF 2.0 | 16 subcategories in ID.AM, ID.RA, PR.AA, PR.DS, PR.PS, PR.IR, DE.CM, RS.MI | `os.bitlocker.*` with PR.DS-01; logging checks with PR.PS-04; `os.persistence.*` with DE.CM-09 |
| ISO/IEC 27001:2022 Annex A | 19 controls in A.5, A.7 and A.8 | `sw.vuln.*` with A.8.8; `os.backup.*` with A.8.13; `os.defender.*` with A.8.7 |
| UK Cyber Essentials | the five technical themes: CE.FW firewalls, CE.SC secure configuration, CE.SUM security update management, CE.UAC user access control, CE.MP malware protection | `net.router.upnp` with CE.FW; `os.accounts.*` with CE.UAC |

Cyber Essentials has no numeric control ids; `CE.FW` and the others are ours.

Per machine, the agent works out each control's state from the latest scan
(`Request::Insights`, field `controls`; the app's Expert screen; the compliance
report):

| State | Meaning |
|---|---|
| `failing` | a mapped check fails |
| `attention` | a mapped check warns |
| `aligned` | every mapped check passes, or its problem is an accepted risk (◆) |
| `unknown` | the mapped checks could not run |
| `not_assessed` | no mapped check ran on this machine |

Tests fail if a rule names a control not in the catalogue, if a catalogue
control has no rule, or if a check in `frameworks.rs` reaches no control at all.

## AI checks: MITRE ATLAS and OWASP

The AI checks, the `sw.ai.changes` monitor, the decoy setting and the
AI-agent behaviour rules also map to three AI-specific references, in
`AI_MAPPINGS` in `crates/khandaq-core/src/frameworks.rs` (shown by
`khandaq list --frameworks` and in `khandaq list --json` as `ai_frameworks`).
ATT&CK, the CIS, NIST CSF, ISO 27001 and Cyber Essentials mappings of the same
checks are in the tables above; the behaviour rules carry their ATT&CK tags in
`rules/sigma/khandaq/khandaq-ai-agents.yml`.

Sources, checked on 2026-12-15:
- **MITRE ATLAS:** technique ids from the `mitre-atlas/atlas-data` release 5.6.0 (`dist/ATLAS.yaml`).
- **OWASP Top 10 for LLM Applications 2026** (2026 edition, genai.owasp.org, checked 2026-12-15): LLM01 Prompt Injection, LLM02 Sensitive Information Disclosure, LLM03 Excessive Agency, LLM04 Supply Chain, LLM05 Data and Model Poisoning, LLM06 Unbounded Consumption, LLM07 Misinformation, LLM08 Hidden Context Exposure, LLM09 Vector and Embedding Weaknesses, LLM10 Improper Output Handling.
- **OWASP Top 10 for Agentic Applications 2026:** ASI01 Agent Goal Hijack, ASI02 Tool Misuse and Exploitation, ASI03 Identity and Privilege Abuse, ASI04 Agentic Supply Chain Vulnerabilities, ASI05 Unexpected Code Execution, ASI06 Memory and Context Poisoning, ASI07 Insecure Inter-Agent Communication, ASI08 Cascading Failures, ASI09 Human-Agent Trust Exploitation, ASI10 Rogue Agents.

Only ids are used. A mapping means the check reports a condition that makes
the risk more likely or shows it happening; it does not mean the risk is
handled. `os.storage.ai` (disk space) has no AI risk to map. A test fails if
an AI check or behaviour rule has no entry, or if a rule's
`owasp.agentic.*` tags and the table disagree.

| Check, monitor, setting or rule | MITRE ATLAS | OWASP LLM 2026 | OWASP Agentic 2026 |
|---|---|---|---|
| `sw.ai.tools` | AML.T0112.000 | - | ASI10 |
| `sw.ai.approved` | AML.T0112.000, AML.T0103 | LLM03 | ASI03, ASI10 |
| `sw.ai.config` | AML.T0081, AML.T0083 | LLM03, LLM02 | ASI02, ASI03, ASI05 |
| `sw.ai.mcp` | AML.T0010.005, AML.T0104, AML.T0109, AML.T0083 | LLM04, LLM02 | ASI04, ASI02 |
| `sw.ai.skills` | AML.T0010.005, AML.T0011.002 | LLM04 | ASI04, ASI05 |
| `sw.ai.rules` | AML.T0051.001, AML.T0068 | LLM01 | ASI01, ASI06 |
| `sw.ai.extensions` | AML.T0010.001 | LLM04 | ASI04 |
| `sw.ai.models` | AML.T0010.003, AML.T0011.000 | LLM04, LLM05 | ASI04, ASI05 |
| `sw.ai.changes` | AML.T0081, AML.T0104 | LLM04 | ASI04, ASI10 |
| `net.ai.servers` | AML.T0049 | LLM02, LLM06 | ASI03 |
| `net.ai.openclaw` | AML.T0049, AML.T0081 | LLM03 | ASI03, ASI05 |
| `net.ai.env` | AML.T0008.005 | LLM02 | ASI04 |
| `net.ai.tunnels` | AML.T0049 | LLM03 | ASI03, ASI10 |
| `os.storage.ai` | - | - | - |
| `behaviour.decoys` | AML.T0055, AML.T0083 | LLM02 | ASI03 |
| Rule "AI Agent Reads SSH Keys Or Cloud Credentials" | AML.T0055 | LLM02, LLM03 | ASI03 |
| Rule "AI Agent Reads Browser Cookies Or Saved Passwords" | AML.T0055 | LLM02, LLM03 | ASI03 |
| Rule "AI Agent Adds A Startup Or Persistence Entry" | AML.T0102 | LLM03 | ASI10 |
| Rule "AI Agent Writes To A Startup Folder" | AML.T0102 | LLM03 | ASI10 |
| Rule "AI Agent Turns Off Microsoft Defender Or Adds An Exclusion" | AML.T0102 | LLM03 | ASI02 |
| Rule "AI Agent Downloads A Script And Runs It At Once" | AML.T0102, AML.T0011.003 | LLM10, LLM03 | ASI05 |
| Rule "AI Agent Stops Or Silences Al-Khandaq" | AML.T0102 | LLM03 | ASI10 |
| Rule "AI Agent Changes Al-Khandaq Notification Settings" | AML.T0102 | LLM03 | ASI10 |

## Essential Eight coverage

| Strategy | Covered by | Not checked yet |
|---|---|---|
| Patch operating systems | OS update age, pending updates, reboot pending, support lifecycle, Ubuntu security updates, livepatch, ESM, Secure Boot 2023 CA, CPU mitigations (ML1) | Driver and firmware currency (ML3) |
| Patch applications | Inventory, KEV and OSV vulnerabilities, CVEs in 64 common Windows programs from the content bundle or NVD ranked by KEV/EPSS/CVSS, end-of-life software, winget and apt updates (ML1) | Patch age per application; programs outside the curated table (KEV name match only) |
| Restrict administrative privileges | Local admins, sudo NOPASSWD, extra UID 0, SSH root login (ML1); Windows LAPS configured and rotating (ML2); Credential Guard, LSA protection, memory integrity, Remote Credential Guard (ML3) | Privileged account expiry and jump servers (service-side) |
| User application hardening | IE11 disabled, Edge and Chrome protection locked by policy (ML1); Office and PDF reader ASR rules, process-creation command lines, PowerShell module logging and transcription, script block logging (ML2 servers, ML3 workstations); PowerShell 2.0 and .NET Framework 3.5 removed, Constrained Language Mode (ML3) | Blocking web adverts (needs an ad blocker or filtering proxy); Office OLE package blocking; PDF reader hardening; central log collection |
| Application control | App Control for Business, Smart App Control or AppLocker enforced (ML1); vulnerable driver blocklist, and installed or loaded drivers listed by LOLDrivers (ML3) | Microsoft recommended application blocklist (ML2): needs parsing binary App Control policies |
| Configure Microsoft Office macro settings | Macros from the internet blocked, macro notification policy, macro antivirus scanning, per user (ML1); Win32 API ASR rule (ML2) | Trusted locations and signed macros only (ML3); macro execution logging |
| Multi-factor authentication | Windows Hello on the device, the endpoint signal for phishing-resistant sign-in (ML1) | Online accounts' MFA and passkeys are service-side; the password-manager and Hello remedies advise them |
| Regular backups | File History, Windows Backup; Timeshift, restic, Borg and other backup timers or cron jobs, Deja Dup; System Restore points (ML1). OneDrive folder sync is listed but never counts as a backup | Third-party backup agents (reported as not visible, never as "no backup"); restore testing; OneDrive version history length |

A product that claims an Essential Eight maturity level must cover every requirement at that level. Al-Khandaq doesn't yet, so it reports coverage per strategy and never an overall maturity level.

## How the gap checks avoid false passes

- `os.appcontrol.enforced` reads what the kernel enforces (`Win32_DeviceGuard`), so policy from any source counts. AppLocker rules pushed by MDM are not read from Group Policy keys; a running Application Identity service with no readable rules is "unknown", not "no application control".
- `os.office.macros` reads each signed-in user's policy hive (all users when elevated or as the service, the current user otherwise) and turns unread signed-out profiles into a warning.
- ASR checks report "could not check" when Defender is not the active antivirus, because ASR rules do nothing then.
- `os.backup.recent` never fails: finding nothing is a warning that says third-party backup software cannot be seen.
- `os.accounts.laps` and `os.hardening.process_cmdline_audit` need administrator rights for the part that confirms the setting works (the LAPS event log, the audit policy). Unelevated, a configured setting is "needs admin", not a pass.
- `os.backup.recent` treats OneDrive folder sync as sync, not backup: alone it is a Low warning, because deletions and ransomware encryption sync too.
- Persistence checks list signed entries as Info passes, so they become the drift baseline; an unsigned file in a user-writable folder, an invalid signature, or a redirected accessibility program is a warning or failure on its own.
- `os.update.blacklotus` needs administrator rights to read the UEFI `dbx`; unelevated it reports "needs admin", never a pass.
- `sw.vuln.apps` never passes a program it could not look up: NVD errors are listed on the summary finding, and with no data at all the check reports "could not check".
- `sw.drivers.vulnerable` without administrator rights cannot read the loaded-driver list; it still hashes every registered driver file.
- `os.hardening.ps_clm` passes on enforced App Control because script enforcement is on unless the policy opts out with "Disabled:Script Enforcement"; that option is not readable without parsing the policy.

## Gaps to fill, in order of value

1. Microsoft recommended application blocklist (application control ML2).
2. Office macros only from trusted locations or signed by trusted publishers (ML3), and Office OLE package blocking (user application hardening ML2).
3. PDF reader hardening beyond the Adobe Reader ASR rule.
4. Driver and firmware update age (patch operating systems ML3). Skipped: Windows has no reliable record of driver release dates or of firmware currency without vendor tools.
5. Multi-factor authentication beyond the device: online-account MFA cannot be read from the endpoint.
