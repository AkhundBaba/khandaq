# Behaviour rules: sources and licences

`sigmahq/` holds unmodified copies of rules from the SigmaHQ project
(<https://github.com/SigmaHQ/sigma>), taken from the `master` branch on
2026-11-05. They are licensed under the **Detection Rule License (DRL) 1.1**
(<https://github.com/SigmaHQ/Detection-Rule-License>). As the DRL requires,
the authors named in each rule's `author` field are credited wherever a
detection from that rule is shown (the Protection screen, notifications, the
Event Log and SIEM records carry `rule_author` and `rule_license`), and every
copy keeps its original `author`, `id` and `references`.

| File | Authors |
|------|---------|
| proc_creation_win_susp_shadow_copies_deletion.yml | Florian Roth (Nextron Systems), Michael Haag, Teymur Kheirkhabarov, Daniil Yugoslavskiy, oscd.community, Andreas Hunkeler (@Karneades) |
| proc_creation_win_bcdedit_boot_conf_tamper.yml | E.M. Anhaus (originally from Atomic Blue Detections, Endgame), oscd.community |
| proc_creation_win_powershell_base64_encoded_cmd.yml | Florian Roth (Nextron Systems), Markus Neis, Jonhnathan Ribeiro, Daniil Yugoslavskiy, Anton Kutepov, oscd.community |
| proc_creation_win_office_susp_child_processes.yml | Florian Roth (Nextron Systems), Markus Neis, FPT.EagleEye Team, Vadim Khrykov, Cyb3rEng, Michael Haag, Christopher Peacock @securepeacock, @scythe_io |
| proc_creation_win_rundll32_process_dump_via_comsvcs.yml | Florian Roth (Nextron Systems), Modexp, Nasreddine Bencherchali (Nextron Systems), Swachchhanda Shrawan Poudel (Nextron Systems) |
| proc_creation_win_sysinternals_procdump_lsass.yml | Florian Roth (Nextron Systems) |
| proc_creation_win_certutil_download.yml | Florian Roth (Nextron Systems), Jonhnathan Ribeiro, oscd.community, Nasreddine Bencherchali (Nextron Systems) |
| proc_creation_win_certutil_encode.yml | Florian Roth (Nextron Systems), Jonhnathan Ribeiro, oscd.community, Nasreddine Bencherchali (Nextron Systems) |
| proc_creation_win_mshta_susp_execution.yml | Diego Perez (@darkquassar), Markus Neis, Swisscom (Improve Rule), Swachchhanda Shrawan Poudel (Nextron Systems) |
| file_event_win_startup_folder_file_write.yml | Roberto Rodriguez (Cyb3rWard0g), OTR (Open Threat Research) |

`khandaq/` holds Al-Khandaq's own rules (author "Al-Khandaq", licence
`GPL-3.0-only`).

Rules delivered later through the signed content bundle (role `sigma`) must
carry an `author` and either a `license` key or come from a source whose
licence the bundle manifest records; the loader shows both with detections.
Rules licensed for non-commercial use only are refused. The Sigma loader accepts
the explicit GPL-3.0-only label used by Al-Khandaq's original rules; other copyleft
labels remain excluded until reviewed. Downloaded YARA rules retain their separate
configured license filters.
