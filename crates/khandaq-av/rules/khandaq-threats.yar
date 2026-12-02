/*
 * Al-Khandaq rules: information theft, credential dumping, persistence and
 * script obfuscation
 *
 * Copyright © 2026 Akhund Baba.
 * SPDX-License-Identifier: GPL-3.0-only; see LICENSE in this directory.
 *
 * A false alarm costs more than a missed heuristic, so a rule here never
 * fires on a location or a keyword alone: it needs what is being reached for
 * and what is being done with it. Plain text files are left out on purpose
 * (notes and articles mention all of this). Only combinations with no
 * ordinary use are Malicious.
 */

import "pe"

private rule KQ_Active_Script
{
    condition:
        extension matches /^(ps1|psm1|bat|cmd|vbs|vbe|js|jse|wsf|wsh|hta|sct)$/
}

private rule KQ_Stealer_Browser
{
    strings:
        $p1 = /Google\\+Chrome\\+User Data/ ascii wide nocase
        $p2 = /Microsoft\\+Edge\\+User Data/ ascii wide nocase
        $p3 = /BraveSoftware\\+Brave-Browser\\+User Data/ ascii wide nocase
        $p4 = /Opera Software\\+Opera Stable/ ascii wide nocase
        $p5 = /Mozilla\\+Firefox\\+Profiles/ ascii wide nocase
        $f1 = "Login Data" ascii wide nocase
        $f2 = "Local State" ascii wide nocase
        $f3 = "cookies.sqlite" ascii wide nocase
        $f4 = "logins.json" ascii wide nocase
        $f5 = "key4.db" ascii wide nocase
        // Chromium keeps session cookies and saved cards here.
        $f6 = /\\Network(\\+|["']?\s+[^\r\n]{0,80})Cookies\b/ ascii wide nocase
        $f7 = "Web Data" ascii wide nocase

    condition:
        any of ($p*) and any of ($f*)
}

private rule KQ_Stealer_Discord
{
    strings:
        $a = /discord(canary|ptb)?\\+Local Storage\\+leveldb/ ascii wide nocase
        $b = "dQw4w9WgXcQ:" ascii wide

    condition:
        any of them
}

private rule KQ_Stealer_Wallet
{
    strings:
        $a = /Exodus\\+exodus\.wallet/ ascii wide nocase
        $b = /Electrum\\+wallets/ ascii wide nocase
        $c = /Ethereum\\+keystore/ ascii wide nocase
        $d = /atomic\\+Local Storage/ ascii wide nocase
        $e = "nkbihfbeogaeaoehlefnkodbefgpgknn" ascii wide

    condition:
        any of them
}

private rule KQ_Stealer_Telegram
{
    strings:
        $a = /Telegram Desktop\\+tdata/ ascii wide nocase

    condition:
        any of them
}

rule KQ_Infostealer_Browser_Data_Script
{
    meta:
        description = "Script that copies or decrypts a browser's saved passwords or cookies"
        author = "Al-Khandaq"
        license = "GPL-3.0-only"
        confidence = "suspicious"
        severity = "medium"
        reference = "https://attack.mitre.org/techniques/T1555/003/"

    strings:
        $c1 = /\b(copy|xcopy|robocopy|Copy-Item)\b/ ascii wide nocase
        $c2 = "CopyFile" ascii wide nocase
        $d1 = "CryptUnprotectData" ascii wide nocase
        $d2 = "ProtectedData]::Unprotect" ascii wide nocase
        $d3 = "encrypted_key" ascii wide nocase

    condition:
        filesize < 2MB and KQ_Active_Script and KQ_Stealer_Browser and any of them
}

rule KQ_Infostealer_Data_Exfil
{
    meta:
        description = "Reaches for browser passwords, Discord tokens, crypto wallets or Telegram sessions and sends data to a webhook or file drop"
        author = "Al-Khandaq"
        license = "GPL-3.0-only"
        confidence = "malicious"
        severity = "high"
        reference = "https://attack.mitre.org/techniques/T1567/"

    strings:
        $x1 = /discord(app)?\.com\/api\/webhooks\// ascii wide nocase
        $x2 = "api.telegram.org/bot" ascii wide nocase
        $x3 = "transfer.sh" ascii wide nocase

    condition:
        filesize < 20MB
        // Python too: many stealers are Python scripts before they are packed.
        and (KQ_Active_Script or extension matches /^pyw?$/ or uint16(0) == 0x5A4D)
        and any of them
        and (KQ_Stealer_Browser or KQ_Stealer_Discord or KQ_Stealer_Wallet or KQ_Stealer_Telegram)
}

rule KQ_Infostealer_Multi_Target
{
    meta:
        description = "Script or unsigned program in a user folder that collects from two or more of: browser passwords, Discord tokens, crypto wallets, Telegram sessions"
        author = "Al-Khandaq"
        license = "GPL-3.0-only"
        confidence = "suspicious"
        severity = "medium"
        reference = "https://attack.mitre.org/techniques/T1005/"

    condition:
        filesize < 20MB
        and (
            KQ_Active_Script
            or (uint16(0) == 0x5A4D and pe.number_of_signatures == 0 and KQ_PE_In_User_Writable_Folder and not KQ_PE_Installer_Stub)
        )
        and 2 of (KQ_Stealer_Browser, KQ_Stealer_Discord, KQ_Stealer_Wallet, KQ_Stealer_Telegram)
}

rule KQ_Credential_Dump_Tool
{
    meta:
        description = "Mimikatz or a close relative: a tool that reads Windows passwords and tickets out of memory"
        author = "Al-Khandaq"
        license = "GPL-3.0-only"
        confidence = "malicious"
        severity = "high"
        reference = "https://attack.mitre.org/software/S0002/"

    strings:
        $mod = "sekurlsa::" ascii wide nocase
        $lsa = "lsadump::" ascii wide nocase
        $dbg = "privilege::debug" ascii wide nocase
        $name = "mimikatz" ascii wide nocase
        $auth = "gentilkiwi" ascii wide nocase
        $ps = /(Invoke-Mimikatz\s+-(DumpCreds|DumpCerts|Command)|function\s+Invoke-Mimikatz)/ ascii wide nocase

    condition:
        filesize < 20MB
        and (KQ_Active_Script or uint16(0) == 0x5A4D)
        and ($ps or ($mod and ($lsa or $dbg or $name or $auth)))
}

rule KQ_Credential_Dump_LSASS
{
    meta:
        description = "Script that dumps the memory of LSASS, where Windows keeps logged-on users' credentials"
        author = "Al-Khandaq"
        license = "GPL-3.0-only"
        confidence = "malicious"
        severity = "high"
        reference = "https://attack.mitre.org/techniques/T1003/001/"

    strings:
        $c = /rundll32(\.exe)?[^\r\n]{0,60}comsvcs(\.dll)?[^\r\n]{0,10}(MiniDump|#24)/is ascii wide
        $p = /procdump(64)?(\.exe)?\s[^\r\n]{0,60}-ma\s[^\r\n]{0,40}lsass/is ascii wide
        // Other dumpers, which take a process id: they count only in a
        // script that also names LSASS.
        $l = /\blsass\b/ ascii wide nocase
        $d1 = "Out-Minidump" ascii wide nocase
        $d2 = "MiniDumpWriteDump" ascii wide nocase
        $d3 = /rdrleakdiag(\.exe)?\s[^\r\n]{0,120}\/fullmemdmp/is ascii wide
        $d4 = /createdump(\.exe)?\s[^\r\n]{0,60}(-f|--full)\b/is ascii wide
        $d5 = /sqldumper(\.exe)?\s[^\r\n]{0,40}0x0?1100/is ascii wide

    condition:
        filesize < 2MB and KQ_Active_Script and ($c or $p or ($l and any of ($d*)))
}

rule KQ_PE_LSASS_Dumper
{
    meta:
        description = "Unsigned program in a user folder that writes process memory dumps and names LSASS, where Windows keeps logged-on users' credentials"
        author = "Al-Khandaq"
        license = "GPL-3.0-only"
        confidence = "suspicious"
        severity = "high"
        reference = "https://attack.mitre.org/techniques/T1003/001/"

    strings:
        $l = "lsass.exe" ascii wide nocase
        $api = "MiniDumpWriteDump" ascii wide

    condition:
        uint16(0) == 0x5A4D
        and filesize < 20MB
        and pe.number_of_signatures == 0
        and KQ_PE_In_User_Writable_Folder
        and not KQ_PE_Installer_Stub
        and $l
        and ($api or pe.imports("dbghelp.dll", "MiniDumpWriteDump") or pe.imports("dbgcore.dll", "MiniDumpWriteDump"))
}

rule KQ_Credential_Dump_Registry_Hive
{
    meta:
        description = "Script that saves or copies the SAM or SECURITY registry hive, or the domain's NTDS database, which hold password hashes and secrets"
        author = "Al-Khandaq"
        license = "GPL-3.0-only"
        confidence = "suspicious"
        severity = "medium"
        reference = "https://attack.mitre.org/techniques/T1003/002/"

    strings:
        $r = /reg(\.exe)?\s+save\s+["']?HK(LM|EY_LOCAL_MACHINE)\\(SAM|SECURITY)\b/is ascii wide
        // A copy of the locked hive file through a shadow copy.
        $e = /esentutl(\.exe)?\s[^\r\n]{0,40}\/y\b[^\r\n]{0,80}\\config\\(SAM|SECURITY)\b/is ascii wide
        $s = /HarddiskVolumeShadowCopy[0-9]{1,3}\\Windows\\System32\\config\\(SAM|SECURITY)\b/is ascii wide
        // Install-from-media copy of a domain controller's NTDS.dit.
        $n = /ntdsutil(\.exe)?\s[^\r\n]{0,80}\bifm\b[^\r\n]{0,40}create\s+full\b/is ascii wide

    condition:
        filesize < 2MB and KQ_Active_Script and any of them
}

rule KQ_Script_Persistence_With_Payload
{
    meta:
        description = "Script that makes something start automatically (Run key, scheduled task or Startup folder) and points it at a temporary or user folder, a script host or a web address"
        author = "Al-Khandaq"
        license = "GPL-3.0-only"
        confidence = "suspicious"
        severity = "medium"
        reference = "https://attack.mitre.org/techniques/T1547/001/"

    strings:
        $run = /reg(\.exe)?\s+add\s+["']?HK[A-Z_]{1,20}\\Software\\Microsoft\\Windows\\CurrentVersion\\Run(Once)?\b[^\r\n]{0,240}(%temp%|%tmp%|%appdata%|%public%|\$env:(temp|tmp|appdata|public)|\\appdata\\|\\users\\public\\|mshta|wscript|cscript|regsvr32|rundll32|powershell|https?:\/\/)/is ascii wide
        $ps = /(New|Set)-ItemProperty\s[^\r\n]{0,120}CurrentVersion\\Run(Once)?\b[^\r\n]{0,240}(%temp%|%appdata%|\$env:(temp|tmp|appdata|public)|\\appdata\\|\\users\\public\\|mshta|wscript|cscript|regsvr32|rundll32|powershell|https?:\/\/)/is ascii wide
        $vbs = /RegWrite\s*\(?\s*"HK[A-Z_]{1,20}\\Software\\Microsoft\\Windows\\CurrentVersion\\Run(Once)?\\/is ascii wide
        $task = /schtasks(\.exe)?\s[^\r\n]{0,40}\/create\b[^\r\n]{0,240}\/tr\s[^\r\n]{0,40}(%temp%|%tmp%|%appdata%|%public%|\$env:(temp|tmp|appdata|public)|\\appdata\\|\\users\\public\\|mshta|wscript|cscript|regsvr32|rundll32|powershell|https?:\/\/)/is ascii wide
        $start1 = /\b(copy|xcopy|move|Copy-Item|Move-Item)\b[^\r\n]{0,160}(\.(exe|bat|cmd|vbs|vbe|js|jse|ps1|hta|scr|dll)\b|%~f0|\$PSCommandPath)[^\r\n]{0,160}Programs\\+Startup/is ascii wide
        $start2 = />>?\s*["']?[^\r\n]{0,120}Programs\\+Startup\\[^\r\n]{0,60}\.(bat|cmd|vbs|js|ps1|hta)\b/is ascii wide

    condition:
        filesize < 2MB and KQ_Active_Script and any of them
}

rule KQ_Script_WMI_Event_Persistence
{
    meta:
        description = "Script that registers a WMI event subscription which runs a command, a way of surviving reboots that leaves no file in the usual places"
        author = "Al-Khandaq"
        license = "GPL-3.0-only"
        confidence = "suspicious"
        severity = "medium"
        reference = "https://attack.mitre.org/techniques/T1546/003/"

    strings:
        $filter = "__EventFilter" ascii wide nocase
        $bind = "__FilterToConsumerBinding" ascii wide nocase
        $c1 = "CommandLineEventConsumer" ascii wide nocase
        $c2 = "ActiveScriptEventConsumer" ascii wide nocase

    condition:
        filesize < 2MB and KQ_Active_Script and $filter and $bind and any of ($c*)
}

rule KQ_Script_Shadow_Copy_Delete
{
    meta:
        description = "Script that deletes Windows shadow copies or backups, which removes the restore points ransomware does not want you to have"
        author = "Al-Khandaq"
        license = "GPL-3.0-only"
        confidence = "suspicious"
        severity = "medium"
        reference = "https://attack.mitre.org/techniques/T1490/"

    strings:
        $v1 = /vssadmin(\.exe)?\s+delete\s+shadows/is ascii wide
        $v2 = /shadowcopy\s+delete/is ascii wide
        $v3 = /Get-(WmiObject|CimInstance)\s+Win32_ShadowCopy[^\r\n]{0,80}(Delete|Remove-)/is ascii wide
        // Not `delete backup -keepVersions:N`, which is ordinary retention.
        $v4 = /wbadmin(\.exe)?\s+delete\s+catalog\b/is ascii wide
        $v6 = /wbadmin(\.exe)?\s+delete\s+systemstatebackup(\s+-quiet)?\s*(\r|\n|-keepversions:0\b|-deleteoldest\b)/is ascii wide
        // Shrinking the shadow storage to a few hundred MB deletes the copies.
        $v5 = /vssadmin(\.exe)?\s+resize\s+shadowstorage\s[^\r\n]{0,80}\/maxsize=\s*[0-9]{1,3}\s*MB\b/is ascii wide

    condition:
        filesize < 2MB and KQ_Active_Script and any of them
        // That one reports the same script at a higher tier.
        and not KQ_Script_Ransom_Prep
}

rule KQ_Script_Ransom_Service_Stop
{
    meta:
        description = "Script that stops or kills three or more kinds of backup, database, shadow-copy or mail services and does not start them again, as ransomware does so it can encrypt their files"
        author = "Al-Khandaq"
        license = "GPL-3.0-only"
        confidence = "suspicious"
        severity = "high"
        reference = "https://attack.mitre.org/techniques/T1489/"

    strings:
        $vss = /(net1?(\.exe)?\s+stop|sc(\.exe)?\s+(stop|config)|Stop-Service(\s+-Name)?)\s+["']?(vss|wbengine|swprv)\b/is ascii wide
        $sql = /(net1?(\.exe)?\s+stop|sc(\.exe)?\s+(stop|config)|Stop-Service(\s+-Name)?)\s+["']?[^\s"']{0,20}sql/is ascii wide
        $bak = /(net1?(\.exe)?\s+stop|sc(\.exe)?\s+(stop|config)|Stop-Service(\s+-Name)?)\s+["']?[^\s"']{0,20}(veeam|backup|acronis|vembk|bedbg)/is ascii wide
        $exc = /(net1?(\.exe)?\s+stop|sc(\.exe)?\s+(stop|config)|Stop-Service(\s+-Name)?)\s+["']?msexchange/is ascii wide
        $kill = /taskkill(\.exe)?\s[^\r\n]{0,20}\/im\s+["']?(sqlservr|sqlwriter|sqlagent|oracle|ocssd|dbsnmp|mysqld|veeam|outlook|winword|excel|thunderbird)/is ascii wide
        // A maintenance script starts what it stopped.
        $start = /(net1?(\.exe)?\s+start|sc(\.exe)?\s+start|Start-Service(\s+-Name)?)\s+["']?[^\s"']{0,20}(sql|vss|veeam|backup|msexchange)/is ascii wide

    condition:
        filesize < 2MB and KQ_Active_Script
        and 3 of ($vss, $sql, $bak, $exc, $kill)
        and not $start
}

rule KQ_Script_Event_Log_Clear
{
    meta:
        description = "Script that clears the Security event log, every event log, or the file system change journal, to hide what was done"
        author = "Al-Khandaq"
        license = "GPL-3.0-only"
        confidence = "suspicious"
        severity = "medium"
        reference = "https://attack.mitre.org/techniques/T1070/001/"

    strings:
        // for /F ... in ('wevtutil el') do wevtutil cl "%1"
        $loop = /wevtutil(\.exe)?\s+el\b[^\r\n]{0,120}wevtutil(\.exe)?\s+cl\b/is ascii wide
        $all = /Get-(WinEvent|EventLog)\s+-List(Log)?\s[^\r\n]{0,120}(Clear-EventLog|\.ClearLog\(|wevtutil(\.exe)?\s+cl\b)/is ascii wide
        $sec = /(wevtutil(\.exe)?\s+(cl|clear-log)\s+["']?Security\b|Clear-EventLog\s[^\r\n]{0,30}\bSecurity\b)/is ascii wide
        $cl = /(wevtutil(\.exe)?\s+(cl|clear-log)|Clear-EventLog)\s/is ascii wide
        $usn = /fsutil(\.exe)?\s+usn\s+deletejournal\b/is ascii wide

    condition:
        filesize < 2MB and KQ_Active_Script
        and ($loop or $all or $sec or #cl >= 3 or ($usn and $cl))
}

rule KQ_Script_Persistence_Hijack
{
    meta:
        description = "Script that makes something start with Windows by a less common route: the Winlogon shell or Userinit value, a debugger for a program, a new service, or a scheduled task, run from a user or temporary folder, by a script host or hidden"
        author = "Al-Khandaq"
        license = "GPL-3.0-only"
        confidence = "suspicious"
        severity = "medium"
        reference = "https://attack.mitre.org/techniques/T1547/004/"

    strings:
        // Winlogon: a second program after userinit.exe or explorer.exe, or one in a user folder.
        $wl = /(reg(\.exe)?\s+add|Set-ItemProperty|New-ItemProperty|RegWrite)\s[^\r\n]{0,80}\\Windows NT\\CurrentVersion\\Winlogon\b[^\r\n]{0,80}\b(Userinit|Shell)\b[^\r\n]{0,120}((userinit|explorer)\.exe\s*,\s*["']?[a-z%$\\]|%temp%|%tmp%|%appdata%|%public%|\$env:(temp|tmp|appdata|public)|\\appdata\\|\\users\\public\\|\\temp\\|mshta|wscript|cscript|regsvr32|rundll32|powershell)/is ascii wide
        // Image File Execution Options: a "debugger" that runs instead of the program (T1546.012, T1546.008).
        $ifeo = /(reg(\.exe)?\s+add|Set-ItemProperty|New-ItemProperty|RegWrite)\s[^\r\n]{0,80}\\Image File Execution Options\\[^\r\n]{1,80}\bDebugger\b/is ascii wide
        // A service whose program is in a user or temporary folder, or a shell command.
        $svc1 = /\bsc(\.exe)?\s+create\s[^\r\n]{0,120}binpath=\s*["']?[^\r\n]{0,20}(%temp%|%tmp%|%appdata%|%public%|\\appdata\\|\\users\\public\\|\\temp\\|cmd(\.exe)?\s+\/c|powershell|mshta|rundll32|regsvr32)/is ascii wide
        $svc2 = /New-Service\s[^\r\n]{0,120}-BinaryPathName\s+["']?[^\r\n]{0,20}(\$env:(temp|tmp|appdata|public)|%temp%|%appdata%|\\appdata\\|\\users\\public\\|\\temp\\|cmd(\.exe)?\s+\/c|powershell|mshta|rundll32|regsvr32)/is ascii wide
        // Register-ScheduledTask with an action that hides, decodes, downloads or runs from a user folder.
        $reg = "Register-ScheduledTask" ascii wide nocase
        $act1 = /New-ScheduledTaskAction\s[^\r\n]{0,40}-Execute\s+["']?(powershell|pwsh)(\.exe)?["']?[^\r\n]{0,200}(-w(indowstyle)?\s+hidden|-e(nc|ncodedcommand)?\s|\$env:(temp|tmp|appdata|public)|\\appdata\\|\\temp\\|https?:\/\/)/is ascii wide
        $act2 = /New-ScheduledTaskAction\s[^\r\n]{0,40}-Execute\s+["']?(mshta|wscript|cscript|rundll32|regsvr32)\b/is ascii wide
        $act3 = /New-ScheduledTaskAction\s[^\r\n]{0,40}-Execute\s+["']?(\$env:(temp|tmp|appdata|public)|%temp%|%appdata%|[a-z]:\\users\\[^\r\n"']{0,60}\\(appdata|downloads)\\|[a-z]:\\users\\public\\)/is ascii wide

    condition:
        filesize < 2MB and KQ_Active_Script
        and ($wl or $ifeo or $svc1 or $svc2 or ($reg and any of ($act*)))
}

rule KQ_Linux_Persistence_Downloader
{
    meta:
        description = "Shell script that makes a download, or a program in a temporary folder, start again by itself (cron, systemd, shell start-up files)"
        author = "Al-Khandaq"
        license = "GPL-3.0-only"
        confidence = "suspicious"
        severity = "medium"
        reference = "https://attack.mitre.org/techniques/T1053/003/"

    strings:
        $sh = "#!/" ascii
        // ... curl URL | sh ... >> /etc/crontab (or .bashrc, rc.local)
        $c1 = /(curl|wget)\s[^\n]{0,200}\|\s*(ba|da|z)?sh\b[^\n]{0,80}(>>?\s*["']?(\/etc\/crontab|\/etc\/cron\.d\/|\/var\/spool\/cron|[^\s"']{0,60}\.(bashrc|profile|zshrc)|\/etc\/rc\.local)|\|\s*crontab\s+-)/ ascii
        // (crontab -l; echo "... /tmp/x") | crontab -
        $c2 = /\(\s*crontab\s+-l[^\n]{0,40};\s*echo\s[^\n]{0,200}(curl|wget|\/tmp\/|\/dev\/shm\/|\/var\/tmp\/)[^\n]{0,200}\)\s*\|\s*crontab\s+-/ ascii
        $c3 = /(echo|printf)\s[^\n]{0,40}["']?(@reboot|[0-9*\/,-]+\s+[0-9*\/,-]+\s+[0-9*\/,-]+\s+[0-9*\/,-]+\s+[0-9*\/,-]+)\s[^\n]{0,60}(\/tmp\/|\/dev\/shm\/|\/var\/tmp\/)[^\n]{0,120}>>?\s*["']?(\/etc\/crontab|\/etc\/cron\.d\/|\/var\/spool\/cron)/ ascii
        // A systemd unit that runs from a temporary folder, then enabled.
        $u = /ExecStart=\s*(\/tmp\/|\/dev\/shm\/|\/var\/tmp\/|[^\n]{0,40}(curl|wget)\s[^\n]{0,200}\|\s*(ba)?sh\b)/ ascii
        $e = /systemctl\s+(--user\s+)?(enable|daemon-reload)\b/ ascii

    condition:
        filesize < 1MB
        and ($sh at 0 or extension == "sh")
        and (any of ($c*) or ($u and $e))
}

rule KQ_LOLBin_Proxy_Execution
{
    meta:
        description = "Script that uses a built-in Windows program (cmstp, installutil, msbuild, odbcconf, forfiles) to run other code"
        author = "Al-Khandaq"
        license = "GPL-3.0-only"
        confidence = "suspicious"
        severity = "medium"
        reference = "https://lolbas-project.github.io/"

    strings:
        $cmstp = /cmstp(\.exe)?\s[^\r\n]{0,30}\/(s|ns|au)\b[^\r\n]{0,80}\.inf\b/is ascii wide
        $inst = /installutil(\.exe)?\s[^\r\n]{0,80}\/(logtoconsole=false|logfile=\s)/is ascii wide
        $msb = /msbuild(\.exe)?\s[^\r\n]{0,60}(%temp%|%tmp%|%appdata%|%public%|\$env:(temp|tmp|appdata|public)|\\temp\\|\\appdata\\|\\users\\public\\)[^\r\n]{0,80}\.(xml|csproj|proj|txt)\b/is ascii wide
        $odbc = /odbcconf(\.exe)?\s[^\r\n]{0,40}([\/-]a\s*["']?\{\s*regsvr\b|\/f\s+[^\r\n]{0,80}\.rsp\b)/is ascii wide
        $ff = /forfiles(\.exe)?\s[^\r\n]{0,120}\/c\s+["']?(cmd(\.exe)?\s+\/c\s+)?(powershell|pwsh|mshta|regsvr32|rundll32|certutil|wscript|cscript)\b/is ascii wide

    condition:
        filesize < 2MB and KQ_Active_Script and any of them
}

rule KQ_MSBuild_Inline_Code_Loader
{
    meta:
        description = "MSBuild project whose inline task loads or runs code in memory, a way of running a program without an .exe"
        author = "Al-Khandaq"
        license = "GPL-3.0-only"
        confidence = "suspicious"
        severity = "medium"
        reference = "https://attack.mitre.org/techniques/T1127/001/"

    strings:
        $p = "<Project" ascii wide nocase
        $t1 = "CodeTaskFactory" ascii wide nocase
        $c = "<Code" ascii wide nocase
        $x1 = "VirtualAlloc" ascii wide nocase
        $x2 = "CreateThread" ascii wide nocase
        $x3 = "Assembly.Load" ascii wide nocase
        $x4 = "FromBase64String" ascii wide nocase
        $x5 = "DownloadData" ascii wide nocase
        $x6 = "DownloadString" ascii wide nocase

    condition:
        filesize < 2MB
        and extension matches /^(xml|csproj|vbproj|proj|targets|txt)$/
        and $p and $t1 and $c and any of ($x*)
}

rule KQ_Script_Download_And_Run
{
    meta:
        description = "Script that downloads a program into a temporary or user folder and starts it without checking what it got"
        author = "Al-Khandaq"
        license = "GPL-3.0-only"
        confidence = "suspicious"
        severity = "medium"
        reference = "https://attack.mitre.org/techniques/T1105/"

    strings:
        $c1 = /curl(\.exe)?\s[^\r\n]{0,200}https?:\/\/[^\r\n]{0,200}\s(-o|--output)\s+["']?(%temp%|%tmp%|%appdata%|%public%|\$env:(temp|tmp|appdata|public)|[^\s"']{0,60}\\(temp|appdata|users\\public)\\)[^\r\n"']{0,80}\.(exe|scr|dll|bat|cmd|ps1|vbs|hta)\b/is ascii wide
        $c2 = /curl(\.exe)?\s[^\r\n]{0,40}(-o|--output)\s+["']?(%temp%|%tmp%|%appdata%|%public%|\$env:(temp|tmp|appdata|public)|[^\s"']{0,60}\\(temp|appdata|users\\public)\\)[^\r\n"']{0,80}\.(exe|scr|dll|bat|cmd|ps1|vbs|hta)\b[^\r\n]{0,200}https?:\/\//is ascii wide
        $i1 = /(iwr|wget|curl|Invoke-WebRequest)\s[^\r\n]{0,240}-OutFile\s+["']?(%temp%|\$env:(temp|tmp|appdata|public)|[^\s"']{0,60}\\(temp|appdata|users\\public)\\)[^\r\n"']{0,80}\.(exe|scr|dll|bat|cmd|ps1|vbs|hta)\b/is ascii wide
        $i2 = /\.DownloadFile\([^\r\n]{0,240}(\$env:(temp|tmp|appdata|public)|\\(temp|appdata|users\\public)\\)[^\r\n]{0,80}\.(exe|scr|dll|bat|cmd|ps1|vbs|hta)\b/is ascii wide
        $r1 = "Start-Process" ascii wide nocase
        $r2 = "Invoke-Item" ascii wide nocase
        $r3 = /\bstart\s+(""\s+|\/b\s+|\/min\s+)*["']?(%|\$env)/is ascii wide
        $r4 = /[\r\n]\s*["']?(%temp%|%tmp%|%appdata%|%public%)\\[^\r\n]{0,80}\.(exe|bat|cmd)/is ascii wide
        $r5 = /&\s*["']?\$env:/is ascii wide
        // A script that verifies what it fetched is an installer, not a dropper.
        $ok1 = "Get-FileHash" ascii wide nocase
        $ok2 = "Get-AuthenticodeSignature" ascii wide nocase
        $ok3 = /certutil(\.exe)?\s+-hashfile/is ascii wide

    condition:
        filesize < 2MB and KQ_Active_Script and any of ($c*, $i*) and any of ($r*) and not any of ($ok*)
}

rule KQ_PowerShell_Obfuscated_Loader
{
    meta:
        description = "PowerShell that hides what it runs: Base64 or XOR-decoded text passed to Invoke-Expression, or commands built one character at a time"
        author = "Al-Khandaq"
        license = "GPL-3.0-only"
        confidence = "suspicious"
        severity = "medium"
        reference = "https://attack.mitre.org/techniques/T1027/"

    strings:
        $b1 = /FromBase64String.{0,300}\b(iex|Invoke-Expression)\b/is ascii wide
        $b2 = /\b(iex|Invoke-Expression)\b.{0,300}FromBase64String/is ascii wide
        $b3 = /FromBase64String.{0,300}Assembly\]?::Load/is ascii wide
        $x = /-bxor\s*(0x[0-9a-f]+|[0-9]+|\$[a-z_])/is ascii wide
        $e1 = /\b(iex|Invoke-Expression)\b/is ascii wide
        $e2 = /Assembly\]?::Load/is ascii wide
        $e3 = /\[scriptblock\]::Create/is ascii wide
        $e4 = "VirtualAlloc" ascii wide nocase
        $c = /\[char\]\s*\(?\s*(0x[0-9a-f]{2}|[0-9]{2,3})\s*\)?\s*\+/is ascii wide
        $j = /[0-9]{2,3}(\s*,\s*[0-9]{2,3}){15,}\s*\)?\s*\|\s*(%|foreach(-object)?)\s*\{\s*\[char\]/is ascii wide

    condition:
        filesize < 4MB
        and KQ_Active_Script
        and (any of ($b*) or ($x and any of ($e*)) or #c >= 8 or $j)
}

rule KQ_JS_WSF_Obfuscated_Dropper
{
    meta:
        description = "Windows Script Host file (JScript, WSF, HTA) whose code is built from character codes or unpacked with eval"
        author = "Al-Khandaq"
        license = "GPL-3.0-only"
        confidence = "suspicious"
        severity = "medium"
        reference = "https://attack.mitre.org/techniques/T1027/"

    strings:
        // Browser code uses these too, so a Windows Script Host object is required.
        $w1 = /ActiveXObject\s*\(/ ascii wide nocase
        // Old IE libraries use htmlfile for Object prototypes and XMLHTTP for requests.
        $browser = /ActiveXObject\s*\(\s*["'](htmlfile|Microsoft\.XMLHTTP|Msxml2\.XMLHTTP(\.[0-9]+\.[0-9]+)?)["']\s*\)/ ascii wide nocase
        $w2 = "WScript." ascii wide nocase
        $w3 = "Scripting.FileSystemObject" ascii wide nocase
        $l = /fromCharCode\s*\(\s*[0-9]{1,3}(\s*,\s*[0-9]{1,3}){30,}/is ascii wide
        $f = "fromCharCode" ascii wide nocase
        $v = /\beval\s*\(\s*(unescape|String\.fromCharCode|atob)\b/is ascii wide

    condition:
        filesize < 4MB
        and extension matches /^(js|jse|wsf|wsh|hta|sct)$/
        and (#w1 > #browser or $w2 or $w3)
        and ($l or $v or #f >= 20)
}
