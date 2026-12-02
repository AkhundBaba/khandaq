/*
 * Al-Khandaq rules: scripts, shortcuts and HTML applications
 *
 * Copyright © 2026 Akhund Baba.
 * SPDX-License-Identifier: GPL-3.0-only; see LICENSE in this directory.
 *
 * Every rule carries `author`, `license`, `confidence` and `severity`.
 * Scripts are matched on text, so every rule limits `filesize` and most
 * require a script or shortcut file type (by extension or magic bytes).
 */

private rule KQ_Script_File
{
    condition:
        extension matches /^(ps1|psm1|bat|cmd|vbs|vbe|js|jse|wsf|wsh|hta|sct|lnk|url|txt|vba)$/
        or uint32(0) == 0x0000004C
}

rule KQ_HTA_Launcher
{
    meta:
        description = "HTML application (HTA) that starts a shell or another program"
        author = "Al-Khandaq"
        license = "GPL-3.0-only"
        confidence = "suspicious"
        severity = "medium"
        reference = "https://attack.mitre.org/techniques/T1218/005/"

    strings:
        $hta = "<hta:application" ascii wide nocase
        $s1 = "WScript.Shell" ascii wide nocase
        $s2 = "Shell.Application" ascii wide nocase
        $r1 = ".Run(" ascii wide nocase
        $r2 = ".Run " ascii wide nocase
        $r3 = ".ShellExecute" ascii wide nocase
        $r4 = ".Exec(" ascii wide nocase

    condition:
        filesize < 2MB
        and ($hta or extension == "hta")
        and any of ($s*) and any of ($r*)
}

rule KQ_Script_Download_Save_Run
{
    meta:
        description = "Script that downloads a file, saves it to disk and runs it (a dropper)"
        author = "Al-Khandaq"
        license = "GPL-3.0-only"
        confidence = "malicious"
        severity = "high"
        reference = "https://attack.mitre.org/techniques/T1105/"

    strings:
        $d1 = "MSXML2.XMLHTTP" ascii wide nocase
        $d2 = "MSXML2.ServerXMLHTTP" ascii wide nocase
        $d3 = "WinHttp.WinHttpRequest" ascii wide nocase
        $d4 = "Microsoft.XMLHTTP" ascii wide nocase
        $d5 = "URLDownloadToFile" ascii wide nocase
        $save1 = "ADODB.Stream" ascii wide nocase
        $save2 = "SaveToFile" ascii wide nocase
        $save3 = "CreateTextFile" ascii wide nocase
        $run1 = "WScript.Shell" ascii wide nocase
        $run2 = "Shell.Application" ascii wide nocase
        $run3 = "ShellExecute" ascii wide nocase
        $http = /https?:\/\/[a-z0-9.\-]{4,}/ ascii wide nocase

    condition:
        filesize < 2MB
        and extension matches /^(vbs|vbe|js|jse|wsf|wsh|hta|sct|vba)$/
        and any of ($d*) and any of ($save*) and any of ($run*) and $http
}

rule KQ_LNK_Hidden_Shell
{
    meta:
        description = "Shortcut that starts PowerShell, cmd, mshta or a script host with hidden, encoded or download arguments"
        author = "Al-Khandaq"
        license = "GPL-3.0-only"
        confidence = "malicious"
        severity = "high"
        reference = "https://attack.mitre.org/techniques/T1204/002/"

    strings:
        $t1 = "powershell" ascii wide nocase
        $t2 = "pwsh" ascii wide nocase
        $t3 = "mshta" ascii wide nocase
        $t4 = "wscript" ascii wide nocase
        $t5 = "cscript" ascii wide nocase
        $t6 = "cmd.exe" ascii wide nocase
        $a1 = /-w(in(dow)?(style)?)?\s+h(idden)?/ ascii wide nocase
        $a2 = /-e(nc|ncodedcommand)?\s+[A-Za-z0-9+\/=]{20,}/ ascii wide
        $a3 = "http://" ascii wide nocase
        $a4 = "https://" ascii wide nocase
        $a5 = "FromBase64String" ascii wide nocase
        $a6 = "DownloadString" ascii wide nocase

    condition:
        uint32(0) == 0x0000004C
        and filesize < 1MB
        and any of ($t*)
        and 2 of ($a*)
}

rule KQ_PowerShell_Encoded_Hidden
{
    meta:
        description = "Command line that starts hidden PowerShell with a long encoded command"
        author = "Al-Khandaq"
        license = "GPL-3.0-only"
        confidence = "suspicious"
        severity = "medium"
        reference = "https://attack.mitre.org/techniques/T1027/010/"

    strings:
        $ps = "powershell" ascii wide nocase
        $hid = /-w(in(dow)?(style)?)?\s+h(idden)?\b/ ascii wide nocase
        $nop = /-nop(rofile)?\b/ ascii wide nocase
        $enc = /\s-e(nc|ncodedcommand)?\s+[A-Za-z0-9+\/]{100,}={0,2}/ ascii wide

    condition:
        filesize < 2MB
        and KQ_Script_File
        and $ps and $enc and ($hid or $nop)
}

rule KQ_LOLBin_Download_Or_Proxy
{
    meta:
        description = "Script or shortcut that abuses a built-in Windows program (certutil, bitsadmin, mshta, regsvr32, rundll32, msiexec) to download or run code"
        author = "Al-Khandaq"
        license = "GPL-3.0-only"
        confidence = "suspicious"
        severity = "medium"
        reference = "https://lolbas-project.github.io/"

    strings:
        $c1 = /certutil(\.exe)?\s+(-f\s+)?-(urlcache|verifyctl)\b[^\r\n]{0,80}https?:\/\//is ascii wide
        $c2 = /certutil(\.exe)?\s+-decode(hex)?\s/is ascii wide
        $b1 = /bitsadmin(\.exe)?\s+\/transfer\b[^\r\n]{0,120}https?:\/\//is ascii wide
        $m1 = /mshta(\.exe)?\s+["']?(https?:|vbscript:|javascript:)/is ascii wide
        $r1 = /regsvr32(\.exe)?\s+[^\r\n]{0,40}\/i:\s*https?:\/\//is ascii wide
        $r2 = /rundll32(\.exe)?\s+[^\r\n]{0,10}javascript:/is ascii wide
        $r3 = /rundll32(\.exe)?\s+url\.dll,\s*(FileProtocolHandler|OpenURL)/is ascii wide
        $i1 = /msiexec(\.exe)?\s+[^\r\n]{0,30}\/q[^\r\n]{0,60}https?:\/\//is ascii wide
        $w1 = /wmic(\.exe)?\s+[^\r\n]{0,40}process\s+call\s+create/is ascii wide

    condition:
        filesize < 2MB
        and KQ_Script_File
        and any of them
}

rule KQ_AMSI_Bypass_Script
{
    meta:
        description = "Script that switches off the Windows antimalware scan interface (AMSI) before running more code"
        author = "Al-Khandaq"
        license = "GPL-3.0-only"
        confidence = "malicious"
        severity = "high"
        reference = "https://attack.mitre.org/techniques/T1562/001/"

    strings:
        $a1 = "AmsiUtils" ascii wide nocase
        $a2 = "amsiInitFailed" ascii wide nocase
        $b1 = "AmsiScanBuffer" ascii wide nocase
        $b2 = "VirtualProtect" ascii wide nocase
        $b3 = "GetProcAddress" ascii wide nocase

    condition:
        filesize < 2MB
        and extension matches /^(ps1|psm1|txt|bat|cmd|vbs|js|hta)$/
        and (($a1 and $a2) or ($b1 and $b2 and $b3))
}

rule KQ_Script_Defender_Tamper
{
    meta:
        description = "Script that turns off Microsoft Defender or excludes whole drives from it"
        author = "Al-Khandaq"
        license = "GPL-3.0-only"
        confidence = "suspicious"
        severity = "medium"
        reference = "https://attack.mitre.org/techniques/T1562/001/"

    strings:
        $d1 = /Set-MpPreference\s+-Disable(RealtimeMonitoring|BehaviorMonitoring|IOAVProtection|ScriptScanning)\s+(\$true|1)/is ascii wide
        $d2 = /Add-MpPreference\s+-ExclusionPath\s+["']?[a-z]:\\?["']?(\s|$)/is ascii wide
        $d3 = /DisableAntiSpyware[^\r\n]{0,40}\b1\b/is ascii wide
        $d4 = /sc(\.exe)?\s+(stop|delete|config)\s+WinDefend/is ascii wide

    condition:
        filesize < 2MB
        and KQ_Script_File
        and any of them
}

rule KQ_Script_Ransom_Prep
{
    meta:
        description = "Script that deletes shadow copies and backups and turns off recovery, as ransomware does before encrypting"
        author = "Al-Khandaq"
        license = "GPL-3.0-only"
        confidence = "malicious"
        severity = "critical"
        reference = "https://attack.mitre.org/techniques/T1490/"

    strings:
        $v1 = /vssadmin(\.exe)?\s+delete\s+shadows/is ascii wide
        $v2 = /shadowcopy\s+delete/is ascii wide
        $v3 = /Get-WmiObject\s+Win32_ShadowCopy[^\r\n]{0,80}Delete/is ascii wide
        $r1 = /bcdedit(\.exe)?\s+\/set\s+\{default\}\s+recoveryenabled\s+no/is ascii wide
        $r2 = /wbadmin(\.exe)?\s+delete\s+(catalog|systemstatebackup)/is ascii wide

    condition:
        filesize < 2MB
        and KQ_Script_File
        and any of ($v*) and any of ($r*)
}

rule KQ_Linux_Pipe_To_Shell_Dropper
{
    meta:
        description = "Shell script that downloads a program to a temporary folder, makes it executable and runs it"
        author = "Al-Khandaq"
        license = "GPL-3.0-only"
        confidence = "suspicious"
        severity = "medium"
        reference = "https://attack.mitre.org/techniques/T1105/"

    strings:
        $sh = "#!/" ascii
        $dl = /\b(curl|wget)\b[^\n]{0,120}https?:\/\/[^\n]{0,200}(\/tmp\/|\/dev\/shm\/|\/var\/tmp\/)/ ascii
        $cx = /chmod\s+(\+x|[0-7]?7[0-7][0-7])\s+(\/tmp\/|\/dev\/shm\/|\/var\/tmp\/)/ ascii
        $hide = /(nohup|setsid|>\s*\/dev\/null\s+2>&1\s*&)/ ascii

    condition:
        filesize < 1MB and $sh at 0 and $dl and $cx and $hide
}

rule KQ_Coin_Miner_Config
{
    meta:
        description = "Cryptocurrency miner (XMRig-style configuration or command line); uses the computer's power for someone else"
        author = "Al-Khandaq"
        license = "GPL-3.0-only"
        confidence = "pua"
        severity = "low"

    strings:
        $p1 = "stratum+tcp://" ascii wide nocase
        $p2 = "stratum+ssl://" ascii wide nocase
        $x1 = "donate-level" ascii wide
        $x2 = "\"randomx\"" ascii wide nocase
        $x3 = "--cpu-max-threads-hint" ascii wide
        $x4 = "nicehash" ascii wide nocase

    condition:
        filesize < 20MB
        and (extension matches /^(json|conf|cfg|ini|bat|cmd|ps1|psm1|vbs|sh)$/
             or uint16(0) == 0x5A4D or uint32(0) == 0x464C457F)
        and any of ($p*) and any of ($x*)
}
