/*
 * Al-Khandaq rules: documents, VBA macros and OneNote
 *
 * Copyright © 2026 Akhund Baba.
 * SPDX-License-Identifier: GPL-3.0-only; see LICENSE in this directory.
 *
 * The scanner unpacks Office files and hands the decompressed VBA source of
 * each module to the rules as a member named `<module>.vba`, so these rules
 * see macro code as text. `filepath` of a member is `<container>/<member>`.
 */

rule KQ_VBA_AutoExec_Shell
{
    meta:
        description = "Office macro that runs as soon as the document opens and starts a shell or another program"
        author = "Al-Khandaq"
        license = "GPL-3.0-only"
        confidence = "suspicious"
        severity = "medium"
        reference = "https://attack.mitre.org/techniques/T1204/002/"

    strings:
        $auto1 = /\bSub\s+(Auto_?Open|Document_Open|Workbook_Open|AutoExec|Document_Close|AutoClose)\b/ nocase
        $run1 = /\bShell\s*\(?\s*["a-z(]/ nocase
        $run2 = "WScript.Shell" nocase
        $run3 = "Shell.Application" nocase
        $run4 = "powershell" nocase
        $run5 = /\bCreateProcess[AW]?\b/ nocase
        $run6 = "Win32_Process" nocase

    condition:
        extension == "vba" and filesize < 4MB and $auto1 and any of ($run*)
}

rule KQ_VBA_AutoExec_Downloader
{
    meta:
        description = "Office macro that runs when the document opens, downloads a file and runs it"
        author = "Al-Khandaq"
        license = "GPL-3.0-only"
        confidence = "malicious"
        severity = "high"
        reference = "https://attack.mitre.org/techniques/T1105/"

    strings:
        $auto1 = /\bSub\s+(Auto_?Open|Document_Open|Workbook_Open|AutoExec)\b/ nocase
        $dl1 = "URLDownloadToFile" nocase
        $dl2 = "MSXML2.XMLHTTP" nocase
        $dl3 = "WinHttp.WinHttpRequest" nocase
        $dl4 = "Microsoft.XMLHTTP" nocase
        $dl5 = "DownloadString" nocase
        $dl6 = "DownloadFile" nocase
        $run1 = /\bShell\s*\(?\s*["a-z(]/ nocase
        $run2 = "WScript.Shell" nocase
        $run3 = "ShellExecute" nocase
        $run4 = "powershell" nocase

    condition:
        extension == "vba" and filesize < 4MB and $auto1 and any of ($dl*) and any of ($run*)
}

rule KQ_OneNote_Embedded_Script
{
    meta:
        description = "OneNote notebook with an embedded program, script, HTA or batch file (a delivery trick used since 2023)"
        author = "Al-Khandaq"
        license = "GPL-3.0-only"
        confidence = "suspicious"
        severity = "medium"
        reference = "https://attack.mitre.org/techniques/T1566/001/"

    strings:
        $s1 = "<hta:application" ascii wide nocase
        $s2 = "WScript.Shell" ascii wide nocase
        $s3 = "<script" ascii wide nocase
        $s4 = "@echo off" ascii nocase
        $s5 = "powershell" ascii wide nocase
        $s6 = "cmd /c" ascii wide nocase

    condition:
        filepath matches /\.one\/embedded-[0-9]+$/i
        and (uint16(0) == 0x5A4D or uint32(0) == 0x0000004C or any of them)
}

rule KQ_RTF_Equation_Editor_Exploit
{
    meta:
        description = "RTF document with an embedded Equation Editor object, the carrier of the CVE-2017-11882 family of exploits"
        author = "Al-Khandaq"
        license = "GPL-3.0-only"
        confidence = "suspicious"
        severity = "medium"
        reference = "https://nvd.nist.gov/vuln/detail/CVE-2017-11882"

    strings:
        $obj = "\\objdata" ascii nocase
        $upd = "\\objupdate" ascii nocase
        $eq1 = "Equation.3" ascii nocase
        $eq2 = "4571756174696f6e2e33" ascii nocase
        $eq3 = "0002CE02-0000-0000-C000-000000000046" ascii nocase
        $eq4 = "02ce020000000000c000000000000046" ascii nocase

    condition:
        uint32be(0) == 0x7B5C7274 and filesize < 20MB and $obj and any of ($eq*) and ($upd or #obj > 0)
}

rule KQ_XLM_Macrosheet_Exec
{
    meta:
        description = "Excel 4.0 (XLM) macro sheet that runs a program or calls Windows functions"
        author = "Al-Khandaq"
        license = "GPL-3.0-only"
        confidence = "suspicious"
        severity = "medium"
        reference = "https://attack.mitre.org/techniques/T1059/005/"

    strings:
        $x1 = /=\s*EXEC\(/ ascii wide nocase
        $x2 = /[=(,]\s*CALL\(/ ascii wide nocase
        $x3 = /[=(,]\s*REGISTER\(/ ascii wide nocase
        $x4 = "URLDownloadToFile" ascii wide nocase

    condition:
        filesize < 8MB and filepath matches /xl\/macrosheets\/[^\/]+\.xml$/i and any of them
}

rule KQ_XLM_Auto_Open_Binary
{
    meta:
        description = "Binary Excel workbook with an Excel 4.0 macro sheet that runs when the workbook opens"
        author = "Al-Khandaq"
        license = "GPL-3.0-only"
        confidence = "suspicious"
        severity = "medium"
        reference = "https://attack.mitre.org/techniques/T1059/005/"

    strings:
        // BOUNDSHEET record whose sheet type is 1 (macro sheet).
        $sheet = { 85 00 [2] [4] [1] 01 }
        // LBL record: built-in name Auto_Open (hidden or not).
        $auto = { 18 00 [2] (20 | 21) 00 00 01 [2] [2] [2] [4] 00 01 }

    condition:
        filesize < 32MB
        and (uint32(0) == 0xE011CFD0 or filepath matches /\/Workbook$/i)
        and $sheet and $auto
}

rule KQ_Office_Remote_Template
{
    meta:
        description = "Word document that fetches its template from a web address when opened, a way to bring in macros after mail filters have passed the file"
        author = "Al-Khandaq"
        license = "GPL-3.0-only"
        confidence = "suspicious"
        severity = "medium"
        reference = "https://attack.mitre.org/techniques/T1221/"

    strings:
        $a = /attachedTemplate"[^>]{0,200}Target="https?:/ ascii nocase
        $b = /Target="https?:[^>]{0,400}attachedTemplate"/ ascii nocase

    condition:
        filesize < 1MB and extension == "rels" and any of them
}

rule KQ_Disk_Image_Top_Level_Launcher
{
    meta:
        description = "Disk image with a shortcut at its top level that starts a shell or script host; opened from an email or download, it runs without the internet warning"
        author = "Al-Khandaq"
        license = "GPL-3.0-only"
        confidence = "suspicious"
        severity = "medium"
        reference = "https://attack.mitre.org/techniques/T1553/005/"

    strings:
        $s1 = "powershell" ascii wide nocase
        $s2 = "cmd.exe" ascii wide nocase
        $s3 = "rundll32" ascii wide nocase
        $s4 = "mshta" ascii wide nocase
        $s5 = "wscript" ascii wide nocase
        $s6 = "cscript" ascii wide nocase
        $s7 = "regsvr32" ascii wide nocase

    condition:
        filepath matches /\.(iso|img)\/[^\/\x5c]+\.lnk$/i and any of them
}

rule KQ_VHD_Embedded_Shortcut
{
    meta:
        description = "Virtual disk that holds a Windows shortcut; virtual disks mount without the internet warning, and a shortcut inside is the usual trigger"
        author = "Al-Khandaq"
        license = "GPL-3.0-only"
        confidence = "suspicious"
        severity = "medium"
        reference = "https://attack.mitre.org/techniques/T1553/005/"

    strings:
        $lnk = { 4C 00 00 00 01 14 02 00 00 00 00 00 C0 00 00 00 00 00 00 46 }
        $vhd = "conectix" ascii

    condition:
        filesize < 64MB
        and (uint32(0) == 0x78646876 or $vhd at 0 or $vhd at filesize - 512)
        and $lnk
}
