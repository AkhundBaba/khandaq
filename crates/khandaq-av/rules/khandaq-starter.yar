/*
 * Al-Khandaq starter rule pack
 *
 * Copyright © 2026 Akhund Baba.
 * SPDX-License-Identifier: GPL-3.0-only; see LICENSE in this directory.
 *
 * Small, conservative rules that work without a downloaded rule pack.
 * Every rule carries `author`, `license`, `confidence` ("malicious",
 * "suspicious" or "pua") and `severity` metadata; the scanner copies them
 * into each detection (see `rules.rs`, `tier_of`).
 *
 * External variables, set per file by the scanner:
 *   filename   file name only, e.g. "invoice.pdf.exe"
 *   filepath   full path
 *   extension  lowercase extension without the dot, e.g. "exe"
 */

rule KQ_EICAR_Test_File
{
    meta:
        description = "EICAR anti-virus test file (harmless, used to test scanners)"
        author = "Al-Khandaq"
        license = "GPL-3.0-only"
        confidence = "malicious"
        severity = "critical"
        reference = "https://www.eicar.org/download-anti-malware-testfile/"

    strings:
        // Hex so this rule file is not itself flagged as the test file.
        $head = { 58 35 4F 21 50 25 40 41 50 5B 34 5C 50 5A 58 35 34 28 50 5E 29 37 43 43 29 37 7D 24 }
        $body = { 45 49 43 41 52 2D 53 54 41 4E 44 41 52 44 2D 41 4E 54 49 56 49 52 55 53 2D 54 45 53 54 2D 46 49 4C 45 21 }

    condition:
        $head at 0 and $body and filesize <= 128
}

rule KQ_Double_Extension_Executable
{
    meta:
        description = "Executable disguised with a document or media extension in front of the real one (e.g. invoice.pdf.exe)"
        author = "Al-Khandaq"
        license = "GPL-3.0-only"
        confidence = "malicious"
        severity = "high"

    condition:
        filename matches /\.(pdf|docx?|xlsx?|pptx?|rtf|txt|csv|jpe?g|png|gif|bmp|mp[34]|avi|mov|wav|zip|rar|7z|html?)[ _.\-]*\.(exe|scr|com|pif|cpl|msi|bat|cmd|vbs|vbe|js|jse|wsf|hta|ps1|lnk)$/is
        and (
            uint16(0) == 0x5A4D                                   // PE
            or extension matches /^(bat|cmd|vbs|vbe|jse|wsf|hta|ps1)$/
            // npm packages carry modules called "index.doc.js"; nobody opens those by hand.
            or (extension == "js" and not filepath matches /[\\\/]node_modules[\\\/]/i)
            // Windows names its "Recent items" shortcuts after the file
            // opened ("report.pdf.lnk"), and Word does the same in its own
            // recovery folders: only shortcuts elsewhere count.
            or (extension == "lnk" and not filepath matches /Microsoft.(Windows|Office).Recent.|\\AppData\\Roaming\\Microsoft\\Word\\/i)
        )
}

rule KQ_Office_Macro_Dropper
{
    meta:
        description = "Office document with an auto-run macro that downloads or launches a program"
        author = "Al-Khandaq"
        license = "GPL-3.0-only"
        confidence = "malicious"
        severity = "high"

    strings:
        $vba1 = "VBA_PROJECT" wide ascii nocase
        $vba2 = "vbaProject.bin" ascii nocase
        $vba3 = "Attribute VB_Name" ascii

        $auto1 = "AutoOpen" ascii wide nocase
        $auto2 = "Document_Open" ascii wide nocase
        $auto3 = "Workbook_Open" ascii wide nocase
        $auto4 = "Auto_Open" ascii wide nocase
        $auto5 = "Document_Close" ascii wide nocase

        $act1 = "URLDownloadToFile" ascii wide nocase
        $act2 = "WScript.Shell" ascii wide nocase
        $act3 = "MSXML2.XMLHTTP" ascii wide nocase
        $act4 = "WinHttp.WinHttpRequest" ascii wide nocase
        $act5 = "Shell.Application" ascii wide nocase
        $act6 = "powershell" ascii wide nocase
        $act7 = "ADODB.Stream" ascii wide nocase
        $act8 = "CreateProcess" ascii wide nocase

    condition:
        (uint32be(0) == 0xD0CF11E0 or uint16(0) == 0x4B50)      // OLE2 or OOXML zip
        and any of ($vba*)
        and any of ($auto*)
        and 2 of ($act*)
        and filesize < 20MB
}

rule KQ_PowerShell_Download_Cradle
{
    meta:
        description = "PowerShell that downloads code and runs it straight from memory (download cradle)"
        author = "Al-Khandaq"
        license = "GPL-3.0-only"
        confidence = "suspicious"
        severity = "high"
        reference = "https://attack.mitre.org/techniques/T1059/001/"

    strings:
        // The download and what runs it must be close together (one
        // statement or a few lines): large modules such as PowerShellGet
        // download in one place and call .Invoke() far away.
        $c1 = /\b(iex|Invoke-Expression)\b.{0,400}(DownloadString|DownloadData|Net\.WebClient|Invoke-WebRequest|Invoke-RestMethod|Start-BitsTransfer|Msxml2\.XMLHTTP|\b(iwr|irm|curl|wget)\s+(-uri\s+)?['"]?https?:\/\/)/is ascii wide
        $c2 = /(DownloadString|DownloadData|Net\.WebClient|Invoke-WebRequest|Invoke-RestMethod|Start-BitsTransfer|Msxml2\.XMLHTTP|\b(iwr|irm|curl|wget)\s+(-uri\s+)?['"]?https?:\/\/).{0,400}(\b(iex|Invoke-Expression)\b|\[Reflection\.Assembly\]::Load|\.Invoke\(\s*\))/is ascii wide

        $enc = /powershell(\.exe)?\s+(-\w+\s+)*-e(nc|ncodedcommand)?\s+[A-Za-z0-9+\/=]{40,}/is ascii wide

    condition:
        filesize < 5MB and any of them
        // Module manifests are data: they list cmdlet names side by side
        // (FunctionsToExport) and are never run.
        and extension != "psd1"
}
