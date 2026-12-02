/*
 * Al-Khandaq rules: Windows programs (PE and .NET)
 *
 * Copyright © 2026 Akhund Baba.
 * SPDX-License-Identifier: GPL-3.0-only; see LICENSE in this directory.
 *
 * Every rule carries `author`, `license`, `confidence` ("malicious",
 * "suspicious" or "pua") and `severity` metadata. Heuristics here are
 * Suspicious at most unless the combination is specific to malware; the
 * false-positive test (tests/fp_system32.rs) scans a sample of
 * C:\Windows\System32 and fails on any hit from this file.
 *
 * `pe.number_of_signatures == 0` means no embedded signature. Windows'
 * own files are mostly catalog-signed (no embedded signature), so rules
 * that use it also exclude the Windows and Program Files folders by path.
 */

import "pe"
import "math"
import "dotnet"

private rule KQ_PE_In_User_Writable_Folder
{
    condition:
        filepath matches /\\(Users|ProgramData|Temp|tmp|\$Recycle\.Bin)\\/i
        and not filepath matches /^[a-z]:\\(Windows|Program Files|Program Files \(x86\))\\/i
        // Installer caches only elevated installers write to (WiX Burn).
        and not filepath matches /^[a-z]:\\ProgramData\\Package Cache\\/i
}

/*
 * A program built by a standard installer toolkit: Inno Setup (setup and
 * `_unins.tmp` uninstaller stubs), NSIS, WiX burn or InstallShield. These
 * unsigned stubs import keyboard, network and process APIs for ordinary
 * reasons (waiting for a keypress, downloading, closing the running app) and
 * are copied to %TEMP% by thousands of products, so the weak heuristics below
 * leave them alone. Strong, specific rules (shadow-copy wipe, system-name
 * disguise) do not use this exemption.
 */
private rule KQ_PE_Installer_Stub
{
    strings:
        $inno1 = "Inno Setup Setup Data" ascii
        $inno2 = "Inno Setup Messages" ascii
        $inno3 = "JR.Inno.Setup" ascii wide
        $nsis1 = "Nullsoft Install System" ascii
        $nsis2 = "NullsoftInst" ascii
        $wix = "WixBundleManifest" ascii wide
        $isc = "InstallShield" ascii wide

    condition:
        uint16(0) == 0x5A4D
        and (
            any of ($inno*)
            or any of ($nsis*)
            or $wix
            or ($isc and pe.version_info["CompanyName"] icontains "InstallShield")
            or pe.version_info["Comments"] icontains "built with Inno Setup"
        )
}

rule KQ_PE_System_Name_Outside_System32
{
    meta:
        description = "Program named like a core Windows process (svchost, lsass, csrss...) in a user or temp folder, a classic disguise"
        author = "Al-Khandaq"
        license = "GPL-3.0-only"
        confidence = "malicious"
        severity = "high"
        reference = "https://attack.mitre.org/techniques/T1036/005/"

    condition:
        uint16(0) == 0x5A4D
        and filename matches /^(svchost|lsass|csrss|smss|wininit|winlogon|services|spoolsv|lsm|taskhostw|dwm|conhost)\.exe$/i
        and KQ_PE_In_User_Writable_Folder
}

rule KQ_PE_UPX_Packed
{
    meta:
        description = "Program compressed with the UPX packer; common in malware, but also used by some legitimate tools"
        author = "Al-Khandaq"
        license = "GPL-3.0-only"
        confidence = "pua"
        severity = "low"

    condition:
        pe.is_pe
        and for any s in pe.sections : (s.name == "UPX0")
        and for any s in pe.sections : (s.name == "UPX1")
        and pe.number_of_signatures == 0
}

rule KQ_PE_Packed_Few_Imports
{
    meta:
        description = "Unsigned program in a user folder whose code is encrypted or compressed (high entropy) and that imports almost nothing, typical of packed malware"
        author = "Al-Khandaq"
        license = "GPL-3.0-only"
        confidence = "suspicious"
        severity = "medium"

    condition:
        pe.is_pe
        and filesize < 20MB
        and pe.number_of_signatures == 0
        and not dotnet.is_dotnet
        and (pe.characteristics & pe.DLL) == 0
        and pe.number_of_imported_functions < 12
        and for any s in pe.sections : (
            (s.characteristics & pe.SECTION_MEM_EXECUTE) != 0
            and s.raw_data_size > 16KB
            and math.entropy(s.raw_data_offset, s.raw_data_size) > 7.3
        )
        and not KQ_PE_Installer_Stub
        and KQ_PE_In_User_Writable_Folder
}

rule KQ_PE_Process_Injection_Imports
{
    meta:
        description = "Unsigned program in a user folder that imports the functions used to inject code into other processes"
        author = "Al-Khandaq"
        license = "GPL-3.0-only"
        confidence = "suspicious"
        severity = "medium"
        reference = "https://attack.mitre.org/techniques/T1055/"

    condition:
        pe.is_pe
        and filesize < 8MB
        and pe.number_of_signatures == 0
        and (pe.imports(/kernel32\.dll/i, /^VirtualAllocEx$/) > 0 or pe.imports(/ntdll\.dll/i, /^NtAllocateVirtualMemory$/) > 0)
        and (pe.imports(/kernel32\.dll/i, /^WriteProcessMemory$/) > 0 or pe.imports(/ntdll\.dll/i, /^NtWriteVirtualMemory$/) > 0)
        and (
            pe.imports(/kernel32\.dll/i, /^CreateRemoteThread(Ex)?$/) > 0
            or pe.imports(/ntdll\.dll/i, /^(NtCreateThreadEx|RtlCreateUserThread|NtQueueApcThread)$/) > 0
            or pe.imports(/kernel32\.dll/i, /^(QueueUserAPC|SetThreadContext)$/) > 0
        )
        and not KQ_PE_Installer_Stub
        and KQ_PE_In_User_Writable_Folder
}

rule KQ_PE_Keylogger_Imports
{
    meta:
        description = "Unsigned program in a user folder that hooks or polls the keyboard and talks to the network"
        author = "Al-Khandaq"
        license = "GPL-3.0-only"
        confidence = "suspicious"
        severity = "medium"
        reference = "https://attack.mitre.org/techniques/T1056/001/"

    condition:
        pe.is_pe
        and filesize < 8MB
        and pe.number_of_signatures == 0
        and (pe.imports(/user32\.dll/i, /^SetWindowsHookEx[AW]$/) > 0 or pe.imports(/user32\.dll/i, /^GetAsyncKeyState$/) > 0)
        and pe.imports(/user32\.dll/i, /^(GetForegroundWindow|GetWindowText[AW])$/) > 0
        and (
            pe.imports(/wininet\.dll/i, /^(InternetOpen[AW]|HttpSendRequest[AW]|InternetWriteFile)$/) > 0
            or pe.imports(/ws2_32\.dll/i, /^(send|WSASend|connect)$/) > 0
            or pe.imports("ws2_32.dll", 16) > 0
            or pe.imports(/winhttp\.dll/i, /^WinHttpSendRequest$/) > 0
        )
        and not KQ_PE_Installer_Stub
        and KQ_PE_In_User_Writable_Folder
}

rule KQ_PE_Fake_Microsoft_Unsigned
{
    meta:
        description = "Program in a user folder that claims to be made by Microsoft but carries no signature; Microsoft signs its programs"
        author = "Al-Khandaq"
        license = "GPL-3.0-only"
        confidence = "suspicious"
        severity = "medium"
        reference = "https://attack.mitre.org/techniques/T1036/"

    condition:
        pe.is_pe
        and pe.number_of_signatures == 0
        and pe.version_info["CompanyName"] icontains "Microsoft"
        and KQ_PE_In_User_Writable_Folder
}

rule KQ_DotNet_Reflective_Loader
{
    meta:
        description = ".NET program that decodes data and loads it as code in memory, and touches the antimalware scan interface"
        author = "Al-Khandaq"
        license = "GPL-3.0-only"
        confidence = "suspicious"
        severity = "medium"
        reference = "https://attack.mitre.org/techniques/T1620/"

    strings:
        $load = "Assembly" ascii wide
        $load2 = "Load" ascii wide
        $b64 = "FromBase64String" ascii wide
        $amsi1 = "AmsiScanBuffer" ascii wide
        $amsi2 = "amsi.dll" ascii wide nocase
        $vp = "VirtualProtect" ascii wide

    condition:
        dotnet.is_dotnet
        and filesize < 8MB
        and pe.number_of_signatures == 0
        and $load and $load2 and $b64
        and any of ($amsi*) and $vp
}

rule KQ_PE_Ransom_Shadow_Copy_Wipe
{
    meta:
        description = "Unsigned program that deletes shadow copies and turns off recovery, as ransomware does before encrypting"
        author = "Al-Khandaq"
        license = "GPL-3.0-only"
        confidence = "malicious"
        severity = "critical"
        reference = "https://attack.mitre.org/techniques/T1490/"

    strings:
        $v1 = "vssadmin delete shadows" ascii wide nocase
        $v2 = "vssadmin.exe delete shadows" ascii wide nocase
        $v3 = "shadowcopy delete" ascii wide nocase
        $v4 = "Win32_ShadowCopy" ascii wide nocase
        $r1 = "recoveryenabled no" ascii wide nocase
        $r2 = "bootstatuspolicy ignoreallfailures" ascii wide nocase
        $r3 = "wbadmin delete catalog" ascii wide nocase
        $r4 = "delete systemstatebackup" ascii wide nocase

    condition:
        uint16(0) == 0x5A4D
        and pe.number_of_signatures == 0
        and any of ($v*) and any of ($r*)
}
