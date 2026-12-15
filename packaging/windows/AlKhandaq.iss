; Al-Khandaq setup, Inno Setup 6 fallback for machines without WiX.
; The MSI (Product.wxs) is the primary installer: use it for Intune, GPO and
; any managed deployment. This script mirrors its behaviour as a setup.exe:
;
;   iscc /DVersion=1.0.0 /DBinDir=..\..\target\release /O..\..\dist packaging\windows\AlKhandaq.iss
;
; Silent use:
;   AlKhandaq-1.0.0-x64-setup.exe /VERYSILENT /SUPPRESSMSGBOXES /NORESTART /FLEET_URL=https://fleet:8443 /ENROLL_TOKEN=kqe_...
;   AlKhandaq-1.0.0-x64-setup.exe /VERYSILENT /SUPPRESSMSGBOXES /NORESTART /LICENCE_KEY=KQL1....
;   "C:\Program Files\Al-Khandaq\unins000.exe" /VERYSILENT [/PURGEDATA=1] [/QUARANTINE=keep|restore|delete]
;   (silently, quarantined files are kept unless /QUARANTINE says otherwise; /PURGEDATA=1 removes them)
;
; Repair: run the same setup.exe again. It replaces the program files and keeps
; settings and data.
;
; Components (the MSI's features): agent (always), tray, app. Servers and RDS
; hosts without WebView2:
;   AlKhandaq-1.0.0-x64-setup.exe /VERYSILENT /SUPPRESSMSGBOXES /NORESTART /TYPE=agent
; or pick them: /COMPONENTS="agent,tray". A later run without /TYPE or
; /COMPONENTS keeps the previous choice; a run that drops a component removes
; its files, shortcut and registration (see [InstallDelete] and [Registry]).
;
; Do not install both the MSI and this setup on one machine; they share the
; service name and folders but not their uninstall records.

#ifndef Version
  #define Version "1.0.0"
#endif
#ifndef BinDir
  #define BinDir "..\..\target\release"
#endif
#define Kit "..\..\design\logo\kit"

[Setup]
AppId={{2672C334-F20D-433F-9E55-8F6C13FEFAC2}
AppName=Al-Khandaq
AppVersion={#Version}
AppVerName=Al-Khandaq {#Version}
AppPublisher=Akhund Baba
AppPublisherURL=https://akhundbaba.af
AppSupportURL=https://www.al-khandaq.com/docs/
AppUpdatesURL=https://www.al-khandaq.com/download/
DefaultDirName={autopf64}\Al-Khandaq
; A LocalSystem service must run from an admin-only folder: no folder choice.
DisableDirPage=yes
DisableProgramGroupPage=yes
DisableReadyPage=no
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
LicenseFile=..\common\LICENSE.txt
SetupIconFile={#Kit}\al-khandaq-app.ico
UninstallDisplayIcon={app}\al-khandaq.ico
UninstallDisplayName=Al-Khandaq
OutputBaseFilename=AlKhandaq-{#Version}-x64-setup
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
ChangesEnvironment=yes
CloseApplications=force
; [Run] starts the new tray; the app stays closed until opened.
RestartApplications=no
; Reproducible output: no build timestamp in the setup's file times.
TimeStampsInUTC=yes

; Type and component names are part of the deployment contract (/TYPE=agent):
; never rename them.
[Types]
Name: "full"; Description: "Agent, tray icon and desktop app"
Name: "agent"; Description: "Agent only (servers, RDS hosts; no WebView2)"
Name: "custom"; Description: "Choose"; Flags: iscustom

[Components]
Name: "agent"; Description: "Al-Khandaq agent, khandaq command and Event Log source"; Types: full agent custom; Flags: fixed
Name: "tray"; Description: "Tray icon and notifications for everyone who signs in"; Types: full
Name: "app"; Description: "Desktop app (needs Microsoft Edge WebView2)"; Types: full

[Files]
Source: "{#BinDir}\khandaq-agent.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#BinDir}\khandaq-scan-worker.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#BinDir}\khandaq-binaries.sha256"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#BinDir}\khandaq-binaries.sha256.sig"; DestDir: "{app}"; Flags: ignoreversion skipifsourcedoesntexist
Source: "{#BinDir}\khandaq-app.exe"; DestDir: "{app}"; Flags: ignoreversion; Components: app
Source: "{#BinDir}\khandaq-tray.exe"; DestDir: "{app}"; Flags: ignoreversion; Components: tray
Source: "{#BinDir}\khandaq.exe"; DestDir: "{app}\bin"; Flags: ignoreversion
Source: "..\common\LICENSE.txt"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\common\SOURCE.txt"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\common\THIRD-PARTY-NOTICES.txt"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#Kit}\al-khandaq-app.ico"; DestDir: "{app}"; DestName: "al-khandaq.ico"; Flags: ignoreversion
; Next to the agent, which reads it there. The data folder is the agent's own
; (see PrepareDataFolder); setup never creates or writes it.
Source: "..\common\agent.toml"; DestDir: "{app}"; Flags: onlyifdoesntexist uninsneveruninstall

[Icons]
; Toasts carry this AppUserModelID (see README.md, Notifications).
Name: "{autoprograms}\Al-Khandaq"; Filename: "{app}\khandaq-app.exe"; WorkingDir: "{app}"; AppUserModelID: "org.alkhandaq.app"; Components: app

; A component dropped on a later run: its files and shortcut go.
[InstallDelete]
Type: files; Name: "{app}\khandaq-tray.exe"; Components: not tray
Type: files; Name: "{app}\khandaq-app.exe"; Components: not app
Type: files; Name: "{autoprograms}\Al-Khandaq.lnk"; Components: not app

[Registry]
Root: HKLM; Subkey: "SOFTWARE\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "KhandaqTray"; ValueData: """{app}\khandaq-tray.exe"""; Flags: uninsdeletevalue; Components: tray
Root: HKLM; Subkey: "SOFTWARE\Microsoft\Windows\CurrentVersion\Run"; ValueType: none; ValueName: "KhandaqTray"; Flags: deletevalue; Components: not tray
Root: HKLM; Subkey: "SYSTEM\CurrentControlSet\Control\Session Manager\Environment"; ValueType: expandsz; ValueName: "Path"; ValueData: "{olddata};{app}\bin"; Check: NeedsAddPath(ExpandConstant('{app}\bin'))

; Toast identity and alkhandaq: links; the app only navigates on a link.
Root: HKLM; Subkey: "SOFTWARE\Classes\AppUserModelId\org.alkhandaq.app"; ValueType: string; ValueName: "DisplayName"; ValueData: "Al-Khandaq"; Flags: uninsdeletekey; Components: app
Root: HKLM; Subkey: "SOFTWARE\Classes\alkhandaq"; ValueType: string; ValueName: ""; ValueData: "URL:Al-Khandaq"; Flags: uninsdeletekey; Components: app
Root: HKLM; Subkey: "SOFTWARE\Classes\alkhandaq"; ValueType: string; ValueName: "URL Protocol"; ValueData: ""; Components: app
Root: HKLM; Subkey: "SOFTWARE\Classes\alkhandaq\DefaultIcon"; ValueType: string; ValueName: ""; ValueData: """{app}\khandaq-app.exe"",0"; Components: app
Root: HKLM; Subkey: "SOFTWARE\Classes\alkhandaq\shell\open\command"; ValueType: string; ValueName: ""; ValueData: """{app}\khandaq-app.exe"" ""%1"""; Components: app
Root: HKLM; Subkey: "SOFTWARE\Classes\alkhandaq"; ValueType: none; Flags: deletekey; Components: not app
Root: HKLM; Subkey: "SOFTWARE\Classes\AppUserModelId\org.alkhandaq.app"; ValueType: none; Flags: deletekey; Components: not app

; Event Log "Al-Khandaq" with source Al-Khandaq (see docs/siem.md); the agent
; repeats this at each start.
Root: HKLM; Subkey: "SYSTEM\CurrentControlSet\Services\EventLog\Al-Khandaq"; Flags: uninsdeletekey
; The tray registers these per-user identities at startup as well.
Root: HKCU; Subkey: "Software\Classes\alkhandaq"; Flags: uninsdeletekey
Root: HKCU; Subkey: "Software\Classes\AppUserModelId\org.alkhandaq.app"; Flags: uninsdeletekey
Root: HKLM; Subkey: "SYSTEM\CurrentControlSet\Services\EventLog\Al-Khandaq\Al-Khandaq"; ValueType: expandsz; ValueName: "EventMessageFile"; ValueData: "%SystemRoot%\Microsoft.NET\Framework64\v4.0.30319\EventLogMessages.dll"
Root: HKLM; Subkey: "SYSTEM\CurrentControlSet\Services\EventLog\Al-Khandaq\Al-Khandaq"; ValueType: dword; ValueName: "TypesSupported"; ValueData: "7"

[Run]
; The tray now, also silently and after an upgrade (CloseApplications closed
; the old one), rather than at the next logon.
Filename: "{app}\khandaq-tray.exe"; Flags: nowait runasoriginaluser; Components: tray
Filename: "{app}\khandaq-app.exe"; Parameters: "--section firstrun"; Description: "Open Al-Khandaq"; Flags: postinstall nowait skipifsilent runasoriginaluser unchecked; Components: app

[UninstallRun]
Filename: "{app}\khandaq-agent.exe"; Parameters: "service uninstall"; Flags: runhidden waituntilterminated; RunOnceId: "RemoveService"

[Code]
const
  ServiceName = 'Khandaq';

function NeedsAddPath(Dir: string): Boolean;
var
  Path: string;
begin
  if not RegQueryStringValue(HKLM, 'SYSTEM\CurrentControlSet\Control\Session Manager\Environment', 'Path', Path) then
  begin
    Result := True;
    exit;
  end;
  Result := Pos(';' + Uppercase(Dir) + ';', ';' + Uppercase(Path) + ';') = 0;
end;

procedure RemovePath(Dir: string);
var
  Path: string;
  P: Integer;
begin
  if not RegQueryStringValue(HKLM, 'SYSTEM\CurrentControlSet\Control\Session Manager\Environment', 'Path', Path) then
    exit;
  P := Pos(';' + Uppercase(Dir), Uppercase(Path));
  if P > 0 then
  begin
    Delete(Path, P, Length(Dir) + 1);
    RegWriteExpandStringValue(HKLM, 'SYSTEM\CurrentControlSet\Control\Session Manager\Environment', 'Path', Path);
  end;
end;

function Run(const Exe, Params: string): Integer;
begin
  if not Exec(Exe, Params, '', SW_HIDE, ewWaitUntilTerminated, Result) then
    Result := -1;
end;

// Setup never creates, re-owns or writes the data folder
// (%ProgramData%\Al-Khandaq): users can create folders in ProgramData, so one
// may already be there, made and held open by a user, and re-owning it would
// keep their handle and its rights. Before anything is installed, the new
// agent (extracted to {tmp}) runs `service prepare-data`, which does what the
// service does at start: it keeps the folder only if its marker proves the
// agent created it, renames anything else to Al-Khandaq.untrusted-<random>,
// and creates a fresh, locked, marked folder. If the folder cannot be renamed
// because a process holds it open, setup stops here with the agent's message,
// which names that process (PID). Returns '' on success, else the message.
function PrepareDataFolder: String;
var
  Agent, Output: string;
  Text: AnsiString;
  Code: Integer;
begin
  Result := '';
  ExtractTemporaryFile('khandaq-agent.exe');
  Agent := ExpandConstant('{tmp}\khandaq-agent.exe');
  Output := ExpandConstant('{tmp}\prepare-data.txt');
  Code := Run(ExpandConstant('{cmd}'), '/c ""' + Agent + '" service prepare-data > "' + Output + '" 2>&1"');
  if Code = 0 then exit;
  if not LoadStringFromFile(Output, Text) then Text := '';
  Result := 'Al-Khandaq cannot use its data folder ' + ExpandConstant('{commonappdata}\Al-Khandaq') +
            ' (exit code ' + IntToStr(Code) + '):' + #13#10#13#10 + String(Text) + #13#10 +
            'Nothing was installed. End the process named above (or sign its user out) and run setup again.';
end;

// Stop the running service before files are replaced (upgrades), then
// prepare the data folder.
function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  I: Integer;
begin
  Result := '';
  if Run(ExpandConstant('{sys}\sc.exe'), 'stop ' + ServiceName) = 0 then
    for I := 1 to 60 do
    begin
      if Run(ExpandConstant('{cmd}'), '/c sc.exe query ' + ServiceName + ' | find "STOPPED" >nul') = 0 then break;
      Sleep(500);
    end;
  // sc stop returns before the process exits; give the image time to unlock.
  Sleep(2000);
  Result := PrepareDataFolder;
  // Leave an upgraded machine as it was: start the old agent again.
  if Result <> '' then
    Run(ExpandConstant('{sys}\sc.exe'), 'start ' + ServiceName);
end;

// True when S can sit inside a TOML basic string as is: no quote, backslash
// or control character that would end the string or start a new key.
function TomlSafe(S: string): Boolean;
var
  I: Integer;
begin
  Result := True;
  for I := 1 to Length(S) do
    if (S[I] = '"') or (S[I] = '\') or (Ord(S[I]) < 32) or (Ord(S[I]) = 127) then
    begin
      Result := False;
      exit;
    end;
end;

// /FLEET_URL=: a [fleet] section in agent.toml, only if it has none yet. A
// second section makes the file invalid TOML, and the agent then ignores the
// whole file, webhook and licence key included. Change it by editing the file.
procedure WriteFleetConfig;
var
  Url, Token, Fp, Toml, Section: string;
  Existing: AnsiString;
begin
  Url := Trim(ExpandConstant('{param:FLEET_URL|}'));
  if Url = '' then exit;
  Token := Trim(ExpandConstant('{param:ENROLL_TOKEN|}'));
  Fp := Trim(ExpandConstant('{param:FLEET_FINGERPRINT|}'));
  if not (TomlSafe(Url) and TomlSafe(Token) and TomlSafe(Fp)) then
  begin
    Log('FLEET_URL, ENROLL_TOKEN or FLEET_FINGERPRINT has a quote, backslash or control character; fleet settings ignored');
    exit;
  end;
  Toml := ExpandConstant('{app}\agent.toml');
  if LoadStringFromFile(Toml, Existing) and (Pos('[fleet]', String(Existing)) > 0) then
  begin
    Log('agent.toml already has a [fleet] section; FLEET_URL ignored');
    exit;
  end;
  Section := #13#10 + '[fleet]' + #13#10 + 'server_url = "' + Url + '"' + #13#10;
  if Token <> '' then Section := Section + 'enroll_token = "' + Token + '"' + #13#10;
  if Fp <> '' then Section := Section + 'fingerprint = "' + Fp + '"' + #13#10;
  SaveStringToFile(Toml, Section, True);
end;

// /LICENCE_KEY=: a [licence] section in agent.toml, only if it has none yet
// (a second one would make the file invalid). Renew with the app or
// `khandaq licence install` instead.
procedure WriteLicenceConfig;
var
  Key, Toml: string;
  Existing: AnsiString;
  I: Integer;
begin
  Key := Trim(ExpandConstant('{param:LICENCE_KEY|}'));
  if Key = '' then exit;
  for I := 1 to Length(Key) do
    if Pos(Key[I], 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-') = 0 then
    begin
      Log('LICENCE_KEY is not a licence key; ignored');
      exit;
    end;
  Toml := ExpandConstant('{app}\agent.toml');
  if LoadStringFromFile(Toml, Existing) and (Pos('[licence]', String(Existing)) > 0) then
  begin
    Log('agent.toml already has a [licence] section; LICENCE_KEY ignored');
    exit;
  end;
  SaveStringToFile(Toml, #13#10 + '[licence]' + #13#10 + 'key = "' + Key + '"' + #13#10, True);
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  Agent, Toml: string;
begin
  if CurStep <> ssPostInstall then exit;
  Agent := ExpandConstant('{app}\khandaq-agent.exe');
  Toml := ExpandConstant('{app}\agent.toml');
  // The data folder was prepared by the agent in PrepareToInstall; setup
  // does not touch it. agent.toml lives next to the agent, in a folder only
  // administrators can change, and may hold a webhook secret or an
  // enrollment token: SYSTEM and Administrators only, owner Administrators.
  WriteFleetConfig;
  WriteLicenceConfig;
  Run(ExpandConstant('{sys}\icacls.exe'), '"' + Toml + '" /L /setowner *S-1-5-32-544');
  Run(ExpandConstant('{sys}\icacls.exe'), '"' + Toml + '" /L /reset');
  Run(ExpandConstant('{sys}\icacls.exe'), '"' + Toml + '" /L /inheritance:r /grant:r *S-1-5-18:F *S-1-5-32-544:F');
  // Creates the service with automatic start and restart-on-failure actions;
  // fails harmlessly when it already exists (upgrade).
  Run(Agent, 'service install');
  Run(ExpandConstant('{sys}\sc.exe'), 'sidtype ' + ServiceName + ' unrestricted');
  Run(Agent, 'service start');
end;

var
  PurgeChosen: Boolean;
  // 'keep', 'restore' or 'delete'.
  QuarantineAction: string;

function QuarantineFolder: string;
begin
  Result := ExpandConstant('{commonappdata}\Al-Khandaq\quarantine');
end;

// The uninstaller is elevated, so unlike the MSI's dialog it can count.
function QuarantinedFiles: Integer;
var
  F: TFindRec;
begin
  Result := 0;
  if FindFirst(QuarantineFolder + '\*.kqq', F) then
    try
      repeat
        Result := Result + 1;
      until not FindNext(F);
    finally
      FindClose(F);
    end;
end;

// Two yes/no questions rather than one three-button box: closing such a box
// could never count as "delete". Both default to the choice that keeps files.
procedure AskAboutQuarantine;
var
  N: Integer;
begin
  N := QuarantinedFiles;
  if N = 0 then exit;
  if MsgBox(IntToStr(N) + ' quarantined file(s) are in ' + QuarantineFolder + '. Without Al-Khandaq nothing can restore them later.' + #13#10#13#10 +
            'Put them all back where they came from now?' + #13#10#13#10 +
            'Only do this if you trust them: some may be malware. Choose No to keep or delete them instead.',
            mbConfirmation, MB_YESNO or MB_DEFBUTTON2) = IDYES then
    QuarantineAction := 'restore'
  else if MsgBox('Delete all quarantined files for good?' + #13#10#13#10 +
                 'Choose No to leave them in ' + QuarantineFolder + ', where they cannot run and a reinstall finds them again.',
                 mbConfirmation, MB_YESNO or MB_DEFBUTTON2) = IDYES then
    QuarantineAction := 'delete';
end;

// Asked before anything is removed, because the agent's `service purge`
// must run while khandaq-agent.exe is still on disk.
function InitializeUninstall: Boolean;
begin
  PurgeChosen := ExpandConstant('{param:PURGEDATA|0}') = '1';
  QuarantineAction := Lowercase(ExpandConstant('{param:QUARANTINE|keep}'));
  if (QuarantineAction <> 'restore') and (QuarantineAction <> 'delete') then QuarantineAction := 'keep';
  if not UninstallSilent then AskAboutQuarantine;
  if not PurgeChosen and not UninstallSilent then
    PurgeChosen := MsgBox('Also delete all Al-Khandaq settings and data on this computer: agent.toml with the licence key, ' +
                          'scan history, audit log, logs and the quarantine folder?' + #13#10#13#10 +
                          'This removes every file still in quarantine, even one you just chose to keep. The licence record is kept either way.' + #13#10#13#10 +
                          'Security settings Al-Khandaq changed stay as they are in both cases.' + #13#10#13#10 +
                          'Choose No to keep the data for a later reinstall.',
                          mbConfirmation, MB_YESNO or MB_DEFBUTTON2) = IDYES;
  Result := True;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  Code: Integer;
begin
  if CurUninstallStep = usUninstall then
  begin
    RemovePath(ExpandConstant('{app}\bin'));
    // After the service has stopped: it would quarantine restored files again.
    if QuarantineAction <> 'keep' then
    begin
      Exec(ExpandConstant('{app}\khandaq-agent.exe'), 'service stop', '', SW_HIDE, ewWaitUntilTerminated, Code);
      Exec(ExpandConstant('{app}\khandaq-agent.exe'), 'service ' + QuarantineAction + '-quarantine', '', SW_HIDE, ewWaitUntilTerminated, Code);
      if (Code <> 0) and not PurgeChosen and not UninstallSilent then
        MsgBox('Some quarantined files could not be handled (for example, the original folder is gone, or a new file has taken the name). They are still in ' + QuarantineFolder + '.', mbInformation, MB_OK);
    end;
    // Canaries and decoy credential files in every home, after the service
    // stopped (it would plant them again); a decoy someone changed stays.
    Exec(ExpandConstant('{app}\khandaq-agent.exe'), 'service stop', '', SW_HIDE, ewWaitUntilTerminated, Code);
    Exec(ExpandConstant('{app}\khandaq-agent.exe'), 'service remove-decoys', '', SW_HIDE, ewWaitUntilTerminated, Code);
    // Before [UninstallRun] and the file removal: stop the service so it
    // cannot write again, then delete agent.toml and the agent's registry
    // key (InstallId, setup's records); the licence ledger stays.
    if PurgeChosen then
    begin
      Exec(ExpandConstant('{app}\khandaq-agent.exe'), 'service stop', '', SW_HIDE, ewWaitUntilTerminated, Code);
      Exec(ExpandConstant('{app}\khandaq-agent.exe'), 'service purge', '', SW_HIDE, ewWaitUntilTerminated, Code);
    end;
  end;
  if CurUninstallStep <> usPostUninstall then exit;
  if PurgeChosen then
  begin
    DelTree(ExpandConstant('{commonappdata}\Al-Khandaq'), True, True, True);
    // The uninstalling account's app data (the uninstaller has no "original
    // user"; with UAC it is the same account). `rd /s` removes a link
    // without following it.
    Exec(ExpandConstant('{cmd}'),
      '/d /c taskkill /f /im khandaq-tray.exe /im khandaq-app.exe & ping -n 3 127.0.0.1 >nul & rd /s /q "' + ExpandConstant('{localappdata}\Al-Khandaq') + '" & rd /s /q "' + ExpandConstant('{localappdata}\org.alkhandaq.app') + '"',
      '', SW_HIDE, ewWaitUntilTerminated, Code);
  end;
end;
