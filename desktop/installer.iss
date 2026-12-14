#define AppName "Cybersoft Shield"
#ifndef AppVersion
  #define AppVersion "4.12.2"
#endif
#define Publisher "Cybersoft Shield"

[Setup]
AppId={{A82E01B5-6C44-4C7E-91A3-60E98A87D41F}
AppName={#AppName} Desktop Apps
AppVersion={#AppVersion}
AppPublisher={#Publisher}
DefaultDirName={autopf}\Cybersoft Shield
DefaultGroupName=Cybersoft Shield
OutputDir=dist
OutputBaseFilename=CybersoftShield-Setup
SetupIconFile=assets\cybersoft-shield.ico
LicenseFile=EULA.txt
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
WizardStyle=modern
Compression=lzma2
SolidCompression=yes
UninstallDisplayName=Cybersoft Shield Desktop Apps
UninstallDisplayIcon={app}\CybersoftShieldVA.exe
Uninstallable=yes
; Let the installer and uninstaller close a running app instead of failing on locked files.
CloseApplications=yes
RestartApplications=no

[Tasks]
Name: "desktopicon"; Description: "Create desktop shortcuts"; GroupDescription: "Additional shortcuts:"; Flags: unchecked

[Files]
Source: "..\dist\CybersoftShieldVA.exe"; DestDir: "{app}"; DestName: "CybersoftShieldVA.exe"; Flags: ignoreversion
Source: "..\dist\CybersoftShieldGuard.exe"; DestDir: "{app}"; DestName: "CybersoftShieldGuard.exe"; Flags: ignoreversion

[InstallDelete]
; Clear leftovers from an interrupted in-app update so a reinstall can reuse the folder.
Type: files; Name: "{app}\*.new"
Type: files; Name: "{app}\*.bak"
Type: files; Name: "{app}\*.old"

[UninstallDelete]
; Remove everything in the application folder, including files created after install.
Type: filesandordirs; Name: "{app}"

[Icons]
Name: "{group}\Desktop Vulnerability Assessment"; Filename: "{app}\CybersoftShieldVA.exe"
Name: "{group}\Webroot Guard"; Filename: "{app}\CybersoftShieldGuard.exe"
Name: "{autodesktop}\Desktop Vulnerability Assessment"; Filename: "{app}\CybersoftShieldVA.exe"; Tasks: desktopicon
Name: "{autodesktop}\Webroot Guard"; Filename: "{app}\CybersoftShieldGuard.exe"; Tasks: desktopicon

[Run]
Filename: "{app}\CybersoftShieldVA.exe"; Description: "Launch Desktop Vulnerability Assessment"; Flags: postinstall nowait skipifsilent

[Code]
procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  Answer: Integer;
  DataDir: String;
begin
  if CurUninstallStep = usPostUninstall then
  begin
    DataDir := ExpandConstant('{userprofile}\.cybersoft-shield');
    if UninstallSilent then
      Exit;  // never block a silent uninstall; keep user data
    Answer := MsgBox('Remove all remaining Cybersoft Shield files?' + #13#10#13#10 +
      'Yes also deletes your settings, scan history, saved projects and license data in:' + #13#10 +
      DataDir + #13#10#13#10 +
      'No keeps them for a future install.',
      mbConfirmation, MB_YESNO);
    if Answer = IDYES then
      DelTree(DataDir, True, True, True);
  end;
end;
