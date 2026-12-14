#define AppName "Cybersoft Shield"
#define AppVersion "4.10.0"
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
ArchitecturesInstallIn64BitMode=x64
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
WizardStyle=modern
Compression=lzma2
SolidCompression=yes
UninstallDisplayName=Cybersoft Shield Desktop Apps
Uninstallable=yes

[Tasks]
Name: "desktopicon"; Description: "Create desktop shortcuts"; GroupDescription: "Additional shortcuts:"; Flags: unchecked

[Files]
Source: "..\dist\CybersoftShieldVA.exe"; DestDir: "{app}"; DestName: "CybersoftShieldVA.exe"; Flags: ignoreversion
Source: "..\dist\CybersoftShieldGuard.exe"; DestDir: "{app}"; DestName: "CybersoftShieldGuard.exe"; Flags: ignoreversion

[Icons]
Name: "{group}\Desktop Vulnerability Assessment"; Filename: "{app}\CybersoftShieldVA.exe"
Name: "{group}\Webroot Guard"; Filename: "{app}\CybersoftShieldGuard.exe"
Name: "{autodesktop}\Desktop Vulnerability Assessment"; Filename: "{app}\CybersoftShieldVA.exe"; Tasks: desktopicon
Name: "{autodesktop}\Webroot Guard"; Filename: "{app}\CybersoftShieldGuard.exe"; Tasks: desktopicon

[Run]
Filename: "{app}\CybersoftShieldVA.exe"; Description: "Launch Desktop Vulnerability Assessment"; Flags: postinstall nowait skipifsilent
