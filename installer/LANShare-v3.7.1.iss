#define AppName "LAN Share"
#define AppVersion "3.7.1"
#define AppPublisher "LAN Share"
#define AppExeName "LANShare.exe"
#define ReleaseExeName "LANShare-v3.7.1.exe"
#define FirewallRuleName "LAN Share Local Network"

[Setup]
AppId={{DBDBB16B-989F-42E7-876A-A2D2786528BB}
AppName={#AppName}
AppVersion={#AppVersion}
AppVerName={#AppName} {#AppVersion}
AppPublisher={#AppPublisher}
VersionInfoVersion=3.7.1.0
VersionInfoProductName={#AppName}
VersionInfoProductVersion={#AppVersion}
VersionInfoDescription={#AppName} Windows Installer
DefaultDirName={autopf}\LAN Share
DefaultGroupName=LAN Share
DisableProgramGroupPage=yes
OutputDir=output
OutputBaseFilename=LAN-Share-v3.7.1-Setup
SetupIconFile=..\assets\LANShare.ico
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
UninstallDisplayIcon={app}\{#AppExeName}
CloseApplications=yes
RestartApplications=no

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; GroupDescription: "Shortcuts:"; Flags: unchecked
Name: "startup"; Description: "Start LAN Share when I sign in"; GroupDescription: "Startup:"; Flags: unchecked
Name: "firewall"; Description: "Allow LAN Share on private networks"; GroupDescription: "Network access:"

[Files]
Source: "..\dist\{#ReleaseExeName}"; DestDir: "{app}"; DestName: "{#AppExeName}"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\LAN Share"; Filename: "{app}\{#AppExeName}"
Name: "{autodesktop}\LAN Share"; Filename: "{app}\{#AppExeName}"; Tasks: desktopicon
Name: "{userstartup}\LAN Share"; Filename: "{app}\{#AppExeName}"; Tasks: startup

[Run]
Filename: "{sys}\netsh.exe"; Parameters: "advfirewall firewall delete rule name=""{#FirewallRuleName}"" program=""{app}\{#AppExeName}"""; Flags: runhidden; Tasks: firewall
Filename: "{sys}\netsh.exe"; Parameters: "advfirewall firewall add rule name=""{#FirewallRuleName}"" dir=in action=allow program=""{app}\{#AppExeName}"" enable=yes profile=private"; Flags: runhidden; Tasks: firewall
Filename: "{app}\{#AppExeName}"; Description: "Start LAN Share"; Flags: nowait postinstall skipifsilent

[UninstallRun]
Filename: "{sys}\netsh.exe"; Parameters: "advfirewall firewall delete rule name=""{#FirewallRuleName}"" program=""{app}\{#AppExeName}"""; Flags: runhidden; RunOnceId: "RemoveLANShareFirewallRule"
