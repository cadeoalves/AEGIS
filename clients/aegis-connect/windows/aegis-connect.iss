; AEGIS Connect (AST) Windows Installer (Inno Setup)
; Note: Requires Windows Authenticode signing certificate in CI for production release.
[Setup]
AppName=AEGIS Connect
AppVersion=0.8.0-rc.4
DefaultDirName={autopf}\AEGIS Connect
OutputBaseFilename=AEGIS-Connect-Setup-amd64
Compression=lzma2
SolidCompression=yes

[Files]
Source: "aegis-connect.exe"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\AEGIS Connect"; Filename: "{app}\aegis-connect.exe"; Parameters: "gui 17880"
