; Inno Setup Script for NVR Discovery Tool
; This creates a Windows installer with setup wizard

#define MyAppName "NVR Discovery Tool"
#define MyAppVersion "1.0"
#define MyAppPublisher "Jinn Labs"
#define MyAppExeName "NVRDiscovery.exe"

[Setup]
AppId={{A1B2C3D4-E5F6-7890-ABCD-EF1234567890}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
DefaultDirName={autopf}\{#MyAppName}
DefaultGroupName={#MyAppName}
OutputDir=installer_output
OutputBaseFilename=NVR_Discovery_Setup
Compression=lzma
SolidCompression=yes
WizardStyle=modern
SetupIconFile=jinn-labs.ico
UninstallDisplayIcon={app}\{#MyAppExeName}
PrivilegesRequired=admin

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"

[Files]
Source: "dist\NVRDiscovery.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "windows_utils\*"; DestDir: "{app}\windows_utils"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"
Name: "{group}\Uninstall {#MyAppName}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "{cm:LaunchProgram,{#StringChange(MyAppName, '&', '&&')}}"; Flags: nowait postinstall skipifsilent

[Code]
function InitializeSetup(): Boolean;
var
  ResultCode: Integer;
begin
  Result := True;
  
  // Check if Npcap is installed
  if not FileExists('C:\Windows\System32\Npcap\wpcap.dll') then
  begin
    if MsgBox('Npcap is required for network scanning but is not installed.' + #13#10 + #13#10 + 
              'Would you like to download and install Npcap now?' + #13#10 + #13#10 +
              'The installer will open the Npcap download page in your browser.', 
              mbConfirmation, MB_YESNO) = IDYES then
    begin
      ShellExec('open', 'https://npcap.com/#download', '', '', SW_SHOW, ewNoWait, ResultCode);
      MsgBox('Please install Npcap and then run this installer again.', mbInformation, MB_OK);
      Result := False;
    end
    else
    begin
      MsgBox('Warning: The application may not work properly without Npcap.', mbWarning, MB_OK);
    end;
  end;
end;
