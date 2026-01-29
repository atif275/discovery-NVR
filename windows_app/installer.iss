; Inno Setup Script for NVR Discovery Tool
; This creates a Windows installer with setup wizard
; Bundles Npcap installer and installs it automatically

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
ArchitecturesInstallIn64BitMode=x64

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: checkedonce
Name: "installnpcap"; Description: "Install Npcap (Required for network scanning)"; GroupDescription: "Dependencies"; Flags: checkedonce

[Files]
Source: "dist\NVRDiscovery.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "windows_utils\*"; DestDir: "{app}\windows_utils"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "dependencies\npcap-*.exe"; DestDir: "{tmp}"; Flags: deleteafterinstall; Check: NpcapInstallerExists

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"
Name: "{group}\Uninstall {#MyAppName}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Run]
Filename: "{code:GetNpcapInstallerPath}"; Parameters: "/S /NPF_START=yes /WINPCAP=no"; StatusMsg: "Installing Npcap..."; Flags: runhidden waituntilterminated; Tasks: installnpcap; Check: NpcapInstallerExists and not IsNpcapInstalled
Filename: "{app}\{#MyAppExeName}"; Description: "{cm:LaunchProgram,{#StringChange(MyAppName, '&', '&&')}}"; Flags: nowait postinstall skipifsilent

[Code]
var
  NpcapInstallerPath: String;

function NpcapInstallerExists: Boolean;
var
  FindRec: TFindRec;
  SearchPath: String;
begin
  Result := False;
  SearchPath := ExpandConstant('{src}\dependencies\npcap-*.exe');
  if FindFirst(SearchPath, FindRec) then
  begin
    try
      NpcapInstallerPath := ExpandConstant('{src}\dependencies\') + FindRec.Name;
      Result := True;
    finally
      FindClose(FindRec);
    end;
  end;
end;

function IsNpcapInstalled: Boolean;
begin
  Result := FileExists('C:\Windows\System32\Npcap\wpcap.dll') or
            FileExists('C:\Windows\System32\wpcap.dll');
end;

function InitializeSetup(): Boolean;
begin
  Result := True;
  
  // Check if Npcap is already installed
  if IsNpcapInstalled then
  begin
    // Npcap is already installed, skip installation
  end
  else if not NpcapInstallerExists then
  begin
    // Npcap installer not found, warn user but allow installation to continue
    if MsgBox('Warning: Npcap installer not found in dependencies folder.' + #13#10 + #13#10 +
              'The application will be installed, but network scanning features will not work until Npcap is installed.' + #13#10 + #13#10 +
              'You can download Npcap from: https://npcap.com/#download' + #13#10 + #13#10 +
              'Continue with installation?', mbConfirmation, MB_YESNO) = IDNO then
    begin
      Result := False;
    end;
  end;
end;

function GetNpcapInstallerPath(Param: String): String;
begin
  Result := ExpandConstant('{tmp}\') + ExtractFileName(NpcapInstallerPath);
end;

function InitializeUninstall(): Boolean;
begin
  Result := True;
  // Don't uninstall Npcap as it might be used by other applications
end;
