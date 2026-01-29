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
Name: "installnpcap"; Description: "Install Npcap (Required for fast network scanning)"; GroupDescription: "Dependencies"; Flags: checkedonce

[Files]
Source: "dist\NVRDiscovery.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "windows_utils\*"; DestDir: "{app}\windows_utils"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "dependencies\npcap-1.86.exe"; DestDir: "{tmp}"; Flags: deleteafterinstall

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"
Name: "{group}\Uninstall {#MyAppName}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Run]
Filename: "{code:GetNpcapInstallerPath}"; Parameters: "/NPF_START=yes /WINPCAP=no"; StatusMsg: "Installing Npcap (please follow the Npcap installer prompts)..."; Flags: waituntilterminated shellexec; Tasks: installnpcap; Check: NpcapInstallerInTemp and not IsNpcapInstalled; AfterInstall: VerifyNpcapAfterInstall
Filename: "{app}\{#MyAppExeName}"; Description: "{cm:LaunchProgram,{#StringChange(MyAppName, '&', '&&')}}"; Flags: nowait postinstall skipifsilent

[Code]
var
  NpcapInstallerPath: String;

function NpcapInstallerExists: Boolean;
var
  FindRec: TFindRec;
  SearchPath: String;
  SourceDir: String;
begin
  Result := False;
  
  // Check in the source directory (where installer was built from)
  SourceDir := ExpandConstant('{src}');
  SearchPath := SourceDir + '\dependencies\npcap-*.exe';
  if FindFirst(SearchPath, FindRec) then
  begin
    try
      NpcapInstallerPath := SourceDir + '\dependencies\' + FindRec.Name;
      Result := True;
    finally
      FindClose(FindRec);
    end;
  end
  else
  begin
    // Check in the same directory as the installer executable
    SourceDir := ExtractFileDir(ExpandConstant('{srcexe}'));
    SearchPath := SourceDir + '\dependencies\npcap-*.exe';
    if FindFirst(SearchPath, FindRec) then
    begin
      try
        NpcapInstallerPath := SourceDir + '\dependencies\' + FindRec.Name;
        Result := True;
      finally
        FindClose(FindRec);
      end;
    end
    else
    begin
      // Check if file was already extracted to temp directory
      SearchPath := ExpandConstant('{tmp}\npcap-*.exe');
      if FindFirst(SearchPath, FindRec) then
      begin
        try
          NpcapInstallerPath := ExpandConstant('{tmp}\') + FindRec.Name;
          Result := True;
        finally
          FindClose(FindRec);
        end;
      end;
    end;
  end;
end;

function IsNpcapInstalled: Boolean;
var
  NpcapPath: String;
begin
  // Check multiple possible locations for Npcap
  Result := FileExists('C:\Windows\System32\Npcap\wpcap.dll') or
            FileExists('C:\Windows\System32\wpcap.dll') or
            FileExists('C:\Windows\SysWOW64\Npcap\wpcap.dll') or
            FileExists('C:\Windows\SysWOW64\wpcap.dll');
  
  // Also check if Npcap service is registered
  if not Result then
  begin
    NpcapPath := ExpandConstant('{pf}\Npcap');
    Result := DirExists(NpcapPath);
  end;
end;

function InitializeSetup(): Boolean;
begin
  Result := True;
  // Npcap check will happen in [Run] section after files are extracted
  // No need to check here as files haven't been extracted yet
end;

function GetNpcapInstallerPath(Param: String): String;
begin
  // Use exact filename
  Result := ExpandConstant('{tmp}\npcap-1.86.exe');
  if not FileExists(Result) then
  begin
    Result := '';
  end;
end;

function NpcapInstallerInTemp: Boolean;
begin
  // Check for exact filename
  Result := FileExists(ExpandConstant('{tmp}\npcap-1.86.exe'));
end;

procedure VerifyNpcapAfterInstall();
var
  ErrorCode: Integer;
begin
  // Wait a moment for installation to complete
  Sleep(3000);
  if not IsNpcapInstalled then
  begin
    // Try checking again after a longer wait
    Sleep(2000);
    if not IsNpcapInstalled then
    begin
      // Installation may have failed or requires reboot
      MsgBox('Npcap installation completed, but verification failed. The application will use fallback network scanning. If you want faster scanning, please install Npcap manually from https://npcap.com', mbInformation, MB_OK);
    end;
  end;
end;

function InitializeUninstall(): Boolean;
begin
  Result := True;
  // Don't uninstall Npcap as it might be used by other applications
end;
