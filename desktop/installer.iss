#ifndef Payload
  #define Payload "..\..\..\work\release\Arbor"
#endif
#ifndef ReleaseOutput
  #define ReleaseOutput "..\.."
#endif
[Setup]
AppId={{3D681F85-6729-48A2-A3BD-599392DC35BC}
AppName=Arbor
AppVersion=1.4.0
AppVerName=Arbor 1.4.0
AppPublisher=Arbor
DefaultDirName={localappdata}\Programs\Arbor
DefaultGroupName=Arbor
DisableProgramGroupPage=no
AllowNoIcons=yes
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir={#ReleaseOutput}
OutputBaseFilename=Arbor-Setup-1.4.0-x64
SetupIconFile={#Payload}\Arbor.ico
UninstallDisplayIcon={app}\Arbor.exe
WizardStyle=modern
WizardImageFile=wizard.bmp
WizardSmallImageFile=wizard-small.bmp
InfoBeforeFile=install-info.txt
Compression=lzma2
SolidCompression=yes
CloseApplications=yes
RestartApplications=no
SetupLogging=yes
VersionInfoVersion=1.4.0.0
VersionInfoProductName=Arbor
VersionInfoDescription=Arbor Windows installer
MinVersion=10.0.17763
[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"
[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked
[Files]
Source: "{#Payload}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "{#Payload}\MicrosoftEdgeWebview2Setup.exe"; Flags: dontcopy
[Icons]
Name: "{group}\Arbor"; Filename: "{app}\Arbor.exe"; Check: not WizardNoIcons
Name: "{autodesktop}\Arbor"; Filename: "{app}\Arbor.exe"; Tasks: desktopicon
[Run]
Filename: "{app}\Arbor.exe"; Description: "{cm:LaunchProgram,Arbor}"; Flags: nowait postinstall skipifsilent unchecked
; Scan databases deliberately remain in LOCALAPPDATA\Arbor when uninstalling.

[Code]
function HasWebView2Runtime: Boolean;
var
  Version: String;
  Key: String;
begin
  Key := 'Software\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}';
  Result := (RegQueryStringValue(HKLM32, Key, 'pv', Version) or RegQueryStringValue(HKCU, Key, 'pv', Version)) and (Version <> '') and (Version <> '0.0.0.0');
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  ExitCode: Integer;
begin
  Result := '';
  if not HasWebView2Runtime then begin
    ExtractTemporaryFile('MicrosoftEdgeWebview2Setup.exe');
    WizardForm.StatusLabel.Caption := 'Installing Microsoft Edge WebView2 Runtime...';
    if not Exec(ExpandConstant('{tmp}\MicrosoftEdgeWebview2Setup.exe'), '/silent /install', '', SW_HIDE, ewWaitUntilTerminated, ExitCode) then
      Result := 'WebView2 Runtime could not be installed. Check your internet connection and run setup again.'
    else if not HasWebView2Runtime then
      Result := 'WebView2 Runtime installation did not complete. Check your internet connection, finish the runtime installation, then run setup again.';
  end;
end;
