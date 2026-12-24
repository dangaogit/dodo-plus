; Inno Setup 6.3+. Build through scripts/build-windows.ps1 -Installer.
; Dodo Plus Tunnel Service runs --service, never the interactive --console.
; Both modes use \\.\pipe\dodo-plus-client. The build script pins and verifies
; wintun-0.14.1.zip before staging the original signed DLL.
; Archive SHA-256: 07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51
#ifndef Arch
  #define Arch "x86_64"
#endif
#if (Arch != "x86_64") && (Arch != "aarch64")
  #error Unsupported Windows target
#endif
#ifndef AppVersion
  #define AppVersion "0.1.0"
#endif
#define Dist AddBackslash(SourcePath) + "..\..\target\windows-dist"
#define Stage Dist + "\" + Arch

[Setup]
AppId=DodoPlus
AppName=Dodo Plus
AppVersion={#AppVersion}
DefaultDirName={autopf}\Dodo Plus
DisableDirPage=yes
DisableProgramGroupPage=yes
PrivilegesRequired=admin
MinVersion=10.0.19044
ArchitecturesAllowed=x64compatible arm64
ArchitecturesInstallIn64BitMode=x64compatible arm64
OutputDir={#Dist}
OutputBaseFilename=DodoPlus-{#Arch}-Setup
SetupIconFile=..\..\deploy\windows\AppIcon.ico
#if FileExists(Stage + "\dodo-plus.exe")
UninstallDisplayIcon={app}\dodo-plus.exe
#else
UninstallDisplayIcon={app}\dodo-client.exe
#endif
Compression=lzma2
SolidCompression=yes
; Closing the window alone leaves the tray process running.
CloseApplications=force
CloseApplicationsFilter=dodo-plus.exe
RestartApplications=no

[Files]
Source: "{#Stage}\dodo-client.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#Stage}\wintun.dll"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#Stage}\LICENSE"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#Stage}\Wintun-LICENSE.txt"; DestDir: "{app}"; Flags: ignoreversion
#if FileExists(Stage + "\GeoLite2-Country.mmdb")
Source: "{#Stage}\GeoLite2-Country.mmdb"; DestDir: "{commonappdata}\DodoPlus"; Flags: onlyifdoesntexist uninsneveruninstall
#endif
#if FileExists(Stage + "\dodo-plus.exe")
Source: "{#Stage}\dodo-plus.exe"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{commonprograms}\Dodo Plus"; Filename: "{app}\dodo-plus.exe"
Name: "{commondesktop}\Dodo Plus"; Filename: "{app}\dodo-plus.exe"
#endif

[Run]
Filename: "{app}\dodo-client.exe"; Parameters: "--install-service"; Flags: runhidden waituntilterminated; AfterInstall: VerifyService

[UninstallRun]
#if FileExists(Stage + "\dodo-plus.exe")
; Only stop the installed tray app, leaving portable copies alone.
Filename: "{sys}\WindowsPowerShell\v1.0\powershell.exe"; WorkingDir: "{app}"; \
  Parameters: "-NoLogo -NoProfile -NonInteractive -Command ""$ErrorActionPreference = 'Stop'; $ui = Join-Path $PWD 'dodo-plus.exe'; $procs = @(Get-Process -Name dodo-plus -ErrorAction SilentlyContinue | Where-Object Path -eq $ui); if ($procs.Count -eq 0) {{ exit 0 }; $procs | Stop-Process -Force -PassThru | Wait-Process -Timeout 10"""; \
  Flags: 64bit runhidden waituntilterminated; RunOnceId: "StopDodoPlusUi"
#endif
Filename: "{app}\dodo-client.exe"; Parameters: "--uninstall-service"; Flags: runhidden waituntilterminated; RunOnceId: "RemoveDodoPlusService"

[Code]
function InitializeSetup(): Boolean;
begin
  { Require a native driver even on ARM64 machines with x64 emulation. }
#if Arch == "aarch64"
  Result := IsArm64;
#else
  Result := not IsArm64;
#endif
  if not Result then
    SuppressibleMsgBox('Please use the Dodo Plus installer for your native CPU architecture.',
      mbError, MB_OK, IDOK);
end;

function RunPowerShell(Command: String): Boolean;
var
  ExitCode: Integer;
begin
  Result := Exec(ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe'),
    '-NoLogo -NoProfile -NonInteractive -Command "$ErrorActionPreference = ''Stop''; ' +
    Command + '"', '', SW_HIDE, ewWaitUntilTerminated, ExitCode);
  if Result then
    Result := ExitCode = 0;
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  Result := '';
  { Create with a protected DACL. Replace explicit grants as well as inherited
    ones on upgrades. Refuse pre-created junctions and untrusted owners. }
  if not RunPowerShell(
    '$path = Join-Path ([Environment]::GetFolderPath(''CommonApplicationData'')) ''DodoPlus''; ' +
    '$acl = New-Object System.Security.AccessControl.DirectorySecurity; ' +
    '$acl.SetSecurityDescriptorSddlForm(''O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)''); ' +
    '$dir = [IO.Directory]::CreateDirectory($path, $acl); ' +
    'if ($dir.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw ''Unexpected junction'' }; ' +
    '$owner = $dir.GetAccessControl().GetOwner([Security.Principal.SecurityIdentifier]).Value; ' +
    'if ($owner -notin ''S-1-5-18'', ''S-1-5-32-544'') { throw ''Unexpected owner'' }; ' +
    '$dir.SetAccessControl($acl)') then
  begin
    Result := 'Could not secure ' + ExpandConstant('{commonappdata}\DodoPlus') + '.';
    Exit;
  end;

  if not RunPowerShell(
    '$ui = Join-Path ''' + ExpandConstant('{app}') + ''' ''dodo-plus.exe''; ' +
    '$procs = @(Get-Process -Name dodo-plus -ErrorAction SilentlyContinue | Where-Object Path -eq $ui); ' +
    'if ($procs.Count -eq 0) { exit 0 }; ' +
    '$procs | Stop-Process -Force -PassThru | Wait-Process -Timeout 10') then
  begin
    Result := 'Could not stop the running Dodo Plus tray process before upgrading.';
    Exit;
  end;

  if not RunPowerShell(
    '$service = Get-Service -Name DodoPlusService -ErrorAction SilentlyContinue; ' +
    'if (-not $service) { exit 0 }; ' +
    'if ($service.Status -ne ''Stopped'') { ' +
    'if ($service.Status -ne ''StopPending'') { $service.Stop() }; ' +
    '$service.WaitForStatus(''Stopped'', [TimeSpan]::FromSeconds(30)) }') then
    Result := 'Could not stop DodoPlusService before replacing its files.';
end;

procedure VerifyService;
begin
  { [Run] waits for the CLI but does not enforce its exit code. Check SCM. }
  if not RunPowerShell(
    '$service = Get-Service -Name DodoPlusService; ' +
    '$service.WaitForStatus(''Running'', [TimeSpan]::FromSeconds(30))') then
    RaiseException('DodoPlusService did not start.');
end;
