; Inno Setup script for Madany - Image Metadata Security Analyzer (Windows, CLI).
; Per-user install (no administrator rights), adds the install folder to
; the user PATH, and registers a standard uninstaller.
;
; Build in CI with (the Release workflow always passes /DMyAppVersion from
; the git tag, so the default below only applies to manual local builds):
;   iscc /DMyAppVersion=1.0.8 /DArch=x86_64 /DSourceDir=<staging dir> installer\windows\madany.iss
; The staging dir must contain madany.exe.
; Keep the default in sync with `version` in Cargo.toml (and the release tag).

#ifndef MyAppVersion
  #define MyAppVersion "1.0.8"
#endif
#ifndef Arch
  #define Arch "x86_64"
#endif
#ifndef SourceDir
  #define SourceDir "dist\staging"
#endif

#define MyAppName "Madany - Image Metadata Security Analyzer"
#define MyAppExeName "madany.exe"
#define MyAppPublisher "madany contributors"
#define MyAppURL "https://github.com/faridhafizh/madany"

[Setup]
AppId={{8E4BC7D2-5F1A-4C3E-9B2D-7A6E5C4D3B2A}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
AppSupportURL={#MyAppURL}
AppUpdatesURL={#MyAppURL}/releases
DefaultDirName={localappdata}\Programs\Madany
DefaultGroupName={#MyAppName}
DisableProgramGroupPage=yes
LicenseFile=..\..\LICENSE
OutputDir=..\..\dist
OutputBaseFilename=madany-v{#MyAppVersion}-windows-{#Arch}-setup
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
PrivilegesRequired=lowest
#if Arch == "x86_64"
ArchitecturesAllowed=x64compatible
#elif Arch == "aarch64"
ArchitecturesAllowed=arm64
#endif
UninstallDisplayName={#MyAppName}

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Files]
Source: "{#SourceDir}\{#MyAppExeName}"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\README.md"; DestDir: "{app}"; Flags: ignoreversion

[Code]
{ Append the install dir to the per-user PATH after install, and remove }
{ it again on uninstall. The value is stored only for the current user. }
const UserPathName = 'Path';

function GetUserPath: String;
var
  UserPath: String;
begin
  if not RegQueryStringValue(HKCU, 'Environment', UserPathName, UserPath) then
    UserPath := '';
  Result := UserPath;
end;

procedure SetUserPath(Value: String);
begin
  RegWriteExpandStringValue(HKCU, 'Environment', UserPathName, Value);
end;

function PathContains(PathValue, Directory: String): Boolean;
begin
  Result := Pos(';' + Uppercase(Directory) + ';', ';' + Uppercase(PathValue) + ';') > 0;
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  UserPath, InstallDir: String;
begin
  if CurStep = ssPostInstall then
  begin
    InstallDir := ExpandConstant('{app}');
    UserPath := GetUserPath;
    if not PathContains(UserPath, InstallDir) then
    begin
      if UserPath <> '' then
        UserPath := UserPath + ';';
      SetUserPath(UserPath + InstallDir);
    end;
  end;
end;

function RemovePathEntry(PathValue, Directory: String): String;
var
  Remaining, Part: String;
  SepPos: Integer;
begin
  Result := '';
  Remaining := PathValue;
  while Remaining <> '' do
  begin
    SepPos := Pos(';', Remaining);
    if SepPos = 0 then
    begin
      Part := Remaining;
      Remaining := '';
    end
    else
    begin
      Part := Copy(Remaining, 1, SepPos - 1);
      Remaining := Copy(Remaining, SepPos + 1, Length(Remaining));
    end;
    if (Part <> '') and (CompareText(Part, Directory) <> 0) then
    begin
      if Result <> '' then
        Result := Result + ';';
      Result := Result + Part;
    end;
  end;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usPostUninstall then
    SetUserPath(RemovePathEntry(GetUserPath, ExpandConstant('{app}')));
end;
