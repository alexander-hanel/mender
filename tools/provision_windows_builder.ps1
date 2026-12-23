param(
 [string]$BuildTools,
 [string]$SdkRoot=(Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10'),
 [string]$MsvcVersion,
 [string]$SdkVersion,
 [ValidateSet('windows-job-vm','windows-appcontainer-job')][string]$Isolation='windows-job-vm',
 [string]$State=(Join-Path $env:ProgramData 'MenderBuild'),
 [string]$Config
)
$ErrorActionPreference='Stop'
$project=Split-Path $PSScriptRoot -Parent
if(!$BuildTools){
 $locator=Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
 if(Test-Path $locator){$BuildTools=& $locator -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath}
 if(!$BuildTools){throw 'Install MSVC C++ Build Tools or pass -BuildTools with its installation directory'}
}
if(!$MsvcVersion){$MsvcVersion=(Get-ChildItem "$BuildTools\VC\Tools\MSVC" -Directory|Sort-Object {[version]$_.Name} -Descending|Select-Object -First 1).Name}
if(!$SdkVersion){$SdkVersion=(Get-ChildItem "$SdkRoot\Include" -Directory|Where-Object Name -match '^10\.'|Sort-Object {[version]$_.Name} -Descending|Select-Object -First 1).Name}
if(!$MsvcVersion -or !$SdkVersion){throw 'Install MSVC C++ Build Tools and a Windows SDK first'}
$vc="$BuildTools\VC\Tools\MSVC\$MsvcVersion"
$bin="$project\build"
New-Item -ItemType Directory -Force $bin,$State|Out-Null
$env:PATH="$vc\bin\Hostx64\x64;$env:SystemRoot\System32"
$env:INCLUDE="$vc\include;$SdkRoot\Include\$SdkVersion\ucrt;$SdkRoot\Include\$SdkVersion\shared;$SdkRoot\Include\$SdkVersion\um"
$env:LIB="$vc\lib\x64;$SdkRoot\Lib\$SdkVersion\ucrt\x64;$SdkRoot\Lib\$SdkVersion\um\x64"
$compiler="$vc\bin\Hostx64\x64\cl.exe"
# The runner itself is built with the trusted native compiler before worker use.
& $compiler /nologo /std:c++17 /EHsc /O2 /MT /D_WIN32_WINNT=0x0a00 /DMENDER_BUILD_SANDBOX "/Fo$bin\build-runner.obj" "$project\host\runner.cpp" /link "/OUT:$bin\mender-build-runner.exe" userenv.lib advapi32.lib
if($LASTEXITCODE){throw 'Native compiler runner build failed'}
& $compiler /nologo /std:c++17 /EHsc /O2 /MT "/Fo$bin\runner.obj" "$project\host\runner.cpp" /link "/OUT:$bin\mender-runner.exe"
if($LASTEXITCODE){throw 'Native process runner build failed'}
& $compiler /nologo /std:c++17 /EHsc /O2 /MT "/Fo$bin\startup.obj" "$project\host\startup.cpp" /link "/OUT:$bin\mender-startup.exe" bcrypt.lib
if($LASTEXITCODE){throw 'Native startup launcher build failed'}
& $compiler /nologo /std:c++17 /EHsc /O2 /MT "/Fo$bin\postmortem.obj" "$project\host\postmortem.cpp" /link "/OUT:$bin\mender-postmortem.exe" dbghelp.lib
if($LASTEXITCODE){throw 'Native postmortem capture build failed'}
$env:PATH="$vc\bin\Hostx64\x86;$env:SystemRoot\System32"
$env:LIB="$vc\lib\x86;$SdkRoot\Lib\$SdkVersion\ucrt\x86;$SdkRoot\Lib\$SdkVersion\um\x86"
& "$vc\bin\Hostx64\x86\cl.exe" /nologo /std:c++17 /EHsc /O2 /MT "/Fo$bin\startup-ia32.obj" "$project\host\startup.cpp" /link "/OUT:$bin\mender-startup-ia32.exe" bcrypt.lib
if($LASTEXITCODE){throw 'Native x86 startup launcher build failed'}
& "$vc\bin\Hostx64\x86\cl.exe" /nologo /std:c++17 /EHsc /O2 /MT "/Fo$bin\postmortem-ia32.obj" "$project\host\postmortem.cpp" /link "/OUT:$bin\mender-postmortem-ia32.exe" dbghelp.lib
if($LASTEXITCODE){throw 'Native x86 postmortem capture build failed'}
$env:PATH="$vc\bin\Hostx64\x64;$env:SystemRoot\System32"
$env:LIB="$vc\lib\x64;$SdkRoot\Lib\$SdkVersion\ucrt\x64;$SdkRoot\Lib\$SdkVersion\um\x64"
$runner="$bin\mender-build-runner.exe"
$roots=@($vc,"$SdkRoot\Include\$SdkVersion","$SdkRoot\Lib\$SdkVersion","$project\vendor\minhook-1.3.4","$project\controller\inline_runtime.c")
if($Isolation -eq 'windows-appcontainer-job'){
 $sid=(& $runner --sid).Trim()
 if($LASTEXITCODE -or $sid -notmatch '^S-1-15-2-'){throw 'Compiler AppContainer SID unavailable'}
 foreach($path in $roots) {
 & $runner --grant-read $path
 if($LASTEXITCODE){throw "Cannot provision compiler access to $path"}
 # Installer-created descendants may protect their ACLs from inheritance.
 & "$env:SystemRoot\System32\icacls.exe" $path /grant "*$($sid):(OI)(CI)RX" /T /Q | Out-Null
 if($LASTEXITCODE){throw "Cannot provision compiler descendants under $path"}
}}
$toolchains=@{}
foreach($architecture in @('intel64','ia32')) {
 $target=if($architecture -eq 'intel64'){'x64'}else{'x86'}
 $toolchains[$architecture]=@{family='msvc';compiler="$vc\bin\Hostx64\$target\cl.exe";linker="$vc\bin\Hostx64\$target\link.exe";
  msvc_version=$MsvcVersion;sdk_version=$SdkVersion;
  include=@("$vc\include","$SdkRoot\Include\$SdkVersion\ucrt","$SdkRoot\Include\$SdkVersion\shared","$SdkRoot\Include\$SdkVersion\um");
  libraries=@("$vc\lib\$target","$SdkRoot\Lib\$SdkVersion\ucrt\$target","$SdkRoot\Lib\$SdkVersion\um\$target")}
}
$settings=@{isolation=$Isolation;runner=$runner;workspace_root="$State\jobs";minhook_root="$project\vendor\minhook-1.3.4";toolchains=$toolchains}
if(!$Config){$Config="$State\worker.json"}
$Config=$ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Config)
New-Item -ItemType Directory -Path (Split-Path $Config -Parent) -Force|Out-Null
[IO.File]::WriteAllText($Config,($settings|ConvertTo-Json -Depth 8),[Text.UTF8Encoding]::new($false))
Write-Output "Windows build worker configured: $Config; MSVC $MsvcVersion; SDK $SdkVersion"
