$ErrorActionPreference='Stop'
. "$PSScriptRoot\hyperv_session.ps1"
$s=New-MenderLabSession
try {
 $d=Invoke-Command -Session $s {$d=(Join-Path $env:MENDER_LAB_ROOT 'repair-trials-')+[guid]::NewGuid();New-Item -ItemType Directory $d|Out-Null;$d}
 Copy-Item "$PSScriptRoot\input.zip" -Destination "$d\input.zip" -ToSession $s
 Invoke-Command -Session $s -ArgumentList $d {param($d)
  $ErrorActionPreference='Stop';Set-ExecutionPolicy -Scope Process Bypass -Force
  Expand-Archive "$d\input.zip" -DestinationPath $d
  $worker=$env:MENDER_WORKER_ROOT;$settings=Get-Content $env:MENDER_WORKER_CONFIG -Raw|ConvertFrom-Json
  $python=$env:MENDER_PYTHON
  New-Item -ItemType Directory -Force "$d\results"|Out-Null
  [IO.File]::WriteAllText("$d\results\guest-path.txt",$d)
  foreach($arch in @('intel64','ia32')){
   $tool=$settings.toolchains.$arch;$out="$d\launchers\$arch"
   $env:INCLUDE=$tool.include -join ';';$env:LIB=$tool.libraries -join ';'
   $env:PATH=(Split-Path $tool.compiler -Parent)+';'+$env:SystemRoot+'\System32'
   & $tool.compiler /nologo /std:c++17 /EHsc /O2 /MT "/Fo$out\startup.obj" "$d\host\startup.cpp" /link "/OUT:$out\mender-startup.exe" bcrypt.lib
   if($LASTEXITCODE){throw "Startup launcher build failed: $arch"}
   Copy-Item "$out\mender-startup.exe" "$d\results\mender-startup-$arch.exe"
   & $tool.compiler /nologo /std:c++17 /EHsc /O2 /MT "/Fo$out\probe.obj" "$d\tests\repair_semantics_probe.cpp" /link "/OUT:$out\semantics-probe.exe" psapi.lib
   if($LASTEXITCODE){throw "Semantics probe build failed: $arch"}
   & $tool.compiler /nologo /O2 /MT /LD "/Fo$out\observer.obj" "$d\tests\repair_thread_observer.cpp" /link "/OUT:$out\thread-observer.dll"
   if($LASTEXITCODE){throw "Thread observer build failed: $arch"}
   & $tool.compiler /nologo /W4 /O2 /MT "/Fo$out\identity.obj" "$d\tests\entry_identity.c" /link "/OUT:$out\entry-identity.exe"
   if($LASTEXITCODE){throw "Entry identity test build failed: $arch"}
   & "$out\entry-identity.exe" | Set-Content "$d\results\entry-identity-$arch.json" -Encoding UTF8
   if($LASTEXITCODE){throw "Entry identity test failed: $arch"}
  }
  & $python "$d\tests\repair_evaluation_build.py" $d $env:MENDER_WORKER_CONFIG
  if($LASTEXITCODE){throw 'Evaluation compiler driver failed'}
  & "$d\tests\repair_evaluation_validate.ps1" -Root $d -Worker $worker
  Compress-Archive "$d\results\*" "$d\results.zip"
 }
 Copy-Item -FromSession $s -Path "$d\results.zip" -Destination "$PSScriptRoot\results.zip"
}finally{Remove-PSSession $s}
