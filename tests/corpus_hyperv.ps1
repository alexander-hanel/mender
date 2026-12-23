$ErrorActionPreference='Stop'
. "$PSScriptRoot\hyperv_session.ps1"
$s=New-MenderLabSession
try {
 $d=Invoke-Command -Session $s {$d=(Join-Path $env:MENDER_LAB_ROOT 'crash-corpus-')+[guid]::NewGuid();New-Item -ItemType Directory $d|Out-Null;$d}
 Copy-Item "$PSScriptRoot\input.zip" -Destination "$d\input.zip" -ToSession $s
 Invoke-Command -Session $s -ArgumentList $d {param($d)
  $ErrorActionPreference='Stop';Expand-Archive "$d\input.zip" -DestinationPath $d
  $worker=$env:MENDER_WORKER_ROOT
  $settings=Get-Content $env:MENDER_WORKER_CONFIG -Raw|ConvertFrom-Json
  $python=$env:MENDER_PYTHON
  foreach($arch in @('intel64','ia32')) {
   $tool=$settings.toolchains.$arch
   $out="$d\results\$arch";New-Item -ItemType Directory -Force $out|Out-Null
   $env:INCLUDE=$tool.include -join ';';$env:LIB=$tool.libraries -join ';'
   $env:PATH=(Split-Path $tool.compiler -Parent)+';'+$env:SystemRoot+'\System32'
   $exe="$out\mender-crash-corpus.exe"
   & $tool.compiler /nologo /std:c++17 /EHsc /Od /MT /GS /Oi- "/Fo$out\corpus.obj" "$d\tests\windows_crash_corpus.cpp" /link "/OUT:$exe" /DYNAMICBASE /NXCOMPAT /INCREMENTAL:NO /STACK:1048576
   if($LASTEXITCODE){throw "Corpus compilation failed: $arch"}
   @{architecture=$arch;msvc_version=$tool.msvc_version;sdk_version=$tool.sdk_version;
     compiler_sha256=(Get-FileHash $tool.compiler -Algorithm SHA256).Hash.ToLowerInvariant();
     source_sha256=(Get-FileHash "$d\tests\windows_crash_corpus.cpp" -Algorithm SHA256).Hash.ToLowerInvariant();
     executable_sha256=(Get-FileHash $exe -Algorithm SHA256).Hash.ToLowerInvariant();
     os_version=[Environment]::OSVersion.Version.ToString();optimization='disabled';stack_bytes=1048576;gs=$true
   }|ConvertTo-Json|Set-Content "$out\build.json" -Encoding UTF8
   & $python "$d\tests\observe_windows_corpus.py" --exe $exe --runner "$worker\build\mender-runner.exe" --catalog "$d\catalog.json" --output "$out\baseline"
   if($LASTEXITCODE){throw "Corpus observer failed: $arch"}
  }
  $zword=$env:MENDER_ZWORD
  if($zword){
   $env:PATH="$env:SystemRoot\System32"
   & $python "$d\tests\decompile_corpus.py" --zword $zword --exe "$d\results\intel64\mender-crash-corpus.exe" --catalog "$d\catalog.json" --output "$d\results\intel64\evidence"
   if($LASTEXITCODE){throw 'Corpus decompiler adapter failed'}
  }
  Copy-Item "$d\catalog.json" "$d\results\catalog.json"
  Copy-Item "$worker\build\mender-startup.exe","$worker\build\mender-runner.exe" "$d\results"
  Compress-Archive "$d\results\*" "$d\results.zip"
 }
 Copy-Item -FromSession $s -Path "$d\results.zip" -Destination "$PSScriptRoot\results.zip"
}finally{Remove-PSSession $s}
