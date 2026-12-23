$ErrorActionPreference='Stop'
. "$PSScriptRoot\hyperv_session.ps1"
$s=New-MenderLabSession
try {
 $d=Invoke-Command -Session $s {$d=(Join-Path $env:MENDER_LAB_ROOT 'repair-evaluation-')+[guid]::NewGuid();New-Item -ItemType Directory $d|Out-Null;$d}
 Copy-Item "$PSScriptRoot\input.zip" -Destination "$d\input.zip" -ToSession $s
 Invoke-Command -Session $s -ArgumentList $d {param($d)
  $ErrorActionPreference='Stop';Expand-Archive "$d\input.zip" -DestinationPath $d
  $worker=$env:MENDER_WORKER_ROOT
  $settings=Get-Content $env:MENDER_WORKER_CONFIG -Raw|ConvertFrom-Json
  $python=$env:MENDER_PYTHON
  New-Item -ItemType Directory -Force "$d\results"|Out-Null
  [IO.File]::WriteAllText("$d\results\guest-path.txt",$d)
  foreach($arch in @('intel64','ia32')) {
   $tool=$settings.toolchains.$arch
   $out="$d\results\$arch";New-Item -ItemType Directory -Force $out|Out-Null
   $env:INCLUDE=$tool.include -join ';';$env:LIB=$tool.libraries -join ';'
   $env:PATH=(Split-Path $tool.compiler -Parent)+';'+$env:SystemRoot+'\System32'
   & $tool.compiler /nologo /std:c++17 /EHsc /O2 /MT "/Fo$out\startup.obj" "$d\host\startup.cpp" /link "/OUT:$out\mender-startup.exe" bcrypt.lib
   if($LASTEXITCODE){throw "Startup launcher build failed: $arch"}
   & $python "$d\tests\observe_windows_corpus.py" --exe "$d\originals\$arch\mender-crash-corpus.exe" --runner "$worker\build\mender-runner.exe" --catalog "$d\catalog.json" --output "$out\baseline"
   if($LASTEXITCODE){throw "Baseline observer failed: $arch"}
  }
  $mcp=$env:MENDER_ZWORD_MCP
  if($mcp){
   & $python "$d\tests\repair_evaluation_mcp.py" --server $mcp --package "$d\package" --catalog "$d\catalog.json" --output "$d\results\mcp"
   if($LASTEXITCODE){throw 'MCP evidence collection failed'}
  }else{[IO.File]::WriteAllText("$d\results\mcp-unavailable.txt",'zword-mcp.exe missing')}
  Compress-Archive "$d\results\*" "$d\results.zip"
 }
 Copy-Item -FromSession $s -Path "$d\results.zip" -Destination "$PSScriptRoot\results.zip"
}finally{Remove-PSSession $s}
