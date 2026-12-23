$ErrorActionPreference='Stop'
. "$PSScriptRoot\hyperv_session.ps1"
$s=New-MenderLabSession
try {
 $project=Invoke-Command -Session $s { $env:MENDER_WORKER_ROOT }
 Invoke-Command -Session $s -ArgumentList $project {param($project) New-Item -ItemType Directory -Force $project|Out-Null}
 Copy-Item "$PSScriptRoot\input.zip" -Destination "$project\input.zip" -ToSession $s
 Invoke-Command -Session $s -ArgumentList $project {param($project)
  $ErrorActionPreference='Stop';Set-ExecutionPolicy -Scope Process Bypass -Force
  Expand-Archive "$project\input.zip" -DestinationPath $project -Force
  & "$project\tools\provision_windows_builder.ps1" -Config $env:MENDER_WORKER_CONFIG
  $settings=Get-Content $env:MENDER_WORKER_CONFIG -Raw|ConvertFrom-Json
  $tool=$settings.toolchains.intel64
  $env:INCLUDE=$tool.include -join ';';$env:LIB=$tool.libraries -join ';'
  $env:PATH=(Split-Path $tool.compiler -Parent)+';'+$env:SystemRoot+'\System32'
  & $tool.compiler /nologo /O2 /MT /EHsc "/Fo$project\build\sandbox-probe.obj" "$project\tests\compiler_sandbox_probe.cpp" /link "/OUT:$project\build\sandbox-probe.exe" ws2_32.lib advapi32.lib
  if($LASTEXITCODE){throw 'Sandbox probe compilation failed'}
  & $settings.runner --grant-read "$project\build\sandbox-probe.exe"
  if($LASTEXITCODE){throw 'Sandbox probe provisioning failed'}
  $outside="$project\private-sentinel.txt";[IO.File]::WriteAllText($outside,'unrelated-private-data')
  $probe=Join-Path $project ('sandbox-check-'+[guid]::NewGuid())
  New-Item -ItemType Directory $probe|Out-Null
  $listener=[Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback,0);$listener.Start()
  try {
   $port=$listener.LocalEndpoint.Port
   $control=[Net.Sockets.TcpClient]::new();$control.Connect('127.0.0.1',$port);$control.Dispose()
   & $settings.runner 10000 "$probe\console.txt" "$probe\timeout.txt" $probe "$project\build\sandbox-probe.exe" $outside $port
   $exit=$LASTEXITCODE
   if(Test-Path "$probe\console.txt"){Get-Content "$probe\console.txt"}
   if($exit){throw "AppContainer probe failed: $exit"}
  }finally{$listener.Stop()}
  $jobProbe=Join-Path $project ('job-check-'+[guid]::NewGuid())
  New-Item -ItemType Directory $jobProbe|Out-Null
  & $settings.runner --vm-build 2000 "$jobProbe\console.txt" "$jobProbe\timeout.txt" $jobProbe "$project\build\sandbox-probe.exe" job
  if($LASTEXITCODE -ne 124 -or !(Test-Path "$jobProbe\timeout.txt")){throw 'Compiler timeout did not trigger'}
  if(!(Test-Path "$jobProbe\child.pid")){throw 'Compiler child process did not start'}
  $compilerChildId=[int](Get-Content "$jobProbe\child.pid" -Raw)
  $child=Get-Process -Id $compilerChildId -ErrorAction SilentlyContinue
  if($child -and !$child.WaitForExit(5000)){throw 'Compiler descendant survived timeout'}
  Get-Content "$jobProbe\console.txt"
  Write-Output 'PASS compiler timeout terminates descendants'
  & $env:MENDER_PYTHON "$project\tools\windows_build_entry.py" --config $env:MENDER_WORKER_CONFIG --request "$project\request.json" --output "$project\test-result"
  if($LASTEXITCODE){throw 'Windows worker command failed'}
  $result=Get-Content "$project\test-result\result.json" -Raw|ConvertFrom-Json
  if($result.status -ne 'built'){Write-Output $result.diagnostic;throw 'Native Windows DLL build failed'}
  Write-Output "PASS native Windows compiler $($result.toolchain.compiler)"
  $exe="$project\build\noncooperating.exe";$dll="$project\test-result\shim.dll"
  $source=(Get-FileHash $exe -Algorithm SHA256).Hash.ToLowerInvariant()
  $patch=(Get-FileHash $dll -Algorithm SHA256).Hash.ToLowerInvariant()
  foreach($case in @(@('42','0','0'),@('42','7','6'),@('42','-7','-6'),@('-2147483648','-1','2147483647'))){
   $out=& "$project\build\mender-startup.exe" "$project\test-result\startup.json" $source $patch $dll $exe $case[0] $case[1]
   if($LASTEXITCODE -or "$out" -ne $case[2]){throw "Native Windows repair failed: output=$out exit=$LASTEXITCODE"}
   $startup=Get-Content "$project\test-result\startup.json" -Raw|ConvertFrom-Json
   if(!$startup.installed -or !$startup.detached){throw 'Native Windows repair failed to detach'}
  }
  Write-Output 'PASS Windows-built repair: zero, positive, negative and overflow cases; debugger detached'
  $invalid=Get-Content "$project\request.json" -Raw|ConvertFrom-Json
  $invalid.source='this is invalid C;'
  [IO.File]::WriteAllText("$project\invalid-request.json",($invalid|ConvertTo-Json -Depth 10),[Text.UTF8Encoding]::new($false))
  New-Item -ItemType Directory -Force "$project\failed-result"|Out-Null
  Copy-Item $dll "$project\failed-result\shim.dll" -Force
  & $env:MENDER_PYTHON "$project\tools\windows_build_entry.py" --config $env:MENDER_WORKER_CONFIG --request "$project\invalid-request.json" --output "$project\failed-result"
  if($LASTEXITCODE){throw 'Compiler failure did not return a receipt'}
  $failure=Get-Content "$project\failed-result\result.json" -Raw|ConvertFrom-Json
  if($failure.status -ne 'failed' -or !$failure.diagnostic -or (Test-Path "$project\failed-result\shim.dll")){throw 'Compiler failure left usable artifact or missing diagnostic'}
  if(Get-ChildItem $settings.workspace_root -Directory -Filter 'job-*'){throw 'Compiler left a source workspace'}
  Write-Output 'PASS compiler failure receipt, stale DLL removal and workspace cleanup'
 }
 Copy-Item -FromSession $s -Path "$project\test-result\result.json" -Destination "$PSScriptRoot\build-result.json"
}finally{Remove-PSSession $s}
