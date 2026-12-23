$ErrorActionPreference='Stop'
. "$PSScriptRoot\hyperv_session.ps1"
$s=New-MenderLabSession
try {
 $d=Invoke-Command -Session $s {$d=(Join-Path $env:MENDER_LAB_ROOT 'service-test-')+[guid]::NewGuid();mkdir $d|Out-Null;$d}
 Copy-Item "$PSScriptRoot\input.zip" -Destination "$d\input.zip" -ToSession $s
 Invoke-Command -Session $s -ArgumentList $d {param($d)
  $ErrorActionPreference='Stop';Set-ExecutionPolicy -Scope Process Bypass -Force;cd $d
  Expand-Archive input.zip .
  . "$d\host\lifecycle.ps1"
  function Get-Sha256([string]$path){(Get-FileHash $path -Algorithm SHA256).Hash.ToLowerInvariant()}
  $state="$d\state";$hostId='test'
  $configuration=@{runner="$d\build\mender-runner.exe";startup_launcher="$d\build\mender-startup.exe";samples=@{}}
  $app=@{executable="$d\build\service-fixture.exe";args=@('--service');working_directory="$d";
      readiness_timeout_seconds=15;readiness_probe=@{executable="$d\build\service-fixture.exe";
      sha256=(Get-Sha256 "$d\build\service-fixture.exe");args=@('--probe')}}
  $configuration.samples.service=$app
  $patch=@{manifest=@{source_sha256=(Get-Sha256 $app.executable);patch_id=(Get-Sha256 "$d\build\service-repair.dll")};shim="$d\build\service-repair.dll"}
  $run="$state\launches\service";New-Item -ItemType Directory -Force $run|Out-Null
  $started=$false
  try {
   $service=Start-ManagedService $app $patch $run;$started=$true
   if(!$service.ready -or !(Get-Process -Id $service.pid -ErrorAction SilentlyContinue)){throw 'Service was not left running'}
   $service.sample_id='service';$service.patch_id=$patch.manifest.patch_id;$service.source_sha256=$patch.manifest.source_sha256
   $service|ConvertTo-Json|Set-Content "$run\service-state.json"
   Check-ServiceLifetimes
   if(Test-Path "$run\service-failed.json"){throw 'Healthy service marked failed'}
   & $app.executable --stop
   for($i=0;$i -lt 40;$i++){if(Test-Path "$run\service-exit.json"){break};Start-Sleep -Milliseconds 100}
   Check-ServiceLifetimes
   if(!(Test-Path "$run\service-failed.json")){throw 'Exited service was not detected'}
   Write-Output 'PASS long-running process: independent readiness, debugger detached, no runtime timeout, exit monitoring'
  } catch {
   Get-ChildItem $run -File | Where-Object {$_.Extension -in @('.txt','.json')} | ForEach-Object {Write-Output $_.Name;Get-Content $_.FullName -Tail 8}
   throw
  } finally {
   if($started){& $app.executable --stop *> $null}
  }
 }
} finally {Remove-PSSession $s}
