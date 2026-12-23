$ErrorActionPreference='Stop'
. "$PSScriptRoot\hyperv_session.ps1"
$s=New-MenderLabSession
try {
$d=Invoke-Command -Session $s {$d=(Join-Path $env:MENDER_LAB_ROOT 'host-')+[guid]::NewGuid();mkdir $d | Out-Null;$d}
Copy-Item "$PSScriptRoot\input.zip" -Destination "$d\input.zip" -ToSession $s
Invoke-Command -Session $s -ArgumentList $d {param($d)
$ErrorActionPreference='Stop'
Set-ExecutionPolicy -Scope Process Bypass -Force
cd $d
Expand-Archive input.zip -DestinationPath .
$python=$env:MENDER_PYTHON
& .\host\package.ps1 -Runner .\build\mender-runner.exe -StartupLauncher .\build\mender-startup.exe -Output "$d\host-package.zip"
Expand-Archive .\host-package.zip -DestinationPath .\package
$root=Join-Path $d 'controller-state'
$secret='lab-token-abcdefghijklmnopqrstuvwxyz-123456'
$hostId='lab-host'
@{hosts=@{'lab-host'=@{token=$secret;samples=@('division')}}} | ConvertTo-Json -Depth 5 | Set-Content .\hosts.json
$port=Get-Random -Minimum 30000 -Maximum 40000
$tlsInstalled=Import-Certificate -FilePath "$d\tls.crt" -CertStoreLocation Cert:\LocalMachine\Root
$server=Start-Process -FilePath $python -ArgumentList @(
    "`"$d\controller\server.py`"",'serve','--root',"`"$root`"",'--hosts',"`"$d\hosts.json`"",'--tls-cert',"`"$d\tls.crt`"",'--tls-key',"`"$d\tls.key`"",'--port',"$port"
) -PassThru -WindowStyle Hidden -WorkingDirectory $d -RedirectStandardError "$d\controller-error.txt" -RedirectStandardOutput "$d\controller-output.txt"
$state=Join-Path $d 'host-state'
$dump=Join-Path $d 'dumps'
$cfg=Get-Content .\host\host.example.json -Raw | ConvertFrom-Json
$cfg.state_dir=$state
$cfg.runner="$d\build\mender-runner.exe"
$cfg.controller.url="https://127.0.0.1:$port"
$cfg.controller.token=$secret
$cfg | Add-Member -NotePropertyName host_id -NotePropertyValue $hostId -Force
$cfg.controller | Add-Member -NotePropertyName signing_certificate -NotePropertyValue "$d\signing.crt" -Force
$cfg | Add-Member -NotePropertyName validation_host -NotePropertyValue $true -Force
$cfg | Add-Member -NotePropertyName startup_launcher -NotePropertyValue "$d\build\mender-startup.exe" -Force
$cfg.samples.division | Add-Member -NotePropertyName acceptance_contract -NotePropertyValue "$d\build\noncooperating-contract.json" -Force
$cfg.samples.division.args=@("42","0")
$cfg.samples.division.executable="$d\build\noncooperating.exe"
$cfg.samples.division.dump_dir=$dump
$cfg.samples.division | Add-Member -NotePropertyName writer_identity -NotePropertyValue ([Security.Principal.WindowsIdentity]::GetCurrent().Name) -Force
$cfg.samples.division | Add-Member -NotePropertyName activation_mode -NotePropertyValue startup -Force
$cfg.samples.division | Add-Member -NotePropertyName startup_contract -NotePropertyValue mender-shim-v1 -Force
$cfg.samples.division | Add-Member -NotePropertyName offline_patch_hours -NotePropertyValue 24 -Force
$cfg.samples.division | Add-Member -NotePropertyName max_run_seconds -NotePropertyValue 30 -Force
$cfg | ConvertTo-Json -Depth 8 | Set-Content .\host\host.json
try {
 Start-Sleep 2
 if($server.HasExited){Get-Content "$d\controller-error.txt" -Tail 30; throw "Controller failed to start"}
 & .\package\install.ps1 -Config .\host\host.json -Destination $state
 & .\package\install.ps1 -Config .\host\host.json -Destination $state -Upgrade
 if(!(Get-ScheduledTask -TaskName MenderCollector)){throw 'Collector task was not installed'}
 # Drive scans explicitly so outage/size-limit assertions do not race the watch task.
 Stop-ScheduledTask -TaskName MenderCollector
 Start-Sleep 1
 $key='HKLM:\SOFTWARE\Microsoft\Windows\Windows Error Reporting\LocalDumps\noncooperating.exe'
 if(!(Test-Path $key)){throw 'WER enrollment absent'}
 Stop-Process -Id $server.Id -Force
 Start-Sleep 1
 & "$d\build\noncooperating.exe" 42 0 >baseline.log 2>&1
 Write-Output "baseline exit=$LASTEXITCODE"
 if($LASTEXITCODE -ne -1073741676){throw 'Expected division crash'}
 for($i=0;$i -lt 30;$i++){
  if(Get-ChildItem $dump -Filter '*.dmp' -ErrorAction SilentlyContinue){break}
  Start-Sleep 1
 }
 $items=@(Get-ChildItem $dump -Filter '*.dmp')
 Write-Output "dumps=$($items.Count)"
 if(!$items){throw 'WER dump absent'}
 # Keep the real WER module streams, but enlarge the file past the former 128 MiB limit.
 $stream=[IO.File]::Open($items[0].FullName,'Open','Write','None')
 try {$stream.SetLength([Math]::Max($stream.Length,129MB))}finally{$stream.Dispose()}
 $cfg | Add-Member -NotePropertyName max_dump_mb -NotePropertyValue 16 -Force
 $cfg | ConvertTo-Json -Depth 8 | Set-Content .\host\host.json
 & .\host\agent.ps1 -Config .\host\host.json -Action scan
 if(!(Get-ChildItem "$state\collection-errors" -Filter '*.json')){throw 'Oversize dump was silently skipped'}
 $cfg.max_dump_mb=2048
 $cfg | ConvertTo-Json -Depth 8 | Set-Content .\host\host.json
 Start-Sleep 5
 $exePath="$d\build\noncooperating.exe"
 $originalWrite=(Get-Item $exePath).LastWriteTimeUtc
 try {
  (Get-Item $exePath).LastWriteTimeUtc=$items[0].LastWriteTimeUtc.AddMinutes(1)
  & .\host\agent.ps1 -Config .\host\host.json -Action scan
  if(Get-ChildItem "$state\queue" -Filter crash.dmp -Recurse -ErrorAction SilentlyContinue){
   throw 'Collector attributed old dump to a newer executable'
  }
 } finally {(Get-Item $exePath).LastWriteTimeUtc=$originalWrite}
 & .\host\agent.ps1 -Config .\host\host.json -Action scan
 $queued=Get-ChildItem "$state\queue" -Filter crash.dmp -Recurse | Select-Object -First 1
 if(!$queued){throw 'Offline queue has no preserved dump'}
 Remove-Item $items[0].FullName -Force
 $server=Start-Process -FilePath $python -ArgumentList @(
    "`"$d\controller\server.py`"",'serve','--root',"`"$root`"",'--hosts',"`"$d\hosts.json`"",'--tls-cert',"`"$d\tls.crt`"",'--tls-key',"`"$d\tls.key`"",'--port',"$port"
 ) -PassThru -WindowStyle Hidden -WorkingDirectory $d -RedirectStandardError "$d\controller-error.txt" -RedirectStandardOutput "$d\controller-output.txt"
 Start-Sleep 2
 & .\host\agent.ps1 -Config .\host\host.json -Action scan
 $incidents=Invoke-RestMethod -Headers @{Authorization="Bearer $secret";'X-Mender-Host'=$hostId} -Uri "https://127.0.0.1:$port/v1/incidents"
 if(!$incidents.incidents[0].dump_stored -or !$incidents.incidents[0].binary_stored){throw 'Controller has no dump or binary'}
 Write-Output "uploaded=$($incidents.incidents[0].incident_id)"
 $manifest=Get-Content .\controller\division-patch.example.json -Raw |ConvertFrom-Json
 $manifest.source_sha256=(Get-FileHash .\build\noncooperating.exe -Algorithm SHA256).Hash.ToLowerInvariant()
 $manifest.image_name='noncooperating-repair.dll'
 $manifest |ConvertTo-Json |Set-Content .\patch-manifest.json
 $incidentId=$incidents.incidents[0].incident_id
 $badManifest=$manifest | ConvertTo-Json | ConvertFrom-Json
 $badManifest.image_name='noncooperating-bad.dll'
 $badManifest | ConvertTo-Json | Set-Content .\bad-patch-manifest.json
 $badRejected=$false
 try {
  & "$state\agent.ps1" -Config "$state\host.json" -Action validate -SampleId division -IncidentId $incidentId -Manifest .\bad-patch-manifest.json -Shim .\build\noncooperating-bad.dll
 } catch { $badRejected=$true }
 $badResult=Get-ChildItem "$state\launches" -Filter result.json -Recurse | Select-Object -First 1
 if(!$badRejected -or !$badResult -or (Get-Content $badResult.FullName -Raw | ConvertFrom-Json).healthy){
  throw 'Incorrect generated repair was not rejected by validation'
 }

 & "$state\agent.ps1" -Config "$state\host.json" -Action validate -SampleId division -IncidentId $incidentId -Manifest .\patch-manifest.json -Shim .\build\noncooperating-repair.dll
 $caseDir=Join-Path $root "incidents/$incidentId"
 $candidateHash=(Get-FileHash .\build\noncooperating-repair.dll -Algorithm SHA256).Hash.ToLowerInvariant()
 New-Item -ItemType Directory -Force (Join-Path $root 'contracts') | Out-Null
 Copy-Item .\build\noncooperating-contract.json (Join-Path $root 'contracts/division.json')
 $candidateDir=Join-Path $caseDir "candidates/$candidateHash"
 New-Item -ItemType Directory -Force $candidateDir | Out-Null
 Copy-Item ".\build\noncooperating-work\incidents\division\candidates\$candidateHash\*" $candidateDir
 Copy-Item (Join-Path $candidateDir 'analysis.json') (Join-Path $caseDir 'analysis.json')
 $goodHash=(Get-FileHash .\build\noncooperating-repair.dll -Algorithm SHA256).Hash.ToLowerInvariant()
 $validation=Get-ChildItem "$state\launches" -Filter result.json -Recurse |
   Where-Object {(Get-Content $_.FullName -Raw | ConvertFrom-Json).patch_id -eq $goodHash} |
   Select-Object -First 1
 if(!$validation){throw 'Correct generated repair has no validation result'}
 Copy-Item $validation.FullName (Join-Path $caseDir 'validation.json')
 & $python controller\server.py publish --root $root --signing-key .\signing.key --sample division --manifest patch-manifest.json --shim .\build\noncooperating-repair.dll --incident $incidentId
 if($LASTEXITCODE){throw 'Publish failed'}
 $patchId=(Get-Content (Join-Path $root 'patches/division/current.json') -Raw | ConvertFrom-Json).patch_id
 & $python controller\server.py activate --root $root --signing-key .\signing.key --sample division --patch-id $patchId
 if($LASTEXITCODE){throw 'Patch selection failed'}
 Start-Sleep 3
 & "$state\launch.ps1" -SampleId division
 for($repeat=0;$repeat -lt 2;$repeat++) {
  & "$state\launch.ps1" -SampleId division
 }
 Stop-Process -Id $server.Id -Force
 Start-Sleep 1
 & "$state\launch.ps1" -SampleId division
 $server=Start-Process -FilePath $python -ArgumentList @(
    "`"$d\controller\server.py`"",'serve','--root',"`"$root`"",'--hosts',"`"$d\hosts.json`"",'--tls-cert',"`"$d\tls.crt`"",'--tls-key',"`"$d\tls.key`"",'--port',"$port"
 ) -PassThru -WindowStyle Hidden -WorkingDirectory $d -RedirectStandardError "$d\controller-error.txt" -RedirectStandardOutput "$d\controller-output.txt"
 Start-Sleep 2
 & .\host\agent.ps1 -Config .\host\host.json -Action scan
 $launch=Get-ChildItem "$state\launches" -Filter result.json -Recurse|Sort-Object LastWriteTimeUtc -Descending|Select-Object -First 1
 if(!$launch){throw 'No launch result'}
 Get-Content $launch.FullName
 $activations=Invoke-RestMethod -Headers @{Authorization="Bearer $secret";'X-Mender-Host'=$hostId} -Uri "https://127.0.0.1:$port/v1/activations"
 if(@($activations.activations).Count -lt 4 -or @($activations.activations | Where-Object { !$_.healthy -or $_.activation_mode -ne 'startup' }).Count){throw 'Controller lacks four healthy startup activation receipts'}
 & "$state\bin\mender-runner.exe" 500 "$d\timeout-console.txt" "$d\timeout-marker.txt" $d "$env:SystemRoot\System32\ping.exe" -n 10 127.0.0.1
 if($LASTEXITCODE -ne 124 -or !(Test-Path "$d\timeout-marker.txt")){throw 'Native runner timeout failed'}
 & "$state\bin\mender-runner.exe" 5000 "$d\bounded-console.txt" "$d\bounded-marker.txt" $d $python -c "import sys;sys.stdout.write('x'*100000)"
 if($LASTEXITCODE -ne 0 -or (Get-Item "$d\bounded-console.txt").Length -gt 65536){throw 'Native runner capture limit failed'}
 & $python controller\server.py export-incident --root $root --incident $incidentId --out .\vendor-report.zip
 if($LASTEXITCODE -or !(Test-Path .\vendor-report.zip)){throw 'Vendor bundle absent'}
 Copy-Item $launch.FullName .\launch-result.json
 Copy-Item "$root\incidents\$($incidents.incidents[0].incident_id)\metadata.json" .\incident-result.json
} finally {
 if(Test-Path (Join-Path $state 'install-backup.json')){
  & .\package\install.ps1 -Config .\host\host.json -Destination $state -Uninstall
  if(Test-Path $key){throw 'WER enrollment remains after uninstall'}
  if(Get-ScheduledTask -TaskName 'MenderCollector' -ErrorAction SilentlyContinue){throw 'Collector task remains after uninstall'}
 }
 Stop-Process -Id $server.Id -Force -ErrorAction SilentlyContinue
 if($tlsInstalled){Remove-Item "Cert:\LocalMachine\Root\$($tlsInstalled.Thumbprint)" -Force -ErrorAction SilentlyContinue}
}
}
Copy-Item -FromSession $s -Path "$d\launch-result.json","$d\incident-result.json" -Destination "$PSScriptRoot"
} finally {Remove-PSSession $s}
