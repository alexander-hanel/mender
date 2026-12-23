# Lab transport: the worker receives one source request, never controller storage.
$ErrorActionPreference='Stop'
. "$PSScriptRoot\hyperv_session.ps1"
$s=New-MenderLabSession
try {
 $job=Invoke-Command -Session $s {
  $job=Join-Path $env:MENDER_LAB_ROOT ('windows-build-jobs\'+[guid]::NewGuid().ToString('N'))
  New-Item -ItemType Directory -Force $job|Out-Null;$job
 }
 Copy-Item "$PSScriptRoot\input.zip" -Destination "$job\input.zip" -ToSession $s
 Invoke-Command -Session $s -ArgumentList $job {param($job)
  $ErrorActionPreference='Stop'
  Expand-Archive "$job\input.zip" -DestinationPath $job
  $worker=$env:MENDER_WORKER_ROOT
  & $env:MENDER_PYTHON "$worker\tools\windows_build_entry.py" --config $env:MENDER_WORKER_CONFIG --request "$job\request.json" --output "$job\result"
  if($LASTEXITCODE){throw 'Windows build worker did not return a receipt'}
 }
 Copy-Item -FromSession $s -Path "$job\result\result.json" -Destination "$PSScriptRoot\result.json"
 $receipt=Get-Content "$PSScriptRoot\result.json" -Raw|ConvertFrom-Json
 if($receipt.status -eq 'built'){
  Copy-Item -FromSession $s -Path "$job\result\shim.dll" -Destination "$PSScriptRoot\shim.dll"
 }
}finally{Remove-PSSession $s}
