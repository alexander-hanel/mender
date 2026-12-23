$ErrorActionPreference='Stop'
$id=Split-Path $PSScriptRoot -Leaf
$lab=Get-Content (Join-Path $PSScriptRoot 'lab.json') -Raw|ConvertFrom-Json
$d=Join-Path $lab.bootstrap_root $id
if(Test-Path $d){throw 'The unique job directory already exists'}
New-Item -ItemType Directory -Path $d -Force|Out-Null
Copy-Item "$PSScriptRoot\check.ps1","$PSScriptRoot\input.zip","$PSScriptRoot\lab.json","$PSScriptRoot\hyperv_session.ps1" $d
@'
$ErrorActionPreference='Stop'
try { & "$PSScriptRoot\check.ps1" *> "$PSScriptRoot\log.txt" }
catch { $_ | Out-String | Add-Content "$PSScriptRoot\log.txt"; exit 1 }
'@ | Set-Content (Join-Path $d 'run.ps1') -Encoding UTF8
$a=New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -ExecutionPolicy Bypass -File `"$d\run.ps1`""
Register-ScheduledTask -TaskName $id -Action $a -User SYSTEM -RunLevel Highest | Out-Null
try {
Start-ScheduledTask $id
Start-Sleep 2
while((Get-ScheduledTask $id).State -eq 'Running'){Start-Sleep 2}
Get-Content "$d\log.txt" -Tail 25
exit (Get-ScheduledTaskInfo $id).LastTaskResult
} finally {Unregister-ScheduledTask $id -Confirm:$false}
