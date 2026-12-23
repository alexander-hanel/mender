$ErrorActionPreference='Stop'
. "$PSScriptRoot\hyperv_session.ps1"
$s=New-MenderLabSession
try {
 $d=Invoke-Command -Session $s {$d=(Join-Path $env:MENDER_LAB_ROOT 'model-validation-')+[guid]::NewGuid();mkdir $d|Out-Null;$d}
 Copy-Item "$PSScriptRoot\input.zip" -Destination "$d\input.zip" -ToSession $s
 Invoke-Command -Session $s -ArgumentList $d {param($d)
  $ErrorActionPreference='Stop';Set-ExecutionPolicy -Scope Process Bypass -Force;cd $d
  Expand-Archive input.zip .
  $contract=Get-Content contract.json -Raw|ConvertFrom-Json
  $meta=Get-Content metadata.json -Raw|ConvertFrom-Json
  $exe=Join-Path $d $contract.abi.target_module
  $cfg=@{state_dir="$d\state";
   startup_launcher="$d\mender-startup.exe";runner="$d\mender-runner.exe";validation_host=$true;
   controller=@{url='http://127.0.0.1:9';token='test'};
   samples=@{}}
  $cfg.samples[$meta.sample_id]=@{executable=$exe;acceptance_contract="$d\contract.json";max_run_seconds=20;activation_mode='startup'}
  $cfg|ConvertTo-Json -Depth 12|Set-Content host.json
  @{sample_id=$meta.sample_id;source_sha256=$contract.source_sha256;image_name='repair.dll';handoff_routine='Unused';health_line='acceptance-suite'}|ConvertTo-Json|Set-Content manifest.json
  try {& "$d\host\agent.ps1" -Config "$d\host.json" -Action validate -SampleId $meta.sample_id -IncidentId $meta.incident_id -Manifest "$d\manifest.json" -Shim "$d\repair.dll"}
  catch {Write-Output 'Candidate failed independent acceptance'}
  finally {
   $result=Get-ChildItem "$d\state\launches" -Filter result.json -Recurse|Select-Object -First 1
   if($result){Copy-Item $result.FullName "$d\validation-result.json"}
  }
 }
 Copy-Item -FromSession $s -Path "$d\validation-result.json" -Destination "$PSScriptRoot\validation-result.json"
} finally {Remove-PSSession $s}
