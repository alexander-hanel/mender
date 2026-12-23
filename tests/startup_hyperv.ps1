$ErrorActionPreference='Stop'
. "$PSScriptRoot\hyperv_session.ps1"
$s=New-MenderLabSession
try {
 $d=Invoke-Command -Session $s {$d=(Join-Path $env:MENDER_LAB_ROOT 'startup-')+[guid]::NewGuid();mkdir $d|Out-Null;$d}
 Copy-Item "$PSScriptRoot\input.zip" -Destination "$d\input.zip" -ToSession $s
 Invoke-Command -Session $s -ArgumentList $d {param($d)
  $ErrorActionPreference='Stop';Set-ExecutionPolicy -Scope Process Bypass -Force
  cd $d;Expand-Archive input.zip .
  $exe="$d\build\noncooperating.exe";$dll="$d\build\noncooperating-repair.dll"
  $loader="$d\build\mender-startup.exe"
  $source=(Get-FileHash $exe -Algorithm SHA256).Hash.ToLowerInvariant()
  $patch=(Get-FileHash $dll -Algorithm SHA256).Hash.ToLowerInvariant()
  $cases=@(@('42','0','0'),@('42','7','6'),@('42','-7','-6'),@('-2147483648','-1','2147483647'),@('0','1','0'))
  foreach($case in $cases) {
   $out=& $loader "$d\receipt.json" $source $patch $dll $exe $case[0] $case[1]
   if($LASTEXITCODE -ne 0 -or "$out" -ne $case[2]) {
    Get-Content "$d\receipt.json";throw "Startup repair failed: $case output=$out exit=$LASTEXITCODE"
   }
   $receipt=Get-Content "$d\receipt.json" -Raw|ConvertFrom-Json
   if(!$receipt.installed -or !$receipt.detached){throw 'Debugger did not detach'}
  }
  $out=& $loader "$d\wrong.json" ('0'*64) $patch $dll $exe 42 7
  if($LASTEXITCODE -ne 125){throw 'Wrong identity accepted'}
  $cfg=@{state_dir="$d\state";runner="$d\build\mender-runner.exe";
    startup_launcher=$loader;validation_host=$true;controller=@{url='http://127.0.0.1:9';token='test'};
    samples=@{division=@{executable=$exe;acceptance_contract="$d\build\noncooperating-contract.json";max_run_seconds=20;activation_mode='startup'}}}
  $cfg|ConvertTo-Json -Depth 12|Set-Content "$d\host.json"
  @{sample_id='division';source_sha256=$source;image_name='noncooperating-repair.dll';handoff_routine='Unused';health_line='unused'}|ConvertTo-Json|Set-Content "$d\manifest.json"
  try {
  & "$d\host\agent.ps1" -Config "$d\host.json" -Action validate -SampleId division -IncidentId division -Manifest "$d\manifest.json" -Shim $dll
  } catch {
    Get-ChildItem "$d\state\launches" -Filter result.json -Recurse | ForEach-Object {Get-Content $_.FullName}
    Get-ChildItem "$d\state\launches" -Filter startup.json -Recurse | ForEach-Object {Write-Output $_.FullName;Get-Content $_.FullName}
    throw
  }
  $badRejected=$false
  try {& "$d\host\agent.ps1" -Config "$d\host.json" -Action validate -SampleId division -IncidentId division -Manifest "$d\manifest.json" -Shim "$d\build\noncooperating-bad.dll"}catch{$badRejected=$true}
  if(!$badRejected){throw 'Blanket zero workaround passed independent regression cases'}
  $good=Get-ChildItem "$d\state\launches" -Filter result.json -Recurse|Where-Object {(Get-Content $_.FullName -Raw|ConvertFrom-Json).healthy}|Select-Object -First 1
  Copy-Item $good.FullName "$d\acceptance-result.json"
  Write-Output 'PASS independent acceptance: baseline crashes, repeated repairs, regressions, rejected blanket workaround'
  Write-Output 'PASS unchanged application: five input cases, debugger detach, wrong identity rejection'
 }
 Copy-Item -FromSession $s -Path "$d\acceptance-result.json" -Destination "$PSScriptRoot\acceptance-result.json"
} finally {Remove-PSSession $s}
