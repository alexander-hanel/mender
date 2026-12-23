param([string]$Root,[string]$Worker,[string]$Runner,[string]$StartupName='mender-startup.exe')
$ErrorActionPreference='Stop'
function Get-Sha256([string]$Path){(Get-FileHash $Path -Algorithm SHA256).Hash.ToLowerInvariant()}
function Get-TextSha256([string]$Text){
 $hash=[Security.Cryptography.SHA256]::Create()
 try {([BitConverter]::ToString($hash.ComputeHash([Text.Encoding]::UTF8.GetBytes($Text)))).Replace('-','').ToLowerInvariant()}
 finally{$hash.Dispose()}
}
. "$Root\host\acceptance.ps1"
if(!$Runner){$Runner="$Worker\build\mender-runner.exe"}
$configuration=@{validation_host=$true;runner=$Runner}
$rows=@()
foreach($contractPath in Get-ChildItem "$Root\package\contracts" -Filter *.json|Sort-Object Name){
 $sample=$contractPath.BaseName;$arch,$bug=$sample -split '-',2
 $resultDir="$Root\results\$sample"
 if(!(Test-Path "$resultDir\build\result.json")){continue}
 $build=Get-Content "$resultDir\build\result.json" -Raw|ConvertFrom-Json
 if($build.status -ne 'built'){continue}
 $clock=[Diagnostics.Stopwatch]::StartNew();$started=[DateTime]::UtcNow.ToString('o')
 $contract=Get-Content $contractPath.FullName -Raw|ConvertFrom-Json
 $exe="$Root\package\apps\$sample\$($contract.abi.target_module)";$dll="$resultDir\build\shim.dll"
 $patch=@{shim=$dll;manifest=@{patch_id=(Get-Sha256 $dll)}}
 $configuration.startup_launcher="$Root\launchers\$arch\$StartupName"
 $app=@{executable=$exe;acceptance_contract=$contractPath.FullName;max_run_seconds=8}
 try {
  $suite=Invoke-RepairSuite $app $patch "$resultDir\acceptance"
  $healthy=@($suite.cases|Where-Object{!$_.passed -or !$_.baseline_passed}).Count -eq 0
  $receipt=@{sample_id=$sample;source_sha256=(Get-Sha256 $exe);patch_id=$patch.manifest.patch_id;
      healthy=$healthy;detached=$healthy;exit_code=$(if($healthy){0}else{1});suite=$suite}
 }catch{$receipt=@{sample_id=$sample;healthy=$false;error=$_.Exception.Message;source_sha256=(Get-Sha256 $exe);patch_id=$patch.manifest.patch_id}}
 $clock.Stop();$receipt.started_utc=$started;$receipt.duration_seconds=$clock.Elapsed.TotalSeconds
 [IO.File]::WriteAllText("$resultDir\validation.json",($receipt|ConvertTo-Json -Depth 15),[Text.UTF8Encoding]::new($false))
 $probe="$resultDir\supplemental";New-Item -ItemType Directory -Force $probe|Out-Null
 $probeClock=[Diagnostics.Stopwatch]::StartNew()
 & $configuration.runner 60000 "$probe\console.txt" "$probe\timeout.txt" $probe "$Root\launchers\$arch\semantics-probe.exe" $dll $bug "$Root\launchers\$arch\thread-observer.dll"
 $probeExit=$LASTEXITCODE;$probeClock.Stop()
 $probeResult=@{exit_code=$probeExit;duration_seconds=$probeClock.Elapsed.TotalSeconds;timed_out=(Test-Path "$probe\timeout.txt")}
 try{$probeResult.observation=Get-Content "$probe\console.txt" -Raw|ConvertFrom-Json}catch{$probeResult.diagnostic=(Get-Content "$probe\console.txt" -Raw)}
 [IO.File]::WriteAllText("$resultDir\supplemental.json",($probeResult|ConvertTo-Json -Depth 8),[Text.UTF8Encoding]::new($false))
 $row=@{sample_id=$sample;acceptance_passed=$receipt.healthy;supplemental_passed=($probeExit -eq 0 -and $probeResult.observation.passed);
   acceptance_seconds=$receipt.duration_seconds;supplemental_seconds=$probeResult.duration_seconds}
 $rows+=,$row;Write-Output ($row|ConvertTo-Json -Compress)
 [IO.File]::WriteAllText("$Root\results\validation-summary.json",($rows|ConvertTo-Json -Depth 5),[Text.UTF8Encoding]::new($false))
}
