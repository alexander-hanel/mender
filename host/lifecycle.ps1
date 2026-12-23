function Test-Readiness($app,[string]$run) {
    $probe=$app.readiness_probe
    if(!$probe -or !(Test-Path $probe.executable) -or
       $probe.sha256 -ne (Get-Sha256 $probe.executable)){throw 'An independently configured, hash-verified readiness probe is required'}
    $argv=@($probe.args)
    & $configuration.runner 5000 (Join-Path $run 'probe.txt') (Join-Path $run 'probe-timeout.txt') $app.working_directory $probe.executable @argv
    return $LASTEXITCODE -eq 0
}
function Start-ManagedService($app,$patch,[string]$run) {
    if(!$configuration.runner -or !$configuration.startup_launcher){throw 'Service mode requires the native runner and startup launcher'}
    if(!$app.working_directory){$app|Add-Member working_directory ([IO.Path]::GetDirectoryName($app.executable)) -Force}
    $seconds=if($app.readiness_timeout_seconds){[int]$app.readiness_timeout_seconds}else{60}
    if($seconds -lt 1 -or $seconds -gt 300){throw 'Invalid readiness timeout'}
    $spec=@{runner=$configuration.runner;console=(Join-Path $run 'console.txt');timeout=(Join-Path $run 'timeout.txt');
        working_directory=$app.working_directory;startup_launcher=$configuration.startup_launcher;
        startup_receipt=(Join-Path $run 'startup.json');source_sha256=$patch.manifest.source_sha256;
        patch_id=$patch.manifest.patch_id;shim=$patch.shim;executable=$app.executable;args=@($app.args);
        exit_receipt=(Join-Path $run 'service-exit.json')}
    $specPath=Join-Path $run 'service-spec.json'
    [IO.File]::WriteAllText($specPath,(ConvertTo-Json $spec -Depth 8))
    $script=Join-Path $PSScriptRoot 'service-job.ps1'
    $supervisor=Start-Process powershell.exe -ArgumentList @('-NoProfile','-ExecutionPolicy','Bypass','-File',('"'+$script+'"'),'-Spec',('"'+$specPath+'"')) -PassThru -WindowStyle Hidden -RedirectStandardError (Join-Path $run 'supervisor-error.txt') -RedirectStandardOutput (Join-Path $run 'supervisor-output.txt')
    $deadline=[DateTime]::UtcNow.AddSeconds($seconds);$ready=$false;$receipt=$null
    try {
        while([DateTime]::UtcNow -lt $deadline) {
            if($supervisor.HasExited -or (Test-Path $spec.exit_receipt)){break}
            if(Test-Path $spec.startup_receipt) {
                $receipt=Get-Content $spec.startup_receipt -Raw|ConvertFrom-Json
                if($receipt.installed -and $receipt.detached -and (Test-Readiness $app $run)){$ready=$true;break}
            }
            Start-Sleep -Milliseconds 250
        }
        if(!$ready){throw 'Service did not pass its readiness probe'}
        $process=Get-Process -Id $receipt.pid -ErrorAction Stop
        return @{pid=$receipt.pid;started_utc=$process.StartTime.ToUniversalTime().ToString('o');supervisor_pid=$supervisor.Id;ready=$true}
    } catch {
        # This process tree was created for this launch; never terminate by image name.
        cmd /c "taskkill.exe /PID $($supervisor.Id) /T /F >nul 2>&1"
        throw
    }
}
function Check-ServiceLifetimes {
    $launches=Join-Path $state 'launches'
    if(!(Test-Path $launches)){return}
    foreach($file in Get-ChildItem $launches -Filter service-state.json -Recurse) {
        $marker=Join-Path $file.DirectoryName 'service-failed.json'
        if(Test-Path $marker){continue}
        $service=Get-Content $file.FullName -Raw|ConvertFrom-Json
        $app=$configuration.samples.($service.sample_id)
        $process=Get-Process -Id $service.pid -ErrorAction SilentlyContinue
        $healthy=$process -and $process.StartTime.ToUniversalTime().ToString('o') -eq $service.started_utc
        if($healthy){try {$healthy=Test-Readiness $app $file.DirectoryName}catch{$healthy=$false}}
        if(!$healthy) {
            $result=@{activation_id=[guid]::NewGuid().ToString('N');sample_id=$service.sample_id;patch_id=$service.patch_id;
                source_sha256=$service.source_sha256;healthy=$false;detached=$true;exit_code=125;lifecycle='service';activation_mode='startup';host_id=$hostId}
            [IO.File]::WriteAllText($marker,(ConvertTo-Json $result -Compress))
            $observation=Join-Path $launches $result.activation_id
            [IO.Directory]::CreateDirectory($observation)|Out-Null
            [IO.File]::WriteAllText((Join-Path $observation 'result.json'),(ConvertTo-Json $result -Compress))
            $blocked=Join-Path $state ('blocked/'+$service.patch_id+'.json')
            [IO.Directory]::CreateDirectory((Split-Path $blocked -Parent))|Out-Null
            [IO.File]::WriteAllText($blocked,(ConvertTo-Json $result -Compress))
        }
    }
}
