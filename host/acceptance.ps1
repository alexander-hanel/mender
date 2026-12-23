# Acceptance expectations come from the enrolled application's configuration.
# Repair code and its manifest cannot supply or modify these expectations.
function Invoke-RepairSuite($app, $patch, [string]$run) {
    if (!$configuration.validation_host) { throw 'Candidate execution requires a dedicated validation host' }
    if (!$configuration.startup_launcher -or !$configuration.runner -or !$app.acceptance_contract) {
        throw 'Acceptance requires startup launcher, bounded runner and an independent contract'
    }
    $contractPath = [IO.Path]::GetFullPath($app.acceptance_contract)
    if ((Get-Item $contractPath).Length -gt 65536) { throw 'Acceptance contract is too large' }
    $contract = Get-Content $contractPath -Raw | ConvertFrom-Json
    $sourceHash = Get-Sha256 $app.executable
    if ($contract.version -ne 1 -or $contract.source_sha256 -ne $sourceHash -or
        @($contract.cases).Count -lt 3 -or @($contract.cases).Count -gt 64 -or
        @($contract.cases | Where-Object role -eq regression).Count -lt 2 -or
        !@($contract.cases | Where-Object { $_.role -in @('crash','hang') }).Count) { throw 'Invalid acceptance contract' }
    $rows=@();$ids=@{};$total=0
    foreach($case in $contract.cases) {
        if($case.id -notmatch '^[A-Za-z0-9_-]{1,64}$' -or $ids.ContainsKey($case.id) -or
           $case.role -notin @('crash','hang','regression') -or $case.repetitions -lt 2 -or $case.repetitions -gt 20 -or
           $null -eq $case.expected_stdout -or $null -eq $case.expected_exit) {throw 'Invalid acceptance case'}
        $ids[$case.id]=$true;$total += [int]$case.repetitions + 1
    }
    if($total -gt 128){throw 'Acceptance run budget exceeded'}
    foreach($case in $contract.cases) {
        $passed=$true;$baselinePassed=$false;$observations=@()
        for($attempt=0;$attempt -le [int]$case.repetitions;$attempt++) {
            $trialStarted=[DateTime]::UtcNow.ToString('o')
            $trialClock=[Diagnostics.Stopwatch]::StartNew()
            $dir=Join-Path $run ($case.id+'-'+$attempt)
            [IO.Directory]::CreateDirectory($dir)|Out-Null
            $console=Join-Path $dir 'console.txt';$timeout=Join-Path $dir 'timeout.txt'
            $seconds=if($app.max_run_seconds){[int]$app.max_run_seconds}else{60}
            if($case.timeout_seconds){$seconds=[int]$case.timeout_seconds}
            if($seconds -lt 1 -or $seconds -gt 3600){throw 'Invalid acceptance timeout'}
            $argv=@($case.args)
            if($attempt -eq 0) {
                & $configuration.runner ($seconds*1000) $console $timeout $dir $app.executable @argv
            } else {
                & $configuration.runner ($seconds*1000) $console $timeout $dir $configuration.startup_launcher (Join-Path $dir 'startup.json') $sourceHash $patch.manifest.patch_id $patch.shim $app.executable @argv
            }
            $exit=$LASTEXITCODE
            $output=if(Test-Path $console){[IO.File]::ReadAllText($console).Replace("`r`n","`n").TrimEnd("`n")}else{''}
            $expected=[string]$case.expected_stdout
            $expectedExit=if($attempt -eq 0 -and $case.role -ne 'regression'){$case.baseline_exit}else{$case.expected_exit}
            $timedOut=Test-Path $timeout
            $capturePath=$console+'.capture.json'
            $capture=if(Test-Path $capturePath){Get-Content $capturePath -Raw|ConvertFrom-Json}else{$null}
            $expectedTimeout=$attempt -eq 0 -and $case.role -eq 'hang'
            $okay=$timedOut -eq $expectedTimeout -and $exit -eq $expectedExit -and $null -ne $capture -and !$capture.truncated
            $fileHashes=@{}
            if($attempt -gt 0 -or $case.role -eq 'regression') {
                $okay=$okay -and $output -ceq $expected
                foreach($file in $case.files.PSObject.Properties) {
                    $path=[IO.Path]::GetFullPath((Join-Path $dir $file.Name))
                    if(!$path.StartsWith($dir+[IO.Path]::DirectorySeparatorChar,[StringComparison]::OrdinalIgnoreCase)) {throw 'Output path escapes acceptance trial'}
                    $fileHashes[$file.Name]=if(Test-Path $path -PathType Leaf){Get-Sha256 $path}else{$null}
                    $okay=$okay -and $fileHashes[$file.Name] -eq $file.Value
                }
            }
            if($attempt -gt 0) {
                $receiptPath=Join-Path $dir 'startup.json'
                $startup=if(Test-Path $receiptPath){Get-Content $receiptPath -Raw|ConvertFrom-Json}else{$null}
                $okay=$okay -and $startup.installed -and $startup.detached -and $startup.patch_id -eq $patch.manifest.patch_id -and $startup.source_sha256 -eq $sourceHash
                $passed=$passed -and $okay
            } else {$baselinePassed=$okay}
            $trialClock.Stop()
            $observations += @{attempt=$attempt;exit_code=$exit;passed=[bool]$okay;timed_out=[bool]$timedOut;
                capture_complete=($null -ne $capture -and !$capture.truncated);
                started_utc=$trialStarted;duration_seconds=$trialClock.Elapsed.TotalSeconds;
                output_sha256=(Get-TextSha256 $output);console_sha256=(Get-Sha256 $console);files=$fileHashes}
        }
        $rows += @{id=$case.id;attempts=[int]$case.repetitions;passed=[bool]$passed;baseline_passed=[bool]$baselinePassed;observations=$observations}
    }
    return @{contract_sha256=(Get-Sha256 $contractPath);cases=$rows}
}
