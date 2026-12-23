param(
    [Parameter(Mandatory=$true)][string]$Config,
    [ValidateSet('scan','watch','launch','validate','unblock')][string]$Action = 'scan',
    [string]$SampleId,
    [string]$IncidentId,
    [string]$PatchId,
    [string[]]$ApplicationArgs,
    [string]$Manifest,
    [string]$Shim
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'acceptance.ps1')
. (Join-Path $PSScriptRoot 'evidence.ps1')
. (Join-Path $PSScriptRoot 'lifecycle.ps1')
$configuration = Get-Content $Config -Raw | ConvertFrom-Json
$state = [System.IO.Path]::GetFullPath($configuration.state_dir)
[System.IO.Directory]::CreateDirectory($state) | Out-Null
$controller = $configuration.controller.url.TrimEnd('/')
$token = $configuration.controller.token
$hostId = $configuration.host_id
if ($hostId -and $hostId -notmatch '^[A-Za-z0-9_.-]{1,64}$') { throw 'Invalid host identity' }
if ($controller -notmatch '^https://' -and $controller -notmatch '^http://(127\.0\.0\.1|localhost)(:\d+)?$') {
    throw 'Controller requires HTTPS outside loopback'
}
$headers = @{Authorization = "Bearer $token"}
if ($hostId) { $headers['X-Mender-Host'] = $hostId }
$maxQueueBytes = if ($configuration.max_queue_gb) { [long]$configuration.max_queue_gb * 1GB } else { 2GB }
$maxDumpBytes = if ($configuration.max_dump_mb) { [long]$configuration.max_dump_mb * 1MB } else { 2GB }
if ($maxDumpBytes -lt 16MB -or $maxDumpBytes -gt 16GB) { throw 'Invalid dump size limit' }
$retentionDays = if ($configuration.uploaded_retention_days) { [int]$configuration.uploaded_retention_days } else { 30 }
if ($maxQueueBytes -lt 128MB -or $maxQueueBytes -gt 100GB -or
    $retentionDays -lt 1 -or $retentionDays -gt 365) { throw 'Invalid host storage policy' }

function Get-Sha256([string]$path) {
    return (Get-FileHash -Algorithm SHA256 -Path $path).Hash.ToLowerInvariant()
}

function Get-TextSha256([string]$value) {
    $bytes = [Text.Encoding]::UTF8.GetBytes($value)
    $hash = [Security.Cryptography.SHA256]::Create()
    try { return -join ($hash.ComputeHash($bytes) | ForEach-Object { $_.ToString('x2') }) }
    finally { $hash.Dispose() }
}

function Invoke-Controller([string]$method, [string]$path, $body = $null, [string]$inFile = '', [string]$outFile = '') {
    $uri = "$controller$path"
    $arguments = @{Uri=$uri; Method=$method; Headers=$headers; UseBasicParsing=$true; TimeoutSec=600}
    if ($inFile) { $arguments.InFile = $inFile; $arguments.ContentType='application/octet-stream' }
    elseif ($body -ne $null) {
        $arguments.Body = ConvertTo-Json $body -Depth 8 -Compress
        $arguments.ContentType = 'application/json'
    }
    if ($outFile) { $arguments.OutFile = $outFile }
    $response = Invoke-WebRequest @arguments
    if ($outFile) { return $null }
    return $response.Content | ConvertFrom-Json
}

function Send-Queued-Activations {
    $launches = Join-Path $state 'launches'
    if (!(Test-Path $launches)) { return }
    foreach ($file in Get-ChildItem $launches -Filter result.json -Recurse -File) {
        $receipt = Join-Path $file.DirectoryName 'reported'
        if (Test-Path $receipt) { continue }
        $result = Get-Content $file.FullName -Raw | ConvertFrom-Json
        if (!$result.activation_id) { continue }
        try {
            Invoke-Controller 'POST' '/v1/activations' $result | Out-Null
            [IO.File]::WriteAllText($receipt, 'ok')
        } catch { Write-Warning "Queued activation $($result.activation_id) for retry" }
    }
}

function Send-Queued-Validations {
    $launches = Join-Path $state 'launches'
    if (!(Test-Path $launches)) { return }
    foreach ($file in Get-ChildItem $launches -Filter result.json -Recurse -File) {
        $receipt = Join-Path $file.DirectoryName 'validated'
        if (Test-Path $receipt) { continue }
        $result = Get-Content $file.FullName -Raw | ConvertFrom-Json
        if (!$result.validation_id) { continue }
        try {
            Invoke-Controller 'POST' '/v1/validations' $result | Out-Null
            [IO.File]::WriteAllText($receipt, 'ok')
        } catch { Write-Warning "Queued validation $($result.validation_id) for retry" }
    }
}

function Send-Queued-Incidents {
    $queue = Join-Path $state 'queue'
    if (!(Test-Path $queue)) { return }
    foreach ($folder in Get-ChildItem $queue -Directory) {
        $metadata = Join-Path $folder.FullName 'metadata.json'
        $dump = Join-Path $folder.FullName 'crash.dmp'
        if (!(Test-Path $metadata) -or !(Test-Path $dump) -or
            (Test-Path (Join-Path $folder.FullName 'uploaded'))) { continue }
        $item = Get-Content $metadata -Raw | ConvertFrom-Json
        try {
            Invoke-Controller 'POST' '/v1/incidents' $item | Out-Null
            Invoke-Controller 'PUT' "/v1/incidents/$($item.incident_id)/dump" $null $dump | Out-Null
            $binary = Join-Path $folder.FullName 'source.exe'
            if (Test-Path $binary) {
                Invoke-Controller 'PUT' "/v1/incidents/$($item.incident_id)/binary" $null $binary | Out-Null
            }
            foreach($module in $item.module_artifacts) {
                $path=Join-Path $folder.FullName ('modules/'+$module.sha256+'.dll')
                Invoke-Controller 'PUT' "/v1/incidents/$($item.incident_id)/module-$($module.sha256)" $null $path | Out-Null
            }
            [IO.File]::WriteAllText((Join-Path $folder.FullName 'uploaded'), 'ok')
            Write-Output "uploaded $($item.incident_id)"
        } catch { Write-Warning "Queued $($item.incident_id) for controller retry: $($_.Exception.Message)" }
    }
}

function Prune-UploadedEvidence {
    $queue = Join-Path $state 'queue'
    if (!(Test-Path $queue)) { return }
    $cutoff = (Get-Date).ToUniversalTime().AddDays(-$retentionDays)
    foreach ($folder in Get-ChildItem $queue -Directory) {
        $receipt = Join-Path $folder.FullName 'uploaded'
        if ((Test-Path $receipt) -and (Get-Item $receipt).LastWriteTimeUtc -lt $cutoff) {
            Remove-Item $folder.FullName -Recurse -Force
        }
    }
}

function Get-QueueBytes {
    $queue = Join-Path $state 'queue'
    if (!(Test-Path $queue)) { return [long]0 }
    $total = (Get-ChildItem $queue -Recurse -File | Measure-Object -Property Length -Sum).Sum
    if (!$total) { return [long]0 }
    return [long]$total
}

function Scan-Incidents {
    $lockPath = Join-Path $state 'collector.lock'
    $guard = $null
    try {$guard = [IO.File]::Open($lockPath, 'OpenOrCreate', 'ReadWrite', 'None')}
    catch [IO.IOException] {Write-Verbose 'Another collector scan is already running';return}
    try {
    Prune-UploadedEvidence
    Check-ServiceLifetimes
    Send-Queued-Activations
    Send-Queued-Validations
    Send-Queued-Incidents
    foreach ($sample in $configuration.samples.PSObject.Properties) {
        $id = $sample.Name
        $app = $sample.Value
        $exe = [System.IO.Path]::GetFullPath($app.executable)
        $dumpDir = [System.IO.Path]::GetFullPath($app.dump_dir)
        if (!(Test-Path $exe) -or !(Test-Path $dumpDir)) { continue }
        $sourceHash = Get-Sha256 $exe
        $filename = [System.IO.Path]::GetFileName($exe)
        $dumps=Get-ChildItem $dumpDir -File -Filter "$filename*.dmp" | Sort-Object @{
            Expression={if($_.Name -like "$filename.mender-*"){0}else{1}}
        },LastWriteTimeUtc
        foreach ($dump in $dumps) {
            if ($dump.Length -gt $maxDumpBytes) {
                $notice = Join-Path $state 'collection-errors'
                [IO.Directory]::CreateDirectory($notice) | Out-Null
                $record = @{sample_id=$id;reason='dump_size_limit';bytes=$dump.Length;limit=$maxDumpBytes;path=$dump.FullName}
                [IO.File]::WriteAllText((Join-Path $notice ((Get-TextSha256 $dump.FullName)+'.json')),(ConvertTo-Json $record))
                Write-Warning "Dump exceeds configured limit: $($dump.FullName)"
                continue
            }
            if ($dump.Length -le 0 -or
                ((Get-Date).ToUniversalTime() - $dump.LastWriteTimeUtc).TotalSeconds -lt 5) { continue }
            # WER leaves the dump behind after an application upgrade. In that case
            # the executable on disk cannot be attributed to this older crash.
            if ((Get-Item $exe).LastWriteTimeUtc -gt $dump.LastWriteTimeUtc) {
                Write-Warning "Skipping $($dump.FullName): executable changed after the crash"
                continue
            }
            try { $identityEvidence=Get-CrashIdentity $dump.FullName $exe }
            catch { Write-Warning "Cannot attribute $($dump.FullName): $($_.Exception.Message)"; continue }
            $size = $dump.Length
            $dumpHash = Get-Sha256 $dump.FullName
            $dump.Refresh()
            if ($dump.Length -ne $size) { continue }
            $identity = if ($hostId) { $hostId } else { 'legacy' }
            $incident = Get-TextSha256 "$identity/$id/$sourceHash/$dumpHash"
            if($configuration.postmortem_capture) {
                try {$crashKey=Get-DumpCrashKey $dump.FullName}catch{$crashKey=$null}
                if($crashKey){$incident=Get-TextSha256 "$identity/$id/$sourceHash/crash/$crashKey"}
            }
            $folder = Join-Path $state "queue/$incident"
            [System.IO.Directory]::CreateDirectory($folder) | Out-Null
            if (Test-Path (Join-Path $folder 'uploaded')) { continue }
            $queuedDump = Join-Path $folder 'crash.dmp'
            $existingMetadata=Join-Path $folder 'metadata.json'
            if($configuration.postmortem_capture -and (Test-Path $existingMetadata) -and (Test-Path $queuedDump)) {
                $existing=Get-Content $existingMetadata -Raw|ConvertFrom-Json
                if((Get-Sha256 $queuedDump) -eq $existing.dump_sha256){continue}
            }
            if (!(Test-Path $queuedDump)) {
                $needed = $size
                if ($app.upload_binary) { $needed += (Get-Item $exe).Length }
                if ((Get-QueueBytes) + $needed -gt $maxQueueBytes) {
                    Write-Warning "Queue is full; preserving existing incidents before $incident"
                    continue
                }
            }
            if (!(Test-Path $queuedDump) -or (Get-Sha256 $queuedDump) -ne $dumpHash) {
                $temporary = Join-Path $folder ([guid]::NewGuid().ToString('N') + '.tmp')
                Copy-Item $dump.FullName $temporary
                if ((Get-Sha256 $temporary) -ne $dumpHash) {
                    Remove-Item $temporary -Force
                    continue
                }
                Move-Item $temporary $queuedDump -Force
            }
            if ($app.upload_binary) {
                $queuedBinary = Join-Path $folder 'source.exe'
                if (!(Test-Path $queuedBinary) -or (Get-Sha256 $queuedBinary) -ne $sourceHash) {
                    $temporary = Join-Path $folder ([guid]::NewGuid().ToString('N') + '.tmp')
                    Copy-Item $exe $temporary
                    if ((Get-Sha256 $temporary) -ne $sourceHash) {
                        Remove-Item $temporary -Force
                        continue
                    }
                    Move-Item $temporary $queuedBinary -Force
                }
            }
            $item = [ordered]@{
                incident_id=$incident
                sample_id=$id
                executable=$filename
                source_sha256=$sourceHash
                dump_sha256=$dumpHash
                dump_size=$size
                observed_utc=$dump.LastWriteTimeUtc.ToString('o')
                build_identity=$identityEvidence
                module_artifacts=@(Save-DependencyEvidence $identityEvidence $app $folder)
            }
            # Native AeDebug capture uses the same dump queue as LocalDumps.
            # Keep its bounded receipt with the incident for the controller.
            $capturePath=[IO.Path]::ChangeExtension($dump.FullName,'capture.json')
            if((Test-Path $capturePath) -and (Get-Item $capturePath).Length -le 16384) {
                try {
                    $capture=Get-Content $capturePath -Raw|ConvertFrom-Json
                    if($capture.version -eq 1 -and $capture.capture_source -eq 'aedebug' -and
                       $capture.dump_written -eq $true -and $capture.detached -eq $true -and
                       $capture.wer_event_signaled -eq $false) {$item['capture']=$capture}
                } catch {Write-Warning "Cannot read capture receipt: $capturePath"}
            }
            if ($hostId) { $item['host_id'] = $hostId }
            $metadata = Join-Path $folder 'metadata.json'
            if(!(Test-Path $metadata)) {
                [System.IO.File]::WriteAllText($metadata, (ConvertTo-Json $item -Depth 12 -Compress),
                                                [Text.Encoding]::UTF8)
            }
        }
    }
    Send-Queued-Incidents
    } finally {
        $guard.Dispose()
    }
}

function Get-ApprovedPatch([string]$id, $app) {
    if ($app.offline_patch_hours -and
        ([double]$app.offline_patch_hours -lt 0 -or [double]$app.offline_patch_hours -gt 72)) {
        throw 'Offline patch lifetime must be 0-72 hours'
    }
    $index = Join-Path $state "patch-index/$id.json"
    $fetched = $false
    try {
        $response = Invoke-Controller 'GET' "/v1/patches/$id/manifest"
        $fetched = $true
    } catch {
        if ($_.Exception.Response -or !$app.offline_patch_hours -or !(Test-Path $index)) { throw }
        $cached = Get-Content $index -Raw | ConvertFrom-Json
        $age = ((Get-Date).ToUniversalTime() -
                [datetime]::Parse($cached.saved_utc).ToUniversalTime()).TotalHours
        if ($age -lt 0 -or $age -gt [double]$app.offline_patch_hours) { throw 'Cached patch authorization expired' }
        $response = $cached.response
    }
    $manifest = $response.manifest
    if ($manifest.sample_id -ne $id -or $manifest.source_sha256 -ne (Get-Sha256 $app.executable)) {
        throw 'Patch does not match the enrolled application build'
    }
    if ($manifest.patch_id -notmatch '^[a-f0-9]{64}$' -or
        $manifest.shim_sha256 -ne $manifest.patch_id -or
        $manifest.image_name -notmatch '^[A-Za-z0-9_.-]{1,96}\.dll$' -or
        $manifest.handoff_routine -notmatch '^[A-Za-z_][A-Za-z0-9_]{0,95}$') {
        throw 'Invalid patch manifest'
    }
    if (Test-Path (Join-Path $state "blocked/$($manifest.patch_id).json")) {
        throw 'This patch failed a prior launch on this host'
    }
    $fields = @($manifest.patch_id, $manifest.shim_sha256, $manifest.source_sha256, $manifest.sample_id,
                $manifest.image_name, $manifest.handoff_routine, $manifest.health_line)
    $bytes = [Text.Encoding]::UTF8.GetBytes(($fields -join "`n") + "`n")
    if ($configuration.controller.signing_certificate) {
        if ($response.signature_alg -ne 'rsa-pkcs1-sha256') { throw 'Unsupported patch signature' }
        $certificate = [Security.Cryptography.X509Certificates.X509Certificate2]::new(
            [IO.Path]::GetFullPath($configuration.controller.signing_certificate))
        $rsa = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($certificate)
        if (!$rsa -or $rsa.KeySize -lt 3072) { throw 'Invalid patch signing certificate' }
        try {
            $signature = [Convert]::FromBase64String($response.signature_base64)
            $verified = $rsa.VerifyData($bytes, $signature,
                [Security.Cryptography.HashAlgorithmName]::SHA256,
                [Security.Cryptography.RSASignaturePadding]::Pkcs1)
        } finally { $rsa.Dispose(); $certificate.Dispose() }
        if (!$verified) { throw 'Patch signature verification failed' }
    } else {
        $key = [Text.Encoding]::UTF8.GetBytes($token)
        $hmac = [Security.Cryptography.HMACSHA256]::new($key)
        try { $expected = -join ($hmac.ComputeHash($bytes) | ForEach-Object { $_.ToString('x2') }) }
        finally { $hmac.Dispose() }
        if ($expected -ne $response.hmac_sha256) { throw 'Patch authentication failed' }
    }
    $folder = Join-Path $state "patches/$($manifest.patch_id)"
    [System.IO.Directory]::CreateDirectory($folder) | Out-Null
    $shim = Join-Path $folder $manifest.image_name
    if (!(Test-Path $shim) -or (Get-Sha256 $shim) -ne $manifest.shim_sha256) {
        $temporary = Join-Path $folder 'download.tmp'
        Invoke-Controller 'GET' "/v1/patches/$id/$($manifest.patch_id)/shim" $null '' $temporary | Out-Null
        if ((Get-Sha256 $temporary) -ne $manifest.shim_sha256) {
            Remove-Item $temporary -Force
            throw 'Patch DLL hash mismatch'
        }
        Move-Item $temporary $shim -Force
    }
    if ($fetched) {
        [IO.Directory]::CreateDirectory((Split-Path $index -Parent)) | Out-Null
        [IO.File]::WriteAllText($index, (ConvertTo-Json @{
            saved_utc=(Get-Date).ToUniversalTime().ToString('o'); response=$response
        } -Depth 8 -Compress))
    }
    return @{manifest=$manifest; shim=$shim}
}

function Launch-Application([string]$id, $candidate = $null, [string]$incidentId = '') {
    if (!$id -or !$configuration.samples.PSObject.Properties[$id]) { throw 'Unknown enrolled application' }
    $app = $configuration.samples.$id
    $exe = [System.IO.Path]::GetFullPath($app.executable)
    $workingDirectory = if ($app.working_directory) { [IO.Path]::GetFullPath($app.working_directory) }
                        else { [IO.Path]::GetDirectoryName($exe) }
    if (!(Test-Path $workingDirectory -PathType Container)) { throw 'Application working directory is missing' }
    $runner = [IO.Path]::GetFullPath($configuration.runner)
    $launcher = [IO.Path]::GetFullPath($configuration.startup_launcher)
    if (!(Test-Path $runner -PathType Leaf) -or !(Test-Path $launcher -PathType Leaf)) {
        throw 'Configure the Mender runner and startup launcher'
    }
    $activationMode = if ($app.activation_mode) { $app.activation_mode } else { 'startup' }
    if ($activationMode -notin @('startup','direct')) { throw 'Unsupported activation mode' }
    $patch = if ($candidate) { $candidate } else { Get-ApprovedPatch $id $app }
    if (!$candidate -and $app.lifecycle -eq 'service') {
        if($app.activation_mode -ne 'startup'){throw 'Service lifecycle requires startup activation'}
        $run=Join-Path $state ('launches/'+[guid]::NewGuid().ToString('N'))
        [IO.Directory]::CreateDirectory($run)|Out-Null
        try {$service=Start-ManagedService $app $patch $run}
        catch {
            $failure=@{activation_id=[guid]::NewGuid().ToString('N');sample_id=$id;
                patch_id=$patch.manifest.patch_id;source_sha256=$patch.manifest.source_sha256;
                healthy=$false;detached=$false;exit_code=125;lifecycle='service';activation_mode='startup';
                reason='startup_or_readiness_failed'}
            if($hostId){$failure.host_id=$hostId}
            [IO.File]::WriteAllText((Join-Path $run 'result.json'),(ConvertTo-Json $failure -Compress))
            $blocked=Join-Path $state ('blocked/'+$patch.manifest.patch_id+'.json')
            [IO.Directory]::CreateDirectory((Split-Path $blocked -Parent))|Out-Null
            [IO.File]::WriteAllText($blocked,(ConvertTo-Json $failure -Compress))
            Send-Queued-Activations
            throw
        }
        $service.sample_id=$id;$service.patch_id=$patch.manifest.patch_id;$service.source_sha256=$patch.manifest.source_sha256
        [IO.File]::WriteAllText((Join-Path $run 'service-state.json'),(ConvertTo-Json $service -Compress))
        $result=@{activation_id=[guid]::NewGuid().ToString('N');sample_id=$id;patch_id=$patch.manifest.patch_id;
            source_sha256=$patch.manifest.source_sha256;healthy=$true;detached=$true;exit_code=0;lifecycle='service';activation_mode='startup'}
        if($hostId){$result.host_id=$hostId}
        [IO.File]::WriteAllText((Join-Path $run 'result.json'),(ConvertTo-Json $result -Compress))
        Send-Queued-Activations
        Write-Output "ready service $run"
        return
    }
    if ($candidate) {
        $run = Join-Path $state ("launches/" + [guid]::NewGuid().ToString('N'))
        [IO.Directory]::CreateDirectory($run) | Out-Null
        $suite = Invoke-RepairSuite $app $patch $run
        $passed = @($suite.cases | Where-Object { !$_.passed -or !$_.baseline_passed }).Count -eq 0
        $result = [ordered]@{sample_id=$id;patch_id=$patch.manifest.patch_id;source_sha256=(Get-Sha256 $exe);
            runner_sha256=(Get-Sha256 $runner);startup_launcher_sha256=(Get-Sha256 $launcher);activation_mode='startup';
            exit_code=$(if($passed){0}else{125});healthy=[bool]$passed;detached=[bool]$passed;
            validation_id=[guid]::NewGuid().ToString('N');incident_id=$incidentId;suite=$suite}
        if($hostId){$result['host_id']=$hostId}
        [IO.File]::WriteAllText((Join-Path $run 'result.json'),(ConvertTo-Json $result -Depth 12 -Compress))
        Send-Queued-Validations
        if(!$passed){throw "Acceptance suite failed. Evidence in $run"}
        Write-Output "healthy startup $run"
        return
    }
    if ($activationMode -eq 'direct' -and $app.startup_contract -ne 'mender-shim-v1') {
        throw 'Direct activation requires the mender-shim-v1 startup contract'
    }
    $run = Join-Path $state ("launches/" + [guid]::NewGuid().ToString('N'))
    [System.IO.Directory]::CreateDirectory($run) | Out-Null
    $old = [Environment]::GetEnvironmentVariable('MENDER_SHIM_PATH', 'Process')
    try {
        [Environment]::SetEnvironmentVariable('MENDER_SHIM_PATH', $patch.shim, 'Process')
        $arguments = @()
        if ($app.args) { $arguments = @($app.args) }
        if ($ApplicationArgs) { $arguments += @($ApplicationArgs) }
        $console = Join-Path $run 'console.txt'
        $maxRun = if ($app.max_run_seconds) { [int]$app.max_run_seconds } else { 0 }
        if ($maxRun -lt 0 -or $maxRun -gt 3600) { throw 'Invalid run timeout' }
        if ($runner -and ($candidate -or $maxRun)) {
            if (!$maxRun) { $maxRun = 60 }
            $marker = Join-Path $run 'timeout.txt'
            if ($activationMode -eq 'startup') {
                & $runner ($maxRun * 1000) $console $marker $workingDirectory $configuration.startup_launcher (Join-Path $run 'startup.json') $patch.manifest.source_sha256 $patch.manifest.patch_id $patch.shim $exe @arguments
            } elseif ($activationMode -eq 'direct') {
                & $runner ($maxRun * 1000) $console $marker $workingDirectory $exe @arguments
            }
        } elseif ($activationMode -eq 'startup') {
            Push-Location $workingDirectory
            try { & $configuration.startup_launcher (Join-Path $run 'startup.json') $patch.manifest.source_sha256 $patch.manifest.patch_id $patch.shim $exe @arguments > $console 2>&1 }
            finally { Pop-Location }
        } elseif ($activationMode -eq 'direct') {
            Push-Location $workingDirectory
            try { & $exe @arguments > $console 2>&1 }
            finally { Pop-Location }
        }
        $exit = $LASTEXITCODE
    } finally {
        [Environment]::SetEnvironmentVariable('MENDER_SHIM_PATH', $old, 'Process')
    }
    if (!(Test-Path (Join-Path $run 'console.txt'))) { [IO.File]::WriteAllText((Join-Path $run 'console.txt'), '') }
    $lines = @(Get-Content (Join-Path $run 'console.txt'))
    $detached = $false
    $timedOut = Test-Path (Join-Path $run 'timeout.txt')
    $passed = (!$timedOut -and $exit -eq 0 -and $lines -contains $patch.manifest.health_line -and
               ($activationMode -eq 'direct' -or $detached))
    if($activationMode -eq 'startup') {
        $startup=Get-Content (Join-Path $run 'startup.json') -Raw | ConvertFrom-Json
        $detached=[bool]$startup.detached
        $passed=(!$timedOut -and $exit -eq 0 -and $startup.installed -and $detached)
    }
    $result = [ordered]@{
        sample_id=$id; patch_id=$patch.manifest.patch_id; source_sha256=(Get-Sha256 $exe)
        runner_sha256=(Get-Sha256 $runner); startup_launcher_sha256=(Get-Sha256 $launcher)
        activation_mode=$activationMode
        exit_code=$exit; healthy=$passed; detached=$detached; timed_out=$timedOut
    }
    if (!$candidate) { $result['activation_id'] = [guid]::NewGuid().ToString('N') }
    if ($candidate -and $incidentId) {
        $result['validation_id'] = [guid]::NewGuid().ToString('N')
        $result['incident_id'] = $incidentId
    }
    if ($hostId) { $result['host_id'] = $hostId }
    [System.IO.File]::WriteAllText((Join-Path $run 'result.json'), (ConvertTo-Json $result -Compress))
    if (!$candidate -and !$passed -and $activationMode -in @('direct','startup')) {
        $blocked = Join-Path $state "blocked/$($patch.manifest.patch_id).json"
        [IO.Directory]::CreateDirectory((Split-Path $blocked -Parent)) | Out-Null
        [IO.File]::WriteAllText($blocked, (ConvertTo-Json $result -Compress))
    }
    if (!$candidate) { Send-Queued-Activations }
    if ($candidate -and $incidentId) { Send-Queued-Validations }
    if (!$passed) { throw "Application launch failed. Evidence in $run" }
    Write-Output "healthy $activationMode $run"
}

switch ($Action) {
    'scan' { Scan-Incidents }
    'watch' { while ($true) { Scan-Incidents; Start-Sleep -Seconds 5 } }
    'launch' { Launch-Application $SampleId }
    'validate' {
        if (!$Manifest -or !$Shim) { throw 'Validation needs -Manifest and -Shim' }
        if ($hostId -and !$IncidentId) { throw 'Enrolled-host validation needs -IncidentId' }
        if (!$configuration.samples.PSObject.Properties[$SampleId]) { throw 'Unknown enrolled application' }
        $proposal = Get-Content $Manifest -Raw | ConvertFrom-Json
        $target = $configuration.samples.$SampleId.executable
        if ($proposal.sample_id -ne $SampleId -or $proposal.source_sha256 -ne (Get-Sha256 $target) -or
            $proposal.image_name -notmatch '^[A-Za-z0-9_.-]{1,96}\.dll$' -or
            $proposal.handoff_routine -notmatch '^[A-Za-z_][A-Za-z0-9_]{0,95}$' -or
            !$proposal.health_line) { throw 'Invalid validation binding' }
        $proposal | Add-Member -NotePropertyName patch_id -NotePropertyValue (Get-Sha256 $Shim) -Force
        Launch-Application $SampleId @{manifest=$proposal; shim=(Resolve-Path $Shim).Path} $IncidentId
    }
    'unblock' {
        if ($PatchId -notmatch '^[a-f0-9]{64}$') { throw 'Invalid patch ID' }
        Remove-Item (Join-Path $state "blocked/$PatchId.json") -Force -ErrorAction SilentlyContinue
        Write-Output "Unblocked $PatchId on this host"
    }
}
