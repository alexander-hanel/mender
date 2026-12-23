param([Parameter(Mandatory=$true)][string]$Spec)
$ErrorActionPreference='Stop'
$job=Get-Content $Spec -Raw|ConvertFrom-Json
$args=@($job.args)
& $job.runner 0 $job.console $job.timeout $job.working_directory $job.startup_launcher $job.startup_receipt $job.source_sha256 $job.patch_id $job.shim $job.executable @args
$exit=$LASTEXITCODE
[IO.File]::WriteAllText($job.exit_receipt,(ConvertTo-Json @{exit_code=$exit;finished_utc=[DateTime]::UtcNow.ToString('o')} -Compress))
exit $exit
