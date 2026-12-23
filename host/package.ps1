param(
    [Parameter(Mandatory=$true)][string]$Runner,
    [Parameter(Mandatory=$true)][string]$StartupLauncher,
    [Parameter(Mandatory=$true)][string]$Output,
    [string]$PostmortemX64,
    [string]$PostmortemX86,
    [string]$Version = '0.2.0'
)
$ErrorActionPreference = 'Stop'
if ($Version -notmatch '^[0-9]+\.[0-9]+\.[0-9]+$') { throw 'Use a numeric package version' }
$outputPath = if ([IO.Path]::IsPathRooted($Output)) { [IO.Path]::GetFullPath($Output) }
              else { [IO.Path]::GetFullPath((Join-Path (Get-Location).ProviderPath $Output)) }
$stage = Join-Path ([IO.Path]::GetTempPath()) ('mender-package-' + [guid]::NewGuid().ToString('N'))
[IO.Directory]::CreateDirectory((Join-Path $stage 'bin')) | Out-Null
try {
    foreach ($name in @('install.ps1','agent.ps1','launch.ps1','acceptance.ps1','evidence.ps1','lifecycle.ps1','service-job.ps1','postmortem.ps1')) {
        Copy-Item (Join-Path $PSScriptRoot $name) (Join-Path $stage $name)
    }
    if ($Runner) { Copy-Item (Resolve-Path $Runner).Path (Join-Path $stage 'bin/mender-runner.exe') }
    $files = [ordered]@{}
    foreach ($name in @('install.ps1','agent.ps1','launch.ps1','acceptance.ps1','evidence.ps1','lifecycle.ps1','service-job.ps1','postmortem.ps1')) {
        $files[$name] = (Get-FileHash (Join-Path $stage $name) -Algorithm SHA256).Hash.ToLowerInvariant()
    }
    if ($Runner) {
        $files['bin/mender-runner.exe'] =
            (Get-FileHash (Join-Path $stage 'bin/mender-runner.exe') -Algorithm SHA256).Hash.ToLowerInvariant()
    }
    if ($StartupLauncher) {
        Copy-Item (Resolve-Path $StartupLauncher).Path (Join-Path $stage 'bin/mender-startup.exe')
        $files['bin/mender-startup.exe'] = (Get-FileHash (Join-Path $stage 'bin/mender-startup.exe') -Algorithm SHA256).Hash.ToLowerInvariant()
    }
    if([bool]$PostmortemX64 -ne [bool]$PostmortemX86){throw 'Package both postmortem architectures together'}
    foreach($entry in @(@{source=$PostmortemX64;name='mender-postmortem.exe'},@{source=$PostmortemX86;name='mender-postmortem-ia32.exe'})) {
        if(!$entry.source){continue}
        $relative='bin/'+$entry.name
        Copy-Item (Resolve-Path $entry.source).Path (Join-Path $stage $relative)
        $files[$relative]=(Get-FileHash (Join-Path $stage $relative) -Algorithm SHA256).Hash.ToLowerInvariant()
    }
    $manifest = [ordered]@{version=$Version; files=$files}
    [IO.File]::WriteAllText((Join-Path $stage 'package-manifest.json'),
                            (ConvertTo-Json $manifest -Depth 5))
    [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($outputPath)) | Out-Null
    if (Test-Path $outputPath) { throw 'Output package already exists' }
    Compress-Archive -Path (Join-Path $stage '*') -DestinationPath $outputPath
    Write-Output $outputPath
} finally {
    Remove-Item $stage -Recurse -Force -ErrorAction SilentlyContinue
}
