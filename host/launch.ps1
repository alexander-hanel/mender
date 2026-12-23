param(
    [Parameter(Mandatory=$true)][string]$SampleId,
    [Parameter(ValueFromRemainingArguments=$true)][string[]]$ApplicationArgs
)
$ErrorActionPreference = 'Stop'
$agent = Join-Path $PSScriptRoot 'agent.ps1'
$config = Join-Path $PSScriptRoot 'host.json'
if (!(Test-Path $agent) -or !(Test-Path $config)) { throw 'Mender host installation is incomplete' }
& $agent -Config $config -Action launch -SampleId $SampleId -ApplicationArgs $ApplicationArgs
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
