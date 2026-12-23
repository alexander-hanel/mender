# Imported by a submitted job. No host or guest installation is implicit.
function New-MenderLabSession {
    $lab=Get-Content (Join-Path $PSScriptRoot 'lab.json') -Raw|ConvertFrom-Json
    $matches=@(Get-VM -Name ([WildcardPattern]::Escape($lab.vm_name)) -ErrorAction Stop)
    if($matches.Count -ne 1){throw 'The configured VM name must identify exactly one VM'}
    $vm=$matches[0]
    if($vm.State -ne 'Running'){throw 'Start the configured dedicated VM before submitting a job'}
    $credential=Import-Clixml -LiteralPath $lab.credential_file
    $session=New-PSSession -VMId $vm.Id -Credential $credential -ErrorAction Stop
    try {
        Invoke-Command -Session $session -ArgumentList $lab {
            param($settings)
            $ErrorActionPreference='Stop'
            $env:MENDER_LAB_ROOT=$settings.guest_root
            $env:MENDER_WORKER_ROOT=$settings.worker_root
            $env:MENDER_WORKER_CONFIG=$settings.worker_config
            $env:MENDER_PYTHON=(Get-Command $settings.python -CommandType Application -ErrorAction Stop).Source
            $env:MENDER_ZWORD=$settings.zword
            $env:MENDER_ZWORD_MCP=$settings.zword_mcp
            New-Item -ItemType Directory -Path $env:MENDER_LAB_ROOT -Force|Out-Null
        }
        return $session
    } catch {
        Remove-PSSession $session
        throw
    }
}
