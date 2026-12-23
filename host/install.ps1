param(
    [Parameter(Mandatory=$true)][string]$Config,
    [string]$Destination = 'C:\ProgramData\Mender',
    [string]$SignerThumbprint,
    [switch]$Upgrade,
    [switch]$Uninstall,
    [switch]$EnablePostmortem,
    [string]$PostmortemX64,
    [string]$PostmortemX86,
    [switch]$PurgeData
)
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'postmortem.ps1')
$principal = [Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()
if (!$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run the installer as administrator'
}
$destination = [IO.Path]::GetFullPath($Destination)
$taskName = 'MenderCollector'
$backupFile = Join-Path $destination 'install-backup.json'
if ($Upgrade -and $Uninstall) { throw 'Choose upgrade or uninstall' }

if ($Uninstall) {
    if (!(Test-Path $backupFile)) { throw 'No Mender installation backup found' }
    $backup = Get-Content $backupFile -Raw | ConvertFrom-Json
    Uninstall-MenderPostmortem $destination
    Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue
    foreach ($item in $backup.wer) {
        $key = "HKLM:\SOFTWARE\Microsoft\Windows\Windows Error Reporting\LocalDumps\$($item.image)"
        Remove-Item $key -Recurse -Force -ErrorAction SilentlyContinue
        if ($item.present -and (Test-Path $item.backup)) {
            & reg.exe import $item.backup | Out-Null
            if ($LASTEXITCODE) { throw "Could not restore WER key for $($item.image)" }
        }
        if (Test-Path $item.dump_dir) {
            $acl = Get-Acl $item.dump_dir
            $acl.SetSecurityDescriptorSddlForm($item.dump_sddl)
            Set-Acl $item.dump_dir $acl
        }
    }
    Remove-Item (Join-Path $destination 'postmortem.ps1') -Force -ErrorAction SilentlyContinue
    Remove-Item (Join-Path $destination 'lifecycle.ps1') -Force -ErrorAction SilentlyContinue
    Remove-Item (Join-Path $destination 'service-job.ps1') -Force -ErrorAction SilentlyContinue
    Remove-Item (Join-Path $destination 'evidence.ps1') -Force -ErrorAction SilentlyContinue
    Remove-Item (Join-Path $destination 'acceptance.ps1') -Force -ErrorAction SilentlyContinue
    Remove-Item (Join-Path $destination 'bin/mender-startup.exe') -Force -ErrorAction SilentlyContinue
    Remove-Item (Join-Path $destination 'agent.ps1') -Force -ErrorAction SilentlyContinue
    Remove-Item (Join-Path $destination 'launch.ps1') -Force -ErrorAction SilentlyContinue
    Remove-Item (Join-Path $destination 'host.json') -Force -ErrorAction SilentlyContinue
    Remove-Item (Join-Path $destination 'signing.crt') -Force -ErrorAction SilentlyContinue
    if ($backup.packaged_runner) {
        Remove-Item (Join-Path $destination 'bin/mender-runner.exe') -Force -ErrorAction SilentlyContinue
    }
    Remove-Item $backupFile -Force
    if ($PurgeData) { Remove-Item $destination -Recurse -Force }
    Write-Output "Uninstalled collector. Incident data retained: $(!$PurgeData)"
    exit
}

$configPath = (Resolve-Path $Config).Path
$settings = Get-Content $configPath -Raw | ConvertFrom-Json
$packageFile = Join-Path $PSScriptRoot 'package-manifest.json'
$packagedRunner = $null
$packagedStartup = $null
if (Test-Path $packageFile) {
    $package = Get-Content $packageFile -Raw | ConvertFrom-Json
    if ($package.version -notmatch '^[0-9]+\.[0-9]+\.[0-9]+$') {
        throw 'Invalid package version'
    }
    $components = @('install.ps1','agent.ps1','launch.ps1','acceptance.ps1','evidence.ps1','lifecycle.ps1','service-job.ps1','postmortem.ps1')
    if ($package.files.PSObject.Properties['bin/mender-runner.exe']) {
        $components += 'bin/mender-runner.exe'
    }
    if ($package.files.PSObject.Properties['bin/mender-startup.exe']) {
        $components += 'bin/mender-startup.exe'
        $packagedStartup = Join-Path $PSScriptRoot 'bin/mender-startup.exe'
    }
    foreach($name in @('mender-postmortem.exe','mender-postmortem-ia32.exe')) {
        if($package.files.PSObject.Properties['bin/'+$name]) {
            $components += 'bin/'+$name
            if($name -eq 'mender-postmortem.exe'){$PostmortemX64=Join-Path $PSScriptRoot ('bin/'+$name)}
            else{$PostmortemX86=Join-Path $PSScriptRoot ('bin/'+$name)}
        }
    }
    foreach ($relative in $components) {
        $path = Join-Path $PSScriptRoot $relative
        $expected = $package.files.PSObject.Properties[$relative].Value
        if (!(Test-Path $path) -or $expected -notmatch '^[a-f0-9]{64}$' -or
            (Get-FileHash $path -Algorithm SHA256).Hash.ToLowerInvariant() -ne $expected) {
            throw "Package integrity check failed: $relative"
        }
    }
    if ($components -contains 'bin/mender-runner.exe') {
        $packagedRunner = Join-Path $PSScriptRoot 'bin/mender-runner.exe'
    }
}
if ([IO.Path]::GetFullPath($settings.state_dir) -ne $destination) {
    throw 'Config state_dir must equal Destination'
}
if ((!$packagedRunner -and (!$settings.runner -or !(Test-Path $settings.runner -PathType Leaf))) -or
    (!$packagedStartup -and (!$settings.startup_launcher -or !(Test-Path $settings.startup_launcher -PathType Leaf))) -or
    !$settings.controller.token -or !$settings.controller.url) {
    throw 'Missing Mender runner, startup launcher or controller configuration'
}
if ($SignerThumbprint) {
    $expectedThumbprint = $SignerThumbprint.Replace(' ', '').ToUpperInvariant()
    if ($expectedThumbprint -notmatch '^[A-F0-9]{40}$|^[A-F0-9]{64}$') {
        throw 'Invalid signer thumbprint'
    }
    $signedComponents = @((Join-Path $PSScriptRoot 'install.ps1'),
                          (Join-Path $PSScriptRoot 'agent.ps1'),
                          (Join-Path $PSScriptRoot 'launch.ps1'))
    $signedComponents += (Join-Path $PSScriptRoot 'acceptance.ps1')
    $signedComponents += (Join-Path $PSScriptRoot 'evidence.ps1')
    $signedComponents += (Join-Path $PSScriptRoot 'lifecycle.ps1')
    $signedComponents += (Join-Path $PSScriptRoot 'service-job.ps1')
    $signedComponents += (Join-Path $PSScriptRoot 'postmortem.ps1')
    if($PostmortemX64){$signedComponents += $PostmortemX64}
    if($PostmortemX86){$signedComponents += $PostmortemX86}
    if ($packagedRunner) { $signedComponents += $packagedRunner }
    if ($packagedStartup) { $signedComponents += $packagedStartup }
    foreach ($component in $signedComponents) {
        $signature = Get-AuthenticodeSignature $component
        if ($signature.Status -ne 'Valid' -or !$signature.SignerCertificate -or
            $signature.SignerCertificate.Thumbprint.ToUpperInvariant() -ne $expectedThumbprint) {
            throw "Untrusted deployment component: $component"
        }
    }
}
if ($settings.host_id -and ($settings.controller.token.Length -lt 32 -or
                           !$settings.controller.signing_certificate -or
                           !(Test-Path $settings.controller.signing_certificate))) {
    throw 'Enrolled hosts need a unique token and patch signing certificate'
}
function Write-InstalledConfig([string]$target) {
    $settings | Add-Member -NotePropertyName postmortem_capture -NotePropertyValue (
        [bool]($EnablePostmortem -or (Test-Path (Join-Path $destination 'postmortem/registration-backup.json')))) -Force
    if ($settings.controller.signing_certificate) {
        $certificate = (Resolve-Path $settings.controller.signing_certificate).Path
        $installedCertificate = Join-Path $destination 'signing.crt'
        if ($certificate -ne $installedCertificate) {
            Copy-Item $certificate $installedCertificate -Force
        }
        $settings.controller.signing_certificate = $installedCertificate
    }
    [IO.File]::WriteAllText($target, (ConvertTo-Json $settings -Depth 12))
}
function Install-PackagedTools {
    if(Test-Path (Join-Path $destination 'postmortem/registration-backup.json')) {
        if(!$PostmortemX64 -or !$PostmortemX86){throw 'Upgrading a postmortem installation requires both capture executables'}
        Copy-Item $PostmortemX64 (Join-Path $destination 'postmortem/mender-postmortem.exe') -Force
        Copy-Item $PostmortemX86 (Join-Path $destination 'postmortem/mender-postmortem-ia32.exe') -Force
        $limit=if($settings.max_dump_mb){[int]$settings.max_dump_mb}else{2048}
        if($limit -lt 16 -or $limit -gt 16384){throw 'Invalid max_dump_mb'}
        $captureConfig=Join-Path $destination 'postmortem/capture.ini'
        $captureText=Get-Content $captureConfig -Raw
        $captureText=[regex]::Replace($captureText,'(?m)^max_dump_mb=\d+\r?$',"max_dump_mb=$limit")
        [IO.File]::WriteAllText($captureConfig,$captureText,[Text.Encoding]::Unicode)
    }
    if (!$packagedRunner -and !$packagedStartup) { return }
    $bin = Join-Path $destination 'bin'
    [IO.Directory]::CreateDirectory($bin) | Out-Null
    if ($packagedStartup) {
        $target = Join-Path $bin 'mender-startup.exe'
        Copy-Item $packagedStartup $target -Force
        $settings | Add-Member -NotePropertyName startup_launcher -NotePropertyValue $target -Force
    }
    if ($packagedRunner) {
        $target = Join-Path $bin 'mender-runner.exe'
        Copy-Item $packagedRunner $target -Force
        $settings | Add-Member -NotePropertyName runner -NotePropertyValue $target -Force
    }
}
if ($Upgrade) {
    if (!(Test-Path $backupFile)) { throw 'No existing installation to upgrade' }
    if($EnablePostmortem -and !(Test-Path (Join-Path $destination 'postmortem/registration-backup.json'))){
        throw 'Enabling postmortem capture on an existing installation requires reinstalling with -EnablePostmortem'
    }
    $backup = Get-Content $backupFile -Raw | ConvertFrom-Json
    $oldImages = @($backup.wer | ForEach-Object { $_.image } | Sort-Object)
    $newImages = @($settings.samples.PSObject.Properties |
        ForEach-Object { [IO.Path]::GetFileName($_.Value.executable) } | Sort-Object)
    if (($oldImages -join '|') -ne ($newImages -join '|')) {
        throw 'Changing enrolled applications requires an explicit reinstall'
    }
    foreach ($sample in $settings.samples.PSObject.Properties) {
        $image = [IO.Path]::GetFileName($sample.Value.executable)
        $original = @($backup.wer | Where-Object image -eq $image)[0]
        if ($original.dump_dir -ne $sample.Value.dump_dir) {
            throw 'Changing dump directories requires an explicit reinstall'
        }
    }
    $source = Join-Path $PSScriptRoot 'agent.ps1'
    $tokens = $null; $parseErrors = $null
    [Management.Automation.Language.Parser]::ParseFile($source, [ref]$tokens,
        [ref]$parseErrors) | Out-Null
    if ($parseErrors.Count) { throw 'New agent script has a parse error' }
    $installed = Join-Path $destination 'agent.ps1'
    $installedLaunch = Join-Path $destination 'launch.ps1'
    $installedConfig = Join-Path $destination 'host.json'
    $oldAgent = Join-Path $destination 'agent.ps1.previous'
    $oldLaunch = Join-Path $destination 'launch.ps1.previous'
    $oldConfig = Join-Path $destination 'host.json.previous'
    $oldCertificate = Join-Path $destination 'signing.crt.previous'
    $oldRunner = Join-Path $destination 'bin/mender-runner.exe.previous'
    $extraBackups=@{}
    foreach($name in @('acceptance.ps1','evidence.ps1','lifecycle.ps1','service-job.ps1','postmortem.ps1','bin/mender-startup.exe','postmortem/mender-postmortem.exe','postmortem/mender-postmortem-ia32.exe','postmortem/capture.ini')) {
        $path=Join-Path $destination $name
        $extraBackups[$name]=(Test-Path $path)
        if($extraBackups[$name]){Copy-Item $path ($path+'.previous') -Force}
    }
    Copy-Item $installed $oldAgent -Force
    if (Test-Path $installedLaunch) { Copy-Item $installedLaunch $oldLaunch -Force }
    Copy-Item $installedConfig $oldConfig -Force
    if (Test-Path (Join-Path $destination 'signing.crt')) {
        Copy-Item (Join-Path $destination 'signing.crt') $oldCertificate -Force
    }
    if (Test-Path (Join-Path $destination 'bin/mender-runner.exe')) {
        Copy-Item (Join-Path $destination 'bin/mender-runner.exe') $oldRunner -Force
    }
    Stop-ScheduledTask -TaskName $taskName -ErrorAction Stop
    for ($attempt = 0; $attempt -lt 30; $attempt++) {
        if ((Get-ScheduledTask -TaskName $taskName).State -ne 'Running') { break }
        Start-Sleep 1
    }
    if ((Get-ScheduledTask -TaskName $taskName).State -eq 'Running') {
        throw 'Collector task did not stop for upgrade'
    }
    try {
        Copy-Item (Join-Path $PSScriptRoot 'postmortem.ps1') (Join-Path $destination 'postmortem.ps1') -Force
        Copy-Item (Join-Path $PSScriptRoot 'service-job.ps1') (Join-Path $destination 'service-job.ps1') -Force
        Copy-Item (Join-Path $PSScriptRoot 'lifecycle.ps1') (Join-Path $destination 'lifecycle.ps1') -Force
        Copy-Item (Join-Path $PSScriptRoot 'evidence.ps1') (Join-Path $destination 'evidence.ps1') -Force
        Copy-Item (Join-Path $PSScriptRoot 'acceptance.ps1') (Join-Path $destination 'acceptance.ps1') -Force
        Copy-Item $source $installed -Force
        Copy-Item (Join-Path $PSScriptRoot 'launch.ps1') $installedLaunch -Force
        Install-PackagedTools
        Write-InstalledConfig $installedConfig
        Start-ScheduledTask -TaskName $taskName
        $backup | Add-Member -NotePropertyName version -NotePropertyValue 3 -Force
        $backup | Add-Member -NotePropertyName packaged_runner -NotePropertyValue ([bool]$packagedRunner) -Force
        $backup | Add-Member -NotePropertyName upgraded_utc -NotePropertyValue ((Get-Date).ToUniversalTime().ToString('o')) -Force
        [IO.File]::WriteAllText($backupFile, (ConvertTo-Json $backup -Depth 6))
        foreach($name in $extraBackups.Keys){Remove-Item ((Join-Path $destination $name)+'.previous') -Force -ErrorAction SilentlyContinue}
        Remove-Item $oldAgent,$oldConfig -Force
        Remove-Item $oldLaunch -Force -ErrorAction SilentlyContinue
        Remove-Item $oldCertificate -Force -ErrorAction SilentlyContinue
        Remove-Item $oldRunner -Force -ErrorAction SilentlyContinue
        Write-Output "Upgraded $taskName while preserving enrollment and incident data"
    } catch {
        foreach($name in $extraBackups.Keys){
            $path=Join-Path $destination $name
            if($extraBackups[$name]){Copy-Item ($path+'.previous') $path -Force}
            else{Remove-Item $path -Force -ErrorAction SilentlyContinue}
        }
        Copy-Item $oldAgent $installed -Force
        if (Test-Path $oldLaunch) { Copy-Item $oldLaunch $installedLaunch -Force }
        else { Remove-Item $installedLaunch -Force -ErrorAction SilentlyContinue }
        Copy-Item $oldConfig $installedConfig -Force
        if (Test-Path $oldCertificate) {
            Copy-Item $oldCertificate (Join-Path $destination 'signing.crt') -Force
        }
        if (Test-Path $oldRunner) {
            Copy-Item $oldRunner (Join-Path $destination 'bin/mender-runner.exe') -Force
        }
        Start-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
        throw
    }
    exit
}
if (Test-Path $backupFile) { throw 'Mender is already installed here. Use -Upgrade or uninstall.' }
if (Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue) {
    throw "A task named $taskName already exists. Leaving it untouched."
}
[IO.Directory]::CreateDirectory($destination) | Out-Null
$privateAcl = Get-Acl $destination
$privateAcl.SetAccessRuleProtection($true, $false)
foreach ($rule in @($privateAcl.Access)) { [void]$privateAcl.RemoveAccessRuleAll($rule) }
foreach ($sid in @('S-1-5-18','S-1-5-32-544')) {
    $identity = [Security.Principal.SecurityIdentifier]::new($sid)
    $rule = [Security.AccessControl.FileSystemAccessRule]::new(
        $identity, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')
    $privateAcl.AddAccessRule($rule)
}
Set-Acl $destination $privateAcl
$images = @()
foreach ($sample in $settings.samples.PSObject.Properties) {
    if (!(Test-Path $sample.Value.executable)) { throw "Missing executable for $($sample.Name)" }
    $image = [IO.Path]::GetFileName($sample.Value.executable)
    if ($images -contains $image) { throw 'Each enrolled executable basename must be unique' }
    $images += $image
}
$backup = [ordered]@{version=3;wer=@();packaged_runner=[bool]$packagedRunner}
try {
    foreach ($sample in $settings.samples.PSObject.Properties) {
        $app = $sample.Value
        $image = [IO.Path]::GetFileName($app.executable)
        $key = "HKLM:\SOFTWARE\Microsoft\Windows\Windows Error Reporting\LocalDumps\$image"
        $regPath = "HKLM\SOFTWARE\Microsoft\Windows\Windows Error Reporting\LocalDumps\$image"
        $present = Test-Path $key
        $old = Join-Path $destination "wer-$($sample.Name).reg"
        if ($present) {
            & reg.exe export $regPath $old /y | Out-Null
            if ($LASTEXITCODE) { throw "Could not back up WER key $image" }
        }
        $dumpPresent = Test-Path $app.dump_dir
        [IO.Directory]::CreateDirectory($app.dump_dir) | Out-Null
        $dumpSddl = (Get-Acl $app.dump_dir).Sddl
        $backup.wer += [ordered]@{image=$image; present=$present; backup=$old;
                                  dump_dir=$app.dump_dir; dump_present=$dumpPresent; dump_sddl=$dumpSddl}
        $identity = if ($app.writer_identity) { $app.writer_identity } else {
            [Security.Principal.WindowsIdentity]::GetCurrent().Name
        }
        $acl = Get-Acl $app.dump_dir
        $rule = [Security.AccessControl.FileSystemAccessRule]::new(
            $identity, 'Modify', 'ContainerInherit,ObjectInherit', 'None', 'Allow')
        $acl.SetAccessRule($rule)
        Set-Acl $app.dump_dir $acl
        New-Item -Path $key -Force | Out-Null
        New-ItemProperty -Path $key -Name DumpFolder -PropertyType ExpandString -Value $app.dump_dir -Force | Out-Null
        New-ItemProperty -Path $key -Name DumpCount -PropertyType DWord -Value 10 -Force | Out-Null
        New-ItemProperty -Path $key -Name DumpType -PropertyType DWord -Value 2 -Force | Out-Null
    }
    Copy-Item (Join-Path $PSScriptRoot 'postmortem.ps1') (Join-Path $destination 'postmortem.ps1') -Force
    Copy-Item (Join-Path $PSScriptRoot 'service-job.ps1') (Join-Path $destination 'service-job.ps1') -Force
    Copy-Item (Join-Path $PSScriptRoot 'lifecycle.ps1') (Join-Path $destination 'lifecycle.ps1') -Force
    Copy-Item (Join-Path $PSScriptRoot 'evidence.ps1') (Join-Path $destination 'evidence.ps1') -Force
    Copy-Item (Join-Path $PSScriptRoot 'acceptance.ps1') (Join-Path $destination 'acceptance.ps1')
    Copy-Item (Join-Path $PSScriptRoot 'agent.ps1') (Join-Path $destination 'agent.ps1')
    Copy-Item (Join-Path $PSScriptRoot 'launch.ps1') (Join-Path $destination 'launch.ps1')
    Install-PackagedTools
    Write-InstalledConfig (Join-Path $destination 'host.json')
    if($EnablePostmortem){Install-MenderPostmortem $settings $destination $PostmortemX64 $PostmortemX86}
    $installed = Join-Path $destination 'agent.ps1'
    $installedConfig = Join-Path $destination 'host.json'
    $arguments = '-NoProfile -ExecutionPolicy Bypass -File "' + $installed + '" -Config "' +
                 $installedConfig + '" -Action watch'
    $action = New-ScheduledTaskAction -Execute "$PSHOME\powershell.exe" -Argument $arguments
    $trigger = New-ScheduledTaskTrigger -AtStartup
    $taskSettings = New-ScheduledTaskSettingsSet -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)
    Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger -Settings $taskSettings -User 'SYSTEM' -RunLevel Highest -Force | Out-Null
    [IO.File]::WriteAllText($backupFile, (ConvertTo-Json $backup -Depth 6))
    Start-ScheduledTask $taskName
    Write-Output "Installed $taskName for $($images.Count) enrolled application(s)"
} catch {
    Uninstall-MenderPostmortem $destination
    foreach ($item in $backup.wer) {
        $key = "HKLM:\SOFTWARE\Microsoft\Windows\Windows Error Reporting\LocalDumps\$($item.image)"
        Remove-Item $key -Recurse -Force -ErrorAction SilentlyContinue
        if ($item.present -and (Test-Path $item.backup)) { & reg.exe import $item.backup | Out-Null }
        if (Test-Path $item.dump_dir) {
            $acl = Get-Acl $item.dump_dir
            $acl.SetSecurityDescriptorSddlForm($item.dump_sddl)
            Set-Acl $item.dump_dir $acl
        }
    }
    Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue
    throw
}
