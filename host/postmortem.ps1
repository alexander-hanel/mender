# AeDebug has no per-application Debugger command. Keep registration explicit,
# preserve both registry views, and refuse to take over another debugger.
function Get-MenderAeDebugState([string]$View) {
    $base=[Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine',$View)
    try {
        $key=$base.OpenSubKey('SOFTWARE\Microsoft\Windows NT\CurrentVersion\AeDebug')
        try {
            $state=[ordered]@{view=$View;key_present=($null -ne $key);values=[ordered]@{}}
            foreach($name in @('Debugger','Auto')) {
                $present=$key -and ($key.GetValueNames() -contains $name)
                $state.values[$name]=[ordered]@{present=[bool]$present;kind=$null;data=$null}
                if($present) {
                    $state.values[$name].kind=$key.GetValueKind($name).ToString()
                    $state.values[$name].data=$key.GetValue($name,$null,'DoNotExpandEnvironmentNames')
                }
            }
            return $state
        } finally {if($key){$key.Dispose()}}
    } finally {$base.Dispose()}
}
function Test-MenderAeDebugValues($Left,$Right) {
    foreach($name in @('Debugger','Auto')) {
        $a=$Left.values.$name;$b=$Right.values.$name
        if($a.present -ne $b.present -or $a.kind -cne $b.kind -or
           ($a.data|ConvertTo-Json -Compress) -cne ($b.data|ConvertTo-Json -Compress)){return $false}
    }
    return $true
}
function Test-MenderAeDebugOwned($Current,$Entry) {
    # Registry values are separate writes. Accept a mixture of the saved and
    # installed values so an interrupted registration can also be rolled back.
    foreach($name in @('Debugger','Auto')) {
        # Compare fields rather than serialized property order.
        $matches=$false
        foreach($candidate in @($Entry.before.values.$name,$Entry.installed.values.$name)) {
            $actual=$Current.values.$name
            if($actual.present -eq $candidate.present -and $actual.kind -ceq $candidate.kind -and
               ($actual.data|ConvertTo-Json -Compress) -ceq ($candidate.data|ConvertTo-Json -Compress)){$matches=$true}
        }
        if(!$matches){return $false}
    }
    return $true
}
function Set-MenderAeDebugState($State) {
    $base=[Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine',$State.view)
    $path='SOFTWARE\Microsoft\Windows NT\CurrentVersion\AeDebug'
    try {
        $key=$base.CreateSubKey($path)
        try {
            foreach($name in @('Debugger','Auto')) {
                $value=$State.values.$name
                if($value.present){$key.SetValue($name,$value.data,[Microsoft.Win32.RegistryValueKind]$value.kind)}
                else{$key.DeleteValue($name,$false)}
            }
            $empty=($key.ValueCount -eq 0 -and $key.SubKeyCount -eq 0)
        } finally {$key.Dispose()}
        if(!$State.key_present -and $empty){$base.DeleteSubKey($path,$false)}
    } finally {$base.Dispose()}
}
function Uninstall-MenderPostmortem([string]$Destination) {
    $folder=Join-Path $Destination 'postmortem'
    $backup=Join-Path $folder 'registration-backup.json'
    if(!(Test-Path $backup)){return}
    $saved=Get-Content $backup -Raw|ConvertFrom-Json
    # Check every view before changing either. A later debugger installation
    # must survive Mender uninstall; leave the backup available for reconciliation.
    foreach($entry in $saved.entries) {
        $current=Get-MenderAeDebugState $entry.before.view
        if(!(Test-MenderAeDebugOwned $current $entry)) {
            throw "AeDebug $($entry.before.view) changed since Mender registration; refusing to overwrite it. Backup: $backup"
        }
    }
    foreach($entry in $saved.entries){Set-MenderAeDebugState $entry.before}
    Remove-Item $folder -Recurse -Force
}
function Install-MenderPostmortem($Settings,[string]$Destination,[string]$X64,[string]$X86) {
    $folder=Join-Path $Destination 'postmortem'
    if(Test-Path $folder){throw "Postmortem installation already exists: $folder"}
    $views=if([Environment]::Is64BitOperatingSystem){@('Registry64','Registry32')}else{@('Registry32')}
    $entries=@()
    foreach($view in $views) {
        $before=Get-MenderAeDebugState $view
        if($before.values.Debugger.present -and $before.values.Debugger.data) {
            throw "AeDebug $view already has a debugger. Mender will not replace it."
        }
        $binary=if($view -eq 'Registry64'){$X64}else{$X86}
        if(!$binary -or !(Test-Path $binary -PathType Leaf)){throw "Missing $view postmortem executable"}
        $name=if($view -eq 'Registry64'){'mender-postmortem.exe'}else{'mender-postmortem-ia32.exe'}
        $command='"'+(Join-Path $folder $name)+'" "'+(Join-Path $folder 'capture.ini')+'" %ld %ld 0x%p'
        $entries+=@{before=$before;installed=@{view=$view;key_present=$true;values=@{
            Debugger=@{present=$true;kind='String';data=$command};Auto=@{present=$true;kind='String';data='1'}}}}
    }
    if($folder -match '[%"\r\n]'){throw 'Postmortem destination cannot contain percent, quote or newline characters'}
    $targets=@($Settings.samples.PSObject.Properties)
    if(!$targets.Count -or $targets.Count -gt 1024){throw 'Postmortem registration needs 1 to 1024 enrolled applications'}
    $limit=if($Settings.max_dump_mb){[int]$Settings.max_dump_mb}else{2048}
    if($limit -lt 16 -or $limit -gt 16384){throw 'Invalid max_dump_mb'}
    $lines=@('[capture]',"targets=$($targets.Count)",'timeout_seconds=30',"max_dump_mb=$limit")
    for($i=0;$i -lt $targets.Count;$i++) {
        $app=$targets[$i].Value
        $image=[IO.Path]::GetFullPath($app.executable);$dump=[IO.Path]::GetFullPath($app.dump_dir)
        if($image -match '[\r\n"]' -or $dump -match '[\r\n"]'){throw 'Invalid postmortem path'}
        if(!(Test-Path $image -PathType Leaf) -or !(Test-Path $dump -PathType Container)){throw 'Postmortem target or dump directory is missing'}
        $lines+=@("[target$i]","image=$image","dump_dir=$dump")
    }
    [IO.Directory]::CreateDirectory($folder)|Out-Null
    try {
        # WER may start the debugger as an ordinary application user. This
        # directory has only public enrollment paths, never controller tokens.
        $acl=Get-Acl $folder;$acl.SetAccessRuleProtection($true,$false)
        foreach($rule in @($acl.Access)){[void]$acl.RemoveAccessRuleAll($rule)}
        foreach($sid in @('S-1-5-18','S-1-5-32-544','S-1-5-32-545')) {
            $rights=if($sid -eq 'S-1-5-32-545'){'ReadAndExecute'}else{'FullControl'}
            $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
                [Security.Principal.SecurityIdentifier]::new($sid),$rights,'ContainerInherit,ObjectInherit','None','Allow'))
        }
        Set-Acl $folder $acl
        if([Environment]::Is64BitOperatingSystem){Copy-Item $X64 (Join-Path $folder 'mender-postmortem.exe')}
        Copy-Item $X86 (Join-Path $folder 'mender-postmortem-ia32.exe')
        [IO.File]::WriteAllLines((Join-Path $folder 'capture.ini'),$lines,[Text.Encoding]::Unicode)
        $saved=@{version=1;entries=$entries}
        [IO.File]::WriteAllText((Join-Path $folder 'registration-backup.json'),($saved|ConvertTo-Json -Depth 10))
        foreach($entry in $entries) {
            if(!(Test-MenderAeDebugValues (Get-MenderAeDebugState $entry.before.view) $entry.before)){
                throw 'AeDebug changed while preparing registration'
            }
            Set-MenderAeDebugState $entry.installed
        }
    } catch {
        $failure=$_
        # Restore only the values actually installed by us. Do not overwrite a
        # debugger another installer registered during preparation.
        foreach($entry in $entries) {
            if(Test-MenderAeDebugOwned (Get-MenderAeDebugState $entry.before.view) $entry){
                Set-MenderAeDebugState $entry.before
            }
        }
        Remove-Item $folder -Recurse -Force
        throw $failure
    }
}
