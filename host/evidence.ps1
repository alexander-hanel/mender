# Bounded minidump module-table parsing. Dump paths are evidence, never commands.
function Get-DumpCrashKey([string]$path) {
    # Different dump writers produce different bytes for the same failure. Use
    # the process lifetime and original exception, never the filename or PID alone.
    $stream=[IO.File]::Open($path,'Open','Read','ReadWrite')
    $reader=[IO.BinaryReader]::new($stream)
    try {
        if($stream.Length -lt 32 -or $reader.ReadUInt32() -ne 0x504d444d){throw 'Invalid minidump'}
        [void]$reader.ReadUInt32();$count=$reader.ReadUInt32();$directory=$reader.ReadUInt32()
        if($count -gt 256 -or [long]$directory+12*$count -gt $stream.Length){throw 'Invalid minidump directory'}
        $process=$null;$exception=$null
        for($i=0;$i -lt $count;$i++) {
            $stream.Position=[long]$directory+12*$i
            $type=$reader.ReadUInt32();$size=$reader.ReadUInt32();$rva=$reader.ReadUInt32()
            if([long]$rva+$size -gt $stream.Length){throw 'Invalid stream bounds'}
            if($type -eq 15 -and $size -ge 24) {
                $stream.Position=$rva;$declared=$reader.ReadUInt32();$flags=$reader.ReadUInt32()
                $processId=$reader.ReadUInt32();$created=$reader.ReadUInt32()
                if($declared -ge 24 -and $declared -le $size -and ($flags -band 3) -eq 3 -and $processId -and $created){
                    $process="$processId/$created"
                }
            }
            if($type -eq 6 -and $size -ge 168) {
                $stream.Position=$rva;$thread=$reader.ReadUInt32()
                $stream.Position=[long]$rva+8;$code=$reader.ReadUInt32()
                $stream.Position=[long]$rva+24;$address=$reader.ReadUInt64()
                $exception="$thread/$code/$address"
            }
        }
        if($process -and $exception){return "$process/$exception"}
        return $null
    } finally {$reader.Dispose();$stream.Dispose()}
}
function Get-DumpModules([string]$path) {
    $stream=[IO.File]::Open($path,'Open','Read','ReadWrite')
    $reader=[IO.BinaryReader]::new($stream)
    try {
        if($stream.Length -lt 32 -or $reader.ReadUInt32() -ne 0x504d444d){throw 'Invalid minidump signature'}
        [void]$reader.ReadUInt32();$count=$reader.ReadUInt32();$directory=$reader.ReadUInt32()
        if($count -gt 256 -or [long]$directory+12*$count -gt $stream.Length){throw 'Invalid minidump directory'}
        $moduleRva=0;$moduleSize=0
        for($i=0;$i -lt $count;$i++) {
            $stream.Position=[long]$directory+12*$i
            $type=$reader.ReadUInt32();$size=$reader.ReadUInt32();$rva=$reader.ReadUInt32()
            if($type -eq 4){$moduleRva=$rva;$moduleSize=$size;break}
        }
        if(!$moduleRva -or [long]$moduleRva+$moduleSize -gt $stream.Length){throw 'Missing module table'}
        $stream.Position=$moduleRva;$count=$reader.ReadUInt32()
        if($count -gt 2048 -or 4+108*$count -gt $moduleSize){throw 'Invalid module count'}
        $modules=@()
        for($i=0;$i -lt $count;$i++) {
            $stream.Position=[long]$moduleRva+4+108*$i
            $base=$reader.ReadUInt64();$imageSize=$reader.ReadUInt32();$checksum=$reader.ReadUInt32()
            $timestamp=$reader.ReadUInt32();$nameRva=$reader.ReadUInt32()
            if([long]$nameRva+4 -gt $stream.Length){throw 'Invalid module name offset'}
            $stream.Position=$nameRva;$length=$reader.ReadUInt32()
            if($length -gt 32768 -or $length%2 -or [long]$nameRva+4+$length -gt $stream.Length){throw 'Invalid module name'}
            $name=[Text.Encoding]::Unicode.GetString($reader.ReadBytes($length))
            $modules+=@{path=$name;base=$base;image_size=$imageSize;checksum=$checksum;timestamp=$timestamp}
        }
        return $modules
    } finally {$reader.Dispose();$stream.Dispose()}
}
function Get-PeIdentity([string]$path) {
    $stream=[IO.File]::Open($path,'Open','Read','ReadWrite')
    $reader=[IO.BinaryReader]::new($stream)
    try {
        if($stream.Length -lt 64 -or $reader.ReadUInt16() -ne 0x5a4d){throw 'Invalid executable'}
        $stream.Position=0x3c;$nt=$reader.ReadUInt32()
        if([long]$nt+92 -gt $stream.Length){throw 'Invalid PE offset'}
        $stream.Position=$nt;if($reader.ReadUInt32() -ne 0x4550){throw 'Invalid PE signature'}
        $stream.Position=$nt+8;$timestamp=$reader.ReadUInt32()
        $stream.Position=$nt+24+56;$size=$reader.ReadUInt32()
        $stream.Position=$nt+24+64;$checksum=$reader.ReadUInt32()
        return @{timestamp=$timestamp;image_size=$size;checksum=$checksum}
    } finally {$reader.Dispose();$stream.Dispose()}
}
function Get-CrashIdentity([string]$dump,[string]$executable) {
    $modules=@(Get-DumpModules $dump)
    $matches=@($modules|Where-Object {[string]::Equals($_.path,$executable,[StringComparison]::OrdinalIgnoreCase)})
    if($matches.Count -ne 1){throw 'Dump does not identify the enrolled executable path'}
    $pe=Get-PeIdentity $executable;$module=$matches[0]
    if($pe.timestamp -ne $module.timestamp -or $pe.image_size -ne $module.image_size -or
       ($module.checksum -and $pe.checksum -ne $module.checksum)){throw 'Dump and executable build metadata differ'}
    return @{method='minidump-module-pe';module=$module;modules=@($modules|Select-Object -First 128);omitted_modules=[Math]::Max(0,$modules.Count-128)}
}
function Save-DependencyEvidence($identity,$app,[string]$folder) {
    $roots=@([IO.Path]::GetDirectoryName([IO.Path]::GetFullPath($app.executable)))+@($app.module_roots)
    $artifacts=@();$seen=@{}
    foreach($module in $identity.modules) {
        if($artifacts.Count -ge 32){break}
        $path=[IO.Path]::GetFullPath($module.path)
        if([IO.Path]::GetExtension($path) -ine '.dll' -or !(Test-Path $path -PathType Leaf)){continue}
        $allowed=$false
        foreach($root in $roots) {
            if($root -and $path.StartsWith([IO.Path]::GetFullPath($root).TrimEnd('\')+'\',[StringComparison]::OrdinalIgnoreCase)){$allowed=$true;break}
        }
        if(!$allowed){continue}
        $file=Get-Item $path
        if($file.Length -gt $maxDumpBytes -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)){continue}
        try {$pe=Get-PeIdentity $path}catch{continue}
        if($pe.timestamp -ne $module.timestamp -or $pe.image_size -ne $module.image_size){continue}
        $hash=Get-Sha256 $path
        if($seen.ContainsKey($hash)){continue};$seen[$hash]=$true
        $dest=Join-Path $folder ('modules/'+$hash+'.dll')
        [IO.Directory]::CreateDirectory((Split-Path $dest -Parent))|Out-Null
        if(!(Test-Path $dest)) {
            if((Get-QueueBytes)+$file.Length -gt $maxQueueBytes){Write-Warning 'Dependency evidence queue is full';break}
            Copy-Item $path $dest
        }
        if((Get-Sha256 $dest) -ne $hash){Remove-Item $dest -Force;continue}
        $artifacts+=@{sha256=$hash;name=[IO.Path]::GetFileName($path);path=$path;bytes=$file.Length;timestamp=$pe.timestamp;image_size=$pe.image_size}
    }
    return @($artifacts)
}
