$ErrorActionPreference='Stop'
. "$PSScriptRoot\hyperv_session.ps1"
$s=New-MenderLabSession
try {
 $d=Invoke-Command -Session $s {$d=(Join-Path $env:MENDER_LAB_ROOT 'decompile-')+[guid]::NewGuid();mkdir $d|Out-Null;$d}
 Copy-Item "$PSScriptRoot\input.zip" -Destination "$d\input.zip" -ToSession $s
 Invoke-Command -Session $s -ArgumentList $d {param($d)
  $ErrorActionPreference='Stop';cd $d;Expand-Archive input.zip .
  $zword=$env:MENDER_ZWORD
  if(!$zword){throw 'Set MENDER_GUEST_ZWORD to the installed CLI path'}
  & $zword decompile "$d\build\noncooperating.exe" quotient --max-bytes 8000 --offset 0 > "$d\decompiled.json" 2> "$d\error.txt"
  if($LASTEXITCODE){Get-Content error.txt;throw 'Decompiler failed'}
 }
 Copy-Item -FromSession $s -Path "$d\decompiled.json" -Destination "$PSScriptRoot\decompiled.json"
} finally {Remove-PSSession $s}
