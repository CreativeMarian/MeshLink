# Optional user-level URL-handler registration for a portable MeshLink install.
[CmdletBinding()]
param([string]$ExePath=(Join-Path $PSScriptRoot 'MeshLink.exe'),[switch]$Unregister)
$ErrorActionPreference='Stop'
$key='HKCU:\Software\Classes\meshlink'
$exe=[IO.Path]::GetFullPath($ExePath)
$command='"'+$exe+'" "%1"'
if ($Unregister) {
    $sub=Join-Path $key 'shell\open\command'
    if ((Test-Path $sub) -and (Get-Item $sub).GetValue('') -eq $command) {
        Remove-Item $key -Recurse -Force
    }
    return
}
if (-not (Test-Path $exe -PathType Leaf)) { throw "MeshLink.exe not found: $exe" }
New-Item $key -Force | Out-Null
Set-Item $key -Value 'URL:MeshLink invitation'
New-ItemProperty $key -Name 'URL Protocol' -Value '' -PropertyType String -Force | Out-Null
$sub=Join-Path $key 'shell\open\command'
New-Item $sub -Force | Out-Null
Set-Item $sub -Value $command
Write-Host 'MeshLink invitation links now open this executable.'
