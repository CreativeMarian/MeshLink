# Local Windows x64 build/packaging. No network upload, release, or Git changes.
[CmdletBinding()]
param(
    [switch]$RoomOnly,
    [switch]$Installer,
    [string]$OutputDirectory = 'dist\windows-x64'
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
Push-Location $root
try {
    if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) { throw 'Rust/Cargo and Visual Studio C++ Build Tools are required.' }
    $target = 'x86_64-pc-windows-msvc'
    $cargoTarget = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { Join-Path $root 'target' }
    $release = Join-Path $cargoTarget "$target\release"
    $packages = @('-p','mesh-agent','-p','meshlink-ui')
    if (-not $RoomOnly) { $packages += @('-p','transport-n2n') }
    & cargo build --locked --release --target $target @packages
    if ($LASTEXITCODE -ne 0) { throw "Cargo build failed ($LASTEXITCODE)" }

    $output = [IO.Path]::GetFullPath([IO.Path]::Combine($root,$OutputDirectory))
    New-Item -ItemType Directory -Force $output | Out-Null
    $stage = Join-Path $output ('MeshLink-' + [Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory $stage | Out-Null
    Copy-Item (Join-Path $release 'MeshLink.exe'),(Join-Path $release 'mesh-agent.exe'),(Join-Path $release 'mesh-relay.exe') $stage
    $archive = Join-Path $root 'third_party\wintun\wintun-0.14.1.zip'
    $zipHash = (Get-FileHash $archive -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($zipHash -ne '07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51') { throw 'Wintun archive hash mismatch.' }
    $extract = Join-Path $output ('wintun-' + [Guid]::NewGuid().ToString('N'))
    Expand-Archive -Path $archive -DestinationPath $extract
    $dll = Get-ChildItem $extract -Recurse -Filter wintun.dll | Where-Object { $_.Directory.Name -eq 'amd64' } | Select-Object -First 1
    if (-not $dll) { throw 'Wintun amd64 DLL missing.' }
    $dllHash = (Get-FileHash $dll.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($dllHash -ne 'e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce') { throw 'Wintun amd64 DLL hash mismatch.' }
    Copy-Item $dll.FullName (Join-Path $stage 'wintun.dll')
    Remove-Item $extract -Recurse -Force
    Copy-Item third_party/wintun/LICENSE.txt (Join-Path $stage 'WINTUN-LICENSE.txt')
    Copy-Item third_party/smoltcp/LICENSE-0BSD.txt (Join-Path $stage 'SMOLTCP-LICENSE.txt')
    Copy-Item docs/ai/ROOM_V2.md (Join-Path $stage 'ROOM_V2.md')
    if (Test-Path docs/ai/L2_BRIDGE.md) { Copy-Item docs/ai/L2_BRIDGE.md $stage; Copy-Item scripts/prepare-ethernet-tap.ps1,scripts/prepare-ethernet-bridge.ps1,scripts/install-ethernet-driver.ps1,scripts/ethernet-bridge-state.ps1,scripts/remove-ethernet-bridge.ps1,scripts/check-ethernet-field.ps1 $stage }
    Copy-Item scripts/register-room-link.ps1 $stage
    if (-not $RoomOnly) {
        Copy-Item (Join-Path $release 'n2n-supernode.exe') $stage
        if (-not (Get-Command go -ErrorAction SilentlyContinue)) { throw 'Go is required to include the legacy local Controller. Specify -RoomOnly for the direct-room package.' }
        Push-Location server/controller
        try {
            & go build -o (Join-Path $stage 'controller.exe') ./cmd/controller
            if ($LASTEXITCODE -ne 0) { throw "Controller build failed ($LASTEXITCODE)" }
        } finally { Pop-Location }
    }
    $name = if ($RoomOnly) {'MeshLink-room-windows-x64'} else {'MeshLink-windows-x64'}
    $zip = Join-Path $output "$name.zip"
    Compress-Archive -Path (Join-Path $stage '*') -DestinationPath $zip -Force
    $hash=(Get-FileHash $zip -Algorithm SHA256).Hash.ToLowerInvariant()
    "$hash  $name.zip" | Set-Content -Encoding ascii (Join-Path $output "$name.sha256")
    if ($Installer) {
        $nsis = Get-Command makensis.exe -ErrorAction SilentlyContinue
        $exe = if($nsis){$nsis.Source}else{Join-Path ${env:ProgramFiles(x86)} 'NSIS\makensis.exe'}
        if (-not (Test-Path $exe)) { throw 'NSIS is required for -Installer. Install NSIS or omit -Installer for the portable ZIP.' }
        $setup = Join-Path $output "$name-setup.exe"
        & $exe "/DSTAGE=$stage" "/DOUTPUT=$setup" (Join-Path $root 'scripts\MeshLink.nsi')
        if ($LASTEXITCODE -ne 0) { throw "NSIS installer build failed ($LASTEXITCODE)" }
        "$((Get-FileHash $setup -Algorithm SHA256).Hash.ToLowerInvariant())  $name-setup.exe" | Set-Content -Encoding ascii (Join-Path $output "$name-setup.sha256")
    }
    Write-Host "Local package: $zip"
    Write-Host "Staged files: $stage"
} finally { Pop-Location }
