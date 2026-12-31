# Prepare exactly one dedicated MeshLink TAP. Reuse an installed signed
# tapctl if present; otherwise extract the official MSI, stage ONLY its
# TAP-Windows6 driver in the Windows driver store, and run signed tapctl.
# Administrative MSI extraction (/a) does not install OpenVPN services.
[CmdletBinding(SupportsShouldProcess=$true,ConfirmImpact='High')]
param([scriptblock]$PrepareScript)
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
$principal=[Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if(-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'Run in elevated PowerShell.'}
if(-not [Environment]::Is64BitOperatingSystem -or $env:PROCESSOR_ARCHITECTURE -ne 'AMD64'){throw 'This preview supports Windows x64 only.'}
if(-not $PrepareScript){
    $preparePath=Join-Path $PSScriptRoot 'prepare-ethernet-tap.ps1'
    if(-not(Test-Path -LiteralPath $preparePath)){throw 'Missing prepare-ethernet-tap.ps1'}
    $PrepareScript=[scriptblock]::Create([IO.File]::ReadAllText($preparePath))
}
function Assert-OpenVPNSignature([string]$file){
    $sig=Get-AuthenticodeSignature -LiteralPath $file
    if($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'OpenVPN'){
        throw "OpenVPN signature validation failed: $file"
    }
}
$existing=@(Get-NetAdapter -IncludeHidden | Where-Object Name -ceq 'MeshLink Ethernet')
if($existing.Count){
    if($existing.Count -ne 1 -or $existing[0].InterfaceDescription -notlike '*TAP-Windows*'){throw 'Existing MeshLink Ethernet identity is ambiguous or invalid; never overwrite it.'}
    Write-Host 'Dedicated TAP already exists. Use the MeshLink network check; existing adapter configuration was not changed.'
    return
}
if(-not $PSCmdlet.ShouldProcess('MeshLink Ethernet','Create a dedicated TAP using official signed driver and tapctl')){return}
$installed=Join-Path $env:ProgramFiles 'OpenVPN\bin\tapctl.exe'
if(Test-Path -LiteralPath $installed -PathType Leaf){
    Assert-OpenVPNSignature $installed
    & $PrepareScript -TapctlPath $installed -Confirm:$false
    return
}
# The known signed vendor package is pinned until the project's next tested
# driver update. No URL from the WebView, relay or room invitation is accepted.
$uri='https://build.openvpn.net/downloads/releases/OpenVPN-2.6.22-I001-amd64.msi'
$work=Join-Path ([IO.Path]::GetTempPath()) ('MeshLink-TAP-'+[Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $work | Out-Null
try{
    $msi=Join-Path $work 'openvpn.msi'
    $extract=Join-Path $work 'extract'
    Invoke-WebRequest -UseBasicParsing -Uri $uri -OutFile $msi -TimeoutSec 120 -MaximumRedirection 3
    if((Get-Item -LiteralPath $msi).Length -lt 100KB -or (Get-Item -LiteralPath $msi).Length -gt 100MB){throw 'Unexpected vendor package size'}
    Assert-OpenVPNSignature $msi
    New-Item -ItemType Directory -Path $extract | Out-Null
    $args=@('/a',('"{0}"' -f $msi),'/qn','/norestart','ADDLOCAL=ALL',('TARGETDIR="{0}"' -f $extract))
    $proc=Start-Process -FilePath "$env:SystemRoot\System32\msiexec.exe" -ArgumentList $args -Wait -PassThru
    if($proc.ExitCode -ne 0){throw "Vendor MSI administrative extraction failed: $($proc.ExitCode)"}
    $tapctl=@(Get-ChildItem -LiteralPath $extract -Recurse -Force -File -Filter 'tapctl.exe')
    if($tapctl.Count -ne 1){throw 'Could not uniquely locate vendor tapctl in extracted MSI'}
    Assert-OpenVPNSignature $tapctl[0].FullName
    # Match the exact hardware ID rather than importing every VPN driver's INF.
    # Some MSI driver merge modules are extracted as CABs rather than loose
    # files. Expand only vendor-signed MSI contents into temporary directories.
    $cabs=@(Get-ChildItem -LiteralPath $extract -Recurse -Force -File -Filter '*.cab')
    foreach($cab in $cabs){
        $dest=Join-Path $extract ('cab-'+[Guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $dest | Out-Null
        & "$env:SystemRoot\System32\expand.exe" $cab.FullName '-F:*' $dest | Out-Host
        if($LASTEXITCODE -ne 0){throw 'Vendor cabinet extraction failed'}
    }
    $allInf=@(Get-ChildItem -LiteralPath $extract -Recurse -Force -File -Filter '*.inf')
    # TAP-Windows INF versions use either tap0901 or ROOT\tap0901 as
    # the exact hardware ID in the Models section.
    $inf=@($allInf | Where-Object {
        (Get-Content -LiteralPath $_.FullName -Raw) -match '(?im)^\s*[^;\r\n]+?=\s*[^,\r\n]+,\s*(?:root\\)?tap0901\s*(?:[,;\r\n]|$)'
    })
    if($inf.Count -ne 1){
        Write-Host "Extracted file names: $((Get-ChildItem -LiteralPath $extract -Recurse -Force -File | Select-Object -ExpandProperty Name) -join ', ')"
        Write-Host "Extracted INF files: $($allInf.Name -join ', ')"
        foreach($file in $allInf){
            Select-String -LiteralPath $file.FullName -Pattern 'tap0901' | ForEach-Object {Write-Host "$($file.Name): $($_.Line.Trim())"}
        }
        throw 'Could not uniquely identify TAP-Windows6 INF'
    }
    $catalogName=@([regex]::Matches((Get-Content -LiteralPath $inf[0].FullName -Raw),'(?im)^\s*CatalogFile(?:\.NTamd64)?\s*=\s*([a-z0-9._-]+\.cat)\s*(?:;[^\r\n]*)?$') | ForEach-Object {$_.Groups[1].Value} | Select-Object -Unique)
    if($catalogName.Count -ne 1){throw 'TAP driver INF does not declare a unique catalog'}
    $catalog=Join-Path $inf[0].DirectoryName $catalogName[0]
    if(-not(Test-Path -LiteralPath $catalog -PathType Leaf) -or (Get-AuthenticodeSignature -LiteralPath $catalog).Status -ne 'Valid'){
        throw 'TAP driver catalog signature validation failed'
    }
    Write-Host "Verified signed TAP driver catalog: $($catalogName[0])"
    # No /install: stage package only. In particular do not update any existing
    # adapters. Windows signature policy still applies to the new PnP device.
    & "$env:SystemRoot\System32\pnputil.exe" /add-driver $inf[0].FullName
    if($LASTEXITCODE -ne 0){throw "TAP driver staging failed: $LASTEXITCODE"}
    & $PrepareScript -TapctlPath $tapctl[0].FullName -Confirm:$false
    Write-Host 'Dedicated TAP prepared without installing OpenVPN GUI, daemon, Wintun or DCO.'
}finally{
    Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
}
