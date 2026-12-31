# Creates one dedicated TAP adapter using the already installed official OpenVPN
# tapctl. Never modifies/reuses any existing adapter or installs a VPN service.
# Run once from elevated Windows PowerShell. No host bridge is created here.
[CmdletBinding(SupportsShouldProcess=$true)]
param()
$ErrorActionPreference='Stop'
$name='MeshLink Ethernet'
$tapctl=Join-Path $env:ProgramFiles 'OpenVPN\bin\tapctl.exe'
$principal=[Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if(-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'Run in elevated PowerShell.'}
if(-not(Test-Path -LiteralPath $tapctl -PathType Leaf)){throw 'Install the official OpenVPN TAP-Windows6 driver and tapctl first: https://openvpn.net/community-downloads/'}
$sig=Get-AuthenticodeSignature -LiteralPath $tapctl
if($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'OpenVPN'){throw 'tapctl must have a valid OpenVPN Authenticode signature. Use the official installer.'}
if(Get-NetAdapter -IncludeHidden | Where-Object Name -eq $name){throw 'MeshLink Ethernet already exists. Inspect it in MeshLink; this script never reconfigures an existing adapter.'}
if(-not $PSCmdlet.ShouldProcess($name,'Create isolated TAP-Windows6 adapter with no IPv4 DHCP or IPv6 router discovery')){return}
$guidText=(& $tapctl create --name $name | Out-String).Trim()
if($LASTEXITCODE -ne 0){throw 'tapctl could not create a dedicated TAP; check installed driver.'}
$guid=[Guid]::Empty
if(-not [Guid]::TryParse($guidText,[ref]$guid)){throw 'tapctl returned an unrecognized identifier. Inspect the new adapter manually; no other adapter will be modified.'}
try{
  $adapter=@(Get-NetAdapter -IncludeHidden | Where-Object { $_.InterfaceGuid -eq $guid -and $_.Name -ceq $name -and $_.InterfaceDescription -like '*TAP-Windows*' })
  if($adapter.Count -ne 1){throw 'Created adapter identity or TAP driver did not match.'}
  $idx=$adapter[0].InterfaceIndex
  Set-NetIPInterface -InterfaceIndex $idx -AddressFamily IPv4 -Dhcp Disabled
  $v6=Get-NetIPInterface -InterfaceIndex $idx -AddressFamily IPv6 -ErrorAction SilentlyContinue
  if($v6){Set-NetIPInterface -InterfaceIndex $idx -AddressFamily IPv6 -RouterDiscovery Disabled}
  Set-DnsClientServerAddress -InterfaceIndex $idx -ResetServerAddresses
  $bad=@(Get-NetRoute -InterfaceIndex $idx -PolicyStore ActiveStore -ErrorAction SilentlyContinue | Where-Object DestinationPrefix -in @('0.0.0.0/0','0.0.0.0/1','128.0.0.0/1','::/0','::/1','8000::/1'))
  if($bad.Count){throw 'The new dedicated TAP has unexpected default/split routes.'}
  Write-Host "Dedicated TAP ready: $name {$guid}. Guests can join; room hosts must assemble the separate VM bridge first."
}catch{
  # Never delete by a broad hardware ID or by an unverified adapter name.
  & $tapctl delete $guid.ToString('B')
  if($LASTEXITCODE -ne 0){Write-Warning "Unable to remove the newly created TAP {$guid}; inspect it manually."}
  throw
}
