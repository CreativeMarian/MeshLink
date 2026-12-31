# Explicit removal of a MeshLink-only dedicated bridge. Never select by
# index alone or destroy an unrelated bridge. The host address on the bridge
# is moved back to the isolated VM port, without gateway or DNS.
[CmdletBinding(SupportsShouldProcess=$true,ConfirmImpact='High')]
param([Parameter(Mandatory)][Guid]$VmAdapterGuid,[Parameter(Mandatory)][Guid]$BridgeAdapterGuid,[scriptblock]$BridgeStateScript)
$ErrorActionPreference='Stop'
$principal=[Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if(-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'Run in elevated PowerShell.'}
if(-not $BridgeStateScript){$BridgeStateScript=[scriptblock]::Create([IO.File]::ReadAllText((Join-Path $PSScriptRoot 'ethernet-bridge-state.ps1')))}
. $BridgeStateScript
function Exact-Nic([string]$name){
    $list=@(Get-NetAdapter -IncludeHidden | Where-Object Name -ceq $name)
    if($list.Count -ne 1){throw "Expected exactly one adapter named $name"}
    $list[0]
}
function Assert-MeshLinkBridge{
    $tap=Exact-Nic 'MeshLink Ethernet';$vm=Exact-Nic 'MeshLink VM LAN';$bridge=Exact-Nic 'MeshLink Bridge'
    if($tap.InterfaceDescription -notlike '*TAP-Windows*' -or ([Guid]$vm.InterfaceGuid) -ne $VmAdapterGuid -or ([Guid]$bridge.InterfaceGuid) -ne $BridgeAdapterGuid -or $bridge.InterfaceDescription -notmatch 'bridge|multiplexor'){throw 'Dedicated bridge adapter identity changed.'}
    $ids=@(Get-MeshLinkBridgeGuids)
    $expected=@(([Guid]$tap.InterfaceGuid).ToString('D'),$VmAdapterGuid.ToString('D'))
    $members=@(Get-MeshLinkBridgePorts | Where-Object member)
    if($ids.Count -ne 1 -or $members.Count -ne 2 -or @($members | Where-Object {$_.guid -notin $expected}).Count){throw 'Bridge contains different or ambiguous ports; manual inspection required.'}
    foreach($a in @($bridge,$vm,$tap)){
        if(Get-NetRoute -InterfaceIndex $a.InterfaceIndex -PolicyStore ActiveStore -ErrorAction SilentlyContinue | Where-Object DestinationPrefix -in @('0.0.0.0/0','0.0.0.0/1','128.0.0.0/1','::/0','::/1','8000::/1')){throw 'Default or split route detected; refusing to remove bridge.'}
    }
    $ip=@(Get-NetIPAddress -InterfaceIndex $bridge.InterfaceIndex -AddressFamily IPv4 -PolicyStore ActiveStore -ErrorAction SilentlyContinue | Where-Object IPAddress -notlike '169.254.*')
    $persist=@(Get-NetIPAddress -InterfaceIndex $bridge.InterfaceIndex -AddressFamily IPv4 -PolicyStore PersistentStore -ErrorAction SilentlyContinue | Where-Object {$_.PrefixOrigin -eq 'Manual' -and $_.IPAddress -notlike '169.254.*'})
    if(-not $ip.Count -and $bridge.Status -eq 'Disconnected'){$ip=$persist}
    if($ip.Count -ne 1 -or @($persist | Where-Object {$_.IPAddress -ne $ip[0].IPAddress -or $_.PrefixLength -ne $ip[0].PrefixLength}).Count -or $ip[0].PrefixLength -lt 16 -or $ip[0].PrefixLength -gt 30 -or $ip[0].IPAddress -notmatch '^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.)'){throw 'Bridge must have one explicit private IPv4.'}
    [PSCustomObject]@{Id=$ids[0];IP=$ip[0].IPAddress;Prefix=[int]$ip[0].PrefixLength;TapGuid=([Guid]$tap.InterfaceGuid)}
}
$state=Assert-MeshLinkBridge
if(-not $PSCmdlet.ShouldProcess('MeshLink Bridge',"Remove dedicated bridge and restore $($state.IP)/$($state.Prefix) to MeshLink VM LAN")){return}
$check=Assert-MeshLinkBridge
if($check.Id -ne $state.Id -or $check.TapGuid -ne $state.TapGuid -or $check.IP -ne $state.IP -or $check.Prefix -ne $state.Prefix){throw 'Bridge configuration changed during confirmation.'}
& netsh.exe bridge destroy ([Guid]$state.Id).ToString('B')
if($LASTEXITCODE -ne 0){throw 'Windows did not remove the bridge.'}
$removed=$false
for($i=0;$i -lt 40;$i++){
    if(@(Get-MeshLinkBridgeGuids).Count -eq 0 -and -not(Get-NetAdapter -IncludeHidden | Where-Object {([Guid]$_.InterfaceGuid) -eq $BridgeAdapterGuid})){$removed=$true;break}
    Start-Sleep -Milliseconds 500
}
if(-not $removed){throw 'Bridge removal was not confirmed; inspect Windows Network Connections.'}
$tap=Exact-Nic 'MeshLink Ethernet';$vm=Exact-Nic 'MeshLink VM LAN'
if(([Guid]$vm.InterfaceGuid) -ne $VmAdapterGuid -or ([Guid]$tap.InterfaceGuid) -ne $state.TapGuid){throw 'Bridge removed, but adapter identity changed. Restore the original dedicated IP manually.'}
$ports=@(Get-MeshLinkBridgePorts)
if(@($ports | Where-Object {$_.guid -in @($VmAdapterGuid.ToString('D'),$state.TapGuid.ToString('D')) -and $_.member}).Count){throw 'Bridge removed but a selected port remains bridged.'}
$media=@()
try{
    # netsh bridge destroy also rebinds both ports. Temporarily activate only
    # the isolated TAP devices so that restoring IPv4 is not done on an
    # inactive NDIS interface. A real VM port should already have media.
    $media+=@(Open-MeshLinkTapMedia 'MeshLink Ethernet' $state.TapGuid)
    if($vm.InterfaceDescription -like '*TAP-Windows*'){$media+=@(Open-MeshLinkTapMedia 'MeshLink VM LAN' $VmAdapterGuid)}
    for($i=0;$i -lt 30;$i++){
        $vm=Exact-Nic 'MeshLink VM LAN';$tap=Exact-Nic 'MeshLink Ethernet'
        if(([Guid]$vm.InterfaceGuid) -ne $VmAdapterGuid -or ([Guid]$tap.InterfaceGuid) -ne $state.TapGuid){throw 'Bridge removed, but adapter identity changed.'}
        if($vm.Status -eq 'Up' -and $tap.Status -eq 'Up'){break}
        Start-Sleep -Milliseconds 500
    }
    if($vm.Status -ne 'Up' -or $tap.Status -ne 'Up'){throw 'Bridge removed; reconnect the dedicated VM LAN port and restore the address manually.'}
$existing=@(Get-NetIPAddress -InterfaceIndex $vm.InterfaceIndex -AddressFamily IPv4 -PolicyStore ActiveStore -ErrorAction SilentlyContinue | Where-Object IPAddress -notlike '169.254.*')
if($existing | Where-Object {$_.IPAddress -ne $state.IP -or $_.PrefixLength -ne $state.Prefix}){throw 'Bridge removed; VM port has an unexpected IP. Its configuration was not overwritten.'}
$maskNumber=[uint64]4294967296-[uint64][Math]::Pow(2,32-$state.Prefix)
$mask=((24,16,8,0 | ForEach-Object { ($maskNumber -shr $_) -band 255 }) -join '.')
foreach($store in @('persistent','active')){
    & netsh.exe interface ipv4 set address 'name=MeshLink VM LAN' source=static "address=$($state.IP)" "mask=$mask" gateway=none "store=$store"
    if($LASTEXITCODE -ne 0){throw 'Bridge removed; restore the dedicated VM LAN address manually.'}
}
foreach($a in @($tap,$vm)){
    Set-NetIPInterface -InterfaceIndex $a.InterfaceIndex -AddressFamily IPv4 -Dhcp Disabled
    if(Get-NetIPInterface -InterfaceIndex $a.InterfaceIndex -AddressFamily IPv6 -ErrorAction SilentlyContinue){Set-NetIPInterface -InterfaceIndex $a.InterfaceIndex -AddressFamily IPv6 -RouterDiscovery Disabled}
    Set-DnsClientServerAddress -InterfaceIndex $a.InterfaceIndex -ResetServerAddresses
}
$restored=@(Get-NetIPAddress -InterfaceIndex $vm.InterfaceIndex -AddressFamily IPv4 -PolicyStore ActiveStore -ErrorAction SilentlyContinue | Where-Object {$_.IPAddress -eq $state.IP -and $_.PrefixLength -eq $state.Prefix})
if($restored.Count -ne 1){throw 'Bridge removed; the restored VM IP is not active. Reconnect the dedicated VM port and verify its IP.'}
Write-Host "Dedicated bridge removed; restored $($state.IP)/$($state.Prefix) to MeshLink VM LAN. No uplink was modified."
}finally{foreach($h in $media){if($h){$h.Dispose()}}}
