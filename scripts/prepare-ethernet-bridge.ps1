# Experimental one-time bridge setup for a DEDICATED VM LAN.
# It never selects a NIC automatically. Rename the isolated VM network adapter
# "MeshLink VM LAN", configure it without gateway/DNS/DHCP, and pass its GUID.
# The resulting bridge persists between rooms. MeshLink only opens/closes TAP.
[CmdletBinding(SupportsShouldProcess=$true,ConfirmImpact='High')]
param(
    [Parameter(Mandatory)][Guid]$VmAdapterGuid,
    [Parameter(Mandatory)][System.Net.IPAddress]$HostIPv4,
    [Parameter(Mandatory)][ValidateRange(16,30)][int]$PrefixLength,
    [scriptblock]$BridgeStateScript
)
$ErrorActionPreference='Stop'
$tapName='MeshLink Ethernet'; $vmName='MeshLink VM LAN'; $bridgeName='MeshLink Bridge'
$principal=[Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if(-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'Run in elevated PowerShell.'}
if(-not $BridgeStateScript){
    $BridgeStateScript=[scriptblock]::Create([IO.File]::ReadAllText((Join-Path $PSScriptRoot 'ethernet-bridge-state.ps1')))
}
. $BridgeStateScript
function IPNumber([System.Net.IPAddress]$ip){
    $b=$ip.GetAddressBytes()
    if($b.Length -ne 4){throw 'Use IPv4 only.'}
    [uint64]$b[0]*16777216+[uint64]$b[1]*65536+[uint64]$b[2]*256+[uint64]$b[3]
}
function SameNet([uint64]$a,[uint64]$b,[int]$p){
    $size=[Math]::Pow(2,32-$p); [Math]::Floor($a/$size) -eq [Math]::Floor($b/$size)
}
function Read-BridgeGuids {
    @(Get-MeshLinkBridgeGuids | ForEach-Object {([Guid]$_).ToString('B')})
}
function Exact-Nic([string]$name) {
    $list=@(Get-NetAdapter -IncludeHidden | Where-Object Name -ceq $name)
    if($list.Count -ne 1){throw "Expected exactly one adapter named $name"}
    $list[0]
}
function Assert-Isolated($a,[bool]$allowHostIP){
    $idx=$a.InterfaceIndex
    if($a.Status -in @('Disabled','Not Present')){throw "Disabled adapter: $($a.Name)"}
    $ipif=@(Get-NetIPInterface -InterfaceIndex $idx -PolicyStore ActiveStore -ErrorAction SilentlyContinue)
    $unexpected=@($ipif | Where-Object { ($_.AddressFamily -eq 'IPv4' -and $_.Dhcp -eq 'Enabled') -or ($_.AddressFamily -eq 'IPv6' -and $_.RouterDiscovery -ne 'Disabled') })
    if($unexpected.Count){$detail=($unexpected | Select-Object AddressFamily,Dhcp,RouterDiscovery | ConvertTo-Json -Compress);throw "DHCP or IPv6 RouterDiscovery enabled on $($a.Name): $detail"}
    if(Get-NetRoute -InterfaceIndex $idx -PolicyStore ActiveStore -ErrorAction SilentlyContinue | Where-Object DestinationPrefix -in @('0.0.0.0/0','0.0.0.0/1','128.0.0.0/1','::/0','::/1','8000::/1')){throw "Default/split route on $($a.Name); refusing to bridge"}
    if(Get-DnsClientServerAddress -InterfaceIndex $idx -ErrorAction SilentlyContinue | ForEach-Object {$_.ServerAddresses} | Where-Object {$_ -and $_ -notlike 'fec0:0:0:ffff::*'}){throw "DNS configured on $($a.Name); refusing to bridge"}
    $ports=@(Get-MeshLinkBridgePorts | Where-Object {([Guid]$_.guid) -eq ([Guid]$a.InterfaceGuid)})
    if($ports.Count -ne 1 -or $ports[0].name -cne $a.Name -or $ports[0].member -or -not $ports[0].eligible){throw "Adapter is already bridged or not eligible: $($a.Name)"}
    $addresses=@(Get-NetIPAddress -InterfaceIndex $idx -AddressFamily IPv4 -PolicyStore ActiveStore -ErrorAction SilentlyContinue | Where-Object {$_.IPAddress -notlike '169.254.*'})
    if($addresses | Where-Object { -not $allowHostIP -or $_.IPAddress -ne $HostIPv4.IPAddressToString -or $_.PrefixLength -ne $PrefixLength }){throw "Unexpected static IPv4 on $($a.Name); existing addresses will not be overwritten"}
    $addresses
}
function Adapter-BridgeID($adapter,$rows){
    $found=@($rows | Where-Object {([Guid]$_.guid) -eq ([Guid]$adapter.InterfaceGuid) -and $_.name -ceq $adapter.Name -and -not $_.member -and $_.eligible})
    if($found.Count -ne 1){throw "Cannot determine eligible bridge adapter ID for $($adapter.Name)"}
    $found[0].id
}
$hostNumber=IPNumber $HostIPv4
$size=[uint64][Math]::Pow(2,32-$PrefixLength)
$network=[uint64]([Math]::Floor($hostNumber/$size)*$size)
$broadcast=$network+$size-1
function Private([uint64]$n){($n -ge 167772160 -and $n -le 184549375) -or ($n -ge 2886729728 -and $n -le 2887778303) -or ($n -ge 3232235520 -and $n -le 3232301055)}
if(-not(Private $network) -or -not(Private $broadcast) -or $hostNumber -in @($network,$broadcast)){throw 'Choose a usable RFC1918 IPv4 and prefix.'}
if(@(Read-BridgeGuids).Count -ne 0 -or (Get-NetAdapter -IncludeHidden | Where-Object Name -eq $bridgeName)){throw 'Existing Windows bridge detected. This helper never modifies an existing bridge.'}
$tap=Exact-Nic $tapName; $vm=Exact-Nic $vmName
if($tap.InterfaceDescription -notlike '*TAP-Windows*' -or ([Guid]$vm.InterfaceGuid) -ne $VmAdapterGuid -or $tap.InterfaceGuid -eq $vm.InterfaceGuid){throw 'Dedicated TAP or VM adapter identity does not match'}
$desc="$($vm.InterfaceDescription) $($vm.NdisPhysicalMedium)"
if($desc -match '802[ ._-]*11|wireless|wi[ -]?fi|wlan|wintun|wireguard|tailscale|sing[ -]?box|clash|v2ray|mihomo|dco|vpn(?!.*tap-windows)'){throw 'Wi-Fi / VPN / TUN adapters cannot be used as the VM-facing port.'}
$null=Assert-Isolated $tap $false
$prior=@(Assert-Isolated $vm $true)
# A different local interface may not already claim this subnet.
$other=@(Get-NetIPAddress -AddressFamily IPv4 -PolicyStore ActiveStore | Where-Object { $_.InterfaceIndex -notin @($tap.InterfaceIndex,$vm.InterfaceIndex) -and $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254.*' })
foreach($a in $other){if(SameNet (IPNumber ([System.Net.IPAddress]$a.IPAddress)) $hostNumber ([Math]::Min([int]$a.PrefixLength,$PrefixLength))){throw "Overlapping IPv4 network on another interface ($($a.InterfaceAlias)); refusing to create bridge."}}
$rows=@(Get-MeshLinkBridgePorts)
$idTap=Adapter-BridgeID $tap $rows; $idVm=Adapter-BridgeID $vm $rows
if($idTap -eq $idVm){throw 'Bridge adapter IDs are not unique.'}
if(-not $PSCmdlet.ShouldProcess("$tapName + $vmName","Create dedicated Windows Ethernet bridge for $HostIPv4/$PrefixLength")){return}
# Recheck the identities and route constraints after confirmation.
$tap2=Exact-Nic $tapName;$vm2=Exact-Nic $vmName
if($tap2.InterfaceGuid -ne $tap.InterfaceGuid -or $vm2.InterfaceGuid -ne $vm.InterfaceGuid){throw 'Adapter identity changed.'}
$null=Assert-Isolated $tap2 $false;$null=Assert-Isolated $vm2 $true
if(@(Read-BridgeGuids).Count -ne 0){throw 'Bridge created by another process; refusing to continue'}
$rows=@(Get-MeshLinkBridgePorts)
if((Adapter-BridgeID $tap $rows) -ne $idTap -or (Adapter-BridgeID $vm $rows) -ne $idVm){throw 'Adapter list changed.'}
$before=@(Get-NetAdapter -IncludeHidden | ForEach-Object { [string]$_.InterfaceGuid })
$created=$null;$attempted=$false;$media=@()
try {
    $attempted=$true
    # Modern Windows netsh help takes positional IDs. Named adapter= forms
    # documented in older examples may print a syntax error with exit 0.
    # GUID IDs keep the operation tied to the exact previously checked ports.
    & netsh.exe bridge create ([Guid]$tap.InterfaceGuid).ToString('B') ([Guid]$vm.InterfaceGuid).ToString('B')
    if($LASTEXITCODE -ne 0){throw 'Windows did not create the dedicated bridge.'}
    $new=@()
    for($i=0;$i -lt 40;$i++){
        $guids=@(Read-BridgeGuids)
        $new=@(Get-NetAdapter -IncludeHidden | Where-Object { [string]$_.InterfaceGuid -notin $before -and $_.InterfaceDescription -match 'bridge|multiplexor' })
        if($guids.Count -eq 1 -and $new.Count -eq 1){$created=$guids[0];break}
        Start-Sleep -Milliseconds 500
    }
    if(-not $created){
        & netsh.exe bridge list | Out-Host
        & netsh.exe bridge show adapter | Out-Host
        Get-NetAdapter -IncludeHidden | Select-Object Name,InterfaceDescription,InterfaceGuid,Status | Format-Table | Out-Host
        throw 'Cannot uniquely identify the new Windows bridge.'
    }
    # Verify exactly the two chosen ports using the system bridge inventory,
    # not a guessed NDIS binding component ID. No uplink may be a member.
    $expected=@(([Guid]$tap.InterfaceGuid).ToString('D'),([Guid]$vm.InterfaceGuid).ToString('D'))
    $members=@()
    $retryCount=0
    for($i=0;$i -lt 30;$i++){
        $allPorts=@(Get-MeshLinkBridgePorts)
        $members=@($allPorts | Where-Object member)
        if(@($members | Where-Object {$_.guid -notin $expected}).Count){throw 'Unexpected adapter joined the Windows bridge'}
        if($members.Count -eq 2){break}
        # Windows can create the bridge and add the first port, then fail
        # the second add while NDIS restarts/binds the bridge. Retry only
        # the exact missing dedicated port after the new bridge settles.
        if($i -in @(6,14,22) -and $members.Count -eq 1 -and $retryCount -lt 3){
            $guids=@(Read-BridgeGuids)
            if($guids.Count -ne 1 -or $guids[0] -ne $created){throw 'Bridge identity changed before retry'}
            $missing=@($allPorts | Where-Object {$_.guid -in $expected -and -not $_.member -and $_.eligible})
            if($missing.Count -eq 1){
                $nic=if($missing[0].guid -eq ([Guid]$tap.InterfaceGuid).ToString('D')){Exact-Nic $tapName}else{Exact-Nic $vmName}
                if(([Guid]$nic.InterfaceGuid).ToString('D') -ne $missing[0].guid){throw 'Missing adapter identity changed'}
                $null=Assert-Isolated $nic ($nic.Name -ceq $vmName)
                & netsh.exe bridge add ([Guid]$missing[0].guid).ToString('B') to $created
                $retryCount++
                if($LASTEXITCODE -ne 0){Write-Warning 'Windows rejected the dedicated port retry; checking membership again.'}
            }
        }
        Start-Sleep -Milliseconds 500
    }
    if($members.Count -ne 2 -or @($members | Where-Object {$_.guid -notin $expected}).Count){
        & netsh.exe bridge show adapter | Out-Host
        throw 'Unexpected Windows bridge membership'
    }
    $new=$new[0];Rename-NetAdapter -InputObject $new -NewName $bridgeName
    $bridge=Exact-Nic $bridgeName
    if($bridge.InterfaceGuid -ne $new.InterfaceGuid){throw 'Bridge adapter identity changed.'}
    # Creating the bridge rebinds NDIS and drops even previously-open TAP
    # links. Re-open the exact dedicated TAP(s) after membership stabilizes.
    # A VM port backed by a TAP (e.g. the isolated CI VM emulator) also needs
    # media activation; normal VMware/Hyper-V ports use their own link.
    $media+=@(Open-MeshLinkTapMedia $tapName ([Guid]$tap.InterfaceGuid))
    if($vm.InterfaceDescription -like '*TAP-Windows*'){$media+=@(Open-MeshLinkTapMedia $vmName $VmAdapterGuid)}
    for($i=0;$i -lt 40;$i++){
        $bridge=Exact-Nic $bridgeName
        if(([Guid]$bridge.InterfaceGuid) -ne ([Guid]$created)){throw 'Bridge identity changed after media activation'}
        if($bridge.Status -eq 'Up'){break}
        Start-Sleep -Milliseconds 500
    }
    if($bridge.Status -ne 'Up'){throw 'Dedicated bridge media did not become connected after TAP activation'}
    $index=$bridge.InterfaceIndex
    # The new bridge can inherit DHCP in PersistentStore even after
    # Set-NetIPInterface disables it in ActiveStore. Set address and DHCP
    # together using the Windows IPv4 configuration API exposed by netsh.
    $current=@(Get-NetIPAddress -InterfaceIndex $index -AddressFamily IPv4 -PolicyStore ActiveStore -ErrorAction SilentlyContinue | Where-Object IPAddress -notlike '169.254.*')
    if($current | Where-Object { $_.IPAddress -ne $HostIPv4.IPAddressToString -or $_.PrefixLength -ne $PrefixLength }){throw 'Unexpected bridge IPv4 configuration.'}
    $maskNumber=[uint64]4294967296-$size
    $mask=((24,16,8,0 | ForEach-Object { ($maskNumber -shr $_) -band 255 }) -join '.')
    foreach($store in @('persistent','active')){
        & netsh.exe interface ipv4 set address "name=$($bridge.Name)" source=static "address=$($HostIPv4.IPAddressToString)" "mask=$mask" gateway=none "store=$store"
        if($LASTEXITCODE -ne 0){throw "Could not set static bridge IPv4 policy ($store)"}
    }
    # Windows 11 can report success for one store while the other still
    # retains the DHCP policy. Set both explicitly and check the actual IP.
    foreach($store in @('PersistentStore','ActiveStore')){
        $policy=Get-NetIPInterface -InterfaceIndex $index -AddressFamily IPv4 -PolicyStore $store -ErrorAction SilentlyContinue
        if($policy -and $policy.Dhcp -ne 'Disabled'){
            Set-NetIPInterface -InterfaceIndex $index -AddressFamily IPv4 -PolicyStore $store -Dhcp Disabled
        }
    }
    if(-not(Get-NetIPAddress -InterfaceIndex $index -AddressFamily IPv4 -IPAddress $HostIPv4.IPAddressToString -PolicyStore ActiveStore -ErrorAction SilentlyContinue)){
        New-NetIPAddress -InterfaceIndex $index -AddressFamily IPv4 -IPAddress $HostIPv4.IPAddressToString -PrefixLength $PrefixLength -PolicyStore ActiveStore | Out-Null
    }
    if(Get-NetIPInterface -InterfaceIndex $index -AddressFamily IPv6 -ErrorAction SilentlyContinue){Set-NetIPInterface -InterfaceIndex $index -AddressFamily IPv6 -RouterDiscovery Disabled}
    Set-DnsClientServerAddress -InterfaceIndex $index -ResetServerAddresses
    $ready=$false
    for($i=0;$i -lt 20;$i++){
        $ipif=Get-NetIPInterface -InterfaceIndex $index -AddressFamily IPv4 -PolicyStore ActiveStore
        $ip=@(Get-NetIPAddress -InterfaceIndex $index -AddressFamily IPv4 -PolicyStore ActiveStore -ErrorAction SilentlyContinue | Where-Object IPAddress -notlike '169.254.*')
        if($ipif.Dhcp -eq 'Disabled' -and $ip.Count -eq 1 -and $ip[0].IPAddress -eq $HostIPv4.IPAddressToString -and $ip[0].PrefixLength -eq $PrefixLength -and $ip[0].AddressState -eq 'Preferred'){$ready=$true;break}
        Start-Sleep -Milliseconds 500
    }
    if(-not $ready){
        Get-NetAdapter -IncludeHidden | Where-Object {$_.InterfaceGuid -in @($tap.InterfaceGuid,$vm.InterfaceGuid,$bridge.InterfaceGuid)} | Format-Table Name,InterfaceDescription,Status,InterfaceIndex,InterfaceGuid | Out-Host
        foreach($store in @('ActiveStore','PersistentStore')){
            Write-Host "Bridge IP policy ($store):"
            Get-NetIPInterface -InterfaceIndex $index -AddressFamily IPv4 -PolicyStore $store -ErrorAction SilentlyContinue | Format-Table InterfaceAlias,InterfaceIndex,AddressFamily,Dhcp,ConnectionState | Out-Host
            Get-NetIPAddress -InterfaceIndex $index -AddressFamily IPv4 -PolicyStore $store -ErrorAction SilentlyContinue | Format-Table IPAddress,PrefixLength,AddressState,PrefixOrigin | Out-Host
        }
        & netsh.exe interface ipv4 show config "name=$($bridge.Name)" | Out-Host
        throw 'Static bridge address or DHCP disable was not confirmed'
    }
    if(Get-NetRoute -InterfaceIndex $index -PolicyStore ActiveStore -ErrorAction SilentlyContinue | Where-Object DestinationPrefix -in @('0.0.0.0/0','0.0.0.0/1','128.0.0.0/1','::/0','::/1','8000::/1')){throw 'Unexpected default route on bridge.'}
    Write-Host "Dedicated bridge $bridgeName ready, GUID $created. Confirm the MeshLink host preflight before creating a room."
}catch{
    foreach($h in $media){if($h){$h.Dispose()}};$media=@()
    # Only destroy a uniquely identified bridge that we caused to appear. If
    # identity is ambiguous, leave it for a human rather than guess.
    if($attempted -and -not $created){
        try {
            $fresh=@(Read-BridgeGuids)
            $expected=@(([Guid]$tap.InterfaceGuid).ToString('D'),([Guid]$vm.InterfaceGuid).ToString('D'))
            $bound=@(Get-MeshLinkBridgePorts | Where-Object member)
            if($fresh.Count -eq 1 -and $bound.Count -eq 2 -and @($bound | Where-Object {$_.guid -notin $expected}).Count -eq 0){$created=$fresh[0]}
        }catch{}
    }
    if($created){
        # A concurrent administrator could have added an unrelated port;
        # never destroy such a bridge as part of automatic rollback.
        $rollbackSafe=$false
        try{
            $fresh=@(Read-BridgeGuids)
            $bound=@(Get-MeshLinkBridgePorts | Where-Object member)
            $expected=@(([Guid]$tap.InterfaceGuid).ToString('D'),([Guid]$vm.InterfaceGuid).ToString('D'))
            $rollbackSafe=($fresh.Count -eq 1 -and $fresh[0] -eq $created -and @($bound | Where-Object {$_.guid -notin $expected}).Count -eq 0)
        }catch{}
        if(-not $rollbackSafe){Write-Warning 'Automatic rollback refused because the bridge or membership changed; inspect it manually.';throw}
        & netsh.exe bridge destroy $created
        if($LASTEXITCODE -eq 0){
            # Only restore the original address to the same VM port if lost.
            $a=Exact-Nic $vmName
            if(([Guid]$a.InterfaceGuid) -eq $VmAdapterGuid){
                foreach($ip in $prior){
                    if(-not(Get-NetIPAddress -InterfaceIndex $a.InterfaceIndex -IPAddress $ip.IPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue)){
                        New-NetIPAddress -InterfaceIndex $a.InterfaceIndex -IPAddress $ip.IPAddress -PrefixLength $ip.PrefixLength | Out-Null
                    }
                }
            }
        }else{Write-Warning "Unable to roll back created bridge $created; use Network Connections to remove it."}
    }elseif($attempted){Write-Warning 'Bridge identity could not be established; inspect Network Connections, do not delete any unrelated bridge.'}
    throw
}finally{
    foreach($h in $media){if($h){$h.Dispose()}}
}
