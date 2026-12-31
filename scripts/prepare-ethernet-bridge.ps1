# Experimental one-time bridge setup for a DEDICATED VM LAN.
# It never selects a NIC automatically. Rename the isolated VM network adapter
# "MeshLink VM LAN", configure it without gateway/DNS/DHCP, and pass its GUID.
# The resulting bridge persists between rooms. MeshLink only opens/closes TAP.
[CmdletBinding(SupportsShouldProcess=$true,ConfirmImpact='High')]
param(
    [Parameter(Mandatory)][Guid]$VmAdapterGuid,
    [Parameter(Mandatory)][System.Net.IPAddress]$HostIPv4,
    [Parameter(Mandatory)][ValidateRange(16,30)][int]$PrefixLength
)
$ErrorActionPreference='Stop'
$tapName='MeshLink Ethernet'; $vmName='MeshLink VM LAN'; $bridgeName='MeshLink Bridge'
$principal=[Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if(-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'Run in elevated PowerShell.'}
function IPNumber([System.Net.IPAddress]$ip){
    $b=$ip.GetAddressBytes()
    if($b.Length -ne 4){throw 'Use IPv4 only.'}
    [uint64]$b[0]*16777216+[uint64]$b[1]*65536+[uint64]$b[2]*256+[uint64]$b[3]
}
function SameNet([uint64]$a,[uint64]$b,[int]$p){
    $size=[Math]::Pow(2,32-$p); [Math]::Floor($a/$size) -eq [Math]::Floor($b/$size)
}
function Read-BridgeGuids {
    $out=@(& netsh.exe bridge list 2>&1)
    if($LASTEXITCODE -ne 0){throw 'This Windows build does not expose netsh bridge list. Use the manual GUI workflow.'}
    @([regex]::Matches(($out -join "`n"),'\{[0-9a-fA-F-]{36}\}') | ForEach-Object {$_.Value.ToLowerInvariant()} | Select-Object -Unique)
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
    if(Get-NetAdapterBinding -Name $a.Name -IncludeHidden -AllBindings | Where-Object { $_.ComponentID -eq 'ms_bridge' -and $_.Enabled }){throw "Already bridged: $($a.Name)"}
    $addresses=@(Get-NetIPAddress -InterfaceIndex $idx -AddressFamily IPv4 -PolicyStore ActiveStore -ErrorAction SilentlyContinue | Where-Object {$_.IPAddress -notlike '169.254.*'})
    if($addresses | Where-Object { -not $allowHostIP -or $_.IPAddress -ne $HostIPv4.IPAddressToString -or $_.PrefixLength -ne $PrefixLength }){throw "Unexpected static IPv4 on $($a.Name); existing addresses will not be overwritten"}
    $addresses
}
function Adapter-BridgeID($adapter,$rows){
    # Modern netsh outputs IfIndex, GUID, Adapter Name, and bridge flags.
    # Require the GUID AND exact reserved alias; never guess on legacy output.
    $escaped=[regex]::Escape([string]$adapter.Name)
    $found=@($rows | ForEach-Object {
        if(([string]$_) -match "^\s*(\d+)\s+(\{[0-9a-fA-F-]{36}\})\s+`"?$escaped`"?(?:\s{2,}|\s*$)"){
            if(([Guid]$Matches[2]) -eq ([Guid]$adapter.InterfaceGuid)){[int]$Matches[1]}
        }
    } | Select-Object -Unique)
    if($found.Count -ne 1){throw "Cannot determine netsh bridge adapter ID for $($adapter.Name); use Windows Network Connections manually."}
    $found[0]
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
$rows=@(& netsh.exe bridge show adapter 2>&1)
if($LASTEXITCODE -ne 0){throw 'netsh bridge show adapter is unsupported. Use the manual GUI workflow.'}
$idTap=Adapter-BridgeID $tap $rows; $idVm=Adapter-BridgeID $vm $rows
if($idTap -eq $idVm){throw 'Bridge adapter IDs are not unique.'}
if(-not $PSCmdlet.ShouldProcess("$tapName + $vmName","Create dedicated Windows Ethernet bridge for $HostIPv4/$PrefixLength")){return}
# Recheck the identities and route constraints after confirmation.
$tap2=Exact-Nic $tapName;$vm2=Exact-Nic $vmName
if($tap2.InterfaceGuid -ne $tap.InterfaceGuid -or $vm2.InterfaceGuid -ne $vm.InterfaceGuid){throw 'Adapter identity changed.'}
$null=Assert-Isolated $tap2 $false;$null=Assert-Isolated $vm2 $true
if(@(Read-BridgeGuids).Count -ne 0){throw 'Bridge created by another process; refusing to continue'}
$rows=@(& netsh.exe bridge show adapter 2>&1)
if($LASTEXITCODE -ne 0 -or (Adapter-BridgeID $tap $rows) -ne $idTap -or (Adapter-BridgeID $vm $rows) -ne $idVm){throw 'Adapter list changed.'}
$before=@(Get-NetAdapter -IncludeHidden | ForEach-Object { [string]$_.InterfaceGuid })
$created=$null;$attempted=$false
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
    # Require both originally selected ports to be bridge members.
    foreach($n in @($tapName,$vmName)){
      if(-not(Get-NetAdapterBinding -Name $n -AllBindings -IncludeHidden | Where-Object { $_.ComponentID -eq 'ms_bridge' -and $_.Enabled })){throw "Bridge membership not confirmed: $n"}
    }
    $new=$new[0];Rename-NetAdapter -InputObject $new -NewName $bridgeName
    $bridge=Exact-Nic $bridgeName
    if($bridge.InterfaceGuid -ne $new.InterfaceGuid){throw 'Bridge adapter identity changed.'}
    $index=$bridge.InterfaceIndex
    Set-NetIPInterface -InterfaceIndex $index -AddressFamily IPv4 -Dhcp Disabled
    if(Get-NetIPInterface -InterfaceIndex $index -AddressFamily IPv6 -ErrorAction SilentlyContinue){Set-NetIPInterface -InterfaceIndex $index -AddressFamily IPv6 -RouterDiscovery Disabled}
    Set-DnsClientServerAddress -InterfaceIndex $index -ResetServerAddresses
    $current=@(Get-NetIPAddress -InterfaceIndex $index -AddressFamily IPv4 -PolicyStore ActiveStore -ErrorAction SilentlyContinue | Where-Object IPAddress -notlike '169.254.*')
    if($current | Where-Object { $_.IPAddress -ne $HostIPv4.IPAddressToString -or $_.PrefixLength -ne $PrefixLength }){throw 'Unexpected bridge IPv4 configuration.'}
    if(-not $current){New-NetIPAddress -InterfaceIndex $index -IPAddress $HostIPv4.IPAddressToString -PrefixLength $PrefixLength | Out-Null}
    if(Get-NetRoute -InterfaceIndex $index -PolicyStore ActiveStore -ErrorAction SilentlyContinue | Where-Object DestinationPrefix -in @('0.0.0.0/0','0.0.0.0/1','128.0.0.0/1','::/0','::/1','8000::/1')){throw 'Unexpected default route on bridge.'}
    Write-Host "Dedicated bridge $bridgeName ready, GUID $created. Confirm the MeshLink host preflight before creating a room."
}catch{
    # Only destroy a uniquely identified bridge that we caused to appear. If
    # identity is ambiguous, leave it for a human rather than guess.
    if($attempted -and -not $created){
        try {
            $fresh=@(Read-BridgeGuids)
            $bound=@($tapName,$vmName | Where-Object {Get-NetAdapterBinding -Name $_ -AllBindings -IncludeHidden -ErrorAction SilentlyContinue | Where-Object {$_.ComponentID -eq 'ms_bridge' -and $_.Enabled}})
            if($fresh.Count -eq 1 -and $bound.Count -eq 2){$created=$fresh[0]}
        }catch{}
    }
    if($created){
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
}
