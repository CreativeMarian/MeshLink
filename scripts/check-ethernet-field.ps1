# Read-only field acceptance for an active Ethernet room. Test only your own
# or authorized LAN service. No adapter, proxy, route or firewall changes.
param(
    [Parameter(Mandatory=$true)][string]$TargetIpv4,
    [ValidateRange(0,65535)][int]$Port=0,
    [ValidateSet('Host','Guest')][string]$Role='Guest',
    [ValidateRange(1,1440)][int]$Minutes=60,
    [ValidateRange(2,300)][int]$IntervalSeconds=15,
    [string]$OutputDirectory
)
$ErrorActionPreference='Stop'
$address=[Net.IPAddress]::Parse($TargetIpv4)
if($address.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork){throw 'Use an IPv4 target'}
if(!$OutputDirectory){$OutputDirectory="MeshLink-ethernet-field-$Role-$([DateTime]::UtcNow.ToString('yyyyMMddTHHmmssfffZ'))"}
if(Test-Path -LiteralPath $OutputDirectory){throw "Existing output; choose another path: $OutputDirectory"}
$folder=(New-Item -ItemType Directory -Path $OutputDirectory).FullName
$csv=Join-Path $folder 'samples.csv'
function Save-Snapshot([string]$Name){
    $adapters=@(Get-NetAdapter -IncludeHidden | Select-Object Name,InterfaceDescription,InterfaceIndex,InterfaceGuid,Status,LinkSpeed)
    $snapshot=[ordered]@{
        TimeUtc=[DateTime]::UtcNow.ToString('o')
        Role=$Role
        Target=$TargetIpv4
        Port=$Port
        Adapters=$adapters
        DefaultRoutes=@(Get-NetRoute -PolicyStore ActiveStore | Where-Object DestinationPrefix -in @('0.0.0.0/0','0.0.0.0/1','128.0.0.0/1','::/0','::/1','8000::/1') | Select-Object InterfaceIndex,InterfaceAlias,DestinationPrefix,NextHop,RouteMetric)
        Addresses=@(Get-NetIPAddress -PolicyStore ActiveStore | Select-Object InterfaceIndex,IPAddress,PrefixLength,AddressState)
        ProxyProcesses=@(Get-Process -Name 'v2rayN','sing-box','xray','mihomo','clash','clash-meta','clash-verge','nekoray','hiddify','warp-svc' -ErrorAction SilentlyContinue | Select-Object -ExpandProperty ProcessName -Unique)
    }
    $snapshot | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $folder "$Name.json") -Encoding UTF8
}
Save-Snapshot 'before'
$end=[DateTime]::UtcNow.AddMinutes($Minutes)
Write-Host "Testing $TargetIpv4 (TCP port $Port, 0=disabled) until $($end.ToLocalTime()); $folder"
try{
    while([DateTime]::UtcNow -lt $end){
        $ping=[Net.NetworkInformation.Ping]::new()
        $icmp='Error';$rtt=$null
        try{$reply=$ping.Send($address,1500);$icmp=[string]$reply.Status;if($reply.Status -eq 'Success'){$rtt=$reply.RoundtripTime}}
        catch{$icmp=$_.Exception.GetBaseException().Message}
        finally{$ping.Dispose()}
        $tcpReachable=$null;$tcpMs=$null;$tcpError=''
        if($Port){
            $tcp=[Net.Sockets.TcpClient]::new()
            $sw=[Diagnostics.Stopwatch]::StartNew();$tcpReachable=$false
            try{if($tcp.ConnectAsync($address,$Port).Wait(2000)){$tcpReachable=$tcp.Connected}else{$tcpError='TCP timeout'}}
            catch{$tcpError=$_.Exception.GetBaseException().Message}
            finally{$sw.Stop();$tcpMs=$sw.ElapsedMilliseconds;$tcp.Dispose()}
        }
        $route=Find-NetRoute -RemoteIPAddress $TargetIpv4 -ErrorAction SilentlyContinue | Where-Object {$_.PSObject.Properties.Name -contains 'DestinationPrefix'} | Select-Object -First 1
        [pscustomobject]@{TimeUtc=[DateTime]::UtcNow.ToString('o');Role=$Role;Target=$TargetIpv4;Icmp=$icmp;PingMs=$rtt;Port=$Port;TcpReachable=$tcpReachable;TcpMs=$tcpMs;IfIndex=$route.InterfaceIndex;Prefix=$route.DestinationPrefix;NextHop=$route.NextHop;TcpError=$tcpError} | Export-Csv -LiteralPath $csv -NoTypeInformation -Encoding UTF8 -Append
        Start-Sleep -Seconds $IntervalSeconds
    }
}finally{
    Save-Snapshot 'after'
    if(Test-Path -LiteralPath $csv){
        $rows=@(Import-Csv -LiteralPath $csv)
        $summary=[ordered]@{Samples=$rows.Count;IcmpSuccess=@($rows | Where-Object Icmp -eq 'Success').Count;TcpSuccess= if($Port){@($rows | Where-Object TcpReachable -eq 'True').Count}else{$null}}
        $summary | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $folder 'summary.json') -Encoding UTF8
        Write-Host "Results in $folder; ICMP and TCP are reported separately."
    }
}
