# Run from a CLIENT with an active room, against an authorized LAN service.
# Does not change network settings. Ctrl+C stops; every sample is persisted.
param(
    [Parameter(Mandatory=$true)][string]$TargetIpv4,
    [Parameter(Mandatory=$true)][ValidateRange(1,65535)][int]$Port,
    [ValidateRange(1,24)][int]$Hours=24,
    [ValidateRange(2,300)][int]$IntervalSeconds=15,
    [string]$OutputCsv="MeshLink-room-soak.csv"
)
$ErrorActionPreference='Stop'
$address=[Net.IPAddress]::Parse($TargetIpv4)
if($address.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork){throw 'Use an IPv4 target'}
if(Test-Path $OutputCsv){throw "Existing output; choose another path: $OutputCsv"}
$end=[DateTime]::UtcNow.AddHours($Hours)
Write-Host "Testing $TargetIpv4 port $Port until $($end.ToLocalTime()). CSV: $OutputCsv"
while([DateTime]::UtcNow -lt $end){
    $tcp=[Net.Sockets.TcpClient]::new()
    $sw=[Diagnostics.Stopwatch]::StartNew()
    $ok=$false;$detail=''
    try{
        $task=$tcp.ConnectAsync($address,$Port)
        if(!$task.Wait(2000)){$detail='TCP timeout'}else{$ok=$tcp.Connected}
    }catch{$detail=$_.Exception.GetBaseException().Message}
    finally{$sw.Stop();$tcp.Dispose()}
    $route=Find-NetRoute -RemoteIPAddress $TargetIpv4 -ErrorAction SilentlyContinue | Where-Object { $_.PSObject.Properties.Name -contains 'DestinationPrefix' } | Select-Object -First 1
    [pscustomobject]@{TimeUtc=[DateTime]::UtcNow.ToString('o');Target=$TargetIpv4;Port=$Port;TcpReachable=$ok;ElapsedMs=$sw.ElapsedMilliseconds;IfIndex=$route.InterfaceIndex;Prefix=$route.DestinationPrefix;NextHop=$route.NextHop;Error=$detail} | Export-Csv -LiteralPath $OutputCsv -NoTypeInformation -Encoding UTF8 -Append
    Start-Sleep -Seconds $IntervalSeconds
}
$rows=@(Import-Csv $OutputCsv);$success=@($rows|Where-Object TcpReachable -eq 'True').Count
Write-Host "Samples: $($rows.Count); successful: $success; failed: $($rows.Count-$success)"
