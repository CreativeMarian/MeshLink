# Render the actual production UI with local, clearly labelled example IPC data.
param([string]$OutputDirectory = 'dist/readme-screenshots')
$ErrorActionPreference = 'Stop'
$root=(Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$source=Join-Path $root 'apps/meshlink-ui/ui'
$fixture=Get-Content (Join-Path $root 'apps/meshlink-ui/tests/browser-preview.js') -Raw
$fixture=$fixture.Split([string[]]@('  window.addEventListener("load",async()=>{'),[StringSplitOptions]::None)[0]
$fixture=$fixture.Replace('proxy_count:1','proxy_count:0,return_mode:"gateway"').Replace('path_switches:1,','path_switches:1,relay_enabled:true,relay_online:true,port_mapping:"自动探测",lan_gateway:{tcp_connected:8,udp_responses:32,echo_ok:4,echo_failed:0,to_lan_bytes:280120,from_lan_bytes:460182,last_success:"192.168.10.155"},').Replace('a.example:8883','broker.emqx.io:8883').Replace('b.example:8883','broker.hivemq.com:8883')
$edge=Join-Path ${env:ProgramFiles(x86)} 'Microsoft/Edge/Application/msedge.exe'
$out=[IO.Path]::GetFullPath([IO.Path]::Combine($root,$OutputDirectory))
New-Item -ItemType Directory -Force $out | Out-Null
$pages=@(
  @{name='home';action='show("home")';height=850},
  @{name='create-room';action='chooseMode("same");$("same-cidr").value="192.168.10.0/24";$("same-host").value="192.168.10.147"';height=1200},
  @{name='room';action='room=host;renderRoom(host);show("room")';height=1450},
  @{name='ethernet-room';action='room=l2Host;renderRoom(l2Host);show("room");$("room-l2-mac-body").closest("details").open=true';height=2100},
  @{name='guide';action='showGuide("overview")';height=1120},
  @{name='settings';action='show("settings")';height=960}
)
foreach($page in $pages){
  $tmp=Join-Path ([IO.Path]::GetTempPath()) ('meshlink-docs-'+[Guid]::NewGuid().ToString('N'))
  New-Item -ItemType Directory -Force $tmp | Out-Null
  try{
    Copy-Item (Join-Path $source '*') $tmp -Recurse
    $html=Join-Path $tmp 'index.html'
    $js=$fixture+'  window.addEventListener("load",()=>setTimeout(()=>{'+$page.action+'},350));'+[Environment]::NewLine+'})();'
    [IO.File]::WriteAllText((Join-Path $tmp 'screenshot-fixture.js'),$js,[Text.UTF8Encoding]::new($false))
    $text=[IO.File]::ReadAllText($html).Replace('<script src="app.js"></script>','<script src="screenshot-fixture.js"></script><script src="app.js"></script>')
    [IO.File]::WriteAllText($html,$text,[Text.UTF8Encoding]::new($false))
    $png=Join-Path $out ($page.name+'.png')
    $start=[Diagnostics.ProcessStartInfo]::new()
    $start.FileName=$edge
    $start.UseShellExecute=$false
    $start.RedirectStandardOutput=$true
    $start.RedirectStandardError=$true
    foreach($argument in @('--headless=new','--disable-gpu','--no-first-run','--disable-background-networking','--virtual-time-budget=2000',"--window-size=1440,$($page.height)","--user-data-dir=$(Join-Path $tmp 'profile')","--screenshot=$png",([Uri]::new($html)).AbsoluteUri)){$start.ArgumentList.Add($argument)}
    $proc=[Diagnostics.Process]::Start($start)
    $stdout=$proc.StandardOutput.ReadToEndAsync()
    $stderr=$proc.StandardError.ReadToEndAsync()
    if(-not $proc.WaitForExit(30000)){$proc.Kill($true);throw 'Edge screenshot timeout'}
    if($proc.ExitCode -ne 0 -or !(Test-Path $png) -or (Get-Item $png).Length -lt 10000){throw "Screenshot failed: $($page.name)"}
    $proc.Dispose()
  } finally {Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue}
}
