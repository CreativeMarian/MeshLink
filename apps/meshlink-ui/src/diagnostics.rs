//! Read-only Windows diagnostics; never modify a user's v2rayN rules.
use serde_json::{json,Value};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::process::{Command,Stdio};
use std::io::Read;
use std::time::{Duration,Instant};

fn address(value:&str)->Result<Ipv4Addr,String>{
    let ip=value.trim().parse::<Ipv4Addr>().map_err(|_|"请输入有效的服务器 IPv4")?;
    if !ip.is_private(){return Err("游戏诊断只检测私有局域网 IPv4".into());}
    Ok(ip)
}
fn powershell(script:&str)->Result<Value,String>{
    let mut cmd=Command::new("powershell.exe");
    #[cfg(windows)] {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    let mut child=cmd.args(["-NoProfile","-NonInteractive","-Command"])
        .arg(format!("$ErrorActionPreference='Stop'; [Console]::OutputEncoding=[System.Text.Encoding]::UTF8; {script}"))
        .stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().map_err(|e|e.to_string())?;
    let mut out=child.stdout.take().ok_or("无诊断输出")?;
    let mut err=child.stderr.take().ok_or("无诊断错误输出")?;
    let out=std::thread::spawn(move||{let mut b=Vec::new();let _=out.read_to_end(&mut b);b});
    let err=std::thread::spawn(move||{let mut b=Vec::new();let _=err.read_to_end(&mut b);b});
    let deadline=Instant::now()+Duration::from_secs(12);
    let status=loop{
        match child.try_wait(){
            Ok(Some(s))=>break Some(s),
            Ok(None) if Instant::now()<deadline=>std::thread::sleep(Duration::from_millis(25)),
            _=>{let _=child.kill();let _=child.wait();break None;}
        }
    };
    let stdout=out.join().unwrap_or_default();
    let stderr=err.join().unwrap_or_default();
    if !status.is_some_and(|s|s.success()){return Err(format!("Windows 路由查询失败：{}",String::from_utf8_lossy(&stderr)));}
    serde_json::from_slice(&stdout).map_err(|e|format!("路由查询结果格式错误：{e}"))
}
fn route(ip:Ipv4Addr)->Result<Value,String>{
    let script=format!(r#"
$r=@(Find-NetRoute -RemoteIPAddress '{ip}')
$best=$r | Where-Object {{ $_.DestinationPrefix }} | Select-Object -First 1
$src=$r | Where-Object {{ $_.IPAddress }} | Select-Object -First 1
if(-not $best){{throw 'No route'}}
$adapter=Get-NetAdapter -InterfaceIndex $best.InterfaceIndex -IncludeHidden -ErrorAction SilentlyContinue
$names=@(Get-NetAdapter -IncludeHidden -ErrorAction SilentlyContinue | Where-Object {{ $_.Status -eq 'Up' }} | ForEach-Object {{ "$($_.Name) | $($_.InterfaceDescription)" }})
$proxy=@(Get-Process -Name 'v2rayN','sing-box','xray','mihomo','clash','clash-meta' -ErrorAction SilentlyContinue | Select-Object -ExpandProperty ProcessName -Unique)
[PSCustomObject]@{{interface_alias=[string]$best.InterfaceAlias;interface_index=[int]$best.InterfaceIndex;description=[string]$adapter.InterfaceDescription;destination_prefix=[string]$best.DestinationPrefix;next_hop=[string]$best.NextHop;source_ip=[string]$src.IPAddress;active_adapters=$names;proxy_processes=$proxy}} | ConvertTo-Json -Compress -Depth 3
"#);
    let mut result=powershell(&script)?;
    let alias=result["interface_alias"].as_str().unwrap_or("").to_ascii_lowercase();
    let description=result["description"].as_str().unwrap_or("").to_ascii_lowercase();
    // Generic Wintun is NOT proof of a proxy: MeshLink also uses Wintun.
    let own=alias.starts_with("meshlink");
    let looks_tun=|s:&str|["v2ray","sing-box","mihomo","clash","wintun","tun","warp"].iter().any(|needle|s.contains(needle));
    let selected_proxy=!own&&(looks_tun(&alias)||looks_tun(&description));
    let tun_adapters:Vec<String>=result["active_adapters"].as_array().into_iter().flatten().filter_map(|x|x.as_str()).filter(|x|{
        let lower=x.to_ascii_lowercase();!lower.starts_with("meshlink")&&looks_tun(&lower)
    }).map(str::to_owned).collect();
    result["meshlink_route"]=json!(own);
    result["suspected_proxy_route"]=json!(selected_proxy);
    result["tun_adapters"]=json!(tun_adapters);
    Ok(result)
}
#[tauri::command]
pub async fn probe_game_route(address:String)->Result<Value,String>{
    let ip=self::address(&address)?;
    tauri::async_runtime::spawn_blocking(move||route(ip)).await.map_err(|e|e.to_string())?
}
#[tauri::command]
pub async fn probe_game_tcp(address:String,port:u16)->Result<Value,String>{
    let ip=self::address(&address)?;
    if port==0{return Err("端口必须为 1–65535".into());}
    tauri::async_runtime::spawn_blocking(move||{
        let start=Instant::now();
        let conn=TcpStream::connect_timeout(&SocketAddr::from((ip,port)),Duration::from_secs(5));
        match conn{
            Ok(stream)=>Ok(json!({"reachable":true,"elapsed_ms":start.elapsed().as_millis() as u64,"local_ip":stream.local_addr().ok().map(|a|a.ip())})),
            Err(e)=>Ok(json!({"reachable":false,"elapsed_ms":start.elapsed().as_millis() as u64,"error":e.to_string()})),
        }
    }).await.map_err(|e|e.to_string())?
}
#[cfg(test)]
mod tests{
    #[test]fn diagnostic_destination_is_typed_private_ipv4(){
        assert!(super::address("192.168.10.155").is_ok());
        assert!(super::address("8.8.8.8").is_err());
        assert!(super::address("192.168.10.155; Write-Host nope").is_err());
    }
}
