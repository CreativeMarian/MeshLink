//! Explicit, user-triggered native Ethernet preparation. No arbitrary commands,
//! URLs or scripts are accepted from the WebView, signaling, or room invite.
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, Ordering};
use tauri::Manager;

static BUSY: AtomicBool = AtomicBool::new(false);
pub(crate) fn busy() -> bool { BUSY.load(Ordering::Acquire) }
struct Guard;
impl Drop for Guard { fn drop(&mut self) { BUSY.store(false, Ordering::Release); } }

const TAP: &str = include_str!("../../../scripts/prepare-ethernet-tap.ps1");
const DRIVER: &str = include_str!("../../../scripts/install-ethernet-driver.ps1");
const BRIDGE_STATE: &str = include_str!("../../../scripts/ethernet-bridge-state.ps1");
const REMOVE_BRIDGE: &str = include_str!("../../../scripts/remove-ethernet-bridge.ps1");
const BRIDGE: &str = include_str!("../../../scripts/prepare-ethernet-bridge.ps1");

fn guid(value: &str) -> Result<String, String> {
    let v=value.strip_prefix('{').and_then(|s|s.strip_suffix('}')).unwrap_or(value);
    if v.len()!=36 || !v.bytes().enumerate().all(|(i,b)| if matches!(i,8|13|18|23) { b==b'-' } else { b.is_ascii_hexdigit() }) {
        return Err("专用 VM 网卡 GUID 无效".into());
    }
    Ok(v.to_ascii_lowercase())
}

fn bridge_params(cidr:&str, host:&str) -> Result<(Ipv4Addr,u8),String> {
    let (subnet,prefix)=cidr.split_once('/').ok_or("请输入完整的网段，例如 192.168.10.0/24")?;
    let subnet=subnet.parse::<Ipv4Addr>().map_err(|_|"网段无效")?;
    let prefix=prefix.parse::<u8>().map_err(|_|"前缀无效")?;
    let ip=host.parse::<Ipv4Addr>().map_err(|_|"房主 IPv4 无效")?;
    if !(16..=30).contains(&prefix) { return Err("专用网桥支持 /16 至 /30".into()); }
    let mask=u32::MAX << (32-prefix);
    let net=u32::from(subnet);
    let addr=u32::from(ip);
    let end=net|!mask;
    if net&mask!=net || addr&mask!=net || addr==net || addr==end ||
       !subnet.is_private() || !Ipv4Addr::from(end).is_private() {
        return Err("房主 IPv4 必须是该私有网段的可用主机地址".into());
    }
    Ok((ip,prefix))
}

async fn ensure_idle(app: &tauri::AppHandle) -> Result<(),String> {
    let r=crate::ipc::ipc_request(app.state::<crate::ipc::IpcState>(),"GetRoomStatus".into(),None).await?;
    if !r.ok || r.data.as_ref().and_then(|v|v.get("active")).and_then(serde_json::Value::as_bool)!=Some(false) {
        return Err("请先退出活动房间并确认后台服务状态".into());
    }
    Ok(())
}

#[cfg(windows)]
fn elevate(source:&str) -> Result<String,String> {
    use std::{io::{Read,Seek,SeekFrom},process::{Command,Stdio}};
    use std::os::windows::process::CommandExt;
    let base=std::env::var_os("LOCALAPPDATA").ok_or("无法定位用户日志目录")?;
    let logs=std::path::PathBuf::from(base).join("MeshLink").join("logs").join("ethernet");
    std::fs::create_dir_all(&logs).map_err(|e|e.to_string())?;
    let now=std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_err(|e|e.to_string())?.as_nanos();
    let dir=logs.join(format!("{}-{now}",std::process::id()));
    std::fs::create_dir(&dir).map_err(|e|e.to_string())?;
    let log=dir.join("setup.txt");
    let log_text=log.to_str().ok_or("日志路径无法编码")?.replace('\'',"''");
    // Code comes directly out of the packaged desktop binary, never a
    // mutable .ps1 next to the executable. Compress before encoding to stay
    // well within Windows process command-line limits.
    let inner=format!(r#"
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
$failed=$false
Start-Transcript -LiteralPath '{log_text}' -Force | Out-Null
try {{
{source}
}} catch {{
  Write-Error -ErrorAction Continue $_
  $failed=$true
}} finally {{ Stop-Transcript | Out-Null }}
if($failed){{exit 1}}
exit 0
"#);
    let outer=r#"
$ErrorActionPreference='Stop'
[Console]::OutputEncoding=[Text.Encoding]::UTF8
$mem=[IO.MemoryStream]::new()
$gzip=[IO.Compression.GZipStream]::new($mem,[IO.Compression.CompressionMode]::Compress,$true)
$bytes=[Text.Encoding]::UTF8.GetBytes($env:ML_ETHERNET_SOURCE)
$gzip.Write($bytes,0,$bytes.Length)
$gzip.Dispose()
$b64=[Convert]::ToBase64String($mem.ToArray())
$mem.Dispose()
$loader='$m=[IO.MemoryStream]::new([Convert]::FromBase64String('''+$b64+'''));$g=[IO.Compression.GZipStream]::new($m,[IO.Compression.CompressionMode]::Decompress);$r=[IO.StreamReader]::new($g,[Text.Encoding]::UTF8);$src=$r.ReadToEnd();$r.Dispose();& ([ScriptBlock]::Create($src))'
$encoded=[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($loader))
if($encoded.Length -gt 30000){throw 'Setup command exceeds the Windows limit'}
$ps=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$principal=[Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
$params=@{FilePath=$ps;ArgumentList=@('-NoProfile','-NonInteractive','-EncodedCommand',$encoded);Wait=$true;PassThru=$true;WindowStyle='Hidden'}
if(-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){$params.Verb='RunAs'}
$child=Start-Process @params
exit $child.ExitCode
"#;
    let ps=std::path::PathBuf::from(std::env::var_os("SystemRoot").ok_or("找不到 Windows 系统目录")?).join(r"System32\WindowsPowerShell\v1.0\powershell.exe");
    // Do not kill an elevated process during a Windows installer/network change.
    // Wait for the user to confirm/cancel UAC and for the helper to report exit.
    let result=Command::new(ps).creation_flags(0x0800_0000)
        .args(["-NoProfile","-NonInteractive","-Command",outer])
        .env("ML_ETHERNET_SOURCE",inner)
        .stdout(Stdio::piped()).stderr(Stdio::piped()).output().map_err(|e|e.to_string())?;
    if !result.status.success(){
        let mut tail=Vec::new();
        if let Ok(mut f)=std::fs::File::open(&log){
            let size=f.metadata().map(|m|m.len()).unwrap_or(0);
            let _=f.seek(SeekFrom::Start(size.saturating_sub(8192)));
            let _=f.take(8192).read_to_end(&mut tail);
        }
        let detail=if tail.is_empty(){String::from_utf8_lossy(&result.stderr).to_string()}else{String::from_utf8_lossy(&tail).to_string()};
        let end=detail.chars().rev().take(1800).collect::<Vec<_>>().into_iter().rev().collect::<String>();
        return Err(format!("准备未完成（如取消 UAC，可重试）。日志：{}\n{}",log.display(),end));
    }
    Ok(format!("准备操作完成；请重新检测网卡和房间连通性。日志：{}",log.display()))
}

#[cfg(not(windows))]
fn elevate(_: &str)->Result<String,String>{Err("二层准备目前仅支持 Windows x64".into())}

async fn execute(app:tauri::AppHandle,source:String)->Result<String,String>{
    if BUSY.swap(true,Ordering::AcqRel){return Err("已有网卡准备任务".into());}
    let _guard=Guard;
    if let Some(reason)=crate::update::room_gate(){return Err(reason.into());}
    ensure_idle(&app).await?;
    tauri::async_runtime::spawn_blocking(move||elevate(&source)).await.map_err(|e|e.to_string())?
}

#[tauri::command]
pub async fn prepare_ethernet_driver(app:tauri::AppHandle)->Result<String,String>{
    let source=format!("& {{\n{DRIVER}\n}} -PrepareScript {{\n{TAP}\n}} -Confirm:$false");
    execute(app,source).await
}

#[tauri::command]
pub async fn prepare_ethernet_bridge(app:tauri::AppHandle,vm_guid:String,cidr:String,host_ip:String)->Result<String,String>{
    let id=guid(&vm_guid)?;
    let (ip,prefix)=bridge_params(&cidr,&host_ip)?;
    let source=format!("& {{\n{BRIDGE}\n}} -VmAdapterGuid '{id}' -HostIPv4 '{ip}' -PrefixLength {prefix} -BridgeStateScript {{\n{BRIDGE_STATE}\n}} -Confirm:$false");
    execute(app,source).await
}

#[tauri::command]
pub async fn remove_ethernet_bridge(app:tauri::AppHandle,vm_guid:String,bridge_guid:String)->Result<String,String>{
    let vm=guid(&vm_guid)?;
    let bridge=guid(&bridge_guid)?;
    let source=format!("& {{\n{REMOVE_BRIDGE}\n}} -VmAdapterGuid '{vm}' -BridgeAdapterGuid '{bridge}' -BridgeStateScript {{\n{BRIDGE_STATE}\n}} -Confirm:$false");
    execute(app,source).await
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(windows)]
    #[test]
    #[ignore="Requires elevated isolated Windows runner"]
    fn native_setup_command_roundtrip(){
        let result=elevate("Write-Host 'MESHLINK_SETUP_TEST_MARKER'; throw 'MESHLINK_SETUP_EXPECTED_ERROR'");
        let error=result.expect_err("the child must propagate its failure");
        assert!(error.contains("MESHLINK_SETUP_EXPECTED_ERROR"),"{error}");
        assert!(elevate("Write-Host 'MESHLINK_SETUP_SUCCESS_MARKER'").is_ok());
    }
    #[test] fn bridge_parameters_are_typed_and_private(){
        assert_eq!(bridge_params("192.168.10.0/24","192.168.10.147").unwrap().1,24);
        for (c,h) in [("192.168.10.1/24","192.168.10.147"),("192.168.10.0/24","192.168.10.255"),("8.8.8.0/24","8.8.8.1"),("192.168.10.0/24","192.168.11.147"),("192.168.10.0/0","192.168.10.147")]{
            assert!(bridge_params(c,h).is_err());
        }
        assert!(guid("{01234567-89ab-cdef-0123-456789abcdef}").is_ok());
        assert!(guid("'; exit 0").is_err());
    }
}
