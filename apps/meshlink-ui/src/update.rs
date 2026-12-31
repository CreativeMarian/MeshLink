//! Official GitHub release updater. Checks automatically, installs only after
//! explicit consent and after verifying release version, artifact and digest.
use serde_json::{json,Value};
use std::process::{Command,Stdio};
use std::sync::atomic::{AtomicBool,Ordering};
use std::time::{Duration,Instant};
use std::io::Read;
use tauri::Manager;

const CURRENT:&str=env!("CARGO_PKG_VERSION");
const API:&str="https://api.github.com/repos/CreativeMarian/MeshLink/releases/latest";
static INSTALLING:AtomicBool=AtomicBool::new(false);
pub fn installing()->bool{INSTALLING.load(Ordering::Acquire)}
struct InstallGuard;
impl Drop for InstallGuard{fn drop(&mut self){INSTALLING.store(false,Ordering::Release);}}
fn version(s:&str)->Option<[u32;3]>{
    let raw=s.strip_prefix('v').unwrap_or(s);
    if raw.len()>32{return None;}
    let v:Vec<_>=raw.split('.').collect();
    if v.len()!=3||v.iter().any(|n|n.is_empty()||!n.bytes().all(|b|b.is_ascii_digit())||(n.len()>1&&n.starts_with('0'))){return None;}
    Some([v[0].parse().ok()?,v[1].parse().ok()?,v[2].parse().ok()?])
}
fn newer(s:&str)->bool{version(s).zip(version(CURRENT.split('-').next().unwrap_or(CURRENT))).is_some_and(|(a,b)|a>b||(a==b&&CURRENT.contains('-')))}
fn ps()->Command{
    let mut cmd=Command::new("powershell.exe");
    #[cfg(windows)]{use std::os::windows::process::CommandExt;cmd.creation_flags(0x0800_0000);}
    cmd.args(["-NoProfile","-NonInteractive","-Command"]);cmd
}
fn shell(script:&str,timeout:Duration,tag:Option<&str>)->Result<Value,String>{
    let mut cmd=ps();cmd.arg(format!("$ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue'; [Console]::OutputEncoding=[Text.Encoding]::UTF8; {script}"))
        .env("ML_RELEASE_API",API).stdout(Stdio::piped()).stderr(Stdio::piped());
    if let Some(tag)=tag{cmd.env("ML_RELEASE_TAG",tag);}
    let mut child=cmd.spawn().map_err(|e|e.to_string())?;
    let mut out=child.stdout.take().ok_or("无更新输出")?;let mut err=child.stderr.take().ok_or("无更新错误输出")?;
    let out=std::thread::spawn(move||{let mut b=Vec::new();let _=out.read_to_end(&mut b);b});
    let err=std::thread::spawn(move||{let mut b=Vec::new();let _=err.read_to_end(&mut b);b});
    let deadline=Instant::now()+timeout;let status=loop{match child.try_wait(){Ok(Some(s))=>break Some(s),Ok(None) if Instant::now()<deadline=>std::thread::sleep(Duration::from_millis(50)),_=>{let _=child.kill();let _=child.wait();break None;}}};
    let out=out.join().unwrap_or_default();let stderr=err.join().unwrap_or_default();
    if !status.is_some_and(|s|s.success()){return Err(format!("更新服务不可用或校验失败：{}",String::from_utf8_lossy(&stderr).chars().take(400).collect::<String>()));}
    serde_json::from_slice(&out).map_err(|e|format!("更新响应错误：{e}"))
}
const FETCH:&str=r#"
$r=Invoke-RestMethod -Uri $env:ML_RELEASE_API -Headers @{'User-Agent'='MeshLink-updater';'Accept'='application/vnd.github+json'} -TimeoutSec 15
if($r.draft -or $r.prerelease -or $r.tag_name -notmatch '^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$'){throw 'Invalid stable release'}
$name="MeshLink-$($r.tag_name)-Windows-x64-Setup.exe"
$asset=@($r.assets|Where-Object {$_.name -ceq $name})
$manifest=@($r.assets|Where-Object {$_.name -ceq 'SHA256SUMS.txt'})
if($asset.Count -ne 1 -or $manifest.Count -ne 1 -or $asset[0].size -lt 100000 -or $asset[0].size -gt 100MB -or $manifest[0].size -gt 64KB){throw 'Missing or invalid release assets'}
$base="https://github.com/CreativeMarian/MeshLink/releases/download/$($r.tag_name)/"
if($asset[0].browser_download_url -cne ($base+$name) -or $manifest[0].browser_download_url -cne ($base+'SHA256SUMS.txt')){throw 'Unexpected download URL'}
"#;
#[tauri::command]
pub async fn check_update()->Result<Value,String>{
    tauri::async_runtime::spawn_blocking(||{
        let r=shell(&format!("{FETCH} [PSCustomObject]@{{latest=[string]$r.tag_name}}|ConvertTo-Json -Compress"),Duration::from_secs(22),None)?;
        let latest=r["latest"].as_str().ok_or("缺少版本号")?;
        if version(latest).is_none(){return Err("正式版本号非法".into());}
        Ok(json!({"current":CURRENT,"latest":latest,"available":newer(latest)}))
    }).await.map_err(|e|e.to_string())?
}
/// Independent HTTPS service check; a successful health response is not a
/// room data path. WSS readiness and traffic are reported by the room Agent.
#[tauri::command]
pub async fn probe_managed_relay()->Result<Value,String>{
    tauri::async_runtime::spawn_blocking(||{
        let r=shell(r#"$sw=[Diagnostics.Stopwatch]::StartNew(); $r=Invoke-RestMethod -Uri 'https://meshlink-relay.dx19920210.workers.dev/health' -TimeoutSec 10; $sw.Stop(); [PSCustomObject]@{protocol=$r.protocol;version=$r.version;elapsed_ms=$sw.ElapsedMilliseconds}|ConvertTo-Json -Compress"#,Duration::from_secs(15),None)?;
        if r["protocol"].as_str()!=Some("MLR1-WSS")||r["version"].as_u64()!=Some(1){return Err("托管中继健康响应协议不匹配".into());}
        Ok(r)
    }).await.map_err(|e|e.to_string())?
}
async fn ensure_idle(app:&tauri::AppHandle)->Result<(),String>{
    let r=crate::ipc::ipc_request(app.state::<crate::ipc::IpcState>(),"GetRoomStatus".into(),None).await?;
    if !r.ok||r.data.as_ref().and_then(|v|v.get("active")).and_then(Value::as_bool)!=Some(false){return Err("请先退出活动房间并确认后台服务状态".into());}
    Ok(())
}
#[tauri::command]
pub async fn install_update(app:tauri::AppHandle,version:String)->Result<(),String>{
    if !newer(&version){return Err("只允许安装较新的正式版本".into());}
    if INSTALLING.swap(true,Ordering::AcqRel){return Err("已有更新任务".into());}
    let _guard=InstallGuard;
    if crate::ethernet_setup::busy(){return Err("网卡准备期间不能安装更新".into());}
    ensure_idle(&app).await?;
    let tag=format!("v{}",version.trim_start_matches('v'));
    let result=tauri::async_runtime::spawn_blocking(move||shell(&format!(r#"{FETCH}
if($r.tag_name -cne $env:ML_RELEASE_TAG){{throw 'Release changed; check again'}}
$dir=Join-Path $env:LOCALAPPDATA ("MeshLink\updates\"+[Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Force $dir|Out-Null
try {{
  $sumFile=Join-Path $dir 'SHA256SUMS.txt'
  Invoke-WebRequest -UseBasicParsing -Uri ($base+'SHA256SUMS.txt') -OutFile $sumFile -TimeoutSec 20 -MaximumRedirection 4
  if((Get-Item $sumFile).Length -ne $manifest[0].size){{throw 'Manifest size mismatch'}}
  $lines=@(Get-Content $sumFile|Where-Object {{$_ -match ('^[a-fA-F0-9]{{64}}  '+[regex]::Escape($name)+'$')}})
  if($lines.Count -ne 1){{throw 'Checksum missing or duplicated'}}
  $hash=$lines[0].Substring(0,64).ToLowerInvariant()
  $target=Join-Path $dir $name
  Invoke-WebRequest -UseBasicParsing -Uri ($base+$name) -OutFile $target -TimeoutSec 120 -MaximumRedirection 4
  if((Get-Item $target).Length -ne $asset[0].size -or (Get-FileHash $target -Algorithm SHA256).Hash.ToLowerInvariant() -cne $hash){{throw 'Installer checksum mismatch'}}
  [PSCustomObject]@{{path=$target;hash=$hash}}|ConvertTo-Json -Compress
}}catch{{Remove-Item $dir -Recurse -Force -ErrorAction SilentlyContinue;throw}}
"#),Duration::from_secs(155),Some(&tag))).await.map_err(|e|e.to_string())??;
    ensure_idle(&app).await?;
    let path=result["path"].as_str().ok_or("缺少已验证安装包")?;
    let hash=result["hash"].as_str().filter(|h|h.len()==64&&h.bytes().all(|b|b.is_ascii_hexdigit())).ok_or("缺少校验值")?;
    // The helper waits for the UI's orderly shutdown and checks the file again
    // immediately before running it. No arbitrary URL or command is accepted.
    ps().arg(r#"$ErrorActionPreference='Stop'; $p=Get-Process -Id ([int]$env:ML_UI_PID) -ErrorAction SilentlyContinue; if($p){$p|Wait-Process -Timeout 45 -ErrorAction Stop}; if((Get-FileHash -LiteralPath $env:ML_SETUP -Algorithm SHA256).Hash.ToLowerInvariant() -cne $env:ML_SHA){throw 'Installer changed'}; Start-Process -FilePath $env:ML_SETUP"#)
        .env("ML_SETUP",path).env("ML_SHA",hash).env("ML_UI_PID",std::process::id().to_string()).spawn().map_err(|e|e.to_string())?;
    app.exit(0);
    // Keep creation commands disabled while the UI exits.
    std::mem::forget(_guard);Ok(())
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test]fn stable_version_comparison(){assert!(newer("v99.1.0"));assert!(!newer("v0.0.1"));assert!(!newer("v999.0.0-beta"));assert!(version("v1.2.3;echo").is_none());assert!(version("v1.02.3").is_none());}
}
