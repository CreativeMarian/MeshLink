//! Official stable-release updater. The native GUI gate blocks room creation
//! and joining until the first bounded check completes, or while an update is required.
use serde_json::{json,Value};
use std::process::{Command,Stdio};
use std::sync::atomic::{AtomicBool,Ordering};
use std::sync::{Mutex,OnceLock};
use std::path::PathBuf;
use std::time::{Duration,Instant};
use std::io::Read;
use tauri::Manager;

const CURRENT:&str=env!("CARGO_PKG_VERSION");
const API:&str="https://api.github.com/repos/CreativeMarian/MeshLink/releases/latest";
static INSTALLING:AtomicBool=AtomicBool::new(false);
static CHECKED:AtomicBool=AtomicBool::new(false);
static REQUIRED:OnceLock<Mutex<Option<String>>>=OnceLock::new();
fn update_dir()->Option<PathBuf>{std::env::var_os("LOCALAPPDATA").map(|p|PathBuf::from(p).join("MeshLink").join("updates"))}
fn read_required(dir:&std::path::Path)->Option<String>{
    let s=std::fs::read_to_string(dir.join("required-version.txt")).ok()?;
    let tag=s.trim();newer(tag).then(||tag.to_string())
}
fn required()->&'static Mutex<Option<String>>{
    REQUIRED.get_or_init(||Mutex::new(update_dir().as_deref().and_then(read_required)))
}
fn pending()->Option<String>{required().lock().unwrap_or_else(|e|e.into_inner()).clone()}
pub fn room_gate()->Option<&'static str>{
    if installing(){Some("正在安装正式版本，请等待升级完成")}
    else if pending().is_some(){Some("发现新的正式版本，升级后才能创建或加入房间")}
    else if !CHECKED.load(Ordering::Acquire){Some("正在检查正式版本，请稍候")}
    else{None}
}
fn record_latest(latest:&str){
    let mut state=required().lock().unwrap_or_else(|e|e.into_inner());
    *state=newer(latest).then(||latest.to_string());
    // Store only a successfully verified GitHub response. A failed later
    // request cannot clear a known minimum version, even after restarting.
    if let Some(dir)=update_dir(){
        if std::fs::create_dir_all(&dir).is_ok(){
            let tmp=dir.join("required-version.tmp");
            if std::fs::write(&tmp,latest).is_ok(){let _=std::fs::rename(tmp,dir.join("required-version.txt"));}
        }
    }
}
fn install_failure(tag:&str)->Option<String>{
    let dir=update_dir()?;
    let content=std::fs::read_to_string(dir.join("install-failed.txt")).ok()?;
    let (version,msg)=content.split_once('\n')?;
    (version.trim()==tag).then(||msg.trim().chars().take(500).collect())
}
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
    let result=tauri::async_runtime::spawn_blocking(||{
        let r=shell(&format!("{FETCH} [PSCustomObject]@{{latest=[string]$r.tag_name}}|ConvertTo-Json -Compress"),Duration::from_secs(22),None)?;
        let latest=r["latest"].as_str().ok_or("缺少版本号")?;
        if version(latest).is_none(){return Err("正式版本号非法".into());}
        record_latest(latest);
        Ok::<String,String>(latest.to_string())
    }).await;
    // Do not permanently prevent offline use when no newer official release
    // has ever been verified. A cached requirement, however, remains enforced.
    let (latest,error)=match result{
        Ok(Ok(tag))=>(Some(tag),None),
        Ok(Err(e))=>(pending(),Some(e)),
        Err(e)=>(pending(),Some(e.to_string())),
    };
    CHECKED.store(true,Ordering::Release);
    let required=pending();
    let failure=required.as_deref().and_then(install_failure);
    Ok(json!({"current":CURRENT,"latest":required.clone().or(latest),"available":required.is_some(),"error":error,"install_error":failure}))
}
/// Fixed destinations only; GitHub authentication and the final Star click
/// belong to the user's normal browser, never to the desktop app.
#[tauri::command]
pub fn open_github(page:String)->Result<(),String>{
    let url=match page.as_str(){
        "project"|"star"=>"https://github.com/CreativeMarian/MeshLink",
        "releases"=>"https://github.com/CreativeMarian/MeshLink/releases/latest",
        _=>return Err("未知 GitHub 页面".into()),
    };
    #[cfg(windows)]{Command::new("explorer.exe").arg(url).spawn().map_err(|e|e.to_string())?;Ok(())}
    #[cfg(not(windows))]{let _=url;Err("仅支持 Windows".into())}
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
    if !newer(&version)||pending().as_deref()!=Some(version.as_str()){return Err("请先检查并确认较新的正式版本".into());}
    if INSTALLING.swap(true,Ordering::AcqRel){return Err("已有更新任务".into());}
    let _guard=InstallGuard;
    if crate::ethernet_setup::busy(){return Err("网卡准备期间不能安装更新".into());}
    ensure_idle(&app).await?;
    let tag=format!("v{}",version.trim_start_matches('v'));
    let release_tag=tag.clone();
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
    // The helper waits for orderly UI/Agent shutdown, rechecks the digest,
    // upgrades the running installation directory and restarts the new UI.
    let exe=std::env::current_exe().map_err(|e|e.to_string())?;
    let dir=exe.parent().ok_or("找不到软件目录")?;
    let update_dir=update_dir().ok_or("找不到本机更新目录")?;
    let _=std::fs::remove_file(update_dir.join("install-failed.txt"));
    ps().arg(include_str!("update_handoff.ps1"))
        .env("ML_SETUP",path).env("ML_SHA",hash).env("ML_UI_PID",std::process::id().to_string())
        .env("ML_INSTALL_DIR",dir).env("ML_UI_EXE",&exe).env("ML_UPDATE_DIR",&update_dir)
        .env("ML_RELEASE_TAG",&release_tag).env_remove("ML_UPDATE_TEST_NO_LAUNCH")
        .spawn().map_err(|e|e.to_string())?;
    app.exit(0);
    // Keep creation commands disabled while the UI exits.
    std::mem::forget(_guard);Ok(())
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test]fn required_version_survives_restart_and_offline(){
        let dir=std::env::temp_dir().join(format!("meshlink-updater-cache-{}",std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        assert_eq!(read_required(&dir),None);
        std::fs::write(dir.join("required-version.txt"),"v99.1.0").unwrap();
        assert_eq!(read_required(&dir).as_deref(),Some("v99.1.0"));
        std::fs::write(dir.join("required-version.txt"),CURRENT).unwrap();
        assert_eq!(read_required(&dir),None);
        std::fs::write(dir.join("required-version.txt"),"v99.1.0-beta").unwrap();
        assert_eq!(read_required(&dir),None);
        std::fs::remove_dir_all(dir).unwrap();
    }
    #[test]fn stable_version_comparison(){assert!(newer("v99.1.0"));assert!(!newer("v0.0.1"));assert!(!newer("v999.0.0-beta"));assert!(version("v1.2.3;echo").is_none());assert!(version("v1.02.3").is_none());}
}
