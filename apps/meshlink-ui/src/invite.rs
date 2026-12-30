//! Windows URL launch handoff. The first UI owns the agent; subsequent URL launches
//! queue a validated invite for that UI rather than starting/stopping a second agent.
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration,SystemTime,UNIX_EPOCH};
use std::hash::{Hash,Hasher};
use tauri::{Manager,AppHandle,State};
const MAX_INVITE:usize=8192;

pub fn parse_args(args:&[String])->Option<String>{
    let value=args.windows(2).find(|w|w[0]=="--invite").map(|w|w[1].as_str())
        .or_else(||args.get(1).map(String::as_str).filter(|a|a.starts_with("meshlink://")))?;
    validate(value).then(||value.to_string())
}
fn validate(v:&str)->bool{
    if v.is_empty()||v.len()>MAX_INVITE||!v.bytes().all(|b|b.is_ascii_graphic()){return false;}
    if let Some(code)=v.strip_prefix("meshlink://room/").or_else(||v.starts_with("ML2-").then_some(v)){
        return code.starts_with("ML2-")&&code.len()>4&&code[4..].bytes().all(|b|b.is_ascii_alphanumeric()||b==b'-'||b==b'_');
    }
    !v.starts_with("meshlink://")||v.starts_with("meshlink://invite/")
}
fn inbox_dir()->PathBuf{
    let base=std::env::var_os("LOCALAPPDATA").map(PathBuf::from).unwrap_or_else(std::env::temp_dir);
    let mut h=std::collections::hash_map::DefaultHasher::new();
    base.hash(&mut h);std::env::var_os("MESHLINK_PIPE_NAME").hash(&mut h);
    base.join("MeshLink").join("ui-invites").join(format!("{:016x}",h.finish()))
}
#[cfg(windows)]
mod native{
    use std::ffi::c_void;
    #[link(name="kernel32")]
    extern "system"{
        fn CreateMutexExW(attributes:*mut c_void,name:*const u16,flags:u32,desired_access:u32)->*mut c_void;
        fn GetLastError()->u32;
        fn CloseHandle(handle:*mut c_void)->i32;
    }
    pub struct Guard(*mut c_void);
    impl Drop for Guard{fn drop(&mut self){unsafe{CloseHandle(self.0);}}}
    pub fn acquire(name:&str)->std::io::Result<(Guard,bool)>{
        let wide:Vec<_>=name.encode_utf16().chain(std::iter::once(0)).collect();
        // Keep a handle only (no ownership). SYNCHRONIZE is sufficient and permits
        // a same-user non-elevated URL launch to detect the elevated UI mutex.
        const SYNCHRONIZE:u32=0x0010_0000;
        let handle=unsafe{CreateMutexExW(std::ptr::null_mut(),wide.as_ptr(),0,SYNCHRONIZE)};
        let err=unsafe{GetLastError()};
        if handle.is_null(){return Err(std::io::Error::from_raw_os_error(err as i32));}
        Ok((Guard(handle),err!=183))
    }
}
#[cfg(not(windows))]
mod native{
    pub struct Guard;
    pub fn acquire(_:&str)->std::io::Result<(Guard,bool)>{Ok((Guard,true))}
}
pub struct Instance{_guard:native::Guard,inbox:Option<InviteInbox>}
impl Instance{pub fn take_inbox(&mut self)->InviteInbox{self.inbox.take().expect("inbox taken once")}}
pub fn start(initial:Option<String>)->std::io::Result<Option<Instance>>{
    let dir=inbox_dir();
    let name=format!("Local\\MeshLinkUI-{}",dir.file_name().unwrap_or_default().to_string_lossy());
    let (guard,primary)=native::acquire(&name)?;
    if primary{return Ok(Some(Instance{_guard:guard,inbox:Some(InviteInbox{dir,initial:Mutex::new(initial)})}));}
    if let Some(value)=initial{enqueue(&dir,&value)?;}
    Ok(None)
}
fn enqueue(dir:&std::path::Path,value:&str)->std::io::Result<()>{
    if !validate(value){return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput,"invalid invite"));}
    std::fs::create_dir_all(dir)?;
    let now=SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos();
    let temp=dir.join(format!("{}-{now}.tmp",std::process::id()));
    let final_path=temp.with_extension("ready");
    {
        use std::io::Write;
        let mut f=std::fs::OpenOptions::new().write(true).create_new(true).open(&temp)?;
        f.write_all(value.as_bytes())?;f.sync_all()?;
    }
    if let Err(e)=std::fs::rename(&temp,&final_path){let _=std::fs::remove_file(temp);return Err(e);}
    Ok(())
}
pub struct InviteInbox{dir:PathBuf,initial:Mutex<Option<String>>}
impl InviteInbox{
    fn take(&self)->Option<String>{
        if let Some(value)=self.initial.lock().unwrap().take(){return Some(value);}
        let mut entries:Vec<_>=std::fs::read_dir(&self.dir).ok()?.flatten().collect();
        entries.sort_by_key(|e|e.file_name());
        for entry in entries{
            let path=entry.path();
            let ext=path.extension().and_then(|x|x.to_str());
            if !matches!(ext,Some("ready")|Some("tmp")){continue;}
            if !entry.file_type().ok().is_some_and(|t|t.is_file()){continue;}
            let Ok(meta)=entry.metadata()else{continue;};
            let fresh=meta.modified().ok().and_then(|t|t.elapsed().ok()).is_some_and(|age|age<Duration::from_secs(120));
            if !fresh{let _=std::fs::remove_file(&path);continue;}
            if ext!=Some("ready"){continue;}
            let value=if meta.len()<=MAX_INVITE as u64{std::fs::read_to_string(&path).ok()}else{None};
            // One-time delivery; the invite is not retained in logs or permanent settings.
            if std::fs::remove_file(&path).is_err(){continue;}
            if let Some(v)=value.filter(|v|validate(v)){return Some(v);}
        }
        None
    }
}
#[tauri::command]
pub fn take_pending_invite(app:AppHandle,inbox:State<'_,InviteInbox>)->Option<String>{
    let value=inbox.take();
    if value.is_some(){if let Some(window)=app.get_webview_window("main"){let _=window.show();let _=window.unminimize();let _=window.set_focus();}}
    value
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test]fn room_and_friend_args_are_distinguished(){
        assert_eq!(parse_args(&["MeshLink.exe".into(),"meshlink://room/ML2-test_123".into()]).as_deref(),Some("meshlink://room/ML2-test_123"));
        assert!(parse_args(&["MeshLink.exe".into(),"meshlink://room/ML2-bad?x".into()]).is_none());
        assert_eq!(parse_args(&["MeshLink.exe".into(),"--invite".into(),"friend-token".into()]).as_deref(),Some("friend-token"));
    }
    #[cfg(windows)]
    #[test]fn second_instance_sees_existing_ui_mutex(){
        let name=format!("Local\\MeshLinkUITest-{}",std::process::id());
        let (_first,primary)=native::acquire(&name).unwrap();
        assert!(primary);
        let (_second,primary)=native::acquire(&name).unwrap();
        assert!(!primary);
    }
    #[test]fn secondary_launch_inbox_is_consumed_once(){
        let dir=std::env::temp_dir().join(format!("meshlink-inbox-test-{}",std::process::id()));let _=std::fs::remove_dir_all(&dir);
        enqueue(&dir,"meshlink://room/ML2-test").unwrap();
        let box_=InviteInbox{dir:dir.clone(),initial:Mutex::new(None)};
        assert_eq!(box_.take().as_deref(),Some("meshlink://room/ML2-test"));assert!(box_.take().is_none());let _=std::fs::remove_dir_all(dir);
    }
}
