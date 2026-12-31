//! Bounded, per-attempt connection trace. No invitation codes, keys or payloads.
use serde::Serialize;
use std::collections::{HashMap,VecDeque};
use std::io::Write;
use std::path::PathBuf;
use std::sync::{Arc,Mutex,atomic::{AtomicU64,Ordering}};
use std::time::{Duration,Instant,SystemTime,UNIX_EPOCH};
const MAX_EVENTS:usize=160;
const MAX_MESSAGE_CHARS:usize=900;
const MAX_FILE:u64=4*1024*1024;
static SERIAL:AtomicU64=AtomicU64::new(1);
static DISK:Mutex<()>=Mutex::new(());

#[derive(Clone,Debug,Serialize)]
pub(super) struct Entry{
    pub time_ms:u64,
    pub elapsed_ms:u64,
    pub level:&'static str,
    pub code:&'static str,
    pub message:String,
}
#[derive(Clone,Debug,Serialize)]
pub(super) struct Snapshot{
    pub attempt_id:String,
    pub role:&'static str,
    pub phase:&'static str,
    pub elapsed_ms:u64,
    pub events:Vec<Entry>,
    pub dropped:u64,
    pub disk_error:Option<String>,
}
#[derive(Clone)]
pub(super) struct Trace(Arc<Inner>);
struct Inner{ id:String,role:&'static str,start:Instant,dir:Option<PathBuf>,state:Mutex<State> }
struct State{phase:&'static str,events:VecDeque<Entry>,dropped:u64,throttle:HashMap<String,Instant>,disk_error:Option<String>,closed:Option<u64>}
fn now_ms()->u64{SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis() as u64}
fn clean(s:&str)->String{
    // Never print invite/link strings, even if a remotely supplied error accidentally contains one.
    let sanitized=s.split_whitespace().map(|w|if w.contains("ML2-")||w.contains("meshlink://"){"[邀请链接已隐藏]"}else{w})
        .collect::<Vec<_>>().join(" ");
    let mut chars=sanitized.chars().filter(|c|!c.is_control());
    let mut result:String=chars.by_ref().take(MAX_MESSAGE_CHARS).collect();
    if chars.next().is_some(){result.push_str("…[本条日志已截断]");}
    result
}
impl Trace {
    pub fn new(role:&'static str)->Self{
        Self(Arc::new(Inner{id:format!("{}-{}-{}",now_ms(),std::process::id(),SERIAL.fetch_add(1,Ordering::Relaxed)),role,start:Instant::now(),
            dir:std::env::var_os("MESHLINK_ROOM_LOG_DIR").map(PathBuf::from),
            state:Mutex::new(State{phase:"准备网络",events:VecDeque::new(),dropped:0,throttle:HashMap::new(),disk_error:None,closed:None})}))
    }
    pub fn phase(&self,phase:&'static str){
        let mut state=self.0.state.lock().unwrap_or_else(|e|e.into_inner());
        if state.closed.is_none(){state.phase=phase;}
    }
    pub fn finish(&self,phase:&'static str){
        let mut state=self.0.state.lock().unwrap_or_else(|e|e.into_inner());
        state.phase=phase;state.closed=Some(self.0.start.elapsed().as_millis() as u64);
    }
    pub fn info(&self,code:&'static str,message:impl AsRef<str>){self.record("INFO",code,message.as_ref(),None);}
    pub fn warn(&self,code:&'static str,message:impl AsRef<str>){self.record("WARN",code,message.as_ref(),None);}
    pub fn error(&self,code:&'static str,message:impl AsRef<str>){self.record("ERROR",code,message.as_ref(),None);}
    pub fn limited(&self,level:&'static str,code:&'static str,scope:&str,message:impl AsRef<str>){
        self.record(level,code,message.as_ref(),Some(scope));
    }
    fn record(&self,level:&'static str,code:&'static str,message:&str,scope:Option<&str>){
        let mut state=self.0.state.lock().unwrap_or_else(|e|e.into_inner());
        if state.closed.is_some(){return;}
        if let Some(scope)=scope{
            let key=format!("{code}:{}",scope.chars().take(80).collect::<String>());
            let now=Instant::now();
            if state.throttle.get(&key).is_some_and(|t|now.duration_since(*t)<Duration::from_secs(5)){return;}
            if state.throttle.len()>=256{state.throttle.retain(|_,t|now.duration_since(*t)<Duration::from_secs(5));}
            if state.throttle.len()<256{state.throttle.insert(key,now);}else{return;}
        }
        let entry=Entry{time_ms:now_ms(),elapsed_ms:self.0.start.elapsed().as_millis() as u64,level,code,message:clean(message)};
        if state.events.len()>=MAX_EVENTS{state.events.pop_front();state.dropped+=1;}
        state.events.push_back(entry.clone());
        if let Some(dir)=&self.0.dir{
            if let Err(e)=append(dir,&format!("{} +{}ms [{}] [{}] {} {} {}",entry.time_ms,entry.elapsed_ms,self.0.id,self.0.role,entry.level,entry.code,entry.message)){
                state.disk_error=Some(format!("连接日志写入失败：{e}"));
            }else{state.disk_error=None;}
        }
        match level{
            "ERROR"=>tracing::error!(target:"room_connection",attempt=%self.0.id,role=self.0.role,event=code,message=%entry.message),
            "WARN"=>tracing::warn!(target:"room_connection",attempt=%self.0.id,role=self.0.role,event=code,message=%entry.message),
            _=>tracing::info!(target:"room_connection",attempt=%self.0.id,role=self.0.role,event=code,message=%entry.message),
        }
    }
    pub fn snapshot(&self)->Snapshot{
        let state=self.0.state.lock().unwrap_or_else(|e|e.into_inner());
        Snapshot{attempt_id:self.0.id.clone(),role:self.0.role,phase:state.phase,elapsed_ms:state.closed.unwrap_or_else(||self.0.start.elapsed().as_millis() as u64),
            events:state.events.iter().cloned().collect(),dropped:state.dropped,disk_error:state.disk_error.clone()}
    }
}
fn append(dir:&std::path::Path,line:&str)->std::io::Result<()>{
    let _guard=DISK.lock().unwrap_or_else(|e|e.into_inner());
    std::fs::create_dir_all(dir)?;
    let path=dir.join("room-connection.log");
    if std::fs::metadata(&path).is_ok_and(|m|m.len()>=MAX_FILE){
        let backup=dir.join("room-connection.1.log");
        if backup.exists(){std::fs::remove_file(&backup)?;}
        std::fs::rename(&path,backup)?;
    }
    let mut f=std::fs::OpenOptions::new().create(true).append(true).open(path)?;
    writeln!(f,"{line}")
}
pub(super) fn peer_ref(id:&str)->String{id.chars().take(12).collect()}
#[cfg(test)]
mod tests{
    use super::*;
    #[test]fn trace_is_bounded_redacted_and_retains_terminal_state(){
        let t=Trace::new("client");
        for i in 0..MAX_EVENTS+10{t.info("STEP",format!("step {i}"));}
        t.warn("TEST","invalid ML2-secret-token meshlink://room/12345678");
        t.finish("连接失败");
        let s=t.snapshot();
        assert_eq!(s.events.len(),MAX_EVENTS);
        assert_eq!(s.dropped,11);
        assert_eq!(s.phase,"连接失败");
        assert!(!s.events.last().unwrap().message.contains("ML2-secret"));
        t.info("LATE","late worker");assert_eq!(t.snapshot().events.last().unwrap().code,"TEST");
    }
    #[test]fn repetitive_events_are_throttled_without_hiding_different_peers(){
        let t=Trace::new("host");
        for _ in 0..10{t.limited("WARN","HS","peer-a","repeat");}
        t.limited("WARN","HS","peer-b","other");
        assert_eq!(t.snapshot().events.len(),2);
    }
}
