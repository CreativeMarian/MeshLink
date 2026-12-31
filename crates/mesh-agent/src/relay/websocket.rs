//! A WSS relay uses WinHTTP (Windows TLS trust and system proxy discovery).
//! The relay still carries only room protocol frames; it is never an IP gateway.
use super::{Frame,Node,Room};
use std::{io,sync::{atomic::{AtomicBool,Ordering},mpsc::{Receiver,SyncSender}},
    time::{Duration,Instant}};

pub(super) fn origin(address:&str)->Option<(&str,u16)>{
    let raw=address.strip_prefix("wss://")?.trim_end_matches('/');
    if raw.is_empty()||raw.len()>240||raw.bytes().any(|b|matches!(b,b'/'|b'?'|b'#'|b'@')) {return None;}
    let (host,port)=match raw.rsplit_once(':') {Some((h,p))=>(h,p.parse::<u16>().ok()?),None=>(raw,443)};
    if port==0||host.is_empty()||!host.split('.').all(|label|!label.is_empty()&&label.len()<=63&&label.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'-')&&!label.starts_with('-')&&!label.ends_with('-')){return None;}
    Some((host,port))
}
/// Production accepts only WSS origins. Plain WebSocket is compiled in only
/// for the Windows localhost regression fixture, never for a released client.
pub(super) fn config(address:&str)->Option<(&str,u16,bool)>{
    if let Some((host,port))=origin(address){return Some((host,port,true));}
    #[cfg(test)]
    if let Some(port)=address.strip_prefix("ws://127.0.0.1:").and_then(|p|p.parse::<u16>().ok()).filter(|p|*p>0){return Some(("127.0.0.1",port,false));}
    None
}
fn hex(bytes:&[u8])->String{bytes.iter().map(|b|format!("{b:02x}")).collect()}
fn path(room:&Room,node:&Node)->String{format!("/meshlink/v1/{}/{}",hex(room),hex(node))}
const MAX:usize=super::MAX_FRAME+8;
const READY:&[u8]=b"MLR1";
const PING:&[u8]=&[0];
fn encode(frame:&Frame)->io::Result<Vec<u8>>{
    if frame.1.is_empty()||frame.1.len()>super::MAX_FRAME{return Err(super::invalid());}
    let mut packet=Vec::with_capacity(8+frame.1.len());packet.extend_from_slice(&frame.0);packet.extend_from_slice(&frame.1);Ok(packet)
}
fn decode(packet:&[u8])->io::Result<Option<Frame>>{
    if packet==PING{return Ok(None);}
    if !(9..=MAX).contains(&packet.len()){return Err(super::invalid());}
    Ok(Some((packet[..8].try_into().unwrap(),packet[8..].to_vec())))
}
#[cfg(windows)]
mod win {
    use super::*;
    use std::{ffi::c_void,ptr::{null,null_mut}};
    type Raw=*mut c_void;
    const NO_PROXY:u32=1;const NAMED_PROXY:u32=3;const AUTOMATIC_PROXY:u32=4;
    const SECURE:u32=0x00800000;const UPGRADE:u32=114;
    const QUERY_STATUS_NUMBER:u32=19|0x20000000;
    const OPTION_DISABLE_FEATURE:u32=63;const DISABLE_REDIRECTS:u32=2;
    const BINARY_MESSAGE:u32=0;const BINARY_FRAGMENT:u32=1;const CLOSE:u32=4;
    #[link(name="winhttp")]
    extern "system"{
        fn WinHttpOpen(agent:*const u16,access:u32,proxy:*const u16,bypass:*const u16,flags:u32)->Raw;
        fn WinHttpConnect(session:Raw,server:*const u16,port:u16,reserved:u32)->Raw;
        fn WinHttpOpenRequest(connect:Raw,verb:*const u16,obj:*const u16,version:*const u16,referer:*const u16,accept:*const *const u16,flags:u32)->Raw;
        fn WinHttpSetTimeouts(handle:Raw,resolve:i32,connect:i32,send:i32,receive:i32)->i32;
        fn WinHttpSetOption(handle:Raw,option:u32,value:*const c_void,len:u32)->i32;
        fn WinHttpSendRequest(handle:Raw,headers:*const u16,header_len:u32,optional:Raw,optional_len:u32,total_len:u32,context:usize)->i32;
        fn WinHttpReceiveResponse(handle:Raw,reserved:Raw)->i32;
        fn WinHttpQueryHeaders(handle:Raw,level:u32,name:*const u16,buffer:Raw,len:*mut u32,index:*mut u32)->i32;
        fn WinHttpWebSocketCompleteUpgrade(handle:Raw,context:usize)->Raw;
        fn WinHttpWebSocketSend(handle:Raw,kind:u32,buf:*const c_void,len:u32)->u32;
        fn WinHttpWebSocketReceive(handle:Raw,buf:Raw,len:u32,read:*mut u32,kind:*mut u32)->u32;
        fn WinHttpWebSocketShutdown(handle:Raw,status:u16,reason:*const c_void,len:u32)->u32;
        fn WinHttpCloseHandle(handle:Raw)->i32;
    }
    fn wide(s:&str)->Vec<u16>{s.encode_utf16().chain([0]).collect()}
    // Each handle has one owner. WebSocket send and receive operations are
    // independent in WinHTTP; shutdown is performed only by the writer.
    struct Handle(usize);
    impl Handle{
        fn new(raw:Raw)->io::Result<Self>{if raw.is_null(){Err(io::Error::last_os_error())}else{Ok(Self(raw as usize))}}
        fn raw(&self)->Raw{self.0 as Raw}
    }
    impl Drop for Handle{fn drop(&mut self){unsafe{WinHttpCloseHandle(self.raw());}}}
    struct Socket{ws:Handle,_connection:Handle,_session:Handle}
    fn check(result:i32)->io::Result<()>{if result==0{Err(io::Error::last_os_error())}else{Ok(())}}
    fn error(result:u32)->io::Result<()>{if result==0{Ok(())}else{Err(io::Error::from_raw_os_error(result as i32))}}
    impl Socket{
        fn open(host:&str,port:u16,path:&str,auto_proxy:bool,secure:bool)->io::Result<Self>{unsafe{
            let proxy=if auto_proxy{controller_client::room_relay_proxy_address().map(|p|wide(&p))}else{None};
            let access=if proxy.is_some(){NAMED_PROXY}else if auto_proxy{AUTOMATIC_PROXY}else{NO_PROXY};
            let session=Handle::new(WinHttpOpen(wide("MeshLink/0.2").as_ptr(),access,proxy.as_ref().map_or(null(),|p|p.as_ptr()),null(),0))?;
            check(WinHttpSetTimeouts(session.raw(),3000,3500,3500,20000))?;
            let connection=Handle::new(WinHttpConnect(session.raw(),wide(host).as_ptr(),port,0))?;
            let request=Handle::new(WinHttpOpenRequest(connection.raw(),wide("GET").as_ptr(),wide(path).as_ptr(),null(),null(),null(),if secure{SECURE}else{0}))?;
            check(WinHttpSetOption(request.raw(),OPTION_DISABLE_FEATURE,(&DISABLE_REDIRECTS as *const u32).cast(),4))?;
            check(WinHttpSetOption(request.raw(),UPGRADE,null(),0))?;
            check(WinHttpSendRequest(request.raw(),null(),0,null_mut(),0,0,0))?;
            check(WinHttpReceiveResponse(request.raw(),null_mut()))?;
            let mut status=0u32;let mut len=4u32;
            check(WinHttpQueryHeaders(request.raw(),QUERY_STATUS_NUMBER,null(),(&mut status as *mut u32).cast(),&mut len,null_mut()))?;
            if status!=101{return Err(io::Error::other(format!("WSS relay HTTP {status}")));}
            let ws=Handle::new(WinHttpWebSocketCompleteUpgrade(request.raw(),0))?;
            drop(request);
            Ok(Self{ws,_connection:connection,_session:session})
        }}
        fn send(&self,bytes:&[u8])->io::Result<()>{unsafe{error(WinHttpWebSocketSend(self.ws.raw(),BINARY_MESSAGE,bytes.as_ptr().cast(),bytes.len() as u32))}}
        fn receive(&self)->io::Result<Vec<u8>>{
            let mut message=Vec::new();let mut buf=[0u8;8192];
            loop{
                let mut count=0u32;let mut kind=0u32;
                unsafe{error(WinHttpWebSocketReceive(self.ws.raw(),buf.as_mut_ptr().cast(),buf.len() as u32,&mut count,&mut kind))?;}
                if kind==CLOSE{return Err(io::Error::new(io::ErrorKind::ConnectionAborted,"relay closed"));}
                if !matches!(kind,BINARY_MESSAGE|BINARY_FRAGMENT)||message.len()+count as usize>MAX||count as usize>buf.len(){return Err(super::super::invalid());}
                message.extend_from_slice(&buf[..count as usize]);
                if kind==BINARY_MESSAGE{return Ok(message);}
            }
        }
        fn shutdown(&self){unsafe{WinHttpWebSocketShutdown(self.ws.raw(),1000,null(),0);}}
    }
    pub(crate) fn run(address:&str,room:&Room,id:&Node,auto_proxy:bool,live:&AtomicBool,quit:&AtomicBool,outgoing:&mut Receiver<Frame>,incoming:&SyncSender<Frame>)->io::Result<()>{
        let (host,port,secure)=config(address).ok_or_else(super::super::invalid)?;
        let socket=Socket::open(host,port,&path(room,id),auto_proxy,secure)?;
        if socket.receive()?!=READY{return Err(super::super::invalid());}
        live.store(true,Ordering::Release);
        let done=AtomicBool::new(false);
        let result=std::thread::scope(|scope|{
            let done_ref=&done;let socket_ref=&socket;
            scope.spawn(move||{
                let done=done_ref;let socket=socket_ref;
                let mut last=Instant::now();
                while !quit.load(Ordering::Acquire)&&!done.load(Ordering::Acquire){
                    let result=match outgoing.recv_timeout(Duration::from_millis(100)){
                        Ok(frame)=>{last=Instant::now();encode(&frame).and_then(|b|socket.send(&b))},
                        Err(std::sync::mpsc::RecvTimeoutError::Disconnected)=>break,
                        Err(std::sync::mpsc::RecvTimeoutError::Timeout)=>if last.elapsed()>=Duration::from_secs(8){last=Instant::now();socket.send(PING)}else{Ok(())},
                    };
                    if result.is_err(){break;}
                }
                done.store(true,Ordering::Release);socket.shutdown();
            });
            let result=(||->io::Result<()>{while !quit.load(Ordering::Acquire)&&!done.load(Ordering::Acquire){if let Some(frame)=decode(&socket.receive()?)?{let _=incoming.try_send(frame);}}Ok(())})();
            done.store(true,Ordering::Release);result
        });
        live.store(false,Ordering::Release);result
    }
    #[cfg(test)]
    pub(super) fn localhost_test(port:u16)->io::Result<()>{
        let socket=Socket::open("127.0.0.1",port,&path(&[7;32],&[9;8]),false,false)?;
        if socket.receive()?!=READY{return Err(super::super::invalid());}
        socket.send(PING)?;if socket.receive()?!=PING{return Err(super::super::invalid());}
        socket.shutdown();Ok(())
    }
}
#[cfg(windows)]
pub(super) use win::run;
#[cfg(not(windows))]
pub(super) fn run(_: &str,_:&Room,_:&Node,_:bool,_:&AtomicBool,_:&AtomicBool,_:&mut Receiver<Frame>,_:&SyncSender<Frame>)->io::Result<()>{Err(io::Error::new(io::ErrorKind::Unsupported,"WSS relay requires Windows client"))}
#[cfg(test)]
mod tests{
    use super::*;
    #[test]fn origin_and_frames(){
        assert_eq!(origin("wss://relay.example.com/"),Some(("relay.example.com",443)));
        assert_eq!(origin("wss://relay.example.com:8443"),Some(("relay.example.com",8443)));
        for invalid in ["ws://a","wss://a/path","wss://foo@bar","wss://a:0","wss://a?x"]{assert!(origin(invalid).is_none());}
        let frame=([5;8],vec![1,2,3]);assert_eq!(decode(&encode(&frame).unwrap()).unwrap(),Some(frame));assert_eq!(decode(PING).unwrap(),None);assert!(decode(&[0;8]).is_err());
        assert!(path(&[1;32],&[2;8]).ends_with("/0202020202020202"));
    }
    #[cfg(windows)]
    #[test]fn winhttp_local_upgrade(){if let Ok(port)=std::env::var("MESH_WS_TEST_PORT"){win::localhost_test(port.parse().unwrap()).unwrap();}}
}
