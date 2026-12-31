//! Ephemeral eight-digit room discovery. Public MQTT brokers carry only
//! lookup messages, never game traffic. No retained messages or registry.
use super::{signal::{SignalBus,SignalPool},wire::{self,Invite},Trace};
use chacha20poly1305::{ChaCha20Poly1305,KeyInit,Nonce,aead::{Aead,Payload}};
use serde::{Deserialize,Serialize};
use sha2::{Digest,Sha256};
use std::net::{UdpSocket,Ipv4Addr,SocketAddrV4};
use std::sync::{Arc,atomic::{AtomicBool,Ordering}};
use std::time::{Duration,Instant};

const PORT:u16=42789;
const MAGIC:&[u8;4]=b"ML3D";
const LIMIT:usize=12288;
const LOOKUP_TIMEOUT:Duration=Duration::from_secs(22);
pub fn valid(code:&str)->bool{code.len()==8&&code.bytes().all(|b|b.is_ascii_digit())}
pub fn new_code()->Result<String,String>{
    loop{
        let n=u32::from_be_bytes(wire::random()?);
        if n<4_200_000_000{return Ok(format!("{:08}",n%100_000_000));}
    }
}
#[derive(Serialize,Deserialize)]
#[serde(tag="kind",rename_all="snake_case")]
enum Message{Query{request:[u8;16]},Offer{request:[u8;16],invite:String}}
fn key(code:&str)->[u8;32]{
    let mut h=Sha256::new();h.update(b"MeshLink discovery v3: ");h.update(code.as_bytes());h.finalize().into()
}
fn topic(code:&str)->String{
    format!("meshlink/v3/lookup/{}",directlink::crypto::keys::hex::encode_lower(&key(code)[..16]))
}
fn seal(code:&str,msg:&Message)->Option<Vec<u8>>{
    let plain=serde_json::to_vec(msg).ok()?;
    if plain.len()>LIMIT{return None;}
    let nonce=wire::random::<12>().ok()?;
    let cipher=ChaCha20Poly1305::new_from_slice(&key(code)).ok()?;
    let ct=cipher.encrypt(Nonce::from_slice(&nonce),Payload{msg:&plain,aad:MAGIC}).ok()?;
    let mut out=MAGIC.to_vec();out.extend_from_slice(&nonce);out.extend(ct);Some(out)
}
fn open(code:&str,data:&[u8])->Option<Message>{
    if data.len()<32||data.len()>LIMIT+32||&data[..4]!=MAGIC{return None;}
    let cipher=ChaCha20Poly1305::new_from_slice(&key(code)).ok()?;
    let plain=cipher.decrypt(Nonce::from_slice(&data[4..16]),Payload{msg:&data[16..],aad:MAGIC}).ok()?;
    serde_json::from_slice(&plain).ok()
}
fn socket(port:u16)->Option<UdpSocket>{
    let s=UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED,port)).ok()?;
    s.set_nonblocking(true).ok()?;s.set_broadcast(true).ok()?;Some(s)
}
fn response(code:&str,bytes:&[u8],invite:&Invite)->Option<Vec<u8>>{
    let Message::Query{request}=open(code,bytes)? else{return None;};
    seal(code,&Message::Offer{request,invite:invite.code().ok()?})
}
pub struct Host{code:String,bus:SignalBus,lan:Option<UdpSocket>,last_refresh:Instant,trace:Option<Trace>}
impl Host{
    pub fn new(code:String,pool:&SignalPool,stop:Arc<AtomicBool>,trace:Option<&Trace>)->Self{
        let bus=SignalBus::directory(&pool.directory_brokers(),topic(&code),stop,trace);
        Self{code,bus,lan:socket(PORT),last_refresh:Instant::now(),trace:trace.cloned()}
    }
    pub fn online(&self)->Vec<String>{self.bus.online()}
    pub fn poll(&mut self,invite:&Invite,pool:&SignalPool){
        if self.last_refresh.elapsed()>=Duration::from_secs(5){
            self.bus.reconcile(&pool.directory_brokers());self.last_refresh=Instant::now();
        }
        for _ in 0..16{
            let Ok(bytes)=self.bus.rx.try_recv()else{break;};
            if let Some(reply)=response(&self.code,&bytes,invite){self.bus.publish(&reply);if let Some(t)=&self.trace{t.limited("INFO","DIRECTORY_REPLY","mqtt","已通过 MQTT 回复数字码查询");}}
        }
        if let Some(lan)=&self.lan{
            let mut buf=[0u8;LIMIT+32];
            for _ in 0..16{
                let Ok((n,from))=lan.recv_from(&mut buf)else{break;};
                if let Some(reply)=response(&self.code,&buf[..n],invite){let _=lan.send_to(&reply,from);if let Some(t)=&self.trace{t.limited("INFO","DIRECTORY_REPLY","lan",format!("已通过 LAN 回复数字码查询：{from}"));}}
            }
        }
    }
}
pub fn lookup(code:&str,pool:&SignalPool,stop:&Arc<AtomicBool>,trace:Option<&Trace>)->Result<Invite,String>{
    lookup_inner(code,pool,stop,true,LOOKUP_TIMEOUT,trace)?.ok_or_else(||"无法找到该房间：检查 8 位连接码、房主是否在线，或使用备用邀请链接".into())
}
/// Best-effort collision check. MQTT is not a globally consistent registry;
/// no answer cannot prove uniqueness during a network partition.
pub fn ensure_available(code:&str,pool:&SignalPool,stop:&Arc<AtomicBool>,trace:Option<&Trace>)->Result<(),String>{
    let timeout=if pool.directory_brokers().is_empty(){Duration::from_secs(2)}else{Duration::from_secs(7)};
    match lookup_inner(code,pool,stop,true,timeout,trace){
        Ok(None)=>Ok(()),
        Ok(Some(_))=>Err("该 8 位连接码已有在线房间使用，请换一个数字码".into()),
        Err(e)=>Err(e),
    }
}
fn lookup_inner(code:&str,pool:&SignalPool,stop:&Arc<AtomicBool>,use_lan:bool,timeout:Duration,trace:Option<&Trace>)->Result<Option<Invite>,String>{
    if !valid(code){return Err("请输入完整的 8 位数字连接码".into());}
    let request=wire::random::<16>()?;
    let query=seal(code,&Message::Query{request}).ok_or("无法构建房间查询")?;
    let mut bus=SignalBus::directory(&pool.directory_brokers(),topic(code),stop.clone(),trace);
    let lan=if use_lan{socket(0)}else{None};
    let start=Instant::now();let mut last=None;let mut found:Option<(Instant,Invite)>=None;
    let mut buf=[0u8;LIMIT+32];
    let receive=|data:&[u8],found:&mut Option<(Instant,Invite)>|->Result<(),String>{
        if let Some(Message::Offer{request:r,invite})=open(code,data){
            if r==request{
                if let Ok(invite)=Invite::parse(&invite){
                    if let Some((_,first))=found{
                        if first.room_id()!=invite.room_id(){return Err("连接码重复，请房主重新创建房间或分享备用链接".into());}
                    }else{*found=Some((Instant::now(),invite));}
                }
            }
        }
        Ok(())
    };
    while start.elapsed()<timeout&&!stop.load(Ordering::Acquire){
        if last.is_none_or(|t:Instant|t.elapsed()>=Duration::from_secs(1)){
            bus.reconcile(&pool.directory_brokers());bus.publish(&query);
            if let Some(t)=trace{t.limited("INFO","DIRECTORY_PROGRESS","lookup",bus.diagnostic());}
            if let Some(lan)=&lan{
                for ip in [Ipv4Addr::BROADCAST,Ipv4Addr::LOCALHOST]{let _=lan.send_to(&query,SocketAddrV4::new(ip,PORT));}
            }
            last=Some(Instant::now());
        }
        for _ in 0..32{
            let Ok(data)=bus.rx.try_recv()else{break;};receive(&data,&mut found)?;
        }
        if let Some(lan)=&lan{
            for _ in 0..32{let Ok((n,_))=lan.recv_from(&mut buf)else{break;};receive(&buf[..n],&mut found)?;}
        }
        if found.as_ref().is_some_and(|(t,_)|t.elapsed()>=Duration::from_millis(900)){return Ok(Some(found.take().unwrap().1));}
        std::thread::sleep(Duration::from_millis(20));
    }
    if stop.load(Ordering::Acquire){return Err("已取消房间查询".into());}
    Ok(found.map(|(_,i)|i))
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test]fn codes_and_encrypted_query(){
        for _ in 0..100{assert!(valid(&new_code().unwrap()));}
        assert!(valid("00001234"));assert!(!valid("1234567"));assert!(!valid("１２３４５６７８"));
        let q=seal("00001234",&Message::Query{request:[7;16]}).unwrap();
        assert!(open("00001235",&q).is_none());
        assert!(matches!(open("00001234",&q),Some(Message::Query{request}) if request==[7;16]));
    }
    #[test]
    #[ignore]
    fn live_public_directory_roundtrip(){
        let pool=Arc::new(SignalPool::new(std::env::temp_dir().join("meshlink-directory-ci"),true));
        pool.refresh();
        assert!(!pool.ranked().is_empty(),"No public MQTT brokers reachable");
        let stop=Arc::new(AtomicBool::new(false));
        let code=new_code().unwrap();
        let invite=Invite{secret:[19;32],host_id:"directory-ci-host".into(),host_key:[29;32],brokers:pool.room_brokers(),candidates:vec!["127.0.0.1:12345".parse().unwrap()],custom:None,lan:None,same_lan:false,ethernet:false,relay:None};
        let expected=invite.room_id();
        let mut host=Host::new(code.clone(),&pool,stop.clone(),None);
        host.lan=None;
        let (p,s)=(pool.clone(),stop.clone());
        let thread=std::thread::spawn(move||{
            while !s.load(Ordering::Acquire){host.poll(&invite,&p);std::thread::sleep(Duration::from_millis(20));}
        });
        let result=lookup_inner(&code,&pool,&stop,false,LOOKUP_TIMEOUT,None);
        stop.store(true,Ordering::Release);thread.join().unwrap();
        assert_eq!(result.expect("Public MQTT 8-digit lookup").expect("room found").room_id(),expected);
        println!("Public MQTT eight-digit code roundtrip PASS without LAN");
    }

}
