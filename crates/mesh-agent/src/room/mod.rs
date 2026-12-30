//! Room v2：房主权威 IPAM 与星形 L3 虚拟局域网，不依赖旧 Controller 数据库。
//! 信令辅助双方发现和打洞；虚拟网卡业务包只经各自 Noise UDP 通道，房主负责房间内转发。
pub mod signal;
mod net;
mod wire;

use crate::overlay::{OverlayBackend,OverlayConfig};
use directlink::crypto::{self,CryptoPolicy,InitiatorHandshake,NoiseChannel,RecvOutcome,Role,StaticIdentity};
use net::UdpPair;
use serde::Serialize;
use signal::{BrokerRank,SignalBus,SignalPool};
use std::collections::HashMap;
use std::net::{Ipv4Addr,SocketAddr,SocketAddrV4};
use std::sync::{Arc,Mutex,atomic::{AtomicBool,Ordering}};
use std::time::{Duration,Instant};
use wire::{Invite,Member,Signal,Welcome,MAX_MEMBERS,READY,WELCOME,KEEPALIVE,DATA,MEMBERS,LEAVE};
type Overlay=Arc<Mutex<Box<dyn OverlayBackend>>>;

#[derive(Debug,Clone,Serialize)]
pub struct RoomStatus {
    pub active:bool,
    pub state:String,
    pub role:String,
    pub room_id:String,
    pub code:Option<String>,
    pub local_ip:Option<Ipv4Addr>,
    pub members:Vec<Member>,
    pub signals:Vec<String>,
    pub signal_pool:Vec<BrokerRank>,
    pub ipv6_available:bool,
    pub path:String,
    pub error:Option<String>,
    pub max_members:usize,
}
impl Default for RoomStatus {
    fn default()->Self{Self{active:false,state:"IDLE".into(),role:String::new(),room_id:String::new(),code:None,local_ip:None,members:vec![],signals:vec![],signal_pool:vec![],ipv6_available:false,path:String::new(),error:None,max_members:MAX_MEMBERS}}
}
struct RunningRoom {
    stop:Arc<AtomicBool>,
    view:Arc<Mutex<RoomStatus>>,
    thread:std::thread::JoinHandle<()>,
}
pub struct RoomService { active:Mutex<Option<RunningRoom>>, pub pool:Arc<SignalPool> }
impl RoomService {
    pub fn new(pool:Arc<SignalPool>)->Self{Self{active:Mutex::new(None),pool}}
    pub fn is_active(&self)->bool{
        self.active.lock().unwrap().as_ref().is_some_and(|r|!r.thread.is_finished())
    }
    pub fn status(&self)->RoomStatus{
        let mut v=self.active.lock().unwrap().as_ref().map(|r|r.view.lock().unwrap().clone()).unwrap_or_default();
        v.signal_pool=self.pool.ranked();v
    }
    pub fn create(&self,identity:Arc<StaticIdentity>,overlay:Overlay,adapter:String,stun:Vec<SocketAddrV4>,public:bool,loopback:bool)->Result<RoomStatus,String>{
        self.launch(None,identity,overlay,adapter,stun,public,loopback)
    }
    pub fn join(&self,code:&str,identity:Arc<StaticIdentity>,overlay:Overlay,adapter:String,stun:Vec<SocketAddrV4>,public:bool,loopback:bool)->Result<RoomStatus,String>{
        let invite=Invite::parse(code)?;
        if invite.host_id==identity.device_id(){return Err("不能加入自己创建的房间".into());}
        self.launch(Some(invite),identity,overlay,adapter,stun,public,loopback)
    }
    fn launch(&self,invite:Option<Invite>,identity:Arc<StaticIdentity>,overlay:Overlay,adapter:String,stun:Vec<SocketAddrV4>,public:bool,loopback:bool)->Result<RoomStatus,String>{
        let mut running=self.active.lock().unwrap();
        if running.as_ref().is_some_and(|r|!r.thread.is_finished()){return Err("已有活动房间，请先退出".into());}
        if let Some(old)=running.take(){let _=old.thread.join();}
        let stop=Arc::new(AtomicBool::new(false));
        let view=Arc::new(Mutex::new(RoomStatus{active:true,state:"STARTING".into(),role:(if invite.is_some(){"client"}else{"host"}).into(),..Default::default()}));
        let (s,v,pool)=(stop.clone(),view.clone(),self.pool.clone());
        let thread=std::thread::Builder::new().name("meshlink-room".into()).spawn(move||{
            let result=(||->Result<(),String>{
                let net=UdpPair::bind(stun,public,loopback).map_err(|e|e.to_string())?;
                if s.load(Ordering::Acquire){return Ok(());}
                if let Some(invite)=invite {
                    run_guest(net,invite,identity,&overlay,&adapter,&s,&v)
                }else{
                    let invite=Invite{secret:wire::random()?,host_id:identity.device_id().into(),host_key:*identity.public(),brokers:pool.room_brokers(),candidates:net.candidates()};
                    run_host(net,invite,identity,&overlay,&adapter,&s,&v)
                }
            })();
            s.store(true,Ordering::Release);
            let _=overlay.lock().unwrap().teardown();
            let mut status=v.lock().unwrap();status.active=false;
            match result{
                Ok(())=>{status.state="CLOSED".into();status.code=None;}
                Err(e)=>{status.state="FAILED".into();status.error=Some(e);status.code=None;}
            }
        }).map_err(|e|format!("房间线程启动失败: {e}"))?;
        let initial=view.lock().unwrap().clone();
        *running=Some(RunningRoom{stop,view,thread});
        Ok(initial)
    }
    /// 退出期间仍保留 active 锁直到虚拟网卡拆除，防止两个房间争抢同一 Wintun。
    pub fn leave(&self){
        let mut running=self.active.lock().unwrap();
        if let Some(room)=running.take(){room.stop.store(true,Ordering::Release);let _=room.thread.join();}
    }
}
impl Drop for RoomService{fn drop(&mut self){self.leave();}}

fn path(addr:SocketAddr)->String {(if addr.is_ipv6(){"IPv6"}else{"IPv4"}).into()}
fn bring_up(overlay:&Overlay,adapter:&str,local:Ipv4Addr,subnet:Ipv4Addr)->Result<(),String>{
    overlay.lock().unwrap().bring_up(OverlayConfig{adapter_name:adapter.into(),tunnel_type:"MeshLink".into(),local_ip:local,subnet,prefix:24}).map_err(|e|e.to_string())
}
fn route(overlay:&Overlay,ip:Ipv4Addr)->Result<(),String>{overlay.lock().unwrap().add_peer_route(ip).map_err(|e|e.to_string())}
fn inject(overlay:&Overlay,bytes:&[u8]){let _=overlay.lock().unwrap().send_packet(bytes);}
fn outgoing(overlay:&Overlay)->Option<Vec<u8>>{overlay.lock().unwrap().recv_timeout(Duration::ZERO).ok().flatten()}
fn send_noise(net:&UdpPair,channel:&mut NoiseChannel,to:SocketAddr,kind:u8,data:&[u8]){
    // 业务 MTU 由虚拟网卡配置约束；不将 UDP 噪音交给信令。
    if data.len()>65000{return;}
    let mut bytes=Vec::new();if channel.send(&wire::wrap(kind,data),&mut bytes).is_ok(){let _=net.send(to,&bytes);}
}
fn signal(net:&UdpPair,bus:&SignalBus,invite:&Invite,message:&Signal,targets:&[SocketAddr]){
    if let Ok(sealed)=invite.seal(message){bus.publish(&sealed);net.send_all(targets,&sealed,false);}
}
fn merge_candidates(existing:&mut Vec<SocketAddr>,new:Vec<SocketAddr>,from:Option<SocketAddr>){
    if let Some(from)=from{if wire::valid_endpoint(&from)&&!existing.contains(&from){existing.insert(0,from);}}
    for a in new{if wire::valid_endpoint(&a)&&!existing.contains(&a){existing.push(a);}}
    existing.truncate(wire::MAX_CANDIDATES);
}

struct HostPeer {
    key:[u8;32], request:String, ip:Ipv4Addr, candidates:Vec<SocketAddr>,
    channel:Option<NoiseChannel>,remote:Option<SocketAddr>,connected:bool,
    seen:Instant,last_offer:Option<Instant>,
}
impl HostPeer {
    fn send(&mut self,net:&UdpPair,kind:u8,data:&[u8]){
        if let (Some(c),Some(to))=(self.channel.as_mut(),self.remote){send_noise(net,c,to,kind,data);}
    }
}
fn members(host_id:&str,host_ip:Ipv4Addr,peers:&HashMap<String,HostPeer>)->Vec<Member>{
    let mut out=vec![Member{id:host_id.into(),ip:host_ip,path:"房主".into()}];
    out.extend(peers.iter().filter(|(_,p)|p.connected).map(|(id,p)|Member{id:id.clone(),ip:p.ip,path:p.remote.map(path).unwrap_or_default()}));
    out.sort_by_key(|m|m.ip);out
}
fn host_signal(net:&UdpPair,bus:&SignalBus,invite:&Invite,peers:&mut HashMap<String,HostPeer>,message:Signal,from:Option<SocketAddr>){
    let Signal::Join{guest,request,key,candidates}=message else{return;};
    if guest==invite.host_id||!wire::valid_id(&guest)||!wire::valid_id(&request)||candidates.len()>wire::MAX_CANDIDATES{return;}
    if !peers.contains_key(&guest){
        let subnet=invite.subnet();
        let free=(2..=MAX_MEMBERS as u8).map(|slot|wire::address(subnet,slot)).find(|ip|!peers.values().any(|p|p.ip==*ip));
        let Some(ip)=free else {
            signal(net,bus,invite,&Signal::Full{guest,request},&wire::endpoints(candidates));return;
        };
        peers.insert(guest.clone(),HostPeer{key,request:request.clone(),ip,candidates:vec![],channel:None,remote:None,connected:false,seen:Instant::now(),last_offer:None});
    }
    let p=peers.get_mut(&guest).unwrap();
    if p.key!=key||p.request!=request{return;}
    merge_candidates(&mut p.candidates,candidates,from);
    if !p.connected {p.seen=Instant::now();}
    if p.last_offer.is_some_and(|t|t.elapsed()<Duration::from_millis(400)){return;}
    p.last_offer=Some(Instant::now());
    // 对所有客人候选主动出站，形成双端 NAT 映射；同时借公共信令发现。
    signal(net,bus,invite,&Signal::Offer{guest,request,candidates:net.candidates()},&p.candidates);
}
fn host_send_members(net:&UdpPair,host_id:&str,host_ip:Ipv4Addr,peers:&mut HashMap<String,HostPeer>){
    if let Ok(bytes)=serde_json::to_vec(&members(host_id,host_ip,peers)){
        for p in peers.values_mut().filter(|p|p.connected){p.send(net,MEMBERS,&bytes);}
    }
}
fn host_forward(net:&UdpPair,overlay:&Overlay,subnet:Ipv4Addr,host_ip:Ipv4Addr,peers:&mut HashMap<String,HostPeer>,source:Option<&str>,bytes:&[u8]){
    let Some((src,dst))=wire::ipv4(bytes) else{return;};
    let source_ip=if let Some(id)=source{match peers.get(id){Some(p) if p.connected=>p.ip,_=>return}}else{host_ip};
    if src!=source_ip{return;}
    if dst==host_ip {if source.is_some(){inject(overlay,bytes);}return;}
    if wire::group(subnet,dst){
        if source.is_some(){inject(overlay,bytes);}
        for (id,p) in peers.iter_mut(){if p.connected&&source!=Some(id.as_str()){p.send(net,DATA,bytes);}}
    }else if wire::inside(subnet,dst){
        if let Some((_,p))=peers.iter_mut().find(|(id,p)|p.connected&&p.ip==dst&&source!=Some(id.as_str())){p.send(net,DATA,bytes);}
    }
}
fn host_packet(net:&UdpPair,overlay:&Overlay,invite:&Invite,identity:&StaticIdentity,peers:&mut HashMap<String,HostPeer>,from:SocketAddr,bytes:&[u8]){
    let Ok(f)=crypto::decode_frame(bytes) else{return;};
    let room=invite.room_id();
    if f.is_handshake(){
        if !f.has_intro(){return;}
        let Ok((id,_))=f.intro() else{return;};
        let Some(p)=peers.get_mut(id) else{return;};
        if let Some(c)=p.channel.as_ref(){
            if c.session_id()==f.session_id {
                if let Some(msg)=c.msg2_cache(){let _=net.send(from,msg);}
                return;
            }
            if p.connected{return;}
        }
        if let Ok((epoch,msg2))=crypto::respond(identity,&room,bytes,Some(&p.key)){
            p.channel=Some(NoiseChannel::from_epoch(epoch,Role::Responder,identity.device_id(),id,CryptoPolicy::default()).with_session_id(f.session_id));
            p.remote=Some(from);p.seen=Instant::now();
            let _=net.send(from,&msg2);
        }
        return;
    }
    let found=peers.iter().find(|(_,p)|p.channel.as_ref().is_some_and(|c|c.session_id()==f.session_id)).map(|(id,_)|id.clone());
    let Some(id)=found else{return;};
    let payload={
        let p=peers.get_mut(&id).unwrap();
        let Some(channel)=p.channel.as_mut() else{return;};
        let RecvOutcome::Accepted(data)=channel.recv(&f) else{return;};
        p.remote=Some(from);p.seen=Instant::now();data
    };
    let Some((&kind,data))=payload.split_first() else{return;};
    let net_addr=invite.subnet();
    let host_ip=wire::address(net_addr,1);
    match kind{
        READY=>{
            let p=peers.get(&id).unwrap();
            if data==[0]{
                let welcome=Welcome{guest:p.ip,host:host_ip,subnet:net_addr,members:members(&invite.host_id,host_ip,peers)};
                if let Ok(data)=serde_json::to_vec(&welcome){peers.get_mut(&id).unwrap().send(net,WELCOME,&data);}
            }else if data==[1] {
                let ip=p.ip;
                if route(overlay,ip).is_ok(){
                    peers.get_mut(&id).unwrap().connected=true;
                    host_send_members(net,&invite.host_id,host_ip,peers);
                }else{
                    if let Some(mut p)=peers.remove(&id){p.send(net,LEAVE,b"route setup failed");}
                }
            }
        }
        KEEPALIVE=>{},
        DATA=>host_forward(net,overlay,net_addr,host_ip,peers,Some(&id),data),
        LEAVE=>{peers.remove(&id);host_send_members(net,&invite.host_id,host_ip,peers);}
        _=>{},
    }
}
fn run_host(mut net:UdpPair,invite:Invite,identity:Arc<StaticIdentity>,overlay:&Overlay,adapter:&str,stop:&Arc<AtomicBool>,view:&Arc<Mutex<RoomStatus>>)->Result<(),String>{
    let subnet=invite.subnet();let host_ip=wire::address(subnet,1);
    bring_up(overlay,adapter,host_ip,subnet)?;
    let bus=SignalBus::start(&invite.brokers,invite.topic(),stop.clone());
    {
        let mut v=view.lock().unwrap();
        v.room_id=invite.room_id();v.code=Some(invite.code()?);v.local_ip=Some(host_ip);v.state="WAITING".into();v.ipv6_available=net.has_v6();
    }
    let mut peers=HashMap::<String,HostPeer>::new();
    let mut tick=Instant::now();let mut stun=Instant::now();let mut status=Instant::now();
    while !stop.load(Ordering::Acquire){
        for _ in 0..64{
            let Ok(bl)=bus.rx.try_recv()else{break;};
            if let Some(s)=invite.open(&bl){host_signal(&net,&bus,&invite,&mut peers,s,None);}
        }
        for (from,bytes) in net.receive(64){
            if net.handle_stun(from,&bytes){continue;}
            if let Some(s)=invite.open(&bytes){host_signal(&net,&bus,&invite,&mut peers,s,Some(from));}
            else {host_packet(&net,overlay,&invite,&identity,&mut peers,from,&bytes);}
        }
        for _ in 0..64{let Some(data)=outgoing(overlay)else{break;};host_forward(&net,overlay,subnet,host_ip,&mut peers,None,&data);}
        net.expire_stun();
        if stun.elapsed()>=Duration::from_secs(12){net.refresh_stun();stun=Instant::now();}
        if tick.elapsed()>=Duration::from_secs(2){
            let old=peers.len();
            peers.retain(|_,p|p.seen.elapsed()<Duration::from_secs(if p.connected{20}else{35}));
            if old!=peers.len(){host_send_members(&net,&invite.host_id,host_ip,&mut peers);}
            for p in peers.values_mut().filter(|p|p.connected){p.send(&net,KEEPALIVE,&[]);}
            host_send_members(&net,&invite.host_id,host_ip,&mut peers);
            tick=Instant::now();
        }
        if status.elapsed()>=Duration::from_millis(200){
            let mut v=view.lock().unwrap();v.members=members(&invite.host_id,host_ip,&peers);
            v.state=(if v.members.len()>1{"CONNECTED"}else{"WAITING"}).into();v.path="房主直连".into();v.signals=bus.online();status=Instant::now();
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    for p in peers.values_mut().filter(|p|p.connected){for _ in 0..3{p.send(&net,LEAVE,&[]);}}
    Ok(())
}

struct Guest {
    candidates:Vec<SocketAddr>,request:String,handshake:Option<InitiatorHandshake>,
    channel:Option<NoiseChannel>,remote:Option<SocketAddr>,local:Option<Ipv4Addr>,members:Vec<Member>,
    ready:bool,seen:Instant,
}
impl Guest {
    fn send(&mut self,net:&UdpPair,kind:u8,data:&[u8]){
        if let (Some(c),Some(to))=(self.channel.as_mut(),self.remote){send_noise(net,c,to,kind,data);}
    }
    fn on_signal(&mut self,identity:&StaticIdentity,message:Signal,from:Option<SocketAddr>)->Result<(),String>{
        match message {
            Signal::Offer{guest,request,candidates} if guest==identity.device_id()&&request==self.request=>{
                if candidates.len()<=wire::MAX_CANDIDATES{merge_candidates(&mut self.candidates,candidates,from);}
            }
            Signal::Full{guest,request} if guest==identity.device_id()&&request==self.request&&self.channel.is_none()=>{
                return Err("房间已满".into());
            }
            _=>{}
        }
        Ok(())
    }
}
fn guest_packet(net:&UdpPair,overlay:&Overlay,adapter:&str,invite:&Invite,identity:&StaticIdentity,g:&mut Guest,from:SocketAddr,bytes:&[u8])->Result<(),String>{
    let Ok(f)=crypto::decode_frame(bytes)else{return Ok(());};
    if f.is_handshake(){
        if f.has_intro()||g.channel.is_some(){return Ok(());}
        if g.handshake.as_ref().is_some_and(|h|h.session_id()==f.session_id){
            let hs=g.handshake.take().unwrap();let sid=hs.session_id();
            if let Ok(epoch)=hs.complete(bytes){
                g.channel=Some(NoiseChannel::from_epoch(epoch,Role::Initiator,identity.device_id(),&invite.host_id,CryptoPolicy::default()).with_session_id(sid));
                g.remote=Some(from);g.seen=Instant::now();g.send(net,READY,&[0]);
            }
        }
        return Ok(());
    }
    let Some(c)=g.channel.as_mut()else{return Ok(());};
    let RecvOutcome::Accepted(payload)=c.recv(&f)else{return Ok(());};
    g.remote=Some(from);g.seen=Instant::now();
    let Some((&kind,data))=payload.split_first()else{return Ok(());};
    match kind{
        WELCOME=>{
            let Ok(w)=serde_json::from_slice::<Welcome>(data)else{return Ok(());};
            if w.subnet!=invite.subnet()||w.host!=wire::address(w.subnet,1)||w.guest==w.host||!wire::inside(w.subnet,w.guest){return Err("房主分配的虚拟 IP 无效".into());}
            if let Some(ip)=g.local{if ip!=w.guest{return Err("房间 IP 在会话期间改变".into());}}
            else{bring_up(overlay,adapter,w.guest,w.subnet)?;route(overlay,w.host)?;g.local=Some(w.guest);}
            g.members=w.members;g.send(net,READY,&[1]);
        }
        MEMBERS=>{
            let Ok(m)=serde_json::from_slice::<Vec<Member>>(data)else{return Ok(());};
            if m.len()>MAX_MEMBERS||m.iter().any(|x|!wire::inside(invite.subnet(),x.ip)){return Ok(());}
            if let Some(local)=g.local{
                for peer in &m{if peer.ip!=local{let _=route(overlay,peer.ip);}}
                g.ready=m.iter().any(|x|x.id==identity.device_id()&&x.ip==local);
                g.members=m;
            }
        }
        DATA=>{
            if let Some(local)=g.local{
                if let Some((src,dst))=wire::ipv4(data){
                    if wire::inside(invite.subnet(),src)&&(dst==local||wire::group(invite.subnet(),dst)){inject(overlay,data);}
                }
            }
        }
        KEEPALIVE=>{},
        LEAVE=>return Err("房主已关闭房间或断开此连接".into()),
        _=>{},
    }
    Ok(())
}
fn run_guest(mut net:UdpPair,invite:Invite,identity:Arc<StaticIdentity>,overlay:&Overlay,adapter:&str,stop:&Arc<AtomicBool>,view:&Arc<Mutex<RoomStatus>>)->Result<(),String>{
    let bus=SignalBus::start(&invite.brokers,invite.topic(),stop.clone());
    let start=Instant::now();let request=directlink::crypto::keys::hex::encode_lower(&wire::random::<16>()?);
    let mut g=Guest{candidates:invite.candidates.clone(),request,handshake:None,channel:None,remote:None,local:None,members:vec![],ready:false,seen:Instant::now()};
    {
        let mut v=view.lock().unwrap();v.room_id=invite.room_id();v.state="JOINING".into();v.ipv6_available=net.has_v6();
    }
    let mut next_join=start;let mut next_handshake=start;let mut first_handshake=None;let mut next_ping=start;
    let mut stun=start;let mut status=start;
    while !stop.load(Ordering::Acquire){
        if !g.ready&&start.elapsed()>Duration::from_secs(45){return Err("连接超时：房主可能已离线，或双方 NAT 无法建立直连".into());}
        if g.ready&&g.seen.elapsed()>Duration::from_secs(20){return Err("与房主的直连已断开".into());}
        for _ in 0..64{
            let Ok(bytes)=bus.rx.try_recv()else{break;};
            if let Some(s)=invite.open(&bytes){g.on_signal(&identity,s,None)?;}
        }
        for (from,bytes) in net.receive(64){
            if net.handle_stun(from,&bytes){continue;}
            if let Some(s)=invite.open(&bytes){g.on_signal(&identity,s,Some(from))?;}
            else{guest_packet(&net,overlay,adapter,&invite,&identity,&mut g,from,&bytes)?;}
        }
        let now=Instant::now();
        if !g.ready&&now>=next_join{
            let join=Signal::Join{guest:identity.device_id().into(),request:g.request.clone(),key:*identity.public(),candidates:net.candidates()};
            signal(&net,&bus,&invite,&join,&g.candidates);next_join=now+Duration::from_secs(1);
        }
        if g.channel.is_none()&&now>=next_handshake&&!g.candidates.is_empty(){
            if g.handshake.is_none(){
                g.handshake=Some(crypto::initiate(&identity,&invite.room_id(),&invite.host_id,&invite.host_key,1,Some(wire::random()?)).map_err(|e|e.to_string())?);
                first_handshake=Some(now);
            }
            if let Some(h)=g.handshake.as_ref(){
                // IPv6 优先尝试 500ms，之后并行 IPv4。选择实际成功的 Noise 通道而非 DNS 推断。
                let v6_first=net.has_v6()&&g.candidates.iter().any(SocketAddr::is_ipv6)&&first_handshake.is_some_and(|t|t.elapsed()<Duration::from_millis(500));
                net.send_all(&g.candidates,h.msg1_frame(),v6_first);
            }
            next_handshake=now+Duration::from_millis(250);
        }
        if now>=next_ping{
            if g.channel.is_some(){
                if !g.ready{let code=if g.local.is_some(){1}else{0};g.send(&net,READY,&[code]);}
                else{g.send(&net,KEEPALIVE,&[]);}
            }
            next_ping=now+Duration::from_secs(if g.ready{2}else{1});
        }
        if g.ready{
            if let Some(local)=g.local{
                for _ in 0..64{
                    let Some(bytes)=outgoing(overlay)else{break;};
                    if let Some((src,dst))=wire::ipv4(&bytes){
                        if src==local&&(wire::inside(invite.subnet(),dst)||wire::group(invite.subnet(),dst)){g.send(&net,DATA,&bytes);}
                    }
                }
            }
        }
        net.expire_stun();
        if stun.elapsed()>=Duration::from_secs(12){net.refresh_stun();stun=Instant::now();}
        if status.elapsed()>=Duration::from_millis(200){
            let mut v=view.lock().unwrap();v.state=(if g.ready{"CONNECTED"}else{"JOINING"}).into();v.local_ip=g.local;
            v.members=g.members.clone();v.path=g.remote.map(path).unwrap_or_default();v.signals=bus.online();status=Instant::now();
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    if g.channel.is_some(){for _ in 0..3{g.send(&net,LEAVE,&[]);}}
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::overlay::MockOverlay;
    use std::path::PathBuf;
    fn identity(id:&str)->Arc<StaticIdentity>{Arc::new(StaticIdentity::generate(id).unwrap())}
    fn overlay(mock:&MockOverlay)->Overlay{Arc::new(Mutex::new(Box::new(mock.clone())))}
    fn until(mut predicate:impl FnMut()->bool){let t=Instant::now();while !predicate(){assert!(t.elapsed()<Duration::from_secs(15),"room test timeout");std::thread::sleep(Duration::from_millis(20));}}
    #[test]
    fn host_allocates_multiple_members_and_routes_guest_to_guest(){
        let pool=Arc::new(SignalPool::new(PathBuf::new(),false));
        let host=RoomService::new(pool.clone());let a=RoomService::new(pool.clone());let b=RoomService::new(pool);
        let (mh,ma,mb)=(MockOverlay::default(),MockOverlay::default(),MockOverlay::default());
        host.create(identity("host"),overlay(&mh),"Mock".into(),vec![],false,true).unwrap();
        until(||host.status().code.is_some());
        let code=host.status().code.unwrap();
        let supports_ipv6=Invite::parse(&code).unwrap().candidates.iter().any(|a|a.is_ipv6()&&a.ip().is_loopback());
        a.join(&code,identity("guest-a"),overlay(&ma),"Mock".into(),vec![],false,true).unwrap();
        b.join(&code,identity("guest-b"),overlay(&mb),"Mock".into(),vec![],false,true).unwrap();
        until(||a.status().state=="CONNECTED"&&b.status().state=="CONNECTED"&&host.status().members.len()==3);
        let (ia,ib)=(a.status().local_ip.unwrap(),b.status().local_ip.unwrap());assert_ne!(ia,ib);
        if supports_ipv6 { assert_eq!(a.status().path,"IPv6");assert_eq!(b.status().path,"IPv6"); }
        let pkt=crate::icmp::echo_request(ia,ib);
        ma.inject_outgoing(pkt.clone());
        until(||mb.take_injected().contains(&pkt));
        a.leave();until(||host.status().members.len()==2);
        b.leave();host.leave();
        assert!(!mh.is_up()&&!ma.is_up()&&!mb.is_up());
    }
}
