//! Room v2：房主权威 IPAM 与星形 L3 虚拟局域网，不依赖旧 Controller 数据库。
//! 信令辅助双方发现和打洞；虚拟网卡业务包只经各自 Noise UDP 通道，房主负责房间内转发。
pub mod signal;
pub mod ethernet;
mod ethernet_admission;
mod net;
mod network_guard;
mod bridge;
mod directory;
mod paths;
mod portmap;
use crate::relay;
pub(crate) mod wire;
pub(crate) mod tap_config;
mod trace;
use trace::{Trace,peer_ref};

use crate::overlay::{OverlayBackend,OverlayConfig};
use directlink::crypto::{self,CryptoPolicy,InitiatorHandshake,NoiseChannel,RecvOutcome,Role,StaticIdentity};
use net::UdpPair;
use paths::DirectPaths;
use serde::Serialize;
use signal::{BrokerRank,SignalBus,SignalPool};
use std::collections::{HashMap,HashSet};
use std::sync::mpsc::{self,SyncSender,Receiver};
use std::net::{Ipv4Addr,SocketAddr,SocketAddrV4};
use std::sync::{Arc,Mutex,atomic::{AtomicBool,Ordering}};
use std::time::{Duration,Instant};
use wire::{Invite,Member,Signal,Welcome,MAX_MEMBERS,READY,WELCOME,KEEPALIVE,DATA,MEMBERS,LEAVE,PATH_PROBE,PATH_ACK,ROOM_ERROR};
const RECONNECT_AFTER:Duration=Duration::from_secs(8);
const RECONNECT_TIMEOUT:Duration=Duration::from_secs(90);
type Overlay=Arc<Mutex<Box<dyn OverlayBackend>>>;

#[derive(Debug,Clone,Serialize)]
pub struct RoomStatus {
    pub active:bool,
    pub state:String,
    pub role:String,
    pub room_id:String,
    pub code:Option<String>,
    pub short_code:Option<String>,
    pub directory_signals:Vec<String>,
    pub local_ip:Option<Ipv4Addr>,
    pub members:Vec<Member>,
    pub signals:Vec<String>,
    pub signal_pool:Vec<BrokerRank>,
    pub ipv6_available:bool,
    pub ipv6_stun_verified:bool,
    pub nat_v4_mappings:usize,
    pub path:String,
    pub port_mapping:String,
    pub relay_enabled:bool,
    pub relay_online:bool,
    pub relay_error:Option<String>,
    pub error:Option<String>,
    pub rtt_ms:Option<f64>,
    pub probe_loss_pct:Option<f64>,
    pub probe_samples:usize,
    pub transport:net::TransportStats,
    pub blocked_members:usize,
    pub path_switches:u32,
    pub max_members:usize,
    pub network_cidr:Option<String>,
    pub host_ip:Option<Ipv4Addr>,
    pub vm_alias:Option<Ipv4Addr>,
    pub vm_bridge:Option<bridge::BridgeStatus>,
    pub lan_route:Option<wire::LanRoute>,
    pub lan_status:Option<bridge::LanStatus>,
    pub same_lan:bool,
    pub ethernet:bool,
    pub ethernet_diagnostics:Option<serde_json::Value>,
    pub uplink_diagnostics:Option<serde_json::Value>,
    pub bridge_status:Option<bridge::SameLanStatus>,
    pub data_flow:FlowStats,
    pub lan_gateway:Option<mesh_lan_gateway::Stats>,
    connection_log:Option<trace::Snapshot>,
}
impl Default for RoomStatus {
    fn default()->Self{Self{active:false,state:"IDLE".into(),role:String::new(),room_id:String::new(),code:None,short_code:None,directory_signals:vec![],local_ip:None,members:vec![],signals:vec![],signal_pool:vec![],ipv6_available:false,ipv6_stun_verified:false,nat_v4_mappings:0,path:String::new(),port_mapping:String::new(),relay_enabled:false,relay_online:false,relay_error:None,error:None,rtt_ms:None,probe_loss_pct:None,probe_samples:0,transport:net::TransportStats::default(),blocked_members:0,path_switches:0,max_members:MAX_MEMBERS,network_cidr:None,host_ip:None,vm_alias:None,vm_bridge:None,lan_route:None,lan_status:None,same_lan:false,ethernet:false,ethernet_diagnostics:None,uplink_diagnostics:None,bridge_status:None,data_flow:FlowStats::default(),lan_gateway:None,connection_log:None}}
}
type KickRequest=(String,SyncSender<Result<(),String>>);
struct RunningRoom {
    kicks:SyncSender<KickRequest>,
    stop:Arc<AtomicBool>,
    view:Arc<Mutex<RoomStatus>>,
    thread:Option<std::thread::JoinHandle<()>>,
    trace:Trace,
}
pub struct RoomService { active:Mutex<Option<RunningRoom>>, last:Mutex<RoomStatus>, pub pool:Arc<SignalPool>, #[cfg(test)] faults:Arc<std::sync::atomic::AtomicU8> }
impl RoomService {
    pub fn new(pool:Arc<SignalPool>)->Self{Self{active:Mutex::new(None),last:Mutex::new(RoomStatus::default()),pool,#[cfg(test)] faults:Arc::new(std::sync::atomic::AtomicU8::new(0))}}
    pub fn is_active(&self)->bool{
        self.active.lock().unwrap().as_ref().is_some_and(|r|r.thread.as_ref().is_none_or(|t|!t.is_finished()))
    }
    pub fn status(&self)->RoomStatus{
        let mut v=self.active.lock().unwrap().as_ref().map(|r|{let mut v=r.view.lock().unwrap_or_else(|e|e.into_inner()).clone();v.connection_log=Some(r.trace.snapshot());v}).unwrap_or_else(||self.last.lock().unwrap().clone());
        v.signal_pool=self.pool.ranked();v
    }
    pub fn kick(&self,room_id:&str,member_id:&str)->Result<(),String>{
        let (reply,rx)=mpsc::sync_channel(1);
        {
            let running=self.active.lock().unwrap();
            let room=running.as_ref().ok_or("当前没有房间")?;
            let v=room.view.lock().unwrap();
            if !v.active||v.role!="host"||v.room_id!=room_id||room_id.is_empty()||room.stop.load(Ordering::Acquire){return Err("仅当前房主可以移除成员".into());}
            if !v.members.iter().any(|m|m.id==member_id&&m.path!="房主"){return Err("该成员已离开或不可移除".into());}
            room.kicks.try_send((member_id.into(),reply)).map_err(|_|"房间操作忙，请重试")?;
        }
        rx.recv_timeout(Duration::from_secs(5)).map_err(|_|"房间操作未确认".to_string())?
    }
    pub fn create(&self,identity:Arc<StaticIdentity>,overlay:Overlay,adapter:String,stun:Vec<SocketAddrV4>,public:bool,loopback:bool)->Result<RoomStatus,String>{
        self.launch(None,None,None,None,None,None,None,None,identity,overlay,adapter,stun,public,loopback,true,None,true,false,false,None)
    }
    pub fn create_configured(&self,options:mesh_ipc::proto::RoomNetworkOptions,identity:Arc<StaticIdentity>,overlay:Overlay,adapter:String,stun:Vec<SocketAddrV4>,public:bool,loopback:bool)->Result<RoomStatus,String>{
        let config=options.vm_bridge;
        let network=wire::RoomNetwork::from_cidr(&options.cidr,options.host_ip,config.as_ref().map(|b|b.virtual_ip))?;
        if let Some(b)=&config{bridge::validate(&network,b)?;}
        self.launch(None,None,Some(network),config,None,None,None,None,identity,overlay,adapter,stun,public,loopback,true,None,true,false,false,None)
    }
    pub fn create_advanced(&self,options:mesh_ipc::proto::RoomCreateOptions,identity:Arc<StaticIdentity>,overlay:Overlay,adapter:String,stun:Vec<SocketAddrV4>,public:bool,loopback:bool)->Result<RoomStatus,String>{
        let code=options.short_code.trim().to_owned();
        let relay=options.relay.as_ref().map(|r|r.trim().to_owned()).filter(|r|!r.is_empty());
        if relay.as_ref().is_some_and(|r|!crate::relay::valid_address(r)){return Err("中继请输入 wss://公网域名 或 主机名:端口".into());}
        if !code.is_empty()&&!directory::valid(&code){return Err("旧版指定数字码需为完整的 8 位数字".into());}
        if options.same_lan.is_some()&&(options.network.is_some()||options.lan.is_some()){return Err("同网段桥接不能与独立虚拟网段或 LAN 路由同时启用".into());}
        let (network,vm_config)=if let Some(options)=options.network{
            let config=options.vm_bridge;
            let network=wire::RoomNetwork::from_cidr(&options.cidr,options.host_ip,config.as_ref().map(|b|b.virtual_ip))?;
            if let Some(b)=&config{bridge::validate(&network,b)?;}
            (Some(network),config)
        }else{(None,None)};
        if vm_config.is_some()&&options.lan.is_some(){return Err("真实 LAN 路由与旧版虚拟 IP 映射不能同时启用".into());}
        self.launch(None,None,network,vm_config,(!code.is_empty()).then_some(code),options.lan,options.same_lan,None,identity,overlay,adapter,stun,public,loopback,options.auto_port_mapping,relay,true,false,false,None)
    }
    /// Experimental Ethernet room entry point. The caller must supply a dedicated
    /// Ethernet backend, with its local network configured independently.
    /// Available through the explicitly experimental desktop entry.
    pub fn create_ethernet(&self,cidr:&str,host:Ipv4Addr,identity:Arc<StaticIdentity>,overlay:Overlay,
        adapter:String,stun:Vec<SocketAddrV4>,public:bool,loopback:bool)->Result<RoomStatus,String>{
        self.create_ethernet_smart(cidr,host,identity,overlay,adapter,stun,public,loopback,true,None)
    }
    pub fn create_ethernet_smart(&self,cidr:&str,host:Ipv4Addr,identity:Arc<StaticIdentity>,overlay:Overlay,
        adapter:String,stun:Vec<SocketAddrV4>,public:bool,loopback:bool,auto_port_mapping:bool,relay_address:Option<String>)->Result<RoomStatus,String>{
        self.create_ethernet_pooled(cidr,host,identity,overlay,adapter,stun,public,loopback,auto_port_mapping,relay_address,None)
    }
    pub fn create_ethernet_pooled(&self,cidr:&str,host:Ipv4Addr,identity:Arc<StaticIdentity>,overlay:Overlay,
        adapter:String,stun:Vec<SocketAddrV4>,public:bool,loopback:bool,auto_port_mapping:bool,relay_address:Option<String>,pool:Option<(Ipv4Addr,Ipv4Addr)>)->Result<RoomStatus,String>{
        if !overlay.lock().unwrap().is_ethernet(){return Err("二层房间需要专用 TAP 后端".into());}
        if relay_address.as_ref().is_some_and(|r|!crate::relay::valid_address(r)){return Err("中继地址非法".into());}
        let network=wire::RoomNetwork::from_cidr(cidr,host,None)?;
        let pool=pool.map(|(start,end)|ethernet_admission::Pool::new(network,start,end)).transpose()?;
        self.launch(None,None,Some(network),None,None,None,None,None,identity,overlay,adapter,stun,public,loopback,auto_port_mapping,relay_address,true,true,false,pool)
    }
    pub fn join(&self,code:&str,identity:Arc<StaticIdentity>,overlay:Overlay,adapter:String,stun:Vec<SocketAddrV4>,public:bool,loopback:bool)->Result<RoomStatus,String>{
        self.join_configured(code,None,identity,overlay,adapter,stun,public,loopback)
    }
    pub fn join_configured(&self,code:&str,preferred:Option<Ipv4Addr>,identity:Arc<StaticIdentity>,overlay:Overlay,adapter:String,stun:Vec<SocketAddrV4>,public:bool,loopback:bool)->Result<RoomStatus,String>{
        self.join_smart(code,preferred,true,true,identity,overlay,adapter,stun,public,loopback)
    }
    pub fn join_smart(&self,code:&str,preferred:Option<Ipv4Addr>,auto_port_mapping:bool,allow_relay:bool,identity:Arc<StaticIdentity>,overlay:Overlay,adapter:String,stun:Vec<SocketAddrV4>,public:bool,loopback:bool)->Result<RoomStatus,String>{
        self.join_smart_inner(code,preferred,auto_port_mapping,allow_relay,identity,overlay,adapter,stun,public,loopback,false)
    }
    pub fn join_desktop(&self,code:&str,preferred:Option<Ipv4Addr>,auto_port_mapping:bool,allow_relay:bool,identity:Arc<StaticIdentity>,overlay:Overlay,adapter:String,stun:Vec<SocketAddrV4>,public:bool,loopback:bool)->Result<RoomStatus,String>{
        self.join_smart_inner(code,preferred,auto_port_mapping,allow_relay,identity,overlay,adapter,stun,public,loopback,!loopback)
    }
    fn join_smart_inner(&self,code:&str,preferred:Option<Ipv4Addr>,auto_port_mapping:bool,allow_relay:bool,identity:Arc<StaticIdentity>,overlay:Overlay,adapter:String,stun:Vec<SocketAddrV4>,public:bool,loopback:bool,auto_ethernet:bool)->Result<RoomStatus,String>{
        let code=code.trim().strip_prefix("meshlink://room/").unwrap_or(code.trim());
        if directory::valid(code){
            return self.launch(None,Some(code.into()),None,None,None,None,None,preferred,identity,overlay,adapter,stun,public,loopback,auto_port_mapping,None,allow_relay,false,auto_ethernet,None);
        }
        let invite=Invite::parse(code)?;
        validate_guest(&invite,&identity,preferred)?;
        self.launch(Some(invite),None,None,None,None,None,None,preferred,identity,overlay,adapter,stun,public,loopback,auto_port_mapping,None,allow_relay,false,auto_ethernet,None)
    }
    fn launch(&self,invite:Option<Invite>,lookup_code:Option<String>,custom:Option<wire::RoomNetwork>,vm_config:Option<mesh_ipc::proto::VmBridgeOptions>,chosen_code:Option<String>,lan_config:Option<mesh_ipc::proto::LanRouteOptions>,same_config:Option<mesh_ipc::proto::SameLanOptions>,preferred:Option<Ipv4Addr>,identity:Arc<StaticIdentity>,overlay:Overlay,adapter:String,stun:Vec<SocketAddrV4>,public:bool,loopback:bool,auto_port_mapping:bool,relay_address:Option<String>,allow_relay:bool,ethernet_mode:bool,auto_ethernet:bool,ethernet_pool:Option<ethernet_admission::Pool>)->Result<RoomStatus,String>{
        let mut running=self.active.lock().unwrap();
        if running.as_ref().is_some_and(|r|r.thread.as_ref().is_none_or(|t|!t.is_finished())){return Err("已有活动房间，请先退出".into());}
        if let Some(old)=running.take(){if let Some(t)=old.thread{let _=t.join();}}
        *self.last.lock().unwrap()=RoomStatus::default();
        let stop=Arc::new(AtomicBool::new(false));
        let view=Arc::new(Mutex::new(RoomStatus{active:true,state:"STARTING".into(),role:(if invite.is_some()||lookup_code.is_some(){"client"}else{"host"}).into(),short_code:lookup_code.clone().or_else(||chosen_code.clone()),..Default::default()}));
        let role=if invite.is_some()||lookup_code.is_some(){"client"}else{"host"};
        let trace=Trace::new(role);
        trace.info("ROOM_BEGIN",format!("版本 {} | 角色 {role} | 连接方式 {} | 自定义客户端 IP {:?}",env!("CARGO_PKG_VERSION"),if ethernet_mode{"Ethernet 实验网桥"}else if same_config.is_some(){"同网段桥接"}else if lan_config.is_some(){"真实 LAN 路由"}else if role=="client"{"由房主决定"}else{"独立虚拟网段"},preferred));
        let t=trace.clone();
        let (kicks,kick_rx)=mpsc::sync_channel(32);
        let (s,v,pool)=(stop.clone(),view.clone(),self.pool.clone());
        #[cfg(test)] let faults=self.faults.clone();
        let thread=std::thread::Builder::new().name("meshlink-room".into()).spawn(move||{
            let result=std::panic::catch_unwind(std::panic::AssertUnwindSafe(||->Result<(),String>{
                let mut invite=if let Some(code)=lookup_code{
                    v.lock().unwrap().state="RESOLVING".into();
                    t.phase("查找房间");t.info("DIRECTORY_START","通过公共信令与局域网查询 8 位码（不记录连接码）");
                    match directory::lookup(&code,&pool,&s,Some(&t)){
                        Ok(i)=>{validate_guest(&i,&identity,preferred)?;t.info("DIRECTORY_FOUND",format!("已找到房主 {}；邀请包含 {} 个候选，{} 个信令服务",peer_ref(&i.host_id),i.candidates.len(),i.brokers.len()));Some(i)}
                        Err(_) if s.load(Ordering::Acquire)=>return Ok(()),
                        Err(e)=>return Err(e),
                    }
                }else{invite};
                if let Some(code)=chosen_code.as_deref(){
                    v.lock().unwrap().state="CHECKING_CODE".into();
                    if let Err(e)=directory::ensure_available(code,&pool,&s,Some(&t)){
                        if s.load(Ordering::Acquire){return Ok(());}
                        return Err(e);
                    }
                }
                let mut adapter=adapter;
                if auto_ethernet&&invite.as_ref().is_some_and(|i|i.ethernet)&&!overlay.lock().unwrap().is_ethernet(){
                    #[cfg(windows)] {
                        t.phase("检测二层专用 TAP");
                        let inventory=tap_config::inventory()?;
                        let tap=inventory.guest()?;
                        let network=invite.as_ref().unwrap().network();
                        let local=mesh_vnic::local_ipv4_interfaces().map_err(|e|e.to_string())?;
                        if tap_config::guest_overlap(network,local,tap.index){return Err("二层房间网段与客户端其他网卡重叠，请改用真实 LAN 单 IP 路由".into());}
                        *overlay.lock().unwrap()=Box::new(crate::overlay::ManagedTapOverlay::new(tap.guid.clone(),false)?);
                        adapter=tap_config::TAP_NAME.into();
                        t.info("TAP_AUTO_SELECTED","房主为 Ethernet 房间，已自动选择专用 TAP；不更改物理网卡");
                    }
                    #[cfg(not(windows))] return Err("二层实验房间需要 Windows TAP 客户端".into());
                }
                t.phase("检测本机网络 / 代理");
                let (kind,tap_guid)={let o=overlay.lock().unwrap();(o.kind(),o.tap_guid().map(str::to_owned))};
                let guard=if kind=="tap"{
                    Some(network_guard::NetworkGuard::begin_tap_logged(&adapter,tap_guid.as_deref().ok_or("缺少专用 TAP GUID")?,&t,relay_address.is_some()||(role=="client"&&allow_relay),if role=="host"&&ethernet_mode{custom}else{None})?)
                }else if kind=="wintun"{Some(network_guard::NetworkGuard::begin_logged(&adapter,&t,relay_address.is_some()||(role=="client"&&allow_relay))?)}else{None};
                let policy=guard.as_ref().map(|g|g.uplink_policy());
                if let Some(g)=guard.as_ref(){v.lock().unwrap().uplink_diagnostics=Some(g.diagnostics());}
                if overlay.lock().unwrap().is_ethernet()!=invite.as_ref().map(|i|i.ethernet).unwrap_or(ethernet_mode){
                    return Err("房间连接类型与本机网卡不匹配：二层房间需要专用 Ethernet TAP".into());
                }
                if !allow_relay{if let Some(i)=invite.as_mut(){i.relay=None;i.candidates.retain(|a|!relay::is_relay(*a));}}
                let relay_configured=relay_address.is_some()||invite.as_ref().is_some_and(|i|i.relay.is_some());
                t.phase("收集 UDP / STUN 候选");
                let net=UdpPair::bind_with_policy(stun,public,loopback,policy.as_ref(),Some(&t),relay_configured).map_err(|e|e.to_string())?;
                t.info("UDP_STATS",net.diagnostic());t.info("UDP_CANDIDATES",net.candidate_diagnostic());
                let mut net=net;
                #[cfg(test)] net.set_faults(faults);
                net.start_mapping(auto_port_mapping,&t);
                if s.load(Ordering::Acquire){return Ok(());}
                if let Some(invite)=invite {
                    if let Some(r)=&invite.relay{net.start_relay(r,invite.secret,identity.device_id(),&t);}
                    run_guest(net,invite,preferred,identity,&overlay,&adapter,&s,&v,&pool,guard,&t)
                }else{
                    let same_plan=same_config.as_ref().map(|c|bridge::SameLanPlan::prepare(c,loopback)).transpose()?;
                    let mut invite=Invite{secret:wire::random()?,host_id:identity.device_id().into(),host_key:*identity.public(),brokers:pool.room_brokers(),candidates:net.candidates(),custom:same_plan.map(|p|p.network).or(custom),lan:None,same_lan:same_plan.is_some(),ethernet:ethernet_mode,relay:relay_address};
                    if let Some(r)=&invite.relay{net.start_relay(r,invite.secret,identity.device_id(),&t);}
                    let lan_plan=lan_config.as_ref().map(|c|bridge::LanPlan::prepare(invite.network(),c,loopback)).transpose()?;
                    invite.lan=lan_plan.map(|p|p.route);
                    let code=if let Some(c)=chosen_code{c}else{
                        v.lock().unwrap().state="CHECKING_CODE".into();
                        let mut result=None;
                        for _ in 0..3{
                            let c=directory::new_code()?;
                            match directory::ensure_available(&c,&pool,&s,Some(&t)){
                                Ok(())=>{result=Some(c);break;}
                                Err(_) if s.load(Ordering::Acquire)=>return Ok(()),
                                Err(e) if e.contains("已有在线房间")=>continue,
                                Err(e)=>return Err(e),
                            }
                        }
                        result.ok_or("随机连接码冲突，请重新创建房间")?
                    };
                    run_host(net,invite,vm_config,lan_plan,same_plan,code,loopback,identity,&overlay,&adapter,&s,&v,&pool,guard,&t,kick_rx,ethernet_pool)
                }
            })).unwrap_or_else(|_|Err("房间工作线程异常退出，已停止组网".into()));
            s.store(true,Ordering::Release);
            t.info("ROOM_CLEANUP","开始回收 MeshLink 房间资源");
            let cleanup=overlay.lock().unwrap_or_else(|e|e.into_inner()).teardown().map_err(|e|format!("虚拟网卡清理失败，请完全退出 MeshLink 并重启电脑：{e}"));
            let result=match (result,cleanup){
                (Ok(()),r)=>r,
                (Err(e),Ok(()))=>Err(e),
                (Err(e),Err(c))=>Err(format!("{e}；{c}")),
            };
            let mut status=v.lock().unwrap_or_else(|e|e.into_inner());status.active=false;status.short_code=None;status.directory_signals.clear();status.local_ip=None;status.members.clear();status.signals.clear();
            match result{
                Ok(())=>{t.info("ROOM_CLOSED","房间已关闭，网卡清理完成");t.finish("已退出");status.state="CLOSED".into();status.code=None;}
                Err(e)=>{t.error("ROOM_FAILED",format!("阶段 {}：{e}",t.snapshot().phase));t.finish("连接失败");status.state="FAILED".into();status.error=Some(e);status.code=None;}
            }
        }).map_err(|e|format!("房间线程启动失败: {e}"))?;
        let mut initial=view.lock().unwrap().clone();
        initial.connection_log=Some(trace.snapshot());
        *running=Some(RunningRoom{stop,view,thread:Some(thread),trace,kicks});
        Ok(initial)
    }
    /// Keep a closing room present until its worker joins. Status queries
    /// stay responsive, and a new room cannot acquire the same interface.
    pub fn leave(&self){
        let thread={
            let mut running=self.active.lock().unwrap();
            let Some(room)=running.as_mut()else{return;};
            room.trace.info("LEAVE_REQUEST","用户请求退出房间");
            room.stop.store(true,Ordering::Release);
            let t=room.thread.take();
            if t.is_some(){let mut v=room.view.lock().unwrap_or_else(|e|e.into_inner());if v.active{v.state="CLOSING".into();}}
            t
        };
        let Some(thread)=thread else{return;};
        let result=thread.join();
        let mut running=self.active.lock().unwrap();
        if let Some(room)=running.take(){
            let mut status=room.view.lock().unwrap_or_else(|e|e.into_inner()).clone();
            if result.is_err(){status.state="FAILED".into();status.error=Some("房间线程异常退出，请检查网卡及诊断日志".into());status.active=false;}
            status.connection_log=Some(room.trace.snapshot());
            *self.last.lock().unwrap()=status;
        }
    }
}
impl Drop for RoomService{fn drop(&mut self){self.leave();}}

fn validate_guest(invite:&Invite,identity:&StaticIdentity,preferred:Option<Ipv4Addr>)->Result<(),String>{
    if invite.host_id==identity.device_id(){return Err("不能加入自己创建的房间".into());}
    if preferred.is_some_and(|ip|!invite.member_ip(ip)||ip==invite.host_ip()){
        return Err(format!("自定义客户端 IP 必须位于 {} 且不能占用房主或游戏服务器地址",invite.network().cidr()));
    }
    Ok(())
}
fn path(addr:SocketAddr)->String {(if relay::is_relay(addr){"TCP 中继"}else if addr.is_ipv6(){"IPv6"}else{"IPv4"}).into()}
fn bring_up(overlay:&Overlay,adapter:&str,local:Ipv4Addr,network:wire::RoomNetwork)->Result<(),String>{
    overlay.lock().unwrap().bring_up_room(OverlayConfig{adapter_name:adapter.into(),tunnel_type:"MeshLink".into(),local_ip:local,subnet:network.subnet,prefix:network.prefix}).map_err(|e|e.to_string())
}
fn route(overlay:&Overlay,ip:Ipv4Addr)->Result<(),String>{overlay.lock().unwrap().add_peer_route(ip).map_err(|e|e.to_string())}
/// Count only IPv4 packet metadata, never game payloads. Queue acceptance is
/// distinct from actual Windows LAN delivery/return-path reachability.
#[derive(Debug,Clone,Default,Serialize)]
pub struct FlowStats{
    from_peer:u64,from_vnic:u64,to_vnic_queued:u64,to_vnic_failed:u64,to_peer_attempted:u64,unforwarded:u64,to_lan_gateway:u64,from_lan_gateway:u64,
    last_peer_unicast:Option<(Ipv4Addr,Ipv4Addr,u8)>,last_vnic_unicast:Option<(Ipv4Addr,Ipv4Addr,u8)>,
}
impl FlowStats{
    fn observe(&mut self,peer:bool,bytes:&[u8])->Option<(Ipv4Addr,Ipv4Addr)>{
        if peer{self.from_peer+=1;}else{self.from_vnic+=1;}
        let (src,dst)=wire::ipv4(bytes)?;
        if !dst.is_multicast()&&!dst.is_broadcast(){
            let item=Some((src,dst,bytes[9]));
            if peer{self.last_peer_unicast=item;}else{self.last_vnic_unicast=item;}
        }
        Some((src,dst))
    }
    fn attempts(&self)->u64{self.to_vnic_queued+self.to_vnic_failed+self.to_peer_attempted+self.to_lan_gateway}
    fn inject(&mut self,overlay:&Overlay,bytes:&[u8],trace:&Trace){
        match overlay.lock().unwrap().send_packet(bytes){
            Ok(())=>self.to_vnic_queued+=1,
            Err(e)=>{self.to_vnic_failed+=1;trace.limited("WARN","DATA_VNIC_INJECT_FAILED","vnic",format!("业务帧未能进入虚拟网卡发送队列：{e}"));}
        }
    }
    fn summary(&self)->String{
        format!("对端业务包={} 本机虚拟网卡出站={} 尝试转发对端={} 虚拟网卡注入入队={} 注入失败={} 未转发={} LAN转发输入={} LAN转发返回={}；最近来自对端单播(src,dst,IP协议)={:?}；最近本机虚拟网卡单播={:?}；入队不代表真实 LAN 设备收到",self.from_peer,self.from_vnic,self.to_peer_attempted,self.to_vnic_queued,self.to_vnic_failed,self.unforwarded,self.to_lan_gateway,self.from_lan_gateway,self.last_peer_unicast,self.last_vnic_unicast)
    }
}
fn outgoing(overlay:&Overlay)->Result<Option<Vec<u8>>,String>{overlay.lock().unwrap().recv_timeout(Duration::ZERO).map_err(|e|format!("虚拟网卡数据通道失败：{e}"))}
fn send_noise(net:&UdpPair,channel:&mut NoiseChannel,to:SocketAddr,kind:u8,data:&[u8]){
    // 业务 MTU 由虚拟网卡配置约束；不将 UDP 噪音交给信令。
    if data.len()>65000{return;}
    let mut bytes=Vec::new();if channel.send(&wire::wrap(kind,data),&mut bytes).is_ok(){let _=net.send(to,&bytes);}
}
fn signal(net:&UdpPair,bus:&SignalBus,invite:&Invite,message:&Signal,targets:&[SocketAddr]){
    if let Ok(sealed)=invite.seal(message){bus.publish(&sealed);net.send_all(targets,&sealed,false);}
}
fn merge_candidates(existing:&mut Vec<SocketAddr>,new:Vec<SocketAddr>,from:Option<SocketAddr>){
    // Prioritize newly advertised endpoint mappings over stale entries, keeping a bounded
    // tail of old addresses for NAT rebinding and interface changes.
    let mut latest=Vec::new();
    if let Some(from)=from{latest.push(from);}
    latest.extend(new);latest.append(existing);
    *existing=wire::endpoints(latest);
}

struct HostPeer {
    key:[u8;32], request:String, ip:Ipv4Addr, candidates:Vec<SocketAddr>,
    channel:Option<NoiseChannel>,paths:DirectPaths,connected:bool,
    seen:Instant,last_offer:Option<Instant>,
}
impl HostPeer {
    fn send(&mut self,net:&UdpPair,kind:u8,data:&[u8]){
        if let (Some(c),Some(to))=(self.channel.as_mut(),self.paths.active()){send_noise(net,c,to,kind,data);}
    }
    fn probe(&mut self,net:&UdpPair,now:Instant){
        if let Some(c)=self.channel.as_mut(){
            for (to,token) in self.paths.probes(&self.candidates,now){send_noise(net,c,to,PATH_PROBE,&token);}
            self.paths.choose(now);
        }
    }
}
fn members(host_id:&str,host_ip:Ipv4Addr,peers:&HashMap<String,HostPeer>)->Vec<Member>{
    let mut out=vec![Member{id:host_id.into(),ip:host_ip,path:"房主".into(),rtt_ms:None,probe_loss_pct:None,probe_samples:0}];
    out.extend(peers.iter().filter(|(_,p)|p.connected).map(|(id,p)|Member{id:id.clone(),ip:p.ip,path:if p.seen.elapsed()>=RECONNECT_AFTER{"重连中".into()}else{p.paths.active().map(path).unwrap_or_else(||"探测中".into())},rtt_ms:p.paths.rtt(),probe_loss_pct:p.paths.probe_quality().0,probe_samples:p.paths.probe_quality().1}));
    out.sort_by_key(|m|m.ip);out
}
fn host_signal(net:&UdpPair,bus:&SignalBus,invite:&Invite,peers:&mut HashMap<String,HostPeer>,same:Option<&bridge::SameLanRuntime>,admission:Option<&mut ethernet_admission::ArpAdmission>,blocked:&HashSet<String>,message:Signal,from:Option<SocketAddr>,trace:&Trace){
    let Signal::Join{guest,request,key,candidates,preferred_ip}=message else{return;};
    if guest==invite.host_id||!wire::valid_id(&guest)||!wire::valid_id(&request)||candidates.len()>wire::MAX_CANDIDATES{return;}
    let peer=peer_ref(&guest);
    if blocked.contains(&guest){signal(net,bus,invite,&Signal::Reject{guest,request,reason:"你已被房主移出本房间".into()},&wire::endpoints(candidates));return;}
    if !peers.get(&guest).is_some_and(|p|p.connected){trace.limited("INFO","HOST_JOIN_RECEIVED",&peer,format!("成员 {peer} 经 {} 请求加入；远端候选 {:?}；期望 IP {:?}",from.map(|a|a.to_string()).unwrap_or_else(||"MQTT".into()),candidates,preferred_ip));}
    if !peers.contains_key(&guest){
        if peers.len()+1>=invite.capacity(){
            trace.warn("HOST_ROOM_FULL",format!("拒绝成员 {peer}，房间容量已满"));
            signal(net,bus,invite,&Signal::Full{guest,request},&wire::endpoints(candidates));return;
        }
        let used=|ip|peers.values().any(|p|p.ip==ip);
        trace.info("HOST_IP_CHECK",format!("成员 {peer} 开始 IP 分配/重复检测；同网段桥接={}",same.is_some()));
        let selected=if let Some(admission)=admission{
            use ethernet_admission::Admission;
            match admission.request(&guest,&request,key,preferred_ip,Instant::now(),|reserved|
                invite.choose_ip(preferred_ip,|ip|used(ip)||reserved(ip))) {
                Admission::Available(ip)=>Ok(ip),
                Admission::Waiting=>return,
                Admission::Duplicate=>Err("指定 IP 与真实 LAN 设备或其他成员冲突".into()),
                Admission::Exhausted=>Err("Ethernet 地址池或等待队列已满".into()),
                Admission::InvalidRequest=>Err("此设备已有地址冲突探测请求".into()),
            }
        }else if let Some(same)=same{same.choose(preferred_ip,used)}else{
            invite.choose_ip(preferred_ip,used).ok_or_else(||"指定虚拟 IP 不可用或已被其他成员占用（或地址池已满）".into())
        };
        let ip=match selected{
            Ok(ip)=>{trace.info("HOST_IP_RESERVED",format!("成员 {peer} 预分配 IP {ip}"));ip},
            Err(reason)=>{trace.limited("WARN","HOST_IP_REJECT",&peer,format!("成员 {peer}：{reason}"));signal(net,bus,invite,&Signal::Reject{guest,request,reason},&wire::endpoints(candidates));return;}
        };
        peers.insert(guest.clone(),HostPeer{key,request:request.clone(),ip,candidates:vec![],channel:None,paths:DirectPaths::default(),connected:false,seen:Instant::now(),last_offer:None});
    }
    let p=peers.get_mut(&guest).unwrap();
    if p.key!=key{trace.limited("WARN","HOST_ID_MISMATCH",&peer,"已保留设备身份与加入请求不匹配");return;}
    if preferred_ip.is_some_and(|ip|ip!=p.ip){signal(net,bus,invite,&Signal::Reject{guest,request,reason:"已有此设备的 IP 保留记录，请退出旧连接或使用原 IP".into()},&wire::endpoints(candidates));return;}
    if p.request!=request {
        if p.seen.elapsed()<RECONNECT_AFTER{trace.limited("WARN","HOST_REJOIN_WAIT",&peer,"同一设备的旧连接尚未超时，等待重连窗口");return;}
        p.request=request.clone();
    }
    merge_candidates(&mut p.candidates,candidates,from);
    // Pending reservations expire even when repeated unauthenticated join signals arrive.
    if p.last_offer.is_some_and(|t|t.elapsed()<Duration::from_millis(400)){return;}
    p.last_offer=Some(Instant::now());
    // 对所有客人候选主动出站，形成双端 NAT 映射；同时借公共信令发现。
    if !p.connected{trace.limited("INFO","HOST_OFFER_SENT",&peer,format!("回复成员 {peer}，UDP 探测候选 {:?}；{}",p.candidates,bus.diagnostic()));}
    signal(net,bus,invite,&Signal::Offer{guest,request,candidates:net.candidates()},&p.candidates);
}
fn release_member(overlay:&Overlay,same:Option<&mut bridge::SameLanRuntime>,gateway:Option<&mut mesh_lan_gateway::Gateway>,ip:Ipv4Addr){
    if overlay.lock().unwrap().is_ethernet(){return;}
    if let Some(g)=gateway{g.remove_client(ip);}
    if let Some(same)=same{same.release(overlay,ip);}
    else if let Err(e)=overlay.lock().unwrap().remove_peer_route(ip){tracing::warn!(ip=%ip,error=%e,"member route cleanup failed");}
}
fn host_send_members(net:&UdpPair,host_id:&str,host_ip:Ipv4Addr,peers:&mut HashMap<String,HostPeer>){
    if let Ok(bytes)=serde_json::to_vec(&members(host_id,host_ip,peers)){
        for p in peers.values_mut().filter(|p|p.connected){p.send(net,MEMBERS,&bytes);}
    }
}
fn host_forward(net:&UdpPair,overlay:&Overlay,invite:&Invite,vm:Option<&bridge::BridgeRuntime>,gateway:Option<&mut mesh_lan_gateway::Gateway>,peers:&mut HashMap<String,HostPeer>,source:Option<&str>,bytes:&[u8],flow:&mut FlowStats,trace:&Trace){
    let before=flow.attempts();
    if let Some((src,dst))=flow.observe(source.is_some(),bytes){
        host_forward_inner(net,overlay,invite,vm,gateway,peers,source,bytes,src,dst,flow,trace);
    }
    if before==flow.attempts(){flow.unforwarded+=1;}
}
fn host_forward_inner(net:&UdpPair,overlay:&Overlay,invite:&Invite,vm:Option<&bridge::BridgeRuntime>,gateway:Option<&mut mesh_lan_gateway::Gateway>,peers:&mut HashMap<String,HostPeer>,source:Option<&str>,bytes:&[u8],src:Ipv4Addr,dst:Ipv4Addr,flow:&mut FlowStats,trace:&Trace){
    let host_ip=invite.host_ip();
    if invite.same_lan{
        if let Some(id)=source{
            if !peers.get(id).is_some_and(|p|p.connected&&p.ip==src){return;}
            if invite.group(dst){
                // Room fanout plus opt-in, bounded IPv4 native UDP discovery.
                if let Some(g)=gateway{g.discovery_input(bytes);}
                for (other,p) in peers.iter_mut(){if p.connected&&other!=id{flow.to_peer_attempted+=1;p.send(net,DATA,bytes);}}
            }else if invite.network().usable(dst){
                if let Some((other,p))=peers.iter_mut().find(|(_,p)|p.ip==dst){
                    if other!=id&&p.connected{flow.to_peer_attempted+=1;p.send(net,DATA,bytes);}
                }else if dst!=host_ip&&gateway.is_some(){flow.to_lan_gateway+=1;gateway.unwrap().input(bytes);}
                else{flow.inject(overlay,bytes,trace);}
            }
        }else if (gateway.is_none()||src==host_ip)&&invite.network().usable(src)&&!peers.values().any(|p|p.ip==src){
            if let Some((_,p))=peers.iter_mut().find(|(_,p)|p.ip==dst&&p.connected){flow.to_peer_attempted+=1;p.send(net,DATA,bytes);}
        }
        return;
    }
    if let Some(id)=source{
        if !peers.get(id).is_some_and(|p|p.connected&&p.ip==src){return;}
        if invite.lan.is_some_and(|l|l.allows(dst)){
            // Real LAN route: keep the original destination and guest IP.
            // Windows forwards (and optionally NATs) the packet on the host LAN.
            if let Some(g)=gateway{flow.to_lan_gateway+=1;g.input(bytes);}else{flow.inject(overlay,bytes,trace);}return;
        }
        if let Some(vm)=vm{
            if dst==vm.info.virtual_ip{
                // Only this reserved virtual server address is forwarded to the VM
                // network. The VM keeps the original client IP and replies via
                // its explicit return route. All other physical LAN IPs are excluded.
                if let Some(p)=bridge::translate(bytes,false,vm.info.virtual_ip,vm.info.target_ip){flow.inject(overlay,&p,trace);}
                return;
            }
        }
    }else if src!=host_ip{
        if gateway.is_none()&&invite.lan.is_some_and(|l|l.allows(src)){
            if let Some((_,p))=peers.iter_mut().find(|(_,p)|p.connected&&p.ip==dst){flow.to_peer_attempted+=1;p.send(net,DATA,bytes);}
            return;
        }
        // Windows delivers traffic routed back from the single selected VM
        // through Wintun. Present its stable room address to the client.
        if let Some(vm)=vm{
            if src==vm.info.target_ip{
                if let Some((_,p))=peers.iter_mut().find(|(_,p)|p.connected&&p.ip==dst){
                    if let Some(data)=bridge::translate(bytes,true,vm.info.target_ip,vm.info.virtual_ip){flow.to_peer_attempted+=1;p.send(net,DATA,&data);}
                }
            }
        }
        return;
    }
    if dst==host_ip {if source.is_some(){flow.inject(overlay,bytes,trace);}return;}
    if invite.group(dst){
        if source.is_some(){flow.inject(overlay,bytes,trace);}
        for (id,p) in peers.iter_mut(){if p.connected&&source!=Some(id.as_str()){flow.to_peer_attempted+=1;p.send(net,DATA,bytes);}}
    }else if invite.member_ip(dst){
        if let Some((_,p))=peers.iter_mut().find(|(id,p)|p.connected&&p.ip==dst&&source!=Some(id.as_str())){flow.to_peer_attempted+=1;p.send(net,DATA,bytes);}
    }
}
fn ethernet_deliver(net:&UdpPair,overlay:&Overlay,peers:&mut HashMap<String,HostPeer>,out:Result<Vec<ethernet::Delivery>,ethernet::EthernetError>,flow:&mut FlowStats,trace:&Trace){
    match out {
        Ok(deliveries)=>for delivery in deliveries {match delivery{
            ethernet::Delivery::Tap(frame)=>flow.inject(overlay,&frame,trace),
            ethernet::Delivery::Member{session,fragment}=>{
                if let Some(p)=peers.values_mut().find(|p|p.connected&&p.channel.as_ref().is_some_and(|c|c.session_id()==session)){
                    flow.to_peer_attempted+=1;p.send(net,ethernet::ETHERNET_FRAGMENT,&fragment);
                }
            }
        }},
        Err(e)=>{flow.unforwarded+=1;trace.limited("WARN","L2_DROP","ethernet",format!("{e:?}"));}
    }
}
fn detach_ethernet(plane:Option<&mut ethernet::HostEthernet>,peer:&HostPeer){
    if let (Some(plane),Some(channel))=(plane,peer.channel.as_ref()){plane.detach(channel.session_id());}
}
fn host_packet(net:&UdpPair,overlay:&Overlay,invite:&Invite,vm:Option<&bridge::BridgeRuntime>,mut same:Option<&mut bridge::SameLanRuntime>,mut gateway:Option<&mut mesh_lan_gateway::Gateway>,mut ethernet:Option<&mut ethernet::HostEthernet>,identity:&StaticIdentity,peers:&mut HashMap<String,HostPeer>,from:SocketAddr,bytes:&[u8],flow:&mut FlowStats,trace:&Trace){
    let Ok(f)=crypto::decode_frame(bytes) else{return;};
    let room=invite.room_id();
    if f.is_handshake(){
        if !f.has_intro(){return;}
        let Ok((id,_))=f.intro() else{return;};
        let peer=peer_ref(id);
        let Some(p)=peers.get_mut(id) else{trace.limited("WARN","HOST_HANDSHAKE_NO_JOIN",&peer,format!("收到成员 {peer} 来自 {from} 的 UDP 握手，但未收到有效加入信令/保留 IP"));return;};
        trace.limited("INFO","HOST_HANDSHAKE_RX",&peer,format!("收到成员 {peer} 来自 {from} 的 UDP 握手"));
        if let Some(c)=p.channel.as_ref(){
            if c.session_id()==f.session_id {
                if let Some(msg)=c.msg2_cache(){if let Err(e)=net.send(from,msg){trace.limited("WARN","HOST_HANDSHAKE_TX_FAILED",&peer,format!("{from}: {e}"));}}
                return;
            }
            if p.connected&&p.seen.elapsed()<RECONNECT_AFTER{return;}
        }
        match crypto::respond(identity,&room,bytes,Some(&p.key)){
            Ok((epoch,msg2))=>{
                detach_ethernet(ethernet.as_deref_mut(),p);
                p.channel=Some(NoiseChannel::from_epoch(epoch,Role::Responder,identity.device_id(),id,CryptoPolicy::default()).with_session_id(f.session_id));
                p.paths.initial(from,Instant::now());p.connected=false;p.seen=Instant::now();
                match net.send(from,&msg2){
                    Ok(_)=>trace.info("HOST_HANDSHAKE_REPLY",format!("成员 {peer} 握手已验证，已发送回复至 {from}")),
                    Err(e)=>trace.warn("HOST_HANDSHAKE_TX_FAILED",format!("{from}: {e}")),
                }
            }
            Err(e)=>trace.limited("WARN","HOST_HANDSHAKE_FAILED",&peer,format!("成员 {peer}: {e}")),
        }
        return;
    }
    let found=peers.iter().find(|(_,p)|p.channel.as_ref().is_some_and(|c|c.session_id()==f.session_id)).map(|(id,_)|id.clone());
    let Some(id)=found else{return;};
    let payload={
        let p=peers.get_mut(&id).unwrap();
        let Some(channel)=p.channel.as_mut() else{return;};
        let RecvOutcome::Accepted(data)=channel.recv(&f) else{return;};
        p.paths.receive(from,Instant::now());p.seen=Instant::now();data
    };
    let Some((&kind,data))=payload.split_first() else{return;};
    let net_addr=invite.subnet();
    let host_ip=invite.host_ip();
    match kind{
        READY=>{
            let p=peers.get(&id).unwrap();
            if data==[if invite.ethernet{2}else{0}]{
                trace.limited("INFO","HOST_WELCOME",&peer_ref(&id),format!("成员 {} 已建立双向握手；发送 IP {}",peer_ref(&id),p.ip));
                let welcome=Welcome{guest:p.ip,host:host_ip,subnet:net_addr,prefix:invite.network().prefix,members:members(&invite.host_id,host_ip,peers)};
                if let Ok(data)=serde_json::to_vec(&welcome){if let Some(c)=peers.get_mut(&id).unwrap().channel.as_mut(){send_noise(net,c,from,WELCOME,&data);}}
            }else if data==[if invite.ethernet{3}else{1}] {
                let ip=p.ip;
                if !p.connected{trace.info("HOST_ROUTE_INSTALL",format!("成员 {} 确认 IP {ip}，开始安装房主路由/桥接",peer_ref(&id)));}
                let installed=if let Some(plane)=ethernet.as_deref_mut(){p.channel.as_ref().ok_or("Ethernet session unavailable".to_string()).and_then(|c|plane.attach(c).map_err(|e|format!("{e:?}")))}else if let Some(same)=same.as_deref_mut(){same.install(overlay,ip)}else{route(overlay,ip)};
                match installed{
                    Ok(())=>{
                        if !peers.get(&id).unwrap().connected{trace.info("HOST_MEMBER_CONNECTED",format!("成员 {} IP {ip} 加入成功，路径 {}",peer_ref(&id),path(from)));if let Some(e)=same.as_ref().and_then(|r|r.status().proxy_warning){trace.warn("HOST_PROXY_ARP_WARNING",e);}}
                        peers.get_mut(&id).unwrap().connected=true;
                        host_send_members(net,&invite.host_id,host_ip,peers);
                    }
                    Err(e)=>{
                        trace.error("HOST_ROUTE_FAILED",format!("成员 {} IP {ip}：{e}",peer_ref(&id)));
                        if let Some(mut p)=peers.remove(&id){detach_ethernet(ethernet.as_deref_mut(),&p);release_member(overlay,same.as_deref_mut(),gateway.as_deref_mut(),p.ip);for _ in 0..3{p.send(net,ROOM_ERROR,e.as_bytes());}}
                    }
                }
            }else if invite.ethernet{
                if let Some(c)=peers.get_mut(&id).unwrap().channel.as_mut(){
                    send_noise(net,c,from,ROOM_ERROR,"房间需要 Ethernet v6 客户端".as_bytes());
                }
            }
        }
        PATH_PROBE=>{if data.len()==8{if let Some(c)=peers.get_mut(&id).unwrap().channel.as_mut(){send_noise(net,c,from,PATH_ACK,data);}}},
        PATH_ACK=>{let p=peers.get_mut(&id).unwrap();p.paths.ack(from,data,Instant::now());p.paths.choose(Instant::now());},
        KEEPALIVE=>{},
        DATA if !invite.ethernet=>host_forward(net,overlay,invite,vm,gateway.as_deref_mut(),peers,Some(&id),data,flow,trace),
        ethernet::ETHERNET_FRAGMENT if invite.ethernet=>{
            if peers.get(&id).is_some_and(|p|p.connected){
                if let Some(plane)=ethernet.as_deref_mut(){
                    flow.from_peer+=1;
                    let out=plane.authenticated_fragment(f.session_id,data,Instant::now());
                    ethernet_deliver(net,overlay,peers,out,flow,trace);
                }
            }
        },
        LEAVE=>{if let Some(p)=peers.remove(&id){trace.info("HOST_MEMBER_LEFT",format!("成员 {} IP {} 退出",peer_ref(&id),p.ip));detach_ethernet(ethernet.as_deref_mut(),&p);release_member(overlay,same.as_deref_mut(),gateway.as_deref_mut(),p.ip);}host_send_members(net,&invite.host_id,host_ip,peers);}
        _=>{},
    }
}
fn run_host(mut net:UdpPair,invite:Invite,vm_config:Option<mesh_ipc::proto::VmBridgeOptions>,lan_plan:Option<bridge::LanPlan>,same_plan:Option<bridge::SameLanPlan>,short_code:String,mock:bool,identity:Arc<StaticIdentity>,overlay:&Overlay,adapter:&str,stop:&Arc<AtomicBool>,view:&Arc<Mutex<RoomStatus>>,pool:&SignalPool,mut guard:Option<network_guard::NetworkGuard>,trace:&Trace,kicks:Receiver<KickRequest>,ethernet_pool:Option<ethernet_admission::Pool>)->Result<(),String>{
    let network=invite.network();let host_ip=network.host;
    let transit=same_plan.map(|p|p.transit).unwrap_or(network);
    trace.phase("创建房主虚拟网卡");
    trace.info("HOST_NETWORK",format!("房主 {} | 房间网段 {}，房主 IP {}，内部网段 {}，桥接={}",peer_ref(&invite.host_id),network.cidr(),host_ip,transit.cidr(),invite.same_lan));
    if let Some(g)=&guard{
        g.verify()?;
        if let Some(p)=&same_plan{g.check_lan(p.interface_index())?;}
        if let Some(p)=&lan_plan{g.check_lan(p.interface_index())?;}
    }
    if stop.load(Ordering::Acquire){return Ok(());}
    bring_up(overlay,adapter,transit.host,transit)?;
    if let Some(g)=guard.as_mut(){g.after_overlay_up()?;}
    trace.info("HOST_VNIC_READY",format!("虚拟网卡 {adapter} 已就绪；未修改系统默认路由"));
    net.exclude_room_network(transit.subnet,transit.prefix);
    let binding=same_plan.and_then(|p|p.gateway_binding()).or_else(||lan_plan.and_then(|p|p.gateway_binding()));
    let mut gateway=if let Some((source,index))=binding.filter(|_|!mock){
        let seed=u64::from_ne_bytes(wire::random::<8>()?);
        let mut g=mesh_lan_gateway::Gateway::new(source,index,seed).map_err(|e|format!("免配置 LAN 转发初始化失败：{e}；请检查宿主网卡，或选择保留成员 IP / 回程路由模式"))?;
        if let Some(p)=same_plan.as_ref(){let ports:Vec<_>=p.discovery_ports.iter().copied().filter(|p|*p>0).collect();g.enable_discovery(p.network.subnet,p.network.prefix,&ports).map_err(|e|e.to_string())?;if !ports.is_empty(){trace.info("HOST_LAN_DISCOVERY",format!("已启用实验性 UDP 广播查询代理，端口 {:?}",ports));}}
        trace.info("HOST_LAN_GATEWAY_READY",format!("免配置 TCP/UDP/ICMP 转发已启动，LAN 源地址 {source}，接口 {index}；不创建 Windows NAT，不依赖代理 ARP"));Some(g)
    }else{None};
    let mut same=same_plan.map(|p|bridge::SameLanRuntime::activate(p,mock)).transpose()?;
    if let Some(r)=same.as_mut(){r.set_guard(guard.clone());}
    // Same-LAN physical forwarding is acquired only for a verified member.
    // Explicit LAN/legacy VM mode keeps its existing return route contract;
    // all leases are dropped before the room worker tears down Wintun.
    let vm=match vm_config {Some(config)=>Some(bridge::BridgeRuntime::activate(network,config,mock)?),None=>None};
    let mut bus=SignalBus::start(&invite.brokers,invite.topic(),stop.clone(),Some(trace));
    let lan_runtime=lan_plan.map(|p|bridge::LanRuntime::activate(network,p,&invite.room_id(),mock)).transpose()?;
    if let Some(g)=&guard{if vm.is_some()||lan_runtime.is_some(){g.verify()?;}}
    let watch=guard.as_ref().map(|g|{
        match binding {
            Some((_,index)) if gateway.is_some() && invite.lan.is_some_and(|lan|lan.prefix==32) =>
                g.watch_single_server(index,trace),
            _ => g.watch(),
        }
    });
    let mut directory=directory::Host::new(short_code.clone(),pool,stop.clone(),Some(trace));
    let mut current=invite.clone();
    current.candidates=net.candidates();
    {
        let mut v=view.lock().unwrap();
        v.room_id=invite.room_id();v.code=Some(current.code()?);v.short_code=Some(short_code);v.local_ip=Some(host_ip);v.state="WAITING".into();v.ipv6_available=net.has_v6();v.ipv6_stun_verified=net.ipv6_stun_verified();v.nat_v4_mappings=net.nat_v4_mappings();v.port_mapping=net.mapping_status();v.relay_enabled=net.relay_enabled();v.relay_online=net.relay_online();v.relay_error=net.relay_error();
        v.network_cidr=Some(network.cidr());v.host_ip=Some(host_ip);v.max_members=invite.capacity();v.vm_alias=network.vm_alias;v.vm_bridge=vm.as_ref().map(|b|b.info.clone());v.lan_route=invite.lan;v.lan_status=lan_runtime.as_ref().map(|r|r.info.clone());v.same_lan=invite.same_lan;v.ethernet=invite.ethernet;v.bridge_status=same.as_ref().map(|r|r.status());v.lan_gateway=gateway.as_ref().map(|g|g.stats());
    }
    trace.phase("等待成员加入");trace.info("HOST_WAITING",format!("房间已创建；{}",net.diagnostic()));trace.info("HOST_CANDIDATES",net.candidate_diagnostic());
    let mut ethernet=invite.ethernet.then(ethernet::HostEthernet::default);
    let mut admission=if invite.ethernet{
        let tap_mac=overlay.lock().unwrap().ethernet_mac().ok_or("Ethernet 后端未提供真实网卡 MAC，无法执行重复 IP 探测")?;
        // Windows may adopt the TAP device MAC as its bridge interface MAC.
        // Use a distinct locally administered source so a VM's unicast ARP
        // response is switched back to our TAP rather than consumed by Windows.
        let mut probe_mac=wire::random::<6>()?;
        probe_mac[0]=(probe_mac[0]|2)&0xfe;
        if probe_mac==tap_mac{probe_mac[5]^=1;}
        Some(ethernet_admission::ArpAdmission::new(probe_mac).with_pool(ethernet_pool))
    }else{None};
    let mut peers=HashMap::<String,HostPeer>::new();let mut flow=FlowStats::default();let mut blocked=HashSet::new();
    let mut trace_tick=Instant::now();
    let mut tick=Instant::now();let mut stun=Instant::now();let mut status=Instant::now();let mut broker_tick=Instant::now();
    let mut dhcp_probe_at=Instant::now()+Duration::from_secs(2);let mut dhcp_round=0u8;let mut dhcp_xid=0u32;let mut l2_status_at:Option<Instant>=None;
    let mut dhcp_mac=wire::random::<6>()?;dhcp_mac[0]=(dhcp_mac[0]|2)&0xfe;
    if invite.ethernet&&overlay.lock().unwrap().ethernet_mac()==Some(dhcp_mac){dhcp_mac[5]^=1;}
    let mut last_l2_alerts=(false,0u64,0u64);
    while !stop.load(Ordering::Acquire){
        if let Some(e)=watch.as_ref().and_then(|w|w.fault()){trace.error("NETWORK_CHANGED",&e);return Err(e);}
        for _ in 0..32{
            let Ok((id,reply))=kicks.try_recv()else{break;};
            let result=if blocked.len()>=1024{Err("本房间移除名单已满，请重建房间".into())}
            else if let Some(mut p)=peers.remove(&id){
                blocked.insert(id.clone());
                detach_ethernet(ethernet.as_mut(),&p);
                for _ in 0..3{p.send(&net,ROOM_ERROR,"你已被房主移出本房间".as_bytes());}
                release_member(overlay,same.as_mut(),gateway.as_mut(),p.ip);
                trace.info("HOST_MEMBER_KICKED",format!("已移除成员 {} 及其路由",peer_ref(&id)));
                host_send_members(&net,&invite.host_id,host_ip,&mut peers);
                let mut v=view.lock().unwrap();v.members=members(&invite.host_id,host_ip,&peers);v.blocked_members=blocked.len();Ok(())
            }else{Err("成员已离开".into())};
            let _=reply.send(result);
        }
        directory.poll(&current,pool);
        for _ in 0..64{
            let Ok(bl)=bus.rx.try_recv()else{break;};
            if let Some(s)=invite.open(&bl){host_signal(&net,&bus,&invite,&mut peers,same.as_ref(),admission.as_mut(),&blocked,s,None,trace);}
        }
        for (from,bytes) in net.receive(64){
            if net.handle_stun(from,&bytes){continue;}
            net.record_peer_receive(from,bytes.len());
            if let Some(s)=invite.open(&bytes){host_signal(&net,&bus,&invite,&mut peers,same.as_ref(),admission.as_mut(),&blocked,s,Some(from),trace);}
            else {host_packet(&net,overlay,&invite,vm.as_ref(),same.as_mut(),gateway.as_mut(),ethernet.as_mut(),&identity,&mut peers,from,&bytes,&mut flow,trace);}
            if let Some(e)=same.as_mut().and_then(|r|r.take_fault()){return Err(e);}
        }
        // Discover DHCP servers on the isolated physical segment and room
        // members. Send only DISCOVER with a synthetic MAC, never REQUEST.
        if let Some(plane)=ethernet.as_mut(){
            let now=Instant::now();
            if now>=dhcp_probe_at{
                // A just-activated Windows bridge can take time to begin
                // forwarding. Repeat the same transaction so delayed offers
                // still match, then back off for a minute.
                if dhcp_round==0{dhcp_xid=u32::from_be_bytes(wire::random::<4>()?);}
                let request=mesh_l2::control::discover(dhcp_mac,dhcp_xid);
                let local_ok=overlay.lock().unwrap().send_packet(&request).is_ok();plane.record_probe(dhcp_mac,dhcp_xid,now,local_ok);
                let out=plane.from_tap(&request,now);ethernet_deliver(&net,overlay,&mut peers,out,&mut flow,trace);
                if !local_ok{trace.warn("L2_DHCP_PROBE_FAILED","专用 TAP DHCP 服务探测注入失败（不影响房间 IP 分配）");}
                dhcp_round+=1;if dhcp_round>=3{dhcp_round=0;dhcp_probe_at=now+Duration::from_secs(60);}else{dhcp_probe_at=now+Duration::from_secs(3);}
            }
        }
        // Perform actual Ethernet conflict probes through host TAP; never
        // approve silent candidates if a TAP injection failed.
        if let Some(a)=admission.as_mut(){
            for probe in a.due(Instant::now()){
                overlay.lock().unwrap().send_packet(&probe).map_err(|e|format!("Ethernet ARP 探测注入失败：{e}"))?;
            }
        }
        for _ in 0..64{let Some(data)=outgoing(overlay)?else{break;};
            if let Some(a)=admission.as_mut(){a.observe(&data,Instant::now());}
            if let Some(plane)=ethernet.as_mut(){
                flow.from_vnic+=1;
                let out=plane.from_tap(&data,Instant::now());
                ethernet_deliver(&net,overlay,&mut peers,out,&mut flow,trace);
            }else{host_forward(&net,overlay,&invite,vm.as_ref(),gateway.as_mut(),&mut peers,None,&data,&mut flow,trace);}
        }
        if let Some(g)=gateway.as_mut(){g.tick();for _ in 0..128{let Some(data)=g.pop()else{break;};if let Some((src,dst))=wire::ipv4(&data){
            // Gateway only creates replies from the real advertised LAN; never
            // inject its split TCP/UDP traffic into the physical Windows stack.
            if invite.target_ip(src)&&src!=host_ip{if let Some(p)=peers.values_mut().find(|p|p.connected&&p.ip==dst){flow.from_lan_gateway+=1;flow.to_peer_attempted+=1;p.send(&net,DATA,&data);}}
        }}}
        net.expire_stun();
        if stun.elapsed()>=net.stun_interval(){net.refresh_interfaces();net.refresh_stun();stun=Instant::now();}
        if tick.elapsed()>=Duration::from_secs(2){
            let old=peers.len();
            peers.retain(|id,p|{
                let keep=p.seen.elapsed()<if p.connected{RECONNECT_TIMEOUT}else{Duration::from_secs(45)};
                if !keep{detach_ethernet(ethernet.as_mut(),p);trace.warn("HOST_MEMBER_EXPIRED",format!("成员 {} IP {} 超时；握手={} 已连接={}",peer_ref(id),p.ip,p.channel.is_some(),p.connected));release_member(overlay,same.as_mut(),gateway.as_mut(),p.ip);}
                keep
            });
            if old!=peers.len(){host_send_members(&net,&invite.host_id,host_ip,&mut peers);}
            for p in peers.values_mut(){p.probe(&net,Instant::now());if p.connected{p.send(&net,KEEPALIVE,&[]);}}
            host_send_members(&net,&invite.host_id,host_ip,&mut peers);
            tick=Instant::now();
        }
        if broker_tick.elapsed()>=Duration::from_secs(10){
            let preferred=pool.room_brokers();bus.reconcile(&preferred);
            current.candidates=net.candidates();
            if !preferred.is_empty(){current.brokers=preferred;}
            // Existing copies remain valid: the secret/room ID/IPv4 network do not change.
            if let Ok(code)=current.code(){view.lock().unwrap().code=Some(code);}
            broker_tick=Instant::now();
        }
        if trace_tick.elapsed()>=Duration::from_secs(5){
            let connected=peers.values().filter(|p|p.connected).count();
            trace.phase(if peers.len()>connected{"等待成员握手 / IP 确认"}else if connected>0{"房间已连接"}else{"等待成员加入"});
            trace.info("HOST_PROGRESS",format!("预留成员={} 已连接成员={}；{}",peers.len(),connected,bus.diagnostic()));
            trace.info("HOST_UDP_STATS",net.diagnostic());trace.info("HOST_DATA_FLOW",flow.summary());if let Some(g)=gateway.as_ref(){trace.info("HOST_LAN_GATEWAY",format!("{:?}",g.stats()));}
            trace_tick=Instant::now();
        }
        if status.elapsed()>=Duration::from_millis(200){
            let latest_candidates=net.candidates();
            if latest_candidates!=current.candidates{
                current.candidates=latest_candidates;
                if let Ok(code)=current.code(){view.lock().unwrap().code=Some(code);}
                trace.info("HOST_CANDIDATES_UPDATED",net.candidate_diagnostic());
            }
            let mut v=view.lock().unwrap();v.members=members(&invite.host_id,host_ip,&peers);
            if let Some(plane)=ethernet.as_mut(){let now=Instant::now();if l2_status_at.is_none_or(|t|now.saturating_duration_since(t)>=Duration::from_secs(1)){
                let data=plane.snapshot(now);let multiple=data["dhcp_multiple"].as_bool().unwrap_or(false);let conflicts=data["dad_conflict_events"].as_u64().unwrap_or(0);let drops=data["flood"]["dropped"].as_u64().unwrap_or(0);
                if multiple&&!last_l2_alerts.0{trace.warn("L2_DHCP_MULTIPLE","同一个 VLAN 发现多个 DHCP 服务标识；请检查地址池是否重叠（MeshLink 不接受 DHCP 租约）");}
                if conflicts>last_l2_alerts.1{trace.warn("L2_IPV6_DAD_CONFLICT","观察到 IPv6 DAD 地址竞争；系统自身 DAD 决定地址是否可用");}
                if drops>last_l2_alerts.2{trace.limited("WARN","L2_FLOOD_LIMIT","ethernet",format!("二层泛洪已限速，累计抑制 {drops} 帧"));}
                last_l2_alerts=(multiple,conflicts,drops);v.ethernet_diagnostics=Some(data);l2_status_at=Some(now);
            }}
            v.state=(if v.members.len()>1{"CONNECTED"}else{"WAITING"}).into();v.path=if v.members.len()<=1{"等待成员建立数据通道".into()}else if peers.values().any(|p|p.connected&&p.paths.active().is_some_and(relay::is_relay)){"房主 · 中继".into()}else{"房主直连".into()};v.signals=bus.online();v.directory_signals=directory.online();v.ipv6_available=net.has_v6();v.ipv6_stun_verified=net.ipv6_stun_verified();v.nat_v4_mappings=net.nat_v4_mappings();v.port_mapping=net.mapping_status();v.relay_enabled=net.relay_enabled();v.relay_online=net.relay_online();v.relay_error=net.relay_error();
            let quality:Vec<_>=peers.values().filter(|p|p.connected).map(|p|p.paths.probe_quality()).collect();
            let samples:usize=quality.iter().map(|(_,n)|*n).sum();v.probe_samples=samples;
            v.probe_loss_pct=(samples>0).then(||quality.iter().map(|(loss,n)|loss.unwrap_or(0.0)*(*n as f64)).sum::<f64>()/samples as f64);
            v.rtt_ms=peers.values().filter(|p|p.connected).filter_map(|p|p.paths.rtt()).reduce(f64::max);
            v.bridge_status=same.as_ref().map(|r|r.status());v.data_flow=flow.clone();v.transport=net.transport_stats();v.lan_gateway=gateway.as_ref().map(|g|g.stats());v.path_switches=peers.values().map(|p|p.paths.switches()).fold(0u32,u32::saturating_add);status=Instant::now();
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    for p in peers.values_mut().filter(|p|p.connected){for _ in 0..3{p.send(&net,LEAVE,&[]);}}
    Ok(())
}

struct Guest {
    candidates:Vec<SocketAddr>,request:String,preferred:Option<Ipv4Addr>,handshake:Option<InitiatorHandshake>,
    channel:Option<NoiseChannel>,paths:DirectPaths,local:Option<Ipv4Addr>,members:Vec<Member>,
    ready:bool,seen:Instant,offer_received:bool,
}
impl Guest {
    fn send(&mut self,net:&UdpPair,kind:u8,data:&[u8]){
        if let (Some(c),Some(to))=(self.channel.as_mut(),self.paths.active()){send_noise(net,c,to,kind,data);}
    }
    fn probe(&mut self,net:&UdpPair,now:Instant){
        if let Some(c)=self.channel.as_mut(){
            for (to,token) in self.paths.probes(&self.candidates,now){send_noise(net,c,to,PATH_PROBE,&token);}
            self.paths.choose(now);
        }
    }
    fn on_signal(&mut self,identity:&StaticIdentity,message:Signal,from:Option<SocketAddr>,trace:&Trace)->Result<(),String>{
        match message {
            Signal::Offer{guest,request,candidates} if guest==identity.device_id()&&request==self.request=>{
                if candidates.len()<=wire::MAX_CANDIDATES{
                    self.offer_received=true;
                    trace.limited("INFO","GUEST_OFFER_RECEIVED","host",format!("收到房主回应，经 {}，房主候选 {:?}",from.map(|a|a.to_string()).unwrap_or_else(||"MQTT".into()),candidates));
                    merge_candidates(&mut self.candidates,candidates,from);
                }
            }
            Signal::Full{guest,request} if guest==identity.device_id()&&request==self.request&&self.channel.is_none()=>{
                trace.warn("GUEST_REJECTED","房间已满");return Err("房间已满".into());
            }
            Signal::Reject{guest,request,reason} if guest==identity.device_id()&&request==self.request&&self.channel.is_none()=>{
                trace.warn("GUEST_REJECTED",&reason);return Err(reason);
            }
            _=>{}
        }
        Ok(())
    }
}
fn outer_conflicts(invite:&Invite,endpoint:SocketAddr)->bool{
    match endpoint{SocketAddr::V4(a)=>invite.lan.is_some_and(|l|l.contains(*a.ip()))||invite.network().contains(*a.ip()),_=>false}
}
fn valid_members(invite:&Invite,list:&[Member])->bool{
    let mut ids=std::collections::HashSet::new();
    let mut ips=std::collections::HashSet::new();
    list.len()<=invite.capacity()
        && list.iter().all(|m|wire::valid_id(&m.id)&&invite.member_ip(m.ip)&&ids.insert(&m.id)&&ips.insert(m.ip))
        && list.iter().any(|m|m.id==invite.host_id&&m.ip==invite.host_ip())
}
fn sync_member_routes(overlay:&Overlay,invite:&Invite,local:Ipv4Addr,list:&[Member])->Result<(),String>{
    let mut backend=overlay.lock().unwrap();
    let mut desired:std::collections::HashSet<Ipv4Addr>=list.iter().map(|m|m.ip).filter(|ip|*ip!=local).collect();
    desired.insert(invite.host_ip());
    if let Some(alias)=invite.network().vm_alias{desired.insert(alias);}
    let installed=backend.routes_installed();
    for ip in &desired{
        if !installed.contains(ip){backend.add_peer_route(*ip).map_err(|e|e.to_string())?;}
    }
    for ip in installed{
        if !desired.contains(&ip){backend.remove_peer_route(ip).map_err(|e|e.to_string())?;}
    }
    Ok(())
}
const JOIN_TIMEOUT:Duration=Duration::from_secs(45);
fn connection_deadline(start:Instant,last_ready:Option<Instant>,now:Instant)->Result<(),String>{
    match last_ready{
        None if now.saturating_duration_since(start)>=JOIN_TIMEOUT=>Err("连接超时：房主未确认加入，或双方 NAT 无法建立直连".into()),
        Some(t) if now.saturating_duration_since(t)>=RECONNECT_TIMEOUT=>Err("自动重连超时：房主可能已退出，或双方网络无法直连".into()),
        _=>Ok(())
    }
}
fn join_failure(offer:bool,channel:bool,ip:bool,signal_online:bool,candidates:usize)->String{
    if ip{"连接超时：已获取虚拟 IP，但房主尚未确认路由/桥接安装或成员加入。请导出双方日志。".into()}
    else if channel{"连接超时：P2P 握手已成功，但未收到房主的 IP 分配确认。".into()}
    else if offer&&candidates==0{"连接超时：房主已回应，但没有可用的不冲突的 UDP 候选；检查 IPv6、STUN 或代理出口。".into()}
    else if offer{"连接超时：房主已回应加入，但未建立双向 UDP 握手。可能是 NAT/CGNAT、IPv6 不可达、防火墙或代理转发所致；公共信令不转发游戏数据。".into()}
    else if signal_online{"连接超时：已连接公共信令，但未收到房主有效的加入回复。请查看房主 JOIN/IP 分配日志。".into()}
    else{"连接超时：公共信令未在线，且未收到房主直连回复。检查双方网络和公共服务。".into()}
}
fn guest_packet(net:&UdpPair,overlay:&Overlay,adapter:&str,invite:&Invite,identity:&StaticIdentity,g:&mut Guest,ethernet:&mut Option<ethernet::GuestEthernet>,guard:Option<&network_guard::NetworkGuard>,watch:&mut Option<network_guard::NetworkWatch>,from:SocketAddr,bytes:&[u8],flow:&mut FlowStats,trace:&Trace)->Result<(),String>{
    // Never use an underlying transport endpoint covered by the advertised LAN
    // route; after route installation it would recurse into this same tunnel.
    if outer_conflicts(invite,from){trace.limited("WARN","GUEST_ROUTE_EXCLUDED","endpoint",format!("排除被房间/LAN 路由覆盖的 UDP 端点 {from}"));return Ok(());}
    let Ok(f)=crypto::decode_frame(bytes)else{return Ok(());};
    if f.is_handshake(){
        if f.has_intro()||g.channel.is_some(){return Ok(());}
        if g.handshake.as_ref().is_some_and(|h|h.session_id()==f.session_id){
            let hs=g.handshake.take().unwrap();let sid=hs.session_id();
            match hs.complete(bytes){
                Ok(epoch)=>{
                    g.channel=Some(NoiseChannel::from_epoch(epoch,Role::Initiator,identity.device_id(),&invite.host_id,CryptoPolicy::default()).with_session_id(sid));
                    if let Some(plane)=ethernet.as_mut(){plane.attach(g.channel.as_ref().unwrap());}
                    g.paths.initial(from,Instant::now());g.seen=Instant::now();g.send(net,READY,&[if invite.ethernet{2}else{0}]);
                    trace.info("GUEST_HANDSHAKE_OK",format!("已建立双向 P2P Noise 握手：{from}；等待房主分配 IP"));
                    trace.phase("等待房主分配 IP");
                }
                Err(e)=>trace.warn("GUEST_HANDSHAKE_FAILED",format!("来自 {from} 的握手回复未通过验证：{e}")),
            }
        }
        return Ok(());
    }
    let Some(c)=g.channel.as_mut()else{return Ok(());};
    let RecvOutcome::Accepted(payload)=c.recv(&f)else{return Ok(());};
    g.paths.receive(from,Instant::now());g.seen=Instant::now();
    let Some((&kind,data))=payload.split_first()else{return Ok(());};
    match kind{
        WELCOME=>{
            let Ok(w)=serde_json::from_slice::<Welcome>(data)else{return Ok(());};
            if !valid_members(invite,&w.members){return Err("房主返回的成员列表无效".into());}
            if w.subnet!=invite.subnet()||w.prefix!=invite.network().prefix||w.host!=invite.host_ip()||w.guest==w.host||!invite.member_ip(w.guest){return Err("房主分配的虚拟 IP 无效".into());}
            if g.preferred.is_some_and(|ip|ip!=w.guest){return Err("房主未按指定 IP 分配，请确认双方版本和房间设置".into());}
            if let Some(ip)=g.local{if ip!=w.guest{return Err("房间 IP 在会话期间改变".into());}}
            else{
                trace.phase("配置客户端虚拟网卡");
                trace.info("GUEST_IP_ASSIGNED",format!("房主分配 IP {}，网段 {}；开始配置网卡及路由",w.guest,invite.network().cidr()));
                if let Some(g)=guard{g.verify()?;}
                bring_up(overlay,adapter,w.guest,invite.network())?;
                if !invite.ethernet{route(overlay,w.host)?;}
                if let Some(alias)=invite.network().vm_alias{route(overlay,alias)?;}
                if let Some(lan)=invite.lan{overlay.lock().unwrap().add_lan_route(lan.subnet,lan.prefix).map_err(|e|e.to_string())?;}
                if let Some(g)=guard{g.verify()?;*watch=Some(g.watch());}
                g.local=Some(w.guest);
                trace.info("GUEST_VNIC_READY",format!("网卡与路由就绪：{}；向房主确认 IP",w.guest));
                trace.phase("等待房主确认桥接 / 加入");
            }
            g.members=w.members;g.send(net,READY,&[if invite.ethernet{3}else{1}]);
        }
        MEMBERS=>{
            let Ok(m)=serde_json::from_slice::<Vec<Member>>(data)else{return Ok(());};
            if !valid_members(invite,&m){return Ok(());}
            if let Some(local)=g.local{
                if !invite.ethernet{sync_member_routes(overlay,invite,local,&m)?;}
                let ready=m.iter().any(|x|x.id==identity.device_id()&&x.ip==local);
                if ready&&!g.ready{trace.info("GUEST_CONNECTED",format!("房主已确认成员加入，IP {local}，路径 {}",path(from)));trace.phase("已连接");}
                g.ready=ready;g.members=m;
            }
        }
        ethernet::ETHERNET_FRAGMENT if invite.ethernet && g.ready=>{
            flow.from_peer+=1;
            if let Some(plane)=ethernet.as_mut(){match plane.authenticated_fragment(f.session_id,data,Instant::now()){
                Ok(Some(frame))=>flow.inject(overlay,&frame,trace),
                Ok(None)=>{},
                Err(e)=>{flow.unforwarded+=1;trace.limited("WARN","L2_DROP","ethernet",format!("{e:?}"));}
            }}
        }
        DATA if !invite.ethernet=>{
            let before=flow.attempts();
            if let Some((src,dst))=flow.observe(true,data){
                if g.local.is_some_and(|local|invite.target_ip(src)&&(dst==local||invite.group(dst))){flow.inject(overlay,data,trace);}
            }
            if before==flow.attempts(){flow.unforwarded+=1;}
        }
        PATH_PROBE=>{if data.len()==8{if let Some(c)=g.channel.as_mut(){send_noise(net,c,from,PATH_ACK,data);}}},
        PATH_ACK=>{g.paths.ack(from,data,Instant::now());g.paths.choose(Instant::now());},
        KEEPALIVE=>{},
        LEAVE=>return Err("房主已关闭房间或断开此连接".into()),
        ROOM_ERROR=>{let reason=String::from_utf8_lossy(data).into_owned();trace.error("GUEST_HOST_ERROR",&reason);return Err(reason);},
        _=>{},
    }
    Ok(())
}
fn run_guest(mut net:UdpPair,invite:Invite,preferred:Option<Ipv4Addr>,identity:Arc<StaticIdentity>,overlay:&Overlay,adapter:&str,stop:&Arc<AtomicBool>,view:&Arc<Mutex<RoomStatus>>,pool:&SignalPool,guard:Option<network_guard::NetworkGuard>,trace:&Trace)->Result<(),String>{
    let mut ethernet=invite.ethernet.then(ethernet::GuestEthernet::default);
    let mut watch=None;
    trace.phase("检查本地与房间网段");
    trace.info("GUEST_NETWORK",format!("本机 {} | 房主 {} | 网段 {} | 房主 IP {} | 同网段桥接={} | 真实 LAN 路由={:?}",peer_ref(identity.device_id()),peer_ref(&invite.host_id),invite.network().cidr(),invite.host_ip(),invite.same_lan,invite.lan));
    if let Some(g)=&guard{g.verify()?;}
    if invite.same_lan&&overlay.lock().unwrap().kind()=="wintun"{
        let local=mesh_vnic::local_ipv4_interfaces().map_err(|e|e.to_string())?;
        if local.iter().any(|(ip,p,_)|wire::same_net(*ip,invite.subnet(),(*p).min(invite.network().prefix))){
            return Err("房间网段与本机重叠。请房主用「真实 LAN 路由」重新建房，填写游戏服务器原 IP，不勾选「路由整个真实 LAN 网段」。玩家用新连接码加入，游戏地址不变。".into());
        }
    }
    if let Some(lan)=invite.lan{
        if overlay.lock().unwrap().kind()=="wintun"{
            let local=mesh_vnic::local_ipv4_interfaces().map_err(|e|e.to_string())?;
            if lan.prefix==32&&local.iter().any(|(ip,_,_)|*ip==lan.target){return Err("游戏服务端 IP 与本机 IP 相同，不能加入此真实 LAN 路由".into());}
            if lan.prefix<32&&local.iter().any(|(ip,prefix,_)|wire::same_net(*ip,lan.subnet,(*prefix).min(lan.prefix))){
                return Err("房主真实 LAN 与本机实际网段重叠，请房主选择仅路由游戏服务器 IP".into());
            }
        }
    }
    net.exclude_room_network(invite.subnet(),invite.network().prefix);
    if let Some(lan)=invite.lan{net.exclude_room_network(lan.subnet,lan.prefix);}
    let mut bus=SignalBus::start(&invite.brokers,invite.topic(),stop.clone(),Some(trace));
    let start=Instant::now();let request=directlink::crypto::keys::hex::encode_lower(&wire::random::<16>()?);
    let mut g=Guest{candidates:invite.candidates.iter().copied().filter(|a|!outer_conflicts(&invite,*a)).collect(),request,preferred,handshake:None,channel:None,paths:DirectPaths::default(),local:None,members:vec![],ready:false,seen:Instant::now(),offer_received:false};
    if net.relay_enabled(){merge_candidates(&mut g.candidates,vec![relay::address_for(&invite.host_id)],None);}
    {
        let mut v=view.lock().unwrap();v.room_id=invite.room_id();v.state="JOINING".into();v.ipv6_available=net.has_v6();v.ipv6_stun_verified=net.ipv6_stun_verified();v.nat_v4_mappings=net.nat_v4_mappings();v.port_mapping=net.mapping_status();v.relay_enabled=net.relay_enabled();v.relay_online=net.relay_online();v.relay_error=net.relay_error();
        v.network_cidr=Some(invite.network().cidr());v.host_ip=Some(invite.host_ip());v.max_members=invite.capacity();v.vm_alias=invite.network().vm_alias;v.lan_route=invite.lan;v.same_lan=invite.same_lan;v.ethernet=invite.ethernet;
    }
    trace.phase("等待房主回复加入请求");
    trace.info("GUEST_CANDIDATES",format!("邀请房主候选={:?}；排除重叠后的可用候选={:?}",invite.candidates,g.candidates));
    trace.info("GUEST_LOCAL_CANDIDATES",net.candidate_diagnostic());trace.info("GUEST_UDP_STATS",net.diagnostic());
    let mut trace_tick=Instant::now();let mut flow=FlowStats::default();
    let mut next_join=start;let mut next_handshake=start;let mut first_handshake=None;let mut next_ping=start;
    let mut stun=start;let mut status=start;let mut broker_tick=start;let mut retry_handshake=start;
    let mut last_ready=None;
    let mut dad_round=0u8;let mut next_dad=start;
    while !stop.load(Ordering::Acquire){
        if let Some(e)=watch.as_ref().and_then(|w:&network_guard::NetworkWatch|w.fault()){trace.error("NETWORK_CHANGED",&e);return Err(e);}
        let now=Instant::now();
        if g.ready&&g.seen.elapsed()<RECONNECT_AFTER&&g.paths.active().is_some(){last_ready=Some(now);}
        if let Err(e)=connection_deadline(start,last_ready,now){
            let mut detail=if last_ready.is_some(){e}else{join_failure(g.offer_received,g.channel.is_some(),g.local.is_some(),!bus.online().is_empty(),g.candidates.len())};
            if last_ready.is_none()&&g.channel.is_none()&&net.relay_enabled(){
                detail.push_str(if net.relay_online(){"；备用中继已注册但未完成房主握手，请确认两端连接同一中继"}else{"；备用中继不可达，请确认公网地址、服务在线状态和代理"});
            }
            if last_ready.is_none()&&g.channel.is_none(){
                if let Some(e)=net.relay_error(){detail.push_str(&format!("；中继错误：{e}"));}
                if !net.relay_enabled()&&g.offer_received{detail.push_str("；当前房间未启用备用中继，双方均无法打洞时需要房主启用公网中继");}
                if net.nat_v4_mappings()>1{detail.push_str("；多个 STUN 服务返回不同 IPv4 映射，可能存在严格 NAT");}
            }
            if last_ready.is_none()&&g.channel.is_none()&&net.no_peer_datagrams(){
                detail.push_str("；本机未收到任何非 STUN UDP 数据，请结合房主日志确认实际网络出口、ISP/路由器及防火墙是否允许双向 UDP");
            }
            trace.error("JOIN_TIMEOUT",format!("{detail}；{}",net.diagnostic()));
            trace.info("JOIN_TIMEOUT_SIGNAL",bus.diagnostic());trace.info("JOIN_TIMEOUT_CANDIDATES",net.candidate_diagnostic());
            return Err(detail);
        }
        // Continue probing the original channel first. If it cannot recover, renegotiate with
        // the pinned host identity while retaining the same assigned virtual address.
        if g.local.is_some()&&g.seen.elapsed()>Duration::from_secs(25)&&retry_handshake.elapsed()>Duration::from_secs(15){
            trace.warn("GUEST_REHANDSHAKE","现有数据通道失效，重新验证房主握手");
            g.ready=false;g.channel=None;g.handshake=None;first_handshake=None;next_handshake=Instant::now();retry_handshake=Instant::now();
        }
        for _ in 0..64{
            let Ok(bytes)=bus.rx.try_recv()else{break;};
            if let Some(s)=invite.open(&bytes){g.on_signal(&identity,s,None,trace)?;g.candidates.retain(|a|!outer_conflicts(&invite,*a)&&(net.relay_enabled()||!relay::is_relay(*a)));}
        }
        for (from,bytes) in net.receive(64){
            if net.handle_stun(from,&bytes){continue;}
            net.record_peer_receive(from,bytes.len());
            if let Some(s)=invite.open(&bytes){g.on_signal(&identity,s,Some(from),trace)?;g.candidates.retain(|a|!outer_conflicts(&invite,*a)&&(net.relay_enabled()||!relay::is_relay(*a)));}
            else{guest_packet(&net,overlay,adapter,&invite,&identity,&mut g,&mut ethernet,guard.as_ref(),&mut watch,from,&bytes,&mut flow,trace)?;}
        }
        let now=Instant::now();
        if now>=next_join{
            let join=Signal::Join{guest:identity.device_id().into(),request:g.request.clone(),key:*identity.public(),candidates:net.candidates(),preferred_ip:g.local.or(g.preferred)};
            if !g.ready{trace.limited("INFO","GUEST_JOIN_SENT","host",format!("发送加入请求；远端候选 {} 个；{}",g.candidates.len(),bus.diagnostic()));}
            signal(&net,&bus,&invite,&join,&g.candidates);next_join=now+Duration::from_secs(if g.ready&&g.seen.elapsed()<RECONNECT_AFTER{5}else{1});
        }
        if g.channel.is_none()&&now>=next_handshake&&!g.candidates.is_empty(){
            if g.handshake.is_none(){
                g.handshake=Some(crypto::initiate(&identity,&invite.room_id(),&invite.host_id,&invite.host_key,1,Some(wire::random()?)).map_err(|e|e.to_string())?);
                first_handshake=Some(now);
                trace.info("GUEST_HANDSHAKE_START",format!("开始双向 UDP 握手，候选 {:?}",g.candidates));
            }
            if let Some(h)=g.handshake.as_ref(){
                // IPv6 优先尝试 500ms，之后并行 IPv4。选择实际成功的 Noise 通道而非 DNS 推断。
                let v6_first=net.has_v6()&&g.candidates.iter().any(SocketAddr::is_ipv6)&&first_handshake.is_some_and(|t|t.elapsed()<Duration::from_millis(500));
                let targets:Vec<_>=g.candidates.iter().copied().filter(|a|!relay::is_relay(*a)||start.elapsed()>=Duration::from_secs(5)).collect();
                net.send_all(&targets,h.msg1_frame(),v6_first);
            }
            next_handshake=now+Duration::from_millis(250);
        }
        if now>=next_ping{
            if g.channel.is_some(){
                if !g.ready{let code=if invite.ethernet{if g.local.is_some(){3}else{2}}else if g.local.is_some(){1}else{0};g.send(&net,READY,&[code]);}
                else{g.send(&net,KEEPALIVE,&[]);}
                g.probe(&net,now);
            }
            next_ping=now+Duration::from_secs(if g.ready{2}else{1});
        }
        if !g.ready{dad_round=0;next_dad=now;}
        if g.ready&&g.seen.elapsed()<RECONNECT_AFTER{
            if let Some(plane)=ethernet.as_mut(){if dad_round<2&&now>=next_dad{
                let (mac,ips)={let o=overlay.lock().unwrap();(o.ethernet_mac(),o.ethernet_ipv6_addresses())};
                match (mac,ips){(Some(mac),Ok(ips))=>{
                    for ip in &ips{if let Some(probe)=mesh_l2::control::dad_probe(mac,*ip){if let Ok(parts)=plane.from_tap(&probe){for part in parts{g.send(&net,ethernet::ETHERNET_FRAGMENT,&part);}}}}
                    if dad_round==0&&!ips.is_empty(){trace.info("L2_IPV6_RECHECK",format!("房间就绪后重新探测 {} 个专用 TAP IPv6 地址（仅检测，不修改地址）",ips.len()));}
                },(_,Err(e))=>trace.limited("WARN","L2_IPV6_RECHECK_FAILED","tap",e),_=>{}}
                dad_round+=1;next_dad=now+Duration::from_secs(1);
            }}
            if let Some(local)=g.local{
                for _ in 0..64{
                    let Some(bytes)=outgoing(overlay)?else{break;};
                    if let Some(plane)=ethernet.as_mut(){
                        flow.from_vnic+=1;
                        match plane.from_tap(&bytes){
                            Ok(parts)=>for part in parts{flow.to_peer_attempted+=1;g.send(&net,ethernet::ETHERNET_FRAGMENT,&part);},
                            Err(e)=>{flow.unforwarded+=1;trace.limited("WARN","L2_DROP","ethernet",format!("{e:?}"));}
                        }
                        continue;
                    }
                    let before=flow.attempts();
                    if let Some((src,dst))=flow.observe(false,&bytes){
                        if src==local&&(invite.target_ip(dst)||invite.group(dst)){flow.to_peer_attempted+=1;g.send(&net,DATA,&bytes);}
                    }
                    if before==flow.attempts(){flow.unforwarded+=1;}
                }
            }
        }
        net.expire_stun();
        if stun.elapsed()>=net.stun_interval(){net.refresh_interfaces();net.refresh_stun();stun=Instant::now();}
        if broker_tick.elapsed()>=Duration::from_secs(10){bus.reconcile(&pool.room_brokers());broker_tick=Instant::now();}
        if trace_tick.elapsed()>=Duration::from_secs(5){
            trace.info("GUEST_PROGRESS",format!("收到房主 Offer={}，双向握手={}，已分配 IP={:?}，房主确认={}，已尝试 {} 秒；{}",g.offer_received,g.channel.is_some(),g.local,g.ready,start.elapsed().as_secs(),bus.diagnostic()));
            trace.info("GUEST_UDP_STATS",net.diagnostic());trace.info("GUEST_DATA_FLOW",flow.summary());
            trace.limited("INFO","GUEST_LOCAL_CANDIDATES","local",net.candidate_diagnostic());
            trace_tick=Instant::now();
        }
        if status.elapsed()>=Duration::from_millis(200){
            trace.phase(if g.ready&&g.seen.elapsed()<RECONNECT_AFTER&&g.paths.active().is_some(){"已连接"}else if last_ready.is_some(){"重新连接房主"}else if g.local.is_some(){"等待房主确认桥接 / 加入"}else if g.channel.is_some(){"等待房主分配 IP"}else if g.offer_received{if net.relay_enabled()&&start.elapsed()>=Duration::from_secs(5){"尝试直连 / 备用加密中继"}else{"正在尝试 IPv4 / IPv6 UDP 直连"}}else{"等待房主回复加入请求"});
            let mut v=view.lock().unwrap();
            v.state=(if g.local.is_some()&&(!g.ready||g.seen.elapsed()>=RECONNECT_AFTER||g.paths.active().is_none()){"RECONNECTING"}else if g.ready{"CONNECTED"}else{"JOINING"}).into();
            v.local_ip=g.local;v.members=g.members.clone();v.path=g.paths.active().map(path).unwrap_or_default();v.signals=bus.online();
            v.ipv6_available=net.has_v6();v.ipv6_stun_verified=net.ipv6_stun_verified();v.nat_v4_mappings=net.nat_v4_mappings();v.port_mapping=net.mapping_status();v.relay_enabled=net.relay_enabled();v.relay_online=net.relay_online();v.relay_error=net.relay_error();v.rtt_ms=g.paths.rtt();(v.probe_loss_pct,v.probe_samples)=g.paths.probe_quality();v.transport=net.transport_stats();v.path_switches=g.paths.switches();v.data_flow=flow.clone();status=Instant::now();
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
    fn until(mut predicate:impl FnMut()->bool){let t=Instant::now();while !predicate(){assert!(t.elapsed()<Duration::from_secs(30),"room test timeout");std::thread::sleep(Duration::from_millis(20));}}
    #[test]
    fn ethernet_room_udp_three_members_and_mode_mismatch(){
        use crate::overlay::EthernetMock;
        let pool=Arc::new(SignalPool::new(PathBuf::new(),false));
        let host=RoomService::new(pool.clone());let a=RoomService::new(pool.clone());
        let b=RoomService::new(pool.clone());let incompatible=RoomService::new(pool.clone());let duplicate=RoomService::new(pool);
        let (mh,ma,mb,md)=(EthernetMock::default(),EthernetMock::default(),EthernetMock::default(),EthernetMock::default());
        let backend=|m:&EthernetMock|->Overlay{Arc::new(Mutex::new(Box::new(m.clone())))};
        host.create_ethernet_pooled("10.77.0.0/24","10.77.0.1".parse().unwrap(),identity("ethernet-host"),backend(&mh),"Mock".into(),vec![],false,true,false,None,Some(("10.77.0.150".parse().unwrap(),"10.77.0.160".parse().unwrap()))).unwrap();
        until(||host.status().short_code.is_some());
        let short=host.status().short_code.unwrap();
        assert_eq!(short.len(),8);
        let code=host.status().code.unwrap();
        assert!(Invite::parse(&code).unwrap().ethernet);
        // Long invitation and the same eight-digit lookup both select Ethernet.
        a.join(&short,identity("ethernet-a"),backend(&ma),"Mock".into(),vec![],false,true).unwrap();
        b.join(&code,identity("ethernet-b"),backend(&mb),"Mock".into(),vec![],false,true).unwrap();
        incompatible.join(&code,identity("old-kind"),overlay(&MockOverlay::default()),"Mock".into(),vec![],false,true).unwrap();
        until(||incompatible.status().state=="FAILED");
        assert!(incompatible.status().error.unwrap().contains("网卡不匹配"));
        until(||a.status().state=="CONNECTED"&&b.status().state=="CONNECTED"&&host.status().members.len()==3);
        assert!(a.status().ethernet && b.status().ethernet);
        let ia=a.status().local_ip.unwrap();let ib=b.status().local_ip.unwrap();assert_ne!(ia,ib);
        assert!([ia,ib].iter().all(|ip|(150..=160).contains(&ip.octets()[3])));

        // A simulated physical LAN device claims the preferred IP in response
        // to an actual host ARP probe. This must not become a connected member.
        let occupied:Ipv4Addr="10.77.0.155".parse().unwrap();
        duplicate.join_configured(&code,Some(occupied),identity("ethernet-duplicate"),backend(&md),"Mock".into(),vec![],false,true).unwrap();
        until(||mh.incoming().iter().any(|f|mesh_l2::arp::Arp::parse(f).is_some_and(|arp|arp.target_ip==occupied)));
        mh.outgoing(mesh_l2::arp::probe([2,0,0,0,0,90],occupied).unwrap());
        until(||duplicate.status().state=="FAILED");
        assert!(duplicate.status().error.unwrap().contains("冲突"));
        assert_eq!(host.status().members.len(),3);
        let mac_a=[2,0,0,0,0,1];let vm=[2,0,0,0,0,9];
        let mut arp=vec![255;6];arp.extend(mac_a);arp.extend([8,6]);arp.extend([0;28]);
        ma.outgoing(arp.clone());
        let mut got_host=false; let mut got_b=false;
        until(||{got_host|=mh.incoming().contains(&arp);got_b|=mb.incoming().contains(&arp);got_host&&got_b});
        // Full-size opaque IPv6 data traverses actual UDP + Noise without IP rewriting.
        let mut reply=mac_a.to_vec();reply.extend(vm);reply.extend([0x86,0xdd]);reply.extend([5;1500]);
        mh.outgoing(reply.clone());
        until(||ma.incoming().contains(&reply));
        assert!(!mb.incoming().contains(&reply));
        host.kick(&host.status().room_id,"ethernet-a").unwrap();
        until(||host.status().members.len()==2);
        b.leave();host.leave();a.leave();incompatible.leave();duplicate.leave();
    }
    #[test]
    fn join_and_rejoin_deadlines_require_actual_readiness(){
        let start=Instant::now();
        assert!(connection_deadline(start,None,start+Duration::from_secs(44)).is_ok());
        assert!(connection_deadline(start,None,start+Duration::from_secs(45)).is_err());
        let last_ready=start+Duration::from_secs(10);
        assert!(connection_deadline(start,Some(last_ready),last_ready+Duration::from_secs(89)).is_ok());
        assert!(connection_deadline(start,Some(last_ready),last_ready+Duration::from_secs(90)).is_err());
    }
    #[test]
    fn join_timeout_identifies_last_completed_stage(){
        assert!(join_failure(false,false,false,true,0).contains("未收到房主"));
        assert!(join_failure(true,false,false,true,1).contains("双向 UDP 握手"));
        assert!(join_failure(true,false,false,true,0).contains("没有可用"));
        assert!(join_failure(true,true,false,true,1).contains("IP 分配"));
        assert!(join_failure(true,true,true,true,1).contains("路由/桥接"));
    }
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
        let host_log=host.status().connection_log.unwrap();
        let guest_log=a.status().connection_log.unwrap();
        for code in ["HOST_JOIN_RECEIVED","HOST_IP_RESERVED","HOST_HANDSHAKE_REPLY","HOST_MEMBER_CONNECTED"]{
            assert!(host_log.events.iter().any(|e|e.code==code),"missing host log {code}");
        }
        for code in ["GUEST_HANDSHAKE_OK","GUEST_IP_ASSIGNED","GUEST_CONNECTED"]{
            assert!(guest_log.events.iter().any(|e|e.code==code),"missing guest log {code}");
        }
        assert!(!serde_json::to_string(&guest_log).unwrap().contains(&code));
        let (ia,ib)=(a.status().local_ip.unwrap(),b.status().local_ip.unwrap());assert_ne!(ia,ib);
        if supports_ipv6 { assert_eq!(a.status().path,"IPv6");assert_eq!(b.status().path,"IPv6"); }
        let pkt=crate::icmp::echo_request(ia,ib);
        ma.inject_outgoing(pkt.clone());
        until(||mb.take_injected().contains(&pkt));
        a.leave();until(||host.status().members.len()==2&&!mh.routes_installed().contains(&ia)&&!mb.routes_installed().contains(&ia));
        assert_eq!(a.status().state,"CLOSED");
        b.leave();host.leave();
        assert!(!mh.is_up()&&!ma.is_up()&&!mb.is_up());
    }
    #[test]
    fn host_kick_revokes_member_route_and_prevents_rejoin(){
        let pool=Arc::new(SignalPool::new(PathBuf::new(),false));
        let host=RoomService::new(pool.clone());let a=RoomService::new(pool.clone());let b=RoomService::new(pool);
        let (mh,ma,mb)=(MockOverlay::default(),MockOverlay::default(),MockOverlay::default());
        let device=identity("kick-a");
        host.create(identity("host"),overlay(&mh),"Mock".into(),vec![],false,true).unwrap();
        until(||host.status().code.is_some());let code=host.status().code.unwrap();
        a.join(&code,device.clone(),overlay(&ma),"Mock".into(),vec![],false,true).unwrap();
        b.join(&code,identity("stay-b"),overlay(&mb),"Mock".into(),vec![],false,true).unwrap();
        until(||a.status().state=="CONNECTED"&&b.status().state=="CONNECTED"&&host.status().members.len()==3);
        let id=host.status().room_id;let ai=a.status().local_ip.unwrap();
        assert!(a.kick(&id,"stay-b").is_err());assert!(host.kick("stale","kick-a").is_err());assert!(host.kick(&id,"host").is_err());
        host.kick(&id,"kick-a").unwrap();until(||!a.status().active&&b.status().members.len()==2);
        assert!(a.status().error.unwrap().contains("移出"));assert!(!mh.routes_installed().contains(&ai));
        assert_eq!(host.status().blocked_members,1);
        a.join(&code,device,overlay(&ma),"Mock".into(),vec![],false,true).unwrap();
        until(||!a.status().active);assert!(a.status().error.unwrap().contains("移出"));
        assert_eq!(host.status().members.len(),2);host.leave();a.leave();b.leave();
    }
    // Local UDP/data-plane endurance: the real Internet and physical NIC
    // scenario is covered separately by the field soak script.
    #[test]
    #[ignore]
    fn room_traffic_soak(){
        let seconds=std::env::var("MESHLINK_SOAK_SECONDS").ok().and_then(|v|v.parse::<u64>().ok()).unwrap_or(60).clamp(10,86400);
        let pool=Arc::new(SignalPool::new(PathBuf::new(),false));
        let host=RoomService::new(pool.clone());let mh=MockOverlay::default();
        host.create(identity("host"),overlay(&mh),"Mock".into(),vec![],false,true).unwrap();
        until(||host.status().code.is_some());let code=host.status().code.unwrap();
        let guests:Vec<_>=(0..4).map(|i|{
            let service=RoomService::new(pool.clone());let mock=MockOverlay::default();
            service.join(&code,identity(&format!("soak-{i}")),overlay(&mock),"Mock".into(),vec![],false,true).unwrap();(service,mock)
        }).collect();
        until(||host.status().members.len()==5&&guests.iter().all(|(g,_)|g.status().state=="CONNECTED"));
        let ips:Vec<_>=guests.iter().map(|(g,_)|g.status().local_ip.unwrap()).collect();
        let start=Instant::now();let mut rounds=0u64;
        while start.elapsed()<Duration::from_secs(seconds){
            for (i,(g,overlay)) in guests.iter().enumerate(){
                let j=(i+1)%guests.len();
                assert_eq!(g.status().local_ip,Some(ips[i]));assert_eq!(g.status().state,"CONNECTED");
                let p=crate::icmp::echo_request(ips[i],ips[j]);overlay.inject_outgoing(p.clone());
                until(||guests[j].1.take_injected().contains(&p));
            }
            rounds+=1;std::thread::sleep(Duration::from_millis(250));
        }
        assert!(rounds>0);eprintln!("soak completed: {rounds} rounds over {seconds} seconds");
        for (g,m) in &guests{g.leave();assert!(!m.is_up());}until(||host.status().members.len()==1);host.leave();assert!(!mh.is_up());
    }
    #[test]
    #[ignore]
    fn ethernet_room_traffic_soak(){
        use crate::overlay::EthernetMock;
        let seconds=std::env::var("MESHLINK_L2_SOAK_SECONDS").ok().and_then(|v|v.parse::<u64>().ok()).unwrap_or(120).clamp(20,86400);
        let pool=Arc::new(SignalPool::new(PathBuf::new(),false));let host=RoomService::new(pool.clone());let mh=EthernetMock::default();
        let backend=|m:&EthernetMock|->Overlay{Arc::new(Mutex::new(Box::new(m.clone())))};
        host.create_ethernet_pooled("10.79.0.0/24","10.79.0.1".parse().unwrap(),identity("l2-soak-host"),backend(&mh),"Mock".into(),vec![],false,true,false,None,Some(("10.79.0.200".parse().unwrap(),"10.79.0.210".parse().unwrap()))).unwrap();
        until(||host.status().state=="WAITING"&&host.status().code.is_some());let code=host.status().short_code.unwrap();
        let guests:Vec<_>=(0..4).map(|i|{let s=RoomService::new(pool.clone());let m=EthernetMock::default();let id=identity(&format!("l2-soak-{i}"));s.join(&code,id.clone(),backend(&m),"Mock".into(),vec![],false,true).unwrap();(s,m,id)}).collect();
        until(||host.status().members.len()==5&&guests.iter().all(|(s,_,_)|s.status().state=="CONNECTED"));
        let mac=|i:usize|[2,0x4d,0x4c,0x53,0,i as u8+1];let frame=|src:usize,dst:[u8;6],seq:u64|{let mut b=dst.to_vec();b.extend(mac(src));b.extend([0x88,0xb5]);b.extend(seq.to_be_bytes());b.resize(1514,src as u8);b};
        for (i,(_,m,_)) in guests.iter().enumerate(){m.outgoing(frame(i,[255;6],0));}until(||host.status().ethernet_diagnostics.is_some_and(|d|[0usize,1,2,3].iter().all(|i|d["mac_table"].as_array().is_some_and(|rows|rows.iter().any(|e|e["mac"].as_str()==Some(format!("02:4D:4C:53:00:{:02X}",i+1).as_str()))))));
        let mut ips:Vec<_>=guests.iter().map(|(s,_,_)|s.status().local_ip.unwrap()).collect();let start=Instant::now();let mut rounds=0u64;let mut rejoined=false;
        while start.elapsed()<Duration::from_secs(seconds){
            for (i,(s,m,_)) in guests.iter().enumerate(){let j=(i+1)%guests.len();assert_eq!(s.status().state,"CONNECTED");assert_eq!(s.status().local_ip,Some(ips[i]));let b=frame(i,mac(j),rounds+1);m.outgoing(b.clone());until(||guests[j].1.incoming().contains(&b));}
            let b=frame(0,[255;6],rounds+1);guests[0].1.outgoing(b.clone());for (_,m,_) in guests.iter().skip(1){until(||m.incoming().contains(&b));}let _=mh.incoming();
            if !rejoined&&start.elapsed()>=Duration::from_secs(seconds/2){let (s,m,id)=&guests[3];s.leave();until(||host.status().members.len()==4&&host.status().ethernet_diagnostics.is_some_and(|d|!d["mac_table"].as_array().unwrap().iter().any(|e|e["owner"].as_str()==Some(id.device_id()))));s.join_configured(&code,Some(ips[3]),id.clone(),backend(m),"Mock".into(),vec![],false,true).unwrap();until(||s.status().state=="CONNECTED"&&host.status().members.len()==5);ips[3]=s.status().local_ip.unwrap();m.outgoing(frame(3,[255;6],rounds+1));rejoined=true;}
            rounds+=1;std::thread::sleep(Duration::from_millis(200));
        }
        assert!(rounds>10&&rejoined);let d=host.status().ethernet_diagnostics.unwrap();assert!(d["flood"]["known_unicast"].as_u64().unwrap_or(0)>0);assert_eq!(d["flood"]["dropped"].as_u64(),Some(0));eprintln!("Ethernet soak: 4 guests, {rounds} rounds over {seconds}s, standard MTU unicast+broadcast and leave/rejoin passed");
        for (s,_,_) in &guests{s.leave();}until(||host.status().members.len()==1);host.leave();
    }
    fn udp_group_packet(src:Ipv4Addr,dst:Ipv4Addr)->Vec<u8>{
        let mut p=vec![0u8;32];p[0]=0x45;p[2..4].copy_from_slice(&32u16.to_be_bytes());p[8]=64;p[9]=17;
        p[12..16].copy_from_slice(&src.octets());p[16..20].copy_from_slice(&dst.octets());
        p[20..22].copy_from_slice(&27015u16.to_be_bytes());p[22..24].copy_from_slice(&27015u16.to_be_bytes());p[24..26].copy_from_slice(&12u16.to_be_bytes());p[28..].copy_from_slice(b"room");
        let sum=mesh_vnic::icmp_checksum(&p[..20]);p[10..12].copy_from_slice(&sum.to_be_bytes());p
    }
    #[test]
    fn path_switch_and_recovery_keep_virtual_ip_and_group_fanout(){
        let pool=Arc::new(SignalPool::new(PathBuf::new(),false));
        let host=RoomService::new(pool.clone());let a=RoomService::new(pool.clone());let b=RoomService::new(pool);
        let (mh,ma,mb)=(MockOverlay::default(),MockOverlay::default(),MockOverlay::default());
        host.create(identity("host"),overlay(&mh),"Mock".into(),vec![],false,true).unwrap();until(||host.status().code.is_some());
        let code=host.status().code.unwrap();
        a.join(&code,identity("a"),overlay(&ma),"Mock".into(),vec![],false,true).unwrap();
        b.join(&code,identity("b"),overlay(&mb),"Mock".into(),vec![],false,true).unwrap();
        until(||a.status().state=="CONNECTED"&&b.status().state=="CONNECTED"&&host.status().members.len()==3);
        let ia=a.status().local_ip.unwrap();let ib=b.status().local_ip.unwrap();
        if Invite::parse(&code).unwrap().candidates.iter().any(SocketAddr::is_ipv6) && Invite::parse(&code).unwrap().candidates.iter().any(SocketAddr::is_ipv4){
            a.faults.store(2,Ordering::Release);
            until(||a.status().state=="CONNECTED"&&a.status().path=="IPv4");
            assert_eq!(a.status().local_ip,Some(ia));assert!(a.status().path_switches>0);
            let p=crate::icmp::echo_request(ia,ib);ma.inject_outgoing(p.clone());until(||mb.take_injected().contains(&p));
            a.faults.store(0,Ordering::Release);until(||a.status().path=="IPv6");
        }
        a.faults.store(3,Ordering::Release);until(||a.status().state=="RECONNECTING");
        a.faults.store(0,Ordering::Release);until(||a.status().state=="CONNECTED");assert_eq!(a.status().local_ip,Some(ia));
        for dst in [wire::address(Invite::parse(&code).unwrap().subnet(),255),Ipv4Addr::BROADCAST,Ipv4Addr::new(239,255,255,250)]{
            let p=udp_group_packet(ia,dst);ma.inject_outgoing(p.clone());
            until(||mb.take_injected().contains(&p));until(||mh.take_injected().contains(&p));
            assert!(!ma.take_injected().contains(&p));
        }
        host.leave();until(||!a.status().active&&!b.status().active);a.leave();b.leave();
    }
    #[test]
    fn relay_connects_without_udp_and_returns_to_direct_with_same_ip(){
        let listener=std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let relay_address=listener.local_addr().unwrap().to_string();
        let stop=Arc::new(AtomicBool::new(false));let quit=stop.clone();
        let server=std::thread::spawn(move||crate::relay::serve(listener,&quit).unwrap());
        relay_roundtrip(relay_address);
        stop.store(true,Ordering::Release);server.join().unwrap();
    }
    #[cfg(windows)]
    #[test]
    fn wss_room_relay_windows_no_udp_then_direct(){
        use std::{io::{BufRead,BufReader},process::{Command,Stdio}};
        let script=std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../server/managed-relay/local-fixture.mjs");
        let mut child=Command::new("node").arg(script).stdout(Stdio::piped()).spawn().expect("start local WSS fixture");
        struct Fixture(std::process::Child);impl Drop for Fixture{fn drop(&mut self){let _=self.0.kill();let _=self.0.wait();}}
        let stdout=child.stdout.take().unwrap();let _fixture=Fixture(child);let mut line=String::new();BufReader::new(stdout).read_line(&mut line).unwrap();
        let port=line.trim().parse::<u16>().expect("fixture port");relay_roundtrip(format!("ws://127.0.0.1:{port}"));
    }
    #[cfg(windows)]
    #[test]
    fn ethernet_room_websocket_relay_to_direct(){
        use crate::overlay::EthernetMock;
        use std::{io::{BufRead,BufReader},process::{Command,Stdio}};
        let script=std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../server/managed-relay/local-fixture.mjs");
        let mut child=Command::new("node").arg(script).stdout(Stdio::piped()).spawn().expect("start local WS fixture");
        struct Fixture(std::process::Child);
        impl Drop for Fixture{fn drop(&mut self){let _=self.0.kill();let _=self.0.wait();}}
        let stdout=child.stdout.take().unwrap();let _fixture=Fixture(child);
        let mut line=String::new();BufReader::new(stdout).read_line(&mut line).unwrap();
        let port=line.trim().parse::<u16>().expect("fixture port");
        let pool=Arc::new(SignalPool::new(PathBuf::new(),false));
        let host=RoomService::new(pool.clone());let guest=RoomService::new(pool);
        let mh=EthernetMock::default();let mg=EthernetMock::default();
        let backend=|m:&EthernetMock|->Overlay{Arc::new(Mutex::new(Box::new(m.clone())))};
        host.faults.store(3,Ordering::Release);guest.faults.store(3,Ordering::Release);
        host.create_ethernet_smart("10.78.0.0/24","10.78.0.1".parse().unwrap(),identity("ethernet-relay-host"),
            backend(&mh),"Mock".into(),vec![],false,true,false,Some(format!("ws://127.0.0.1:{port}"))).unwrap();
        until(||host.status().code.is_some()&&host.status().relay_online);
        guest.join(&host.status().code.unwrap(),identity("ethernet-relay-guest"),backend(&mg),"Mock".into(),vec![],false,true).unwrap();
        until(||guest.status().state=="CONNECTED"&&guest.status().path=="TCP 中继"&&host.status().members.len()==2);
        let ip=guest.status().local_ip;
        let gm=[2,0,0,0,0,77];let vm=[2,0,0,0,0,88];
        let mut request=vec![255;6];request.extend(gm);request.extend([0x08,0x06]);request.extend([3;28]);
        mg.outgoing(request.clone());until(||mh.incoming().contains(&request));
        let mut reply=gm.to_vec();reply.extend(vm);reply.extend([0x86,0xdd]);reply.extend([7;1500]);
        mh.outgoing(reply.clone());until(||mg.incoming().contains(&reply));
        host.faults.store(0,Ordering::Release);guest.faults.store(0,Ordering::Release);
        until(||guest.status().state=="CONNECTED"&&matches!(guest.status().path.as_str(),"IPv4"|"IPv6"));
        assert_eq!(guest.status().local_ip,ip);
        reply[20]^=1;mh.outgoing(reply.clone());until(||mg.incoming().contains(&reply));
        guest.leave();host.leave();
    }
    fn relay_roundtrip(relay_address:String){
        let pool=Arc::new(SignalPool::new(std::path::PathBuf::new(),false));
        let host=RoomService::new(pool.clone());let guest=RoomService::new(pool);
        let (mh,mg)=(MockOverlay::default(),MockOverlay::default());
        host.faults.store(3,Ordering::Release);guest.faults.store(3,Ordering::Release);
        let options=mesh_ipc::proto::RoomCreateOptions{short_code:String::new(),network:None,lan:None,same_lan:None,auto_port_mapping:false,relay:Some(relay_address)};
        host.create_advanced(options,identity("relay-host"),overlay(&mh),"Mock".into(),vec![],false,true).unwrap();
        until(||host.status().code.is_some()&&host.status().relay_online);
        eprintln!("relay host registered");
        guest.join(&host.status().code.unwrap(),identity("relay-guest"),overlay(&mg),"Mock".into(),vec![],false,true).unwrap();
        until(||guest.status().state=="CONNECTED"&&guest.status().path=="TCP 中继"&&host.status().members.len()==2);
        eprintln!("relay-only room connected");
        let ip=guest.status().local_ip.unwrap();let h=host.status().local_ip.unwrap();
        let packet=crate::icmp::echo_request(ip,h);mg.inject_outgoing(packet.clone());until(||mh.take_injected().contains(&packet));
        eprintln!("guest to host relay traffic OK");
        let packet=crate::icmp::echo_request(h,ip);mh.inject_outgoing(packet.clone());until(||mg.take_injected().contains(&packet));
        eprintln!("host to guest relay traffic OK");
        host.faults.store(0,Ordering::Release);guest.faults.store(0,Ordering::Release);
        until(||guest.status().state=="CONNECTED"&&matches!(guest.status().path.as_str(),"IPv4"|"IPv6"));
        assert_eq!(guest.status().local_ip,Some(ip));
        guest.leave();host.leave();
    }
    #[test]
    fn full_room_unique_addresses_limit_and_member_exchange(){
        let pool=Arc::new(SignalPool::new(PathBuf::new(),false));let host=RoomService::new(pool.clone());let mo=MockOverlay::default();
        host.create(identity("host"),overlay(&mo),"Mock".into(),vec![],false,true).unwrap();until(||host.status().code.is_some());let code=host.status().code.unwrap();
        let guests:Vec<_>=(0..MAX_MEMBERS-1).map(|i|{
            let service=RoomService::new(pool.clone());let mock=MockOverlay::default();
            service.join(&code,identity(&format!("guest-{i}")),overlay(&mock),"Mock".into(),vec![],false,true).unwrap();
            (service,mock)
        }).collect();
        until(||host.status().members.len()==MAX_MEMBERS&&guests.iter().all(|(g,_)|g.status().state=="CONNECTED"));
        let unique:std::collections::HashSet<_>=host.status().members.into_iter().map(|m|m.ip).collect();assert_eq!(unique.len(),MAX_MEMBERS);
        let extra=RoomService::new(pool.clone());let extra_mock=MockOverlay::default();
        extra.join(&code,identity("extra"),overlay(&extra_mock),"Mock".into(),vec![],false,true).unwrap();
        until(||extra.status().state=="FAILED");assert!(extra.status().error.unwrap().contains("已满"));extra.leave();
        let from=guests.first().unwrap();let to=guests.last().unwrap();
        let packet=crate::icmp::echo_request(from.0.status().local_ip.unwrap(),to.0.status().local_ip.unwrap());from.1.inject_outgoing(packet.clone());until(||to.1.take_injected().contains(&packet));
        host.leave();until(||guests.iter().all(|(g,_)|!g.status().active));
        assert!(guests.iter().all(|(_,m)|!m.is_up()));
    }

    #[test]
    fn short_code_custom_ip_and_vm_mapping_bidirectional(){
        use mesh_ipc::proto::{RoomNetworkOptions,VmBridgeOptions};
        let pool=Arc::new(SignalPool::new(PathBuf::new(),false));
        let host=RoomService::new(pool.clone());let a=RoomService::new(pool.clone());let b=RoomService::new(pool);
        let (mh,ma,mb)=(MockOverlay::default(),MockOverlay::default(),MockOverlay::default());
        let addr=|s:&str|s.parse::<Ipv4Addr>().unwrap();
        let alias=addr("10.77.9.200");let target=addr("192.168.78.20");let guest=addr("10.77.9.201");
        let options=RoomNetworkOptions{cidr:"10.77.8.0/23".into(),host_ip:addr("10.77.8.9"),vm_bridge:Some(VmBridgeOptions{virtual_ip:alias,target_ip:target,gateway_ip:Some(addr("192.168.78.10"))})};
        host.create_configured(options,identity("host"),overlay(&mh),"Mock".into(),vec![],false,true).unwrap();
        until(||host.status().short_code.is_some());
        let code=host.status().short_code.unwrap();assert!(directory::valid(&code));
        a.join_configured(&code,Some(guest),identity("a"),overlay(&ma),"Mock".into(),vec![],false,true).unwrap();
        until(||a.status().state=="CONNECTED"||a.status().state=="FAILED");
        assert_eq!(a.status().state,"CONNECTED","{:?}",a.status().error);
        assert_eq!(a.status().local_ip,Some(guest));assert_eq!(a.status().vm_alias,Some(alias));
        assert_eq!(a.status().network_cidr.as_deref(),Some("10.77.8.0/23"));
        b.join_configured(&code,Some(guest),identity("b"),overlay(&mb),"Mock".into(),vec![],false,true).unwrap();
        until(||b.status().state=="FAILED");assert!(b.status().error.unwrap().contains("占用"));
        b.leave();
        b.join(&code,identity("b"),overlay(&mb),"Mock".into(),vec![],false,true).unwrap();
        until(||b.status().state=="CONNECTED");
        assert_ne!(b.status().local_ip,Some(alias));assert_ne!(b.status().local_ip,Some(guest));
        let outgoing=udp_group_packet(guest,alias);
        let expected=bridge::translate(&outgoing,false,alias,target).unwrap();
        ma.inject_outgoing(outgoing);until(||mh.take_injected().contains(&expected));
        let reply=udp_group_packet(target,guest);
        let expected=bridge::translate(&reply,true,target,alias).unwrap();
        mh.inject_outgoing(reply);until(||ma.take_injected().contains(&expected));
        host.leave();a.leave();b.leave();
    }

    #[test]
    fn chosen_code_and_actual_lan_forwarding(){
        use mesh_ipc::proto::{RoomCreateOptions,LanRouteOptions};
        let pool=Arc::new(SignalPool::new(PathBuf::new(),false));
        let host=RoomService::new(pool.clone());let a=RoomService::new(pool.clone());let duplicate=RoomService::new(pool);
        let (mh,ma,md)=(MockOverlay::default(),MockOverlay::default(),MockOverlay::default());
        let addr=|s:&str|s.parse::<Ipv4Addr>().unwrap();
        let server=addr("192.168.10.155");let other=addr("192.168.10.156");
        let options=RoomCreateOptions{short_code:"00123456".into(),network:None,lan:Some(LanRouteOptions{target_ip:server,gateway_ip:Some(addr("192.168.10.147")),whole_lan:false,cidr:None,auto_nat:false,zero_config:false}),same_lan:None,auto_port_mapping:true,relay:None};
        host.create_advanced(options.clone(),identity("host-lan"),overlay(&mh),"Mock".into(),vec![],false,true).unwrap();
        until(||host.status().code.is_some()||host.status().state=="FAILED");
        assert_eq!(host.status().short_code.as_deref(),Some("00123456"),"{:?}",host.status().error);
        assert_eq!(host.status().lan_route.unwrap().cidr(),"192.168.10.155/32");
        duplicate.create_advanced(options,identity("duplicate"),overlay(&md),"Mock".into(),vec![],false,true).unwrap();
        until(||duplicate.status().state=="FAILED"||duplicate.status().code.is_some());
        assert_eq!(duplicate.status().state,"FAILED");
        assert!(duplicate.status().error.unwrap().contains("使用"));
        a.join("00123456",identity("guest-lan"),overlay(&ma),"Mock".into(),vec![],false,true).unwrap();
        until(||a.status().state=="CONNECTED"||a.status().state=="FAILED");
        assert_eq!(a.status().state,"CONNECTED","{:?}",a.status().error);
        assert_eq!(ma.lan_routes(),vec![(server,32)]);
        let guest=a.status().local_ip.unwrap();
        // Destination stays the real VM IP; no alias rewrite.
        let request=udp_group_packet(guest,server);
        ma.inject_outgoing(request.clone());until(||mh.take_injected().contains(&request));
        let reply=udp_group_packet(server,guest);
        mh.inject_outgoing(reply.clone());until(||ma.take_injected().contains(&reply));
        let unrelated=udp_group_packet(guest,other);
        ma.inject_outgoing(unrelated.clone());std::thread::sleep(Duration::from_millis(150));
        assert!(!mh.take_injected().contains(&unrelated));
        a.leave();assert!(ma.lan_routes().is_empty());host.leave();duplicate.leave();
    }

    #[test]
    fn same_lan_random_code_custom_member_and_physical_forwarding(){
        use mesh_ipc::proto::{RoomCreateOptions,SameLanOptions};
        let pool=Arc::new(SignalPool::new(PathBuf::new(),false));
        let host=RoomService::new(pool.clone());let a=RoomService::new(pool.clone());let b=RoomService::new(pool);
        let (mh,ma,mb)=(MockOverlay::default(),MockOverlay::default(),MockOverlay::default());
        let addr=|s:&str|s.parse::<Ipv4Addr>().unwrap();
        let server=addr("192.168.10.155");let physical=addr("192.168.10.147");let manual=addr("192.168.10.201");
        let options=RoomCreateOptions{short_code:String::new(),network:None,lan:None,same_lan:Some(SameLanOptions{cidr:"192.168.10.0/24".into(),host_lan_ip:Some(physical),pool_start:Some(addr("192.168.10.200")),pool_end:Some(addr("192.168.10.202")),zero_config:false,discovery_ports:vec![]}),auto_port_mapping:true,relay:None};
        host.create_advanced(options,identity("same-host"),overlay(&mh),"Mock".into(),vec![],false,true).unwrap();
        until(||host.status().code.is_some()||host.status().state=="FAILED");
        assert_eq!(host.status().state,"WAITING","{:?}",host.status().error);
        let status=host.status();let code=status.short_code.unwrap();assert!(directory::valid(&code));
        let inv=Invite::parse(&status.code.unwrap()).unwrap();assert!(inv.same_lan);assert_eq!(inv.host_ip(),physical);
        assert!(outer_conflicts(&inv,"192.168.10.155:1234".parse().unwrap()));
        assert!(!outer_conflicts(&inv,"[2001:db8::1]:1234".parse().unwrap()));
        a.join_configured(&code,Some(manual),identity("same-guest-a"),overlay(&ma),"Mock".into(),vec![],false,true).unwrap();
        until(||a.status().state=="CONNECTED"||a.status().state=="FAILED");assert_eq!(a.status().state,"CONNECTED","{:?}",a.status().error);
        assert_eq!(a.status().local_ip,Some(manual));assert!(a.status().same_lan);
        b.join_configured(&code,Some(manual),identity("same-guest-b"),overlay(&mb),"Mock".into(),vec![],false,true).unwrap();
        until(||b.status().state=="FAILED");assert!(b.status().error.unwrap().contains("占用"));b.leave();
        b.join(&code,identity("same-guest-b"),overlay(&mb),"Mock".into(),vec![],false,true).unwrap();
        until(||b.status().state=="CONNECTED"&&host.status().bridge_status.is_some_and(|bs|bs.proxy_count==2));
        let automatic=b.status().local_ip.unwrap();assert_eq!(automatic,addr("192.168.10.202"));
        assert_ne!(automatic,manual);assert_eq!(mh.local_ip().is_some(),true);assert_ne!(mh.local_ip(),Some(physical));
        assert!(mh.lan_routes().contains(&(manual,32)));assert!(mh.lan_routes().contains(&(automatic,32)));
        // No NAT or destination rewrite. The VM's real IP and original guest IP are preserved.
        let request=udp_group_packet(manual,server);ma.inject_outgoing(request.clone());until(||mh.take_injected().contains(&request));
        let reply=udp_group_packet(server,manual);mh.inject_outgoing(reply.clone());until(||ma.take_injected().contains(&reply));
        let peer=udp_group_packet(manual,automatic);ma.inject_outgoing(peer.clone());until(||mb.take_injected().contains(&peer));
        until(||host.status().data_flow.to_vnic_queued>0&&host.status().data_flow.to_peer_attempted>=2&&a.status().data_flow.from_vnic>0&&a.status().data_flow.to_vnic_queued>0);
        assert_eq!(host.status().data_flow.to_vnic_failed,0);
        a.leave();until(||!mh.lan_routes().contains(&(manual,32))&&host.status().bridge_status.is_some_and(|bs|bs.proxy_count==1));
        b.leave();host.leave();assert!(mh.lan_routes().is_empty());
    }

}
