//! 房主生成的 v2 邀请码与加密信令；数据帧使用独立的 Noise IK 通道。
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chacha20poly1305::{ChaCha20Poly1305, KeyInit, Nonce, aead::{Aead, Payload}};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::net::{Ipv4Addr, SocketAddr};
use super::signal::{valid_broker, MAX_ROOM_BROKERS};

pub const MAX_MEMBERS: usize = 32; // 房主 + 31 位客户端
pub const MAX_CANDIDATES: usize = 12;
pub const MAX_SIGNAL: usize = 8192;
pub const SIGNAL_MAGIC: &[u8;4] = b"ML2S";
pub const CODE_PREFIX: &str = "ML2-";


// Custom rooms use v3 invite metadata, while automatic rooms keep the legacy v2
// format so current v0.2.0 clients can still join the default network.
#[derive(Debug,Clone,Copy,Serialize,Deserialize,PartialEq,Eq)]
pub struct RoomNetwork {
    pub subnet:Ipv4Addr,
    pub prefix:u8,
    pub host:Ipv4Addr,
    #[serde(default,skip_serializing_if="Option::is_none")]
    pub vm_alias:Option<Ipv4Addr>,
}
pub fn mask(prefix:u8)->u32 {if prefix==0{0}else{u32::MAX << (32-prefix.min(32) as u32)}}
pub fn same_net(a:Ipv4Addr,b:Ipv4Addr,prefix:u8)->bool{
    (u32::from(a)&mask(prefix))==(u32::from(b)&mask(prefix))
}
impl RoomNetwork {
    pub fn from_cidr(cidr:&str,host:Ipv4Addr,vm_alias:Option<Ipv4Addr>)->Result<Self,String>{
        let (addr,prefix)=cidr.trim().split_once('/').ok_or("网段请使用 IPv4/CIDR，例如 10.77.0.0/24")?;
        let subnet=addr.parse().map_err(|_|"网段 IPv4 非法")?;
        let prefix=prefix.parse().map_err(|_|"网段前缀非法")?;
        let net=Self{subnet,prefix,host,vm_alias};net.validate()?;Ok(net)
    }
    pub fn validate(&self)->Result<(),String>{
        if !(16..=30).contains(&self.prefix){return Err("自定义网段前缀须为 /16 到 /30".into());}
        if u32::from(self.subnet)&mask(self.prefix)!=u32::from(self.subnet){return Err("请输入规范网段地址，不是某台设备的 IP".into());}
        // Room-only networks never claim public Internet IPs or default routes.
        if !self.subnet.is_private()||!self.broadcast().is_private(){return Err("请选择 RFC1918 私有网段（10.x、172.16–31.x、192.168.x）".into());}
        if !self.usable(self.host){return Err("房主 IP 必须是网段内可用主机地址".into());}
        if let Some(alias)=self.vm_alias{
            if alias==self.host||!self.usable(alias){return Err("游戏服务器虚拟 IP 必须与房主 IP 不同，且位于房间网段".into());}
        }
        if self.capacity()<2{return Err("网段没有足够地址同时容纳房主和客户端".into());}
        Ok(())
    }
    pub fn broadcast(&self)->Ipv4Addr{Ipv4Addr::from(u32::from(self.subnet)|!mask(self.prefix))}
    pub fn cidr(&self)->String{format!("{}/{}",self.subnet,self.prefix)}
    pub fn contains(&self,ip:Ipv4Addr)->bool{same_net(self.subnet,ip,self.prefix)}
    pub fn usable(&self,ip:Ipv4Addr)->bool{self.contains(ip)&&ip!=self.subnet&&ip!=self.broadcast()}
    pub fn member(&self,ip:Ipv4Addr)->bool{self.usable(ip)&&Some(ip)!=self.vm_alias}
    pub fn capacity(&self)->usize{
        let usable=(1u64<<(32-self.prefix.min(32) as u32)).saturating_sub(2);
        (usable.saturating_sub(self.vm_alias.is_some() as u64) as usize).min(MAX_MEMBERS)
    }
    pub fn group(&self,ip:Ipv4Addr)->bool{ip==Ipv4Addr::BROADCAST||ip==self.broadcast()||ip.is_multicast()}
}

/// A separately routed real LAN address/network. This is never an IPAM
/// member range and does not change the virtual interface's room prefix.
#[derive(Debug,Clone,Copy,Serialize,Deserialize,PartialEq,Eq)]
pub struct LanRoute {
    pub subnet:Ipv4Addr,
    pub prefix:u8,
    pub target:Ipv4Addr,
}
impl LanRoute {
    pub fn cidr(&self)->String{format!("{}/{}",self.subnet,self.prefix)}
    pub fn contains(&self,ip:Ipv4Addr)->bool{same_net(self.subnet,ip,self.prefix)}
    pub fn allows(&self,ip:Ipv4Addr)->bool{
        self.contains(ip)&&(self.prefix>=31||(ip!=self.subnet&&ip!=Ipv4Addr::from(u32::from(self.subnet)|!mask(self.prefix))))
    }
    pub fn validate(&self,room:RoomNetwork)->Result<(),String>{
        if !(16..=32).contains(&self.prefix)||u32::from(self.subnet)&mask(self.prefix)!=u32::from(self.subnet)
           ||!self.subnet.is_private()||!Ipv4Addr::from(u32::from(self.subnet)|!mask(self.prefix)).is_private()
           ||!self.allows(self.target) {return Err("真实局域网路由须为有效的私有 IPv4 /16–/32 网段，且包含游戏服务器 IP".into());}
        if same_net(room.subnet,self.subnet,room.prefix.min(self.prefix)){return Err("真实 LAN 与房间虚拟网段冲突，请更换房间虚拟网段".into());}
        if room.vm_alias.is_some(){return Err("不能同时启用真实 LAN 路由与虚拟 IP 映射".into());}
        Ok(())
    }
}
#[derive(Clone)]
pub struct Invite {
    pub secret: [u8;32],
    pub host_id: String,
    pub host_key: [u8;32],
    pub brokers: Vec<String>,
    pub candidates: Vec<SocketAddr>,
    pub custom: Option<RoomNetwork>,
    pub lan:Option<LanRoute>,
    pub same_lan:bool,
    pub ethernet:bool,
    pub relay:Option<String>,
}
#[derive(Serialize, Deserialize)]
struct Code {
    v: u8, k: String, h: String, p: String, b: Vec<String>, c: Vec<SocketAddr>,
    #[serde(default,skip_serializing_if="Option::is_none")] n:Option<RoomNetwork>,
    #[serde(default,skip_serializing_if="Option::is_none")] l:Option<LanRoute>,
    #[serde(default,skip_serializing_if="is_false")] b4:bool,
    #[serde(default,skip_serializing_if="is_false")] e:bool,
    #[serde(default,skip_serializing_if="Option::is_none")] r:Option<String>,
}
fn is_false(v:&bool)->bool{!*v}
pub fn random<const N:usize>() -> Result<[u8;N],String> {
    let mut b=[0;N];
    getrandom::getrandom(&mut b).map_err(|_| "无法生成房间随机数".to_string())?;
    Ok(b)
}
pub fn valid_id(id:&str)->bool { !id.is_empty() && id.len()<=64 && id.bytes().all(|b| b.is_ascii_graphic()) }
pub fn valid_endpoint(a:&SocketAddr)->bool {
    if a.port()==0 || a.ip().is_unspecified() || a.ip().is_multicast() { return false; }
    match a {
        SocketAddr::V4(a)=>!a.ip().is_broadcast(),
        SocketAddr::V6(a)=>a.scope_id()==0 && a.ip().to_ipv4_mapped().is_none() && (a.ip().segments()[0]&0xffc0)!=0xfe80,
    }
}
/// APIPA is link-local and cannot be advertised as an internet punch candidate.
pub fn usable_endpoint(a:&SocketAddr)->bool{
    valid_endpoint(a)&&!matches!(a,SocketAddr::V4(v) if v.ip().is_link_local())
}
pub fn endpoints(values:Vec<SocketAddr>)->Vec<SocketAddr>{
    let mut out=Vec::new();
    for a in values { if usable_endpoint(&a)&&!out.contains(&a)&&out.len()<MAX_CANDIDATES { out.push(a); } }
    out
}
impl Invite {
    pub fn room_id(&self)->String {
        let hash=Sha256::digest(self.secret);
        directlink::crypto::keys::hex::encode_lower(&hash[..16])
    }
    pub fn topic(&self)->String { format!("meshlink/v2/{}",self.room_id()) }
    pub fn network(&self)->RoomNetwork {
        self.custom.unwrap_or_else(||{
            let subnet=Ipv4Addr::new(10,89,Sha256::digest(self.secret)[16],0);
            RoomNetwork{subnet,prefix:24,host:address(subnet,1),vm_alias:None}
        })
    }
    pub fn subnet(&self)->Ipv4Addr{self.network().subnet}
    pub fn host_ip(&self)->Ipv4Addr{self.network().host}
    pub fn capacity(&self)->usize{self.network().capacity()}
    pub fn member_ip(&self,ip:Ipv4Addr)->bool{
        if self.custom.is_some(){self.network().member(ip)}else{inside(self.subnet(),ip)}
    }
    pub fn group(&self,ip:Ipv4Addr)->bool{self.network().group(ip)}
    pub fn target_ip(&self,ip:Ipv4Addr)->bool{self.member_ip(ip)||self.network().vm_alias==Some(ip)||self.lan.is_some_and(|l|l.allows(ip))}
    pub fn choose_ip(&self,preferred:Option<Ipv4Addr>,used:impl Fn(Ipv4Addr)->bool)->Option<Ipv4Addr>{
        let has=|ip|self.member_ip(ip)&&ip!=self.host_ip()&&!used(ip);
        if let Some(ip)=preferred{return has(ip).then_some(ip);}
        let net=self.network();
        let start=u32::from(net.subnet)+1;
        let end=if self.custom.is_some(){u32::from(net.broadcast())}else{start+MAX_MEMBERS as u32};
        (start..end).map(Ipv4Addr::from).find(|ip|has(*ip))
    }
    pub fn code(&self)->Result<String,String>{
        let code=Code{v:if self.ethernet{6}else if self.same_lan{5}else if self.lan.is_some(){4}else if self.custom.is_some(){3}else{2},n:self.custom,l:self.lan,b4:self.same_lan,e:self.ethernet,r:self.relay.clone(),k:URL_SAFE_NO_PAD.encode(self.secret),h:self.host_id.clone(),p:URL_SAFE_NO_PAD.encode(self.host_key),b:self.brokers.clone(),c:self.candidates.clone()};
        let json=serde_json::to_vec(&code).map_err(|e| e.to_string())?;
        Ok(format!("{CODE_PREFIX}{}",URL_SAFE_NO_PAD.encode(json)))
    }
    pub fn parse(text:&str)->Result<Self,String>{
        let text=text.trim();
        let text=text.strip_prefix("meshlink://room/").unwrap_or(text);
        if text.len()>8192 {return Err("连接码过长".into());}
        let data=URL_SAFE_NO_PAD.decode(text.strip_prefix(CODE_PREFIX).ok_or("请输入 ML2 房间连接码")?).map_err(|_|"连接码编码非法")?;
        let c:Code=serde_json::from_slice(&data).map_err(|_|"连接码格式非法")?;
        if !matches!((c.v,c.n.is_some(),c.l.is_some(),c.b4,c.e),(2,false,false,false,false)|(3,true,false,false,false)|(4,_,true,false,false)|(5,true,false,true,false)|(6,true,false,false,true)) || !valid_id(&c.h)||c.b.len()>MAX_ROOM_BROKERS||c.b.iter().any(|b|!valid_broker(b))||c.c.len()>MAX_CANDIDATES||c.c.iter().any(|a|!valid_endpoint(a)) { return Err("不兼容或无效的房间连接码".into()); }
        if c.r.as_ref().is_some_and(|r|!crate::relay::valid_address(r)){return Err("中继地址非法".into());}
        let secret=URL_SAFE_NO_PAD.decode(c.k).map_err(|_|"房间密钥非法")?.try_into().map_err(|_|"房间密钥长度非法")?;
        let host_key=URL_SAFE_NO_PAD.decode(c.p).map_err(|_|"房主公钥非法")?.try_into().map_err(|_|"房主公钥长度非法")?;
        if let Some(n)=c.n{n.validate()?;}
        let invite=Self{secret,host_id:c.h,host_key,brokers:c.b,candidates:endpoints(c.c),custom:c.n,lan:c.l,same_lan:c.b4,ethernet:c.e,relay:c.r};
        if (invite.same_lan||invite.ethernet) && invite.network().vm_alias.is_some(){return Err("同网段桥接不支持虚拟地址映射".into());}
        if let Some(l)=invite.lan{l.validate(invite.network())?;}
        Ok(invite)
    }
    fn signal_key(&self)->[u8;32]{
        let mut h=Sha256::new();h.update(b"MeshLink room signal v2");h.update(self.secret);h.finalize().into()
    }
    pub fn seal(&self,signal:&Signal)->Result<Vec<u8>,String>{
        let bytes=serde_json::to_vec(signal).map_err(|e|e.to_string())?;
        if bytes.len()>MAX_SIGNAL {return Err("信令超长".into());}
        let nonce=random::<12>()?;
        let key=self.signal_key();
        let c=ChaCha20Poly1305::new_from_slice(&key).map_err(|_|"信令密钥非法")?;
        let ct=c.encrypt(Nonce::from_slice(&nonce),Payload {msg:&bytes,aad:SIGNAL_MAGIC}).map_err(|_|"信令加密失败")?;
        let mut out=Vec::with_capacity(16+ct.len());out.extend_from_slice(SIGNAL_MAGIC);out.extend_from_slice(&nonce);out.extend_from_slice(&ct);Ok(out)
    }
    pub fn open(&self,bytes:&[u8])->Option<Signal>{
        if bytes.len()<32 || bytes.len()>MAX_SIGNAL+32 || &bytes[..4]!=SIGNAL_MAGIC {return None;}
        let key=self.signal_key();
        let cipher=ChaCha20Poly1305::new_from_slice(&key).ok()?;
        let plain=cipher.decrypt(Nonce::from_slice(&bytes[4..16]),Payload{msg:&bytes[16..],aad:SIGNAL_MAGIC}).ok()?;
        serde_json::from_slice(&plain).ok()
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag="kind",rename_all="snake_case")]
pub enum Signal {
    Join { guest:String, request:String, key:[u8;32], candidates:Vec<SocketAddr>, #[serde(default,skip_serializing_if="Option::is_none")] preferred_ip:Option<Ipv4Addr> },
    Offer { guest:String, request:String, candidates:Vec<SocketAddr> },
    Full { guest:String, request:String },
    Reject { guest:String, request:String, reason:String },
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Member { pub id:String, pub ip:Ipv4Addr, pub path:String, #[serde(default)] pub rtt_ms:Option<f64>, #[serde(default)] pub probe_loss_pct:Option<f64>, #[serde(default)] pub probe_samples:usize }

pub const READY:u8=1;
pub const WELCOME:u8=2;
pub const KEEPALIVE:u8=3;
pub const DATA:u8=4;
pub const MEMBERS:u8=5;
pub const LEAVE:u8=6;
pub const PATH_PROBE:u8=7;
pub const PATH_ACK:u8=8;
pub const ROOM_ERROR:u8=9;
#[derive(Serialize, Deserialize)]
pub struct Welcome { pub guest:Ipv4Addr, pub host:Ipv4Addr, pub subnet:Ipv4Addr, #[serde(default="default_prefix")] pub prefix:u8, pub members:Vec<Member> }
fn default_prefix()->u8{24}
pub fn address(subnet:Ipv4Addr,slot:u8)->Ipv4Addr {let [a,b,c,_]=subnet.octets();Ipv4Addr::new(a,b,c,slot)}
pub fn inside(subnet:Ipv4Addr,ip:Ipv4Addr)->bool {ip.octets()[..3]==subnet.octets()[..3] && (1..=MAX_MEMBERS as u8).contains(&ip.octets()[3])}
pub fn group(subnet:Ipv4Addr,ip:Ipv4Addr)->bool {ip==Ipv4Addr::BROADCAST||ip==address(subnet,255)||ip.is_multicast()}
pub fn ipv4(packet:&[u8])->Option<(Ipv4Addr,Ipv4Addr)>{
    if packet.len()<20 || packet[0]>>4!=4 {return None;}
    let header=(packet[0]&15) as usize*4;
    let length=u16::from_be_bytes([packet[2],packet[3]]) as usize;
    if header<20||length<header||length!=packet.len(){return None;}
    Some((Ipv4Addr::new(packet[12],packet[13],packet[14],packet[15]),Ipv4Addr::new(packet[16],packet[17],packet[18],packet[19])))
}
pub fn wrap(kind:u8,data:&[u8])->Vec<u8> { let mut out=Vec::with_capacity(1+data.len());out.push(kind);out.extend_from_slice(data);out }
#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn invitation_and_signal_roundtrip(){
        let inv=Invite{secret:[7;32],host_id:"host".into(),host_key:[8;32],brokers:vec!["broker.emqx.io:8883".into()],candidates:vec!["[2001:db8::1]:8888".parse().unwrap(),"203.0.113.5:1234".parse().unwrap()],custom:None,lan:None,same_lan:false,ethernet:false,relay:None};
        let decoded=Invite::parse(&inv.code().unwrap()).unwrap();
        assert_eq!(decoded.secret,inv.secret); assert_eq!(decoded.candidates,inv.candidates); assert_eq!(decoded.room_id(),inv.room_id());
        let msg=Signal::Join{guest:"guest".into(),request:"n1".into(),key:[3;32],candidates:vec![],preferred_ip:None};
        let mut data=inv.seal(&msg).unwrap();
        assert!(matches!(decoded.open(&data),Some(Signal::Join{guest,..}) if guest=="guest"));
        data[20]^=1;assert!(inv.open(&data).is_none());
        assert!(Invite::parse("123456").is_err());
    }
    #[test] fn custom_network_allocates_full_host_range_and_excludes_alias(){
        let n=RoomNetwork::from_cidr("10.77.8.0/23","10.77.9.9".parse().unwrap(),Some("10.77.9.200".parse().unwrap())).unwrap();
        let inv=Invite{secret:[9;32],host_id:"host".into(),host_key:[7;32],brokers:vec![],candidates:vec![],custom:Some(n),lan:None,same_lan:false,ethernet:false,relay:None};
        let back=Invite::parse(&inv.code().unwrap()).unwrap();
        assert_eq!(back.custom,Some(n));
        assert_eq!(n.broadcast(),"10.77.9.255".parse::<Ipv4Addr>().unwrap());
        assert_eq!(back.choose_ip(Some("10.77.9.201".parse().unwrap()),|_|false),Some("10.77.9.201".parse().unwrap()));
        assert!(back.choose_ip(n.vm_alias,|_|false).is_none());
        assert!(back.choose_ip(Some(n.host),|_|false).is_none());
        assert!(RoomNetwork::from_cidr("192.168.2.7/24","192.168.2.1".parse().unwrap(),None).is_err());
        assert!(RoomNetwork::from_cidr("8.8.8.0/24","8.8.8.1".parse().unwrap(),None).is_err());
        assert!(RoomNetwork::from_cidr("10.77.0.0/30","10.77.0.1".parse().unwrap(),Some("10.77.0.2".parse().unwrap())).is_err());
    }
    #[test] fn ethernet_invite_v6_requires_explicit_mode(){
        let n=RoomNetwork::from_cidr("10.77.0.0/24","10.77.0.1".parse().unwrap(),None).unwrap();
        let inv=Invite{secret:[9;32],host_id:"host".into(),host_key:[7;32],brokers:vec![],candidates:vec![],custom:Some(n),lan:None,same_lan:false,ethernet:true,relay:None};
        let code=inv.code().unwrap();
        assert!(Invite::parse(&code).unwrap().ethernet);
        let raw=URL_SAFE_NO_PAD.decode(code.strip_prefix(CODE_PREFIX).unwrap()).unwrap();
        let mut value:serde_json::Value=serde_json::from_slice(&raw).unwrap();
        assert_eq!(value["v"],6);
        value["v"]=3.into();
        let altered=format!("{CODE_PREFIX}{}",URL_SAFE_NO_PAD.encode(serde_json::to_vec(&value).unwrap()));
        assert!(Invite::parse(&altered).is_err());
    }
    #[test] fn room_network_limits(){
        let net=Ipv4Addr::new(10,89,1,0);
        assert!(inside(net,address(net,32)));assert!(!inside(net,address(net,33)));
        assert!(group(net,address(net,255)));assert!(!group(net,address(net,2)));
    }
    #[test]fn real_lan_invite_has_separate_target_route(){
        let addr=|s:&str|s.parse::<Ipv4Addr>().unwrap();
        let n=RoomNetwork::from_cidr("10.77.0.0/24",addr("10.77.0.1"),None).unwrap();
        let target=addr("192.168.10.155");
        let lan=LanRoute{subnet:target,prefix:32,target};
        lan.validate(n).unwrap();
        let inv=Invite{secret:[9;32],host_id:"host".into(),host_key:[7;32],brokers:vec![],candidates:vec![],custom:Some(n),lan:Some(lan),same_lan:false,ethernet:false,relay:None};
        let back=Invite::parse(&inv.code().unwrap()).unwrap();
        assert_eq!(back.lan,Some(lan));assert!(back.target_ip(target));assert!(!back.member_ip(target));assert!(!back.target_ip(addr("192.168.10.156")));
        let whole=LanRoute{subnet:addr("192.168.10.0"),prefix:24,target};
        assert!(whole.validate(n).is_ok());assert!(whole.allows(addr("192.168.10.156")));assert!(!whole.allows(addr("192.168.10.255")));
        assert!(LanRoute{subnet:addr("10.77.0.0"),prefix:24,target:addr("10.77.0.22")}.validate(n).is_err());
    }

}
