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

#[derive(Clone)]
pub struct Invite {
    pub secret: [u8;32],
    pub host_id: String,
    pub host_key: [u8;32],
    pub brokers: Vec<String>,
    pub candidates: Vec<SocketAddr>,
}
#[derive(Serialize, Deserialize)]
struct Code {
    v: u8, k: String, h: String, p: String, b: Vec<String>, c: Vec<SocketAddr>,
}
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
        SocketAddr::V6(a)=>a.scope_id()==0 && (a.ip().segments()[0]&0xffc0)!=0xfe80,
    }
}
pub fn endpoints(values:Vec<SocketAddr>)->Vec<SocketAddr>{
    let mut out=Vec::new();
    for a in values { if valid_endpoint(&a)&&!out.contains(&a)&&out.len()<MAX_CANDIDATES { out.push(a); } }
    out
}
impl Invite {
    pub fn room_id(&self)->String {
        let hash=Sha256::digest(self.secret);
        directlink::crypto::keys::hex::encode_lower(&hash[..16])
    }
    pub fn topic(&self)->String { format!("meshlink/v2/{}",self.room_id()) }
    pub fn subnet(&self)->Ipv4Addr { Ipv4Addr::new(10,89,Sha256::digest(self.secret)[16],0) }
    pub fn code(&self)->Result<String,String>{
        let code=Code{v:2,k:URL_SAFE_NO_PAD.encode(self.secret),h:self.host_id.clone(),p:URL_SAFE_NO_PAD.encode(self.host_key),b:self.brokers.clone(),c:self.candidates.clone()};
        let json=serde_json::to_vec(&code).map_err(|e| e.to_string())?;
        Ok(format!("{CODE_PREFIX}{}",URL_SAFE_NO_PAD.encode(json)))
    }
    pub fn parse(text:&str)->Result<Self,String>{
        let text=text.trim();
        let text=text.strip_prefix("meshlink://room/").unwrap_or(text);
        if text.len()>8192 {return Err("连接码过长".into());}
        let data=URL_SAFE_NO_PAD.decode(text.strip_prefix(CODE_PREFIX).ok_or("请输入 ML2 房间连接码")?).map_err(|_|"连接码编码非法")?;
        let c:Code=serde_json::from_slice(&data).map_err(|_|"连接码格式非法")?;
        if c.v!=2 || !valid_id(&c.h)||c.b.len()>MAX_ROOM_BROKERS||c.b.iter().any(|b|!valid_broker(b))||c.c.len()>MAX_CANDIDATES||c.c.iter().any(|a|!valid_endpoint(a)) { return Err("不兼容或无效的房间连接码".into()); }
        let secret=URL_SAFE_NO_PAD.decode(c.k).map_err(|_|"房间密钥非法")?.try_into().map_err(|_|"房间密钥长度非法")?;
        let host_key=URL_SAFE_NO_PAD.decode(c.p).map_err(|_|"房主公钥非法")?.try_into().map_err(|_|"房主公钥长度非法")?;
        Ok(Self{secret,host_id:c.h,host_key,brokers:c.b,candidates:endpoints(c.c)})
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
    Join { guest:String, request:String, key:[u8;32], candidates:Vec<SocketAddr> },
    Offer { guest:String, request:String, candidates:Vec<SocketAddr> },
    Full { guest:String, request:String },
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Member { pub id:String, pub ip:Ipv4Addr, pub path:String, #[serde(default)] pub rtt_ms:Option<f64> }

pub const READY:u8=1;
pub const WELCOME:u8=2;
pub const KEEPALIVE:u8=3;
pub const DATA:u8=4;
pub const MEMBERS:u8=5;
pub const LEAVE:u8=6;
pub const PATH_PROBE:u8=7;
pub const PATH_ACK:u8=8;
#[derive(Serialize, Deserialize)]
pub struct Welcome { pub guest:Ipv4Addr, pub host:Ipv4Addr, pub subnet:Ipv4Addr, pub members:Vec<Member> }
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
        let inv=Invite{secret:[7;32],host_id:"host".into(),host_key:[8;32],brokers:vec!["broker.emqx.io:8883".into()],candidates:vec!["[2001:db8::1]:8888".parse().unwrap(),"203.0.113.5:1234".parse().unwrap()]};
        let decoded=Invite::parse(&inv.code().unwrap()).unwrap();
        assert_eq!(decoded.secret,inv.secret); assert_eq!(decoded.candidates,inv.candidates); assert_eq!(decoded.room_id(),inv.room_id());
        let msg=Signal::Join{guest:"guest".into(),request:"n1".into(),key:[3;32],candidates:vec![]};
        let mut data=inv.seal(&msg).unwrap();
        assert!(matches!(decoded.open(&data),Some(Signal::Join{guest,..}) if guest=="guest"));
        data[20]^=1;assert!(inv.open(&data).is_none());
        assert!(Invite::parse("123456").is_err());
    }
    #[test] fn room_network_limits(){
        let net=Ipv4Addr::new(10,89,1,0);
        assert!(inside(net,address(net,32)));assert!(!inside(net,address(net,33)));
        assert!(group(net,address(net,255)));assert!(!group(net,address(net,2)));
    }
}
