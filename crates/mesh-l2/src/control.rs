//! Bounded observation of DHCPv4 service replies and IPv6 DAD/NA traffic.
//! No address is leased, assigned, rewritten or claimed by this monitor.
use crate::{frame::{Frame,Mac},switch::PortId};
use std::{collections::HashMap,net::{Ipv4Addr,Ipv6Addr},time::{Duration,Instant}};

type Vlans=[Option<u16>;2];
const SERVER_TTL:Duration=Duration::from_secs(300);
const DAD_WINDOW:Duration=Duration::from_secs(10);
const MAX_SERVERS:usize=64;
const MAX_NEIGHBORS:usize=1024;
const MAX_CONFLICTS:usize=64;

fn u16be(b:&[u8])->u16{u16::from_be_bytes([b[0],b[1]])}
fn v4(b:&[u8])->Ipv4Addr{Ipv4Addr::new(b[0],b[1],b[2],b[3])}
fn v6(b:&[u8])->Ipv6Addr{Ipv6Addr::from(<[u8;16]>::try_from(b).unwrap())}
fn checksum(parts:&[&[u8]])->u16{
    // All parts except the final one are even-length in our callers.
    let mut sum=0u32;
    for &p in parts{for pair in p.chunks(2){sum+=u16::from_be_bytes([pair[0],*pair.get(1).unwrap_or(&0)]) as u32;}}
    while sum>0xffff{sum=(sum&0xffff)+(sum>>16);} !(sum as u16)
}
#[derive(Clone,Copy,Debug)]
pub struct DhcpReply{pub server:Ipv4Addr,pub offered:Ipv4Addr,pub xid:u32,pub client:Mac,pub kind:u8}
/// Observe only well-formed DHCP server replies, not DHCP requests or arbitrary UDP.
pub fn dhcp_reply(frame:&Frame<'_>)->Option<DhcpReply>{
    if frame.type_or_length!=0x0800{return None;}
    let p=frame.payload;
    if p.len()<20||p[0]>>4!=4||p[9]!=17||u16be(&p[6..8])&0x3fff!=0{return None;}
    let ihl=(p[0]&15) as usize*4;let total=u16be(&p[2..4]) as usize;
    if ihl<20||total>p.len()||total<ihl+8{return None;}
    let udp=&p[ihl..total];let len=u16be(&udp[4..6]) as usize;
    if u16be(udp)!=67|| !matches!(u16be(&udp[2..4]),67|68)||len<248||len>udp.len(){return None;}
    let b=&udp[8..len];if b[0]!=2||b[1]!=1||b[2]!=6||b[236..240]!=[99,130,83,99]{return None;}
    let mut kind=None;let mut server=None;let mut end=false;let mut pos=240;
    while pos<b.len(){let opt=b[pos];pos+=1;if opt==0{continue;}if opt==255{end=true;break;}
        let n=*b.get(pos)? as usize;pos+=1;let data=b.get(pos..pos+n)?;pos+=n;
        match (opt,n){(53,1) if kind.is_none()=>kind=Some(data[0]),(54,4) if server.is_none()=>server=Some(v4(data)),(53|54,_)=>return None,_=>{}}
    }
    let kind=kind?;let server=server?;
    if !end||!matches!(kind,2|5|6)||server.is_unspecified()||server.is_broadcast()||server.is_multicast(){return None;}
    Some(DhcpReply{server,offered:v4(&b[16..20]),xid:u32::from_be_bytes(b[4..8].try_into().ok()?),client:b[28..34].try_into().ok()?,kind})
}
/// A DHCPDISCOVER only. Never follow it with REQUEST, so no lease is accepted.
pub fn discover(mac:Mac,xid:u32)->Vec<u8>{
    let mut bootp=vec![0u8;300];bootp[0..3].copy_from_slice(&[1,1,6]);bootp[4..8].copy_from_slice(&xid.to_be_bytes());
    bootp[10]=0x80;bootp[28..34].copy_from_slice(&mac);bootp[236..240].copy_from_slice(&[99,130,83,99]);
    bootp[240..253].copy_from_slice(&[53,1,1,61,7,1,mac[0],mac[1],mac[2],mac[3],mac[4],mac[5],255]);
    let mut ip=[0u8;20];ip[0]=0x45;ip[2..4].copy_from_slice(&328u16.to_be_bytes());ip[8]=64;ip[9]=17;ip[16..20].fill(255);
    let sum=checksum(&[&ip]);ip[10..12].copy_from_slice(&sum.to_be_bytes());
    let mut out=vec![255;6];out.extend(mac);out.extend([8,0]);out.extend(ip);out.extend([0,68,0,67,1,52,0,0]);out.extend(bootp);out
}
/// Recheck an address after the room switches on, because Windows may complete
/// link-local DAD while the isolated TAP is still waiting for the host READY.
/// An unspecified-source NS does not claim or modify the address.
pub fn dad_probe(mac:Mac,target:Ipv6Addr)->Option<Vec<u8>>{
    if target.is_unspecified()||target.is_multicast()||target.is_loopback(){return None;}
    let t=target.octets();let mut dst=[0u8;16];dst[0]=0xff;dst[1]=2;dst[11]=1;dst[12]=0xff;dst[13..].copy_from_slice(&t[13..]);
    let mut ip=[0u8;40];ip[0]=0x60;ip[4..8].copy_from_slice(&[0,24,58,255]);ip[24..40].copy_from_slice(&dst);
    let mut icmp=[0u8;24];icmp[0]=135;icmp[8..24].copy_from_slice(&t);let sum=checksum(&[&ip[8..40],&24u32.to_be_bytes(),&[0,0,0,58],&icmp]);icmp[2..4].copy_from_slice(&sum.to_be_bytes());
    let mut raw=vec![0x33,0x33,0xff,t[13],t[14],t[15]];raw.extend(mac);raw.extend([0x86,0xdd]);raw.extend(ip);raw.extend(icmp);Some(raw)
}
#[derive(Clone,Copy,Debug)]
pub struct DadMessage{pub address:Ipv6Addr,pub probe:bool}
/// RFC 4861/4862: DAD NS uses unspecified source, solicited-node multicast,
/// valid target, no SLLA; NA is a claim for target. Require unfragmented ICMPv6
/// with hop limit 255, valid checksum and options. No proxy NA ownership claims
/// are considered proof of duplicate by themselves (alerts are diagnostic).
pub fn dad_message(frame:&Frame<'_>)->Option<DadMessage>{
    if frame.type_or_length!=0x86dd{return None;}let p=frame.payload;
    if p.len()<64||p[0]>>4!=6||p[6]!=58||p[7]!=255{return None;}
    let n=u16be(&p[4..6]) as usize;let icmp=p.get(40..40+n)?;
    if icmp.len()<24||icmp[1]!=0||!matches!(icmp[0],135|136){return None;}
    let size=(n as u32).to_be_bytes();if checksum(&[&p[8..40],&size,&[0,0,0,58],icmp])!=0{return None;}
    let src=v6(&p[8..24]);let dst=v6(&p[24..40]);let target=v6(&icmp[8..24]);
    if target.is_multicast()||target.is_unspecified()||src.is_multicast(){return None;}
    let probe=icmp[0]==135;
    if probe{
        let t=target.octets();let mut solicited=[0u8;16];solicited[0]=0xff;solicited[1]=2;solicited[11]=1;solicited[12]=0xff;solicited[13..].copy_from_slice(&t[13..]);
        if !src.is_unspecified()||dst!=Ipv6Addr::from(solicited){return None;}
    }else if src.is_unspecified()||(dst.is_multicast()&&icmp[4]&0x40!=0){return None;}
    let mut i=24;while i<icmp.len(){let typ=icmp[i];let len=*icmp.get(i+1)? as usize*8;if len==0||i+len>icmp.len()||(probe&&typ==1){return None;}i+=len;}
    Some(DadMessage{address:target,probe})
}
/// Recognize low-volume address discovery/control traffic for a separate capped
/// flood budget. Unknown opaque traffic still has its ordinary flood budget.
pub fn address_control(f:&Frame<'_>)->bool{
    if f.type_or_length==0x0806{return f.payload.len()>=28&&f.payload[..6]==[0,1,8,0,6,4];}
    let p=f.payload;
    if f.type_or_length==0x86dd{return p.len()>=48&&p[0]>>4==6&&p[6]==58&&p[7]==255&&matches!(p[40],133..=136);}
    if f.type_or_length!=0x0800||p.len()<28||p[0]>>4!=4||p[9]!=17{return false;}
    let i=(p[0]&15) as usize*4;i>=20&&p.get(i..i+4).is_some_and(|b|matches!((u16be(b),u16be(&b[2..])),(67,68)|(68,67)|(67,67)))
}
#[derive(Clone,Debug)]
pub struct Server{pub vlans:Vlans,pub ip:Ipv4Addr,pub port:PortId,pub mac:Mac,pub offered:Ipv4Addr,pub offers:u64,pub acks:u64,pub naks:u64,pub matched_probe:bool,pub last:Instant}
#[derive(Clone,Copy,Debug)]
struct Neighbor{port:PortId,mac:Mac,last:Instant,probe:bool}
#[derive(Clone,Debug)]
pub struct DadConflict{pub vlans:Vlans,pub address:Ipv6Addr,pub first_port:PortId,pub first_mac:Mac,pub second_port:PortId,pub second_mac:Mac,pub last:Instant}
#[derive(Default)]
pub struct Monitor{
    servers:HashMap<(Vlans,Ipv4Addr),Server>,neighbors:HashMap<(Vlans,Ipv6Addr),Neighbor>,conflicts:HashMap<(Vlans,Ipv6Addr),DadConflict>,
    probe:Option<(Mac,u32,Instant)>,pub probes:u64,pub dad_probes:u64,pub dad_claims:u64,pub conflict_events:u64,pub overflow:u64,last_sweep:Option<Instant>,
}
impl Monitor{
    pub fn record_probe(&mut self,mac:Mac,xid:u32,now:Instant){self.probe=Some((mac,xid,now));self.probes+=1;}
    pub fn expire(&mut self,now:Instant){self.servers.retain(|_,s|now.saturating_duration_since(s.last)<SERVER_TTL);self.neighbors.retain(|_,n|now.saturating_duration_since(n.last)<DAD_WINDOW);self.conflicts.retain(|_,v|now.saturating_duration_since(v.last)<SERVER_TTL);self.last_sweep=Some(now);}
    pub fn remove_port(&mut self,port:PortId){self.servers.retain(|_,s|s.port!=port);self.neighbors.retain(|_,n|n.port!=port);self.conflicts.retain(|_,c|c.first_port!=port&&c.second_port!=port);}
    pub fn observe(&mut self,port:PortId,raw:&[u8],now:Instant){
        if self.last_sweep.is_none_or(|t|now.saturating_duration_since(t)>=Duration::from_secs(1)){self.expire(now);}
        let Ok(f)=Frame::parse(raw)else{return;};
        if let Some(reply)=dhcp_reply(&f){
            let key=(f.vlans,reply.server);
            if !self.servers.contains_key(&key)&&self.servers.len()>=MAX_SERVERS{self.overflow+=1;return;}
            let matched=self.probe.is_some_and(|(m,x,t)|m==reply.client&&x==reply.xid&&now.saturating_duration_since(t)<Duration::from_secs(15));
            let s=self.servers.entry(key).or_insert(Server{vlans:f.vlans,ip:reply.server,port,mac:f.source,offered:reply.offered,offers:0,acks:0,naks:0,matched_probe:false,last:now});
            s.port=port;s.mac=f.source;s.offered=reply.offered;s.matched_probe|=matched;s.last=now;
            match reply.kind{2=>s.offers+=1,5=>s.acks+=1,_=>s.naks+=1};
        }
        if let Some(msg)=dad_message(&f){
            if msg.probe{self.dad_probes+=1;}else{self.dad_claims+=1;}
            let key=(f.vlans,msg.address);
            if let Some(prev)=self.neighbors.get(&key).copied(){
                // Simultaneous DAD probes or a claim in response to a DAD
                // probe indicate contention; NA/NA alone may be proxy NDP.
                if prev.mac!=f.source&&(msg.probe||prev.probe)&&now.saturating_duration_since(prev.last)<DAD_WINDOW{
                    if !self.conflicts.contains_key(&key)&&self.conflicts.len()>=MAX_CONFLICTS{self.overflow+=1;}else{
                        if !self.conflicts.contains_key(&key){self.conflict_events+=1;}
                        self.conflicts.insert(key,DadConflict{vlans:f.vlans,address:msg.address,first_port:prev.port,first_mac:prev.mac,second_port:port,second_mac:f.source,last:now});
                    }
                }
            }
            if !self.neighbors.contains_key(&key)&&self.neighbors.len()>=MAX_NEIGHBORS{self.overflow+=1;}else{self.neighbors.insert(key,Neighbor{port,mac:f.source,last:now,probe:msg.probe});}
        }
    }
    pub fn servers(&self)->Vec<Server>{let mut out:Vec<_>=self.servers.values().cloned().collect();out.sort_by_key(|s|(s.vlans,s.ip));out}
    pub fn duplicate_server_vlan(&self)->bool{let mut n=HashMap::<Vlans,usize>::new();self.servers.values().any(|s|{let v=n.entry(s.vlans).or_default();*v+=1;*v>1})}
    pub fn conflicts(&self)->Vec<DadConflict>{let mut out:Vec<_>=self.conflicts.values().cloned().collect();out.sort_by_key(|s|(s.vlans,s.address));out}
}
#[cfg(test)]
mod tests{
    use super::*;
    const A:Mac=[2,0,0,0,0,1];const B:Mac=[2,0,0,0,0,2];const C:Mac=[2,0,0,0,0,3];
    fn offer(server:[u8;4],source:Mac,xid:u32)->Vec<u8>{let mut f=discover(A,xid);f[6..12].copy_from_slice(&source);f[26..30].copy_from_slice(&server);f[34..38].copy_from_slice(&[0,67,0,68]);let b=&mut f[42..];b[0]=2;b[16..20].copy_from_slice(&[10,0,0,200]);b[240..250].copy_from_slice(&[53,1,2,54,4,server[0],server[1],server[2],server[3],255]);f}
    fn nd(mac:Mac,probe:bool,target:Ipv6Addr)->Vec<u8>{let t=target.octets();let mut dst=[0u8;16];dst[0]=0xff;dst[1]=2;dst[11]=1;dst[12]=0xff;dst[13..].copy_from_slice(&t[13..]);let mut ip=[0u8;40];ip[0]=0x60;ip[4..8].copy_from_slice(&[0,24,58,255]);if !probe{ip[8..24].copy_from_slice(&t);}ip[24..40].copy_from_slice(&dst);let mut icmp=[0u8;24];icmp[0]=if probe{135}else{136};icmp[8..24].copy_from_slice(&t);let c=checksum(&[&ip[8..40],&24u32.to_be_bytes(),&[0,0,0,58],&icmp]);icmp[2..4].copy_from_slice(&c.to_be_bytes());let mut raw=vec![0x33,0x33,0xff,t[13],t[14],t[15]];raw.extend(mac);raw.extend([0x86,0xdd]);raw.extend(ip);raw.extend(icmp);raw}
    #[test]fn dhcp_discovery_and_isolated_vlan_conflict(){let t=Instant::now();let mut m=Monitor::default();m.record_probe(A,42,t);assert!(dhcp_reply(&Frame::parse(&discover(A,42)).unwrap()).is_none());let a=offer([10,0,0,1],B,42);let b=offer([10,0,0,2],C,43);m.observe(0,&a,t);assert!(m.servers()[0].matched_probe);let mut tagged=b.clone();tagged.splice(12..12,[0x81,0,0,7]);m.observe(1,&tagged,t);assert!(!m.duplicate_server_vlan());m.observe(1,&b,t);assert!(m.duplicate_server_vlan());assert_eq!(m.servers().len(),3);m.remove_port(1);assert!(!m.duplicate_server_vlan());m.expire(t+SERVER_TTL);assert!(m.servers().is_empty());let mut malformed=a;malformed[42+244]=255;assert!(dhcp_reply(&Frame::parse(&malformed).unwrap()).is_none());}
    #[test]fn dad_conflict_address_and_vlan(){let t=Instant::now();let ip="fe80::abcd".parse().unwrap();let mut m=Monitor::default();let a=dad_probe(A,ip).unwrap();assert_eq!(a,nd(A,true,ip));let b=nd(B,false,ip);m.observe(1,&a,t);m.observe(1,&a,t);assert!(m.conflicts().is_empty());let mut bad=b.clone();bad[60]^=1;m.observe(0,&bad,t);assert!(m.conflicts().is_empty());let mut tagged=b.clone();tagged.splice(12..12,[0x81,0,0,5]);m.observe(0,&tagged,t);assert!(m.conflicts().is_empty());m.observe(0,&b,t);assert_eq!(m.conflicts()[0].address,ip);assert_eq!(m.conflict_events,1);m.remove_port(1);assert!(m.conflicts().is_empty());}
}
