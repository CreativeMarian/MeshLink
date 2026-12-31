//! RFC 5227-compatible IPv4 address conflict probing primitives.
//! Probe only the explicitly selected Ethernet segment. The caller schedules
//! probes, injects them into the dedicated TAP/bridge, and waits for replies.
use crate::frame::{Frame,Mac,group};
use std::net::Ipv4Addr;
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
pub struct Arp {
    pub operation:u16,
    pub sender_mac:Mac,
    pub sender_ip:Ipv4Addr,
    pub target_mac:Mac,
    pub target_ip:Ipv4Addr,
}
impl Arp {
    /// Ethernet/IPv4 ARP only. Reject a mismatch between the Ethernet and ARP
    /// sender MAC, unsupported operation, truncated and malformed addresses.
    pub fn parse(bytes:&[u8])->Option<Self>{
        let f=Frame::parse(bytes).ok()?;
        if f.type_or_length!=0x0806 || f.payload.len()<28{return None;}
        let p=f.payload;
        if p[..6]!=[0,1,8,0,6,4]{return None;}
        let operation=u16::from_be_bytes([p[6],p[7]]);
        if !matches!(operation,1|2){return None;}
        let sender_mac:Mac=p[8..14].try_into().ok()?;
        if sender_mac!=f.source{return None;}
        let sender_ip=Ipv4Addr::new(p[14],p[15],p[16],p[17]);
        let target_mac=p[18..24].try_into().ok()?;
        let target_ip=Ipv4Addr::new(p[24],p[25],p[26],p[27]);
        Some(Self{operation,sender_mac,sender_ip,target_mac,target_ip})
    }
    /// Evidence of a duplicate includes both an existing sender claiming
    /// the candidate and a concurrent probe from another MAC for that IP.
    pub fn conflicts(&self,own_mac:Mac,candidate:Ipv4Addr)->bool{
        self.sender_mac!=own_mac &&
            (self.sender_ip==candidate ||
             (self.operation==1&&self.sender_ip.is_unspecified()&&self.target_ip==candidate))
    }
}
/// Generate an untagged broadcast ARP probe; Ethernet padding can be supplied
/// by the TAP driver. Never claims the candidate IP until admission succeeds.
pub fn probe(mac:Mac,candidate:Ipv4Addr)->Option<Vec<u8>>{
    if group(mac)||mac==[0;6]||candidate.is_unspecified()||candidate.is_multicast()||candidate.is_broadcast()||candidate.is_loopback(){return None;}
    let mut out=vec![0xff;6];
    out.extend(mac);out.extend([8,6]);
    out.extend([0,1,8,0,6,4,0,1]);
    out.extend(mac);out.extend([0;4]);
    out.extend([0;6]);out.extend(candidate.octets());
    Some(out)
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn catches_claim_and_concurrent_probe(){
        let a=[2,0,0,0,0,1];let b=[2,0,0,0,0,2];
        let ip=Ipv4Addr::new(192,168,10,155);
        let our=probe(a,ip).unwrap();
        let msg=Arp::parse(&our).unwrap();
        assert_eq!(msg.sender_ip,Ipv4Addr::UNSPECIFIED);
        assert_eq!(msg.target_ip,ip);
        assert!(!msg.conflicts(a,ip));
        let other=probe(b,ip).unwrap();
        let mut reply=other.clone();
        assert!(Arp::parse(&other).unwrap().conflicts(a,ip));
        // ARP response/announcement asserting the candidate.
        reply[20..22].copy_from_slice(&[0,2]);
        reply[28..32].copy_from_slice(&ip.octets());
        assert!(Arp::parse(&reply).unwrap().conflicts(a,ip));
        reply[22]^=1;assert!(Arp::parse(&reply).is_none());
        assert!(Arp::parse(&other[..30]).is_none());
    }
}
