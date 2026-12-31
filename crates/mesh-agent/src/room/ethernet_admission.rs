//! Nonblocking duplicate-IP admission on the host's dedicated Ethernet port.
//! The selected candidate is reserved while three ARP probes are sent and a
//! quiet period elapses. Silence is only best-effort evidence of availability.
use mesh_l2::{arp::{self,Arp},frame::Mac};
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::time::{Duration,Instant};
const MAX_PENDING:usize=31;
const MAX_CONFLICTS:usize=256;
const PROBE_COUNT:u8=3;
const PROBE_INTERVAL:Duration=Duration::from_secs(1);
const QUIET:Duration=Duration::from_secs(2);
const PENDING_TTL:Duration=Duration::from_secs(15);
const CONFLICT_TTL:Duration=Duration::from_secs(300);
struct Pending {
    ip:Ipv4Addr,
    request:String,
    key:[u8;32],
    created:Instant,
    last:Instant,
    sent:u8,
}
pub(super) enum Admission { Waiting, Available(Ipv4Addr), Exhausted, Duplicate, InvalidRequest }
pub(super) struct ArpAdmission {
    mac:Mac,
    pending:HashMap<String,Pending>,
    conflicts:HashMap<Ipv4Addr,Instant>,
}
impl ArpAdmission {
    pub(super) fn new(mac:Mac)->Self{Self{mac,pending:HashMap::new(),conflicts:HashMap::new()}}
    fn expire(&mut self,now:Instant){
        self.pending.retain(|_,p|now.saturating_duration_since(p.created)<PENDING_TTL);
        self.conflicts.retain(|_,t|now.saturating_duration_since(*t)<CONFLICT_TTL);
    }
    /// Existing room members are excluded by the supplied allocator, along
    /// with all other probing candidates and recently observed conflicts.
    pub(super) fn request(&mut self,guest:&str,request:&str,key:[u8;32],preferred:Option<Ipv4Addr>,now:Instant,
        choose:impl FnOnce(&dyn Fn(Ipv4Addr)->bool)->Option<Ipv4Addr>)->Admission{
        self.expire(now);
        if let Some(p)=self.pending.get(guest){
            if p.key!=key||p.request!=request||(preferred.is_some()&&preferred!=Some(p.ip)){
                return Admission::InvalidRequest;
            }
            if self.conflicts.contains_key(&p.ip){
                self.pending.remove(guest);
                if preferred.is_some(){return Admission::Duplicate;}
            }else if p.sent==PROBE_COUNT&&now.saturating_duration_since(p.last)>=QUIET{
                let ip=p.ip;self.pending.remove(guest);return Admission::Available(ip);
            }else{return Admission::Waiting;}
        }
        if preferred.is_some_and(|ip|self.conflicts.contains_key(&ip)){return Admission::Duplicate;}
        if self.pending.len()>=MAX_PENDING{return Admission::Exhausted;}
        let reserved=|ip|self.conflicts.contains_key(&ip)||self.pending.values().any(|p|p.ip==ip);
        let Some(ip)=choose(&reserved)else{return if preferred.is_some(){Admission::Duplicate}else{Admission::Exhausted};};
        self.pending.insert(guest.to_owned(),Pending{ip,request:request.to_owned(),key,created:now,last:now,sent:0});
        Admission::Waiting
    }
    /// Schedule actual probes without blocking the room event loop.
    /// Caller must fail the room on any TAP injection error.
    pub(super) fn due(&mut self,now:Instant)->Vec<Vec<u8>>{
        self.expire(now);
        let mut probes=Vec::new();
        for p in self.pending.values_mut(){
            if self.conflicts.contains_key(&p.ip)||p.sent>=PROBE_COUNT{continue;}
            if p.sent==0||now.saturating_duration_since(p.last)>=PROBE_INTERVAL{
                if let Some(frame)=arp::probe(self.mac,p.ip){
                    probes.push(frame);p.sent+=1;p.last=now;
                }
            }
        }
        probes
    }
    pub(super) fn observe(&mut self,raw:&[u8],now:Instant){
        let Some(msg)=Arp::parse(raw)else{return;};
        let conflicts:Vec<_>=self.pending.values().filter(|p|msg.conflicts(self.mac,p.ip)).map(|p|p.ip).collect();
        for ip in conflicts{
            if self.conflicts.len()>=MAX_CONFLICTS&&!self.conflicts.contains_key(&ip){
                if let Some(old)=self.conflicts.iter().min_by_key(|(_,t)|**t).map(|(k,_)|*k){self.conflicts.remove(&old);}
            }
            self.conflicts.insert(ip,now);
        }
    }
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn concurrent_requests_probe_and_reject_duplicate(){
        let a=[2,0,0,0,0,1];let b=[2,0,0,0,0,2];
        let ip=Ipv4Addr::new(192,168,10,155);let other=Ipv4Addr::new(192,168,10,156);
        let t=Instant::now();
        let mut p=ArpAdmission::new(a);
        let choose=|used:&dyn Fn(Ipv4Addr)->bool|[ip,other].into_iter().find(|i|!used(*i));
        assert!(matches!(p.request("a","r",[1;32],Some(ip),t,|_|Some(ip)),Admission::Waiting));
        assert!(matches!(p.request("b","r",[2;32],None,t,choose),Admission::Waiting));
        assert_eq!(p.due(t).len(),2);
        let reply=arp::probe(b,ip).unwrap();
        p.observe(&reply,t);
        assert!(matches!(p.request("a","r",[1;32],Some(ip),t,|_|Some(ip)),Admission::Duplicate));
        assert_eq!(p.due(t+PROBE_INTERVAL).len(),1);
        assert_eq!(p.due(t+PROBE_INTERVAL*2).len(),1);
        assert!(matches!(p.request("b","r",[2;32],None,t+PROBE_INTERVAL*2,choose),Admission::Waiting));
        assert!(matches!(p.request("b","r",[2;32],None,t+PROBE_INTERVAL*2+QUIET,choose),Admission::Available(addr) if addr==other));
    }
}
