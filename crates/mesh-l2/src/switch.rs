//! Host owns the switching table. An authenticated member maps to one port;
//! the local bridge/TAP port may represent many physical/virtual devices.
use crate::frame::{self, Frame, FrameError, Mac};
use std::collections::{BTreeSet, HashMap};
use std::time::{Duration, Instant};
pub type PortId = u32;
pub const HOST: PortId = 0;
// Flood budgets count ingress frames, not fragments/copies. Known unicast
// is not rate-limited. Address control has its own bounded allowance.
pub const FLOOD_PER_PORT:u32=128;
pub const FLOOD_TOTAL:u32=1024;
pub const CONTROL_PER_PORT:u32=64;
pub const CONTROL_TOTAL:u32=512;
#[derive(Debug,Clone,Default)]
pub struct FloodStats{
    pub broadcast:u64,pub multicast:u64,pub unknown_unicast:u64,pub flood_bytes:u64,
    pub forwarded:u64,pub copies:u64,pub dropped:u64,pub control_dropped:u64,pub known_unicast:u64,
}
#[derive(Debug,Clone)]
pub struct LearnedMac{pub vlans:[Option<u16>;2],pub mac:Mac,pub port:PortId,pub last:Instant}
#[derive(Clone,Copy)]
struct Bucket{tokens:f64,last:Instant}
impl Bucket{
    fn new(rate:u32,now:Instant)->Self{Self{tokens:f64::from(rate)*2.0,last:now}}
    fn refill(&mut self,rate:u32,now:Instant){self.tokens=(self.tokens+now.saturating_duration_since(self.last).as_secs_f64()*f64::from(rate)).min(f64::from(rate)*2.0);self.last=now;}
}
#[derive(Default)]
struct FloodControl{ports:HashMap<(PortId,bool),Bucket>,global:HashMap<bool,Bucket>,stats:FloodStats}
impl FloodControl{
    fn allow(&mut self,port:PortId,control:bool,now:Instant)->bool{
        let pr=if control{CONTROL_PER_PORT}else{FLOOD_PER_PORT};let gr=if control{CONTROL_TOTAL}else{FLOOD_TOTAL};
        let p=self.ports.entry((port,control)).or_insert_with(||Bucket::new(pr,now));p.refill(pr,now);
        let g=self.global.entry(control).or_insert_with(||Bucket::new(gr,now));g.refill(gr,now);
        if p.tokens<1.0||g.tokens<1.0{return false;}p.tokens-=1.0;g.tokens-=1.0;true
    }
}

const MAX_PORTS: usize = 32;
const MAX_LEARNED: usize = 2048;
const MAC_TTL: Duration = Duration::from_secs(300);
type Key = ([Option<u16>; 2], Mac);
#[derive(Debug, PartialEq, Eq)]
pub enum SwitchError {
    Frame(FrameError),
    UnknownPort,
    SourceConflict,
    SourceChanged,
    TableFull,
    PortLimit,
}
#[derive(Debug, Clone, Copy)]
struct Entry { port: PortId, last: Instant }

pub struct Switch {
    ports: BTreeSet<PortId>,
    learned: HashMap<Key, Entry>,
    // Guests have a single pinned NIC MAC, across VLANs, until leaving.
    guests: HashMap<PortId, Mac>,
    last_expire: Option<Instant>,
    flood: FloodControl,
}
impl Default for Switch {
    fn default() -> Self {
        Self { ports: BTreeSet::from([HOST]), learned: HashMap::new(), guests: HashMap::new(), last_expire: None, flood:FloodControl::default() }
    }
}
impl Switch {
    pub fn has_member(&self, port: PortId) -> bool { self.ports.contains(&port) }
    pub fn add_member(&mut self, port: PortId) -> Result<(), SwitchError> {
        if self.ports.contains(&port) { return Ok(()); }
        if self.ports.len() == MAX_PORTS { return Err(SwitchError::PortLimit); }
        self.ports.insert(port);
        Ok(())
    }
    pub fn remove_member(&mut self, port: PortId) {
        if port == HOST { return; }
        self.ports.remove(&port);
        self.guests.remove(&port);
        self.flood.ports.retain(|(p,_),_|*p!=port);
        self.learned.retain(|_, entry| entry.port != port);
    }
    pub fn expire(&mut self, now: Instant) {
        self.learned.retain(|_, entry| now.saturating_duration_since(entry.last) < MAC_TTL);
        self.last_expire=Some(now);
    }
    pub fn flood_stats(&self)->FloodStats{self.flood.stats.clone()}
    pub fn learned(&self)->Vec<LearnedMac>{let mut out:Vec<_>=self.learned.iter().map(|(&(vlans,mac),e)|LearnedMac{vlans,mac,port:e.port,last:e.last}).collect();out.sort_by_key(|e|(std::cmp::Reverse(e.last),e.port,e.vlans,e.mac));out}
    /// Return output port IDs; application forwards the original bytes unchanged.
    /// No forwarding back to ingress. Block STP/EAPOL/LLDP control MACs.
    pub fn ingress(&mut self, port: PortId, bytes: &[u8], now: Instant)
        -> Result<Vec<PortId>, SwitchError> {
        if !self.ports.contains(&port) { return Err(SwitchError::UnknownPort); }
        let frame = Frame::parse(bytes).map_err(SwitchError::Frame)?;
        if frame::link_local_control(frame.destination) { return Ok(vec![]); }
        if self.last_expire.is_none_or(|t|now.saturating_duration_since(t)>=Duration::from_secs(1)){self.expire(now);}
        // Keep all remote single-NIC pins exclusive even after forwarding aging.
        if self.guests.iter().any(|(&owner, &mac)| owner != port && mac == frame.source) {
            return Err(SwitchError::SourceConflict);
        }
        if port != HOST && self.guests.get(&port).is_some_and(|mac| *mac != frame.source) {
            return Err(SwitchError::SourceChanged);
        }
        let key = (frame.vlans, frame.source);
        if self.learned.get(&key).is_some_and(|entry| entry.port != port) ||
           (port != HOST && self.learned.iter().any(|((_, mac), entry)| *mac == frame.source && entry.port == HOST)) {
            return Err(SwitchError::SourceConflict);
        }
        if !self.learned.contains_key(&key) && self.learned.len() >= MAX_LEARNED {
            return Err(SwitchError::TableFull);
        }
        self.learned.insert(key, Entry { port, last: now });
        if port != HOST { self.guests.entry(port).or_insert(frame.source); }
        if !frame::group(frame.destination) {
            if let Some(entry) = self.learned.get(&(frame.vlans, frame.destination)) {
                self.flood.stats.known_unicast+=1;
                return Ok(if entry.port == port { vec![] } else { vec![entry.port] });
            }
            self.flood.stats.unknown_unicast+=1;
        }else if frame.destination==[255;6]{self.flood.stats.broadcast+=1;}else{self.flood.stats.multicast+=1;}
        self.flood.stats.flood_bytes+=bytes.len() as u64;
        if self.ports.len()<=1{return Ok(vec![]);}
        let control=crate::control::address_control(&frame);
        if !self.flood.allow(port,control,now){self.flood.stats.dropped+=1;if control{self.flood.stats.control_dropped+=1;}return Ok(vec![]);}
        let targets:Vec<_>=self.ports.iter().copied().filter(|&p| p != port).collect();
        self.flood.stats.forwarded+=1;self.flood.stats.copies+=targets.len() as u64;
        Ok(targets)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame::sample;
    const A: Mac = [2,0,0,0,0,1];
    const B: Mac = [2,0,0,0,0,2];
    const C: Mac = [2,0,0,0,0,3];
    #[test]
    fn learning_flood_and_leave() {
        let mut s = Switch::default();
        for p in 1..=2 { s.add_member(p).unwrap(); }
        let t = Instant::now();
        assert_eq!(s.ingress(1, &sample([255;6], A, 0x0806, &[0;28]), t), Ok(vec![0,2]));
        assert_eq!(s.ingress(0, &sample(A, B, 0x0806, &[0;28]), t), Ok(vec![1]));
        assert_eq!(s.ingress(2, &sample(B, C, 0x86dd, &[0;40]), t), Ok(vec![0]));
        assert_eq!(s.ingress(0, &sample(C, B, 0x88b5, b"non-IP"), t), Ok(vec![2]));
        s.remove_member(2);
        assert_eq!(s.ingress(0, &sample(C, B, 0x88b5, b"non-IP"), t), Ok(vec![1]));
    }
    #[test]
    fn flood_budgets_are_bounded_and_do_not_throttle_known_unicast(){
        let mut s=Switch::default();for p in 1..=2{s.add_member(p).unwrap();}let t=Instant::now();
        s.ingress(0,&sample(A,B,0x88b5,&[0;46]),t).unwrap();
        let flood=sample([255;6],A,0x88b5,&[0;46]);
        for _ in 0..FLOOD_PER_PORT*2{assert_eq!(s.ingress(1,&flood,t),Ok(vec![0,2]));}
        assert_eq!(s.ingress(1,&flood,t),Ok(vec![]));
        assert_eq!(s.ingress(1,&sample(B,A,0x88b5,&[0;46]),t),Ok(vec![0]));
        let arp=crate::arp::probe(A,"10.0.0.2".parse().unwrap()).unwrap();assert_eq!(s.ingress(1,&arp,t),Ok(vec![0,2]));
        assert_eq!(s.ingress(1,&flood,t+Duration::from_secs(1)),Ok(vec![0,2]));
        let stats=s.flood_stats();assert_eq!(stats.dropped,1);assert_eq!(stats.known_unicast,1);assert_eq!(stats.broadcast,FLOOD_PER_PORT as u64*2+3);
        assert_eq!(s.learned().len(),2);s.remove_member(1);assert_eq!(s.learned().len(),1);s.expire(t+MAC_TTL+Duration::from_secs(2));assert!(s.learned().is_empty());
    }
    #[test]
    fn aggregate_flood_budget_caps_many_ports(){
        let mut s=Switch::default();let t=Instant::now();
        for p in 1..=9{s.add_member(p).unwrap();}
        for p in 1..=9{
            let frame=sample([255;6],[2,0,0,0,0,p as u8],0x88b5,&[0;46]);
            for _ in 0..FLOOD_PER_PORT*2{s.ingress(p,&frame,t).unwrap();}
        }
        let stats=s.flood_stats();
        assert_eq!(stats.forwarded,u64::from(FLOOD_TOTAL)*2);
        assert_eq!(stats.dropped,u64::from(FLOOD_PER_PORT)*2*9-u64::from(FLOOD_TOTAL)*2);
        assert_eq!(stats.copies,stats.forwarded*9);
    }
    #[test]
    fn spoof_and_control() {
        let mut s = Switch::default();
        s.add_member(1).unwrap(); s.add_member(2).unwrap();
        let t = Instant::now();
        s.ingress(1, &sample(B,A,0x0800,&[]), t).unwrap();
        assert_eq!(s.ingress(2, &sample(B,A,0x0800,&[]), t + MAC_TTL), Err(SwitchError::SourceConflict));
        assert_eq!(s.ingress(1, &sample(B,C,0x0800,&[]), t), Err(SwitchError::SourceChanged));
        assert_eq!(s.ingress(2, &sample([1,0x80,0xc2,0,0,0], C,0x0000,&[]), t), Ok(vec![]));
        for p in 3..32 { s.add_member(p).unwrap(); }
        assert_eq!(s.add_member(32), Err(SwitchError::PortLimit));
    }
}
