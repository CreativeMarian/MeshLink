//! Transport-neutral host Ethernet data plane. Room integration must only pass
//! authenticated peer IDs and send each returned fragment to that peer.
use crate::{fragment, frame, switch::{HOST, PortId, Switch, SwitchError}};
use std::time::Instant;

#[derive(Debug, PartialEq, Eq)]
pub enum PlaneError { Switch(SwitchError), Fragment(fragment::FragmentError), SequenceExhausted }
#[derive(Debug, PartialEq, Eq)]
pub enum Output {
    LocalFrame(Vec<u8>),
    ToMember { port: PortId, datagram: Vec<u8> },
}
#[derive(Default)]
pub struct HostPlane {
    switch: Switch,
    reassembly: fragment::Reassembler,
    next_frame: u64,
    monitor:crate::control::Monitor,
}
impl HostPlane {
    pub fn add_member(&mut self, port: PortId) -> Result<(), SwitchError> {
        if port == HOST { return Err(SwitchError::UnknownPort); }
        self.switch.add_member(port)
    }
    pub fn remove_member(&mut self, port: PortId) {
        self.switch.remove_member(port);
        self.reassembly.remove_peer(port);
        self.monitor.remove_port(port);
    }
    pub fn from_local(&mut self, frame: &[u8], now: Instant) -> Result<Vec<Output>, PlaneError> {
        self.forward(HOST, frame, now)
    }
    pub fn from_member(&mut self, port: PortId, bytes: &[u8], now: Instant)
        -> Result<Vec<Output>, PlaneError> {
        if port == HOST || !self.switch.has_member(port) { return Err(PlaneError::Switch(SwitchError::UnknownPort)); }
        let Some(frame) = self.reassembly.push(port,bytes,now).map_err(PlaneError::Fragment)? else {
            return Ok(vec![]);
        };
        self.forward(port,&frame,now)
    }
    pub fn record_probe(&mut self,mac:frame::Mac,xid:u32,now:Instant){self.monitor.record_probe(mac,xid,now);}
    pub fn snapshot(&mut self,now:Instant)->(Vec<crate::switch::LearnedMac>,crate::switch::FloodStats,&crate::control::Monitor){
        self.switch.expire(now);self.monitor.expire(now);(self.switch.learned(),self.switch.flood_stats(),&self.monitor)
    }
    fn forward(&mut self, ingress: PortId, frame: &[u8], now: Instant)
        -> Result<Vec<Output>, PlaneError> {
        let targets = self.switch.ingress(ingress,frame,now).map_err(PlaneError::Switch)?;
        self.monitor.observe(ingress,frame,now);
        let mut out = Vec::new();
        if targets.contains(&HOST) { out.push(Output::LocalFrame(frame.to_vec())); }
        if targets.iter().any(|&p|p != HOST) {
            let id = self.next_frame;
            self.next_frame = id.checked_add(1).ok_or(PlaneError::SequenceExhausted)?;
            let fragments = fragment::split(id,frame).map_err(PlaneError::Fragment)?;
            for port in targets.into_iter().filter(|&p|p!=HOST) {
                for datagram in &fragments { out.push(Output::ToMember{port,datagram:datagram.clone()}); }
            }
        }
        Ok(out)
    }
}
/// Guest uses a single host channel, and never forwards directly to peers.
#[derive(Default)]
pub struct GuestPlane { reassembly: fragment::Reassembler, next_frame:u64 }
impl GuestPlane {
    pub fn from_local(&mut self, frame: &[u8]) -> Result<Vec<Vec<u8>>, PlaneError> {
        frame::Frame::parse(frame).map_err(|e| PlaneError::Switch(SwitchError::Frame(e)))?;
        let id = self.next_frame;
        self.next_frame = id.checked_add(1).ok_or(PlaneError::SequenceExhausted)?;
        fragment::split(id,frame).map_err(PlaneError::Fragment)
    }
    pub fn from_host(&mut self, bytes:&[u8], now:Instant) -> Result<Option<Vec<u8>>, PlaneError> {
        self.reassembly.push(HOST,bytes,now).map_err(PlaneError::Fragment)
    }
    /// Only call when a new authenticated channel is established.
    pub fn reset_channel(&mut self) { *self = Self::default(); }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame::sample;
    #[test]
    fn vm_and_two_guests_exchange_ethernet() {
        let mut host=HostPlane::default();
        host.add_member(1).unwrap(); host.add_member(2).unwrap();
        let mut a=GuestPlane::default(); let mut b=GuestPlane::default();
        let t=Instant::now();
        let vm=[2,0,0,0,1,1]; let am=[2,0,0,0,2,1];
        // Guest broadcasts ARP request; host TAP/VM and other guest receive it.
        let arp=sample([255;6],am,0x0806,&[0;28]);
        let out=host.from_member(1,&a.from_local(&arp).unwrap()[0],t).unwrap();
        assert_eq!(out[0],Output::LocalFrame(arp.clone()));
        let Output::ToMember{port,datagram}= &out[1] else { panic!() };
        assert_eq!(*port,2);
        assert_eq!(b.from_host(datagram,t),Ok(Some(arp)));
        // VM responds with maximum-sized unicast without IP header rewriting.
        let raw=sample(am,vm,0x86dd,&[9;1500]);
        let out=host.from_local(&raw,t).unwrap();
        assert_eq!(out.len(),2);
        let mut result=None;
        for o in out.into_iter().rev() {
            let Output::ToMember{port,datagram}=o else { panic!() };
            assert_eq!(port,1);
            result=a.from_host(&datagram,t).unwrap().or(result);
        }
        assert_eq!(result,Some(raw));
        host.remove_member(1);
        assert!(host.from_member(1,&[],t).is_err());
    }
}
