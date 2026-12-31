//! Host owns the switching table. An authenticated member maps to one port;
//! the local bridge/TAP port may represent many physical/virtual devices.
use crate::frame::{self, Frame, FrameError, Mac};
use std::collections::{BTreeSet, HashMap};
use std::time::{Duration, Instant};
pub type PortId = u32;
pub const HOST: PortId = 0;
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
}
impl Default for Switch {
    fn default() -> Self {
        Self { ports: BTreeSet::from([HOST]), learned: HashMap::new(), guests: HashMap::new(), last_expire: None }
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
        self.learned.retain(|_, entry| entry.port != port);
    }
    pub fn expire(&mut self, now: Instant) {
        self.learned.retain(|_, entry| now.saturating_duration_since(entry.last) < MAC_TTL);
        self.last_expire=Some(now);
    }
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
                return Ok(if entry.port == port { vec![] } else { vec![entry.port] });
            }
        }
        Ok(self.ports.iter().copied().filter(|&p| p != port).collect())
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
