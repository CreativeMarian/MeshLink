//! Frame encapsulation for an authenticated unreliable transport (e.g. Noise).
//! Each fragment must travel inside the existing authenticated member channel.
//! A frame ID is unique within one sender's channel lifetime; reset on rekey.
use crate::frame::{Frame, MAX_FRAME, HEADER_LEN};
use std::collections::HashMap;
use std::time::{Duration, Instant};
const MAGIC: [u8; 2] = *b"L2";
pub const CHUNK: usize = 1024;
const HEADER: usize = 14; // magic, frame id, frame length, index, fragment count
const TTL: Duration = Duration::from_secs(3);
const MAX_PENDING: usize = 64;
const MAX_PENDING_PER_PEER: usize = 8;
const MAX_RECENT: usize = 512;
#[derive(Debug, PartialEq, Eq)]
pub enum FragmentError { Format, Frame, Capacity, ConflictingFragment }

/// Split any supported Ethernet frame into transport payloads <= 1038 bytes.
pub fn split(id: u64, frame: &[u8]) -> Result<Vec<Vec<u8>>, FragmentError> {
    Frame::parse(frame).map_err(|_| FragmentError::Frame)?;
    let count = frame.len().div_ceil(CHUNK);
    Ok(frame.chunks(CHUNK).enumerate().map(|(index, chunk)| {
        let mut out = Vec::with_capacity(HEADER + chunk.len());
        out.extend(MAGIC);
        out.extend(id.to_be_bytes());
        out.extend((frame.len() as u16).to_be_bytes());
        out.push(index as u8);
        out.push(count as u8);
        out.extend(chunk);
        out
    }).collect())
}
type Key = (u32, u64);
struct Pending {
    created: Instant,
    total: usize,
    chunks: Vec<Option<Vec<u8>>>,
}
#[derive(Default)]
pub struct Reassembler {
    pending: HashMap<Key, Pending>,
    recent: HashMap<Key, Instant>,
}
impl Reassembler {
    pub fn expire(&mut self, now: Instant) {
        self.pending.retain(|_, p| now.saturating_duration_since(p.created) < TTL);
        self.recent.retain(|_, t| now.saturating_duration_since(*t) < TTL);
    }
    pub fn remove_peer(&mut self, peer: u32) {
        self.pending.retain(|(p,_),_| *p != peer);
        self.recent.retain(|(p,_),_| *p != peer);
    }
    /// Peer ID is assigned by the authenticated channel, never by packet bytes.
    pub fn push(&mut self, peer: u32, bytes: &[u8], now: Instant)
        -> Result<Option<Vec<u8>>, FragmentError> {
        if bytes.len() < HEADER || bytes[..2] != MAGIC { return Err(FragmentError::Format); }
        let id = u64::from_be_bytes(bytes[2..10].try_into().unwrap());
        let total = u16::from_be_bytes([bytes[10], bytes[11]]) as usize;
        let index = bytes[12] as usize;
        let count = bytes[13] as usize;
        if !(HEADER_LEN..=MAX_FRAME).contains(&total) ||
            count != total.div_ceil(CHUNK) || index >= count ||
            bytes.len() != HEADER + (total - index * CHUNK).min(CHUNK) {
            return Err(FragmentError::Format);
        }
        self.expire(now);
        let key = (peer,id);
        if self.recent.contains_key(&key) { return Ok(None); }
        if !self.pending.contains_key(&key) &&
           (self.pending.len() >= MAX_PENDING ||
            self.pending.keys().filter(|(p,_)| *p == peer).count() >= MAX_PENDING_PER_PEER) {
            return Err(FragmentError::Capacity);
        }
        let p = self.pending.entry(key).or_insert_with(|| Pending {
            created: now, total, chunks: vec![None;count],
        });
        if p.total != total || p.chunks.len() != count {
            self.pending.remove(&key);
            return Err(FragmentError::ConflictingFragment);
        }
        let chunk = &bytes[HEADER..];
        if let Some(old) = &p.chunks[index] {
            if old.as_slice() != chunk {
                self.pending.remove(&key);
                return Err(FragmentError::ConflictingFragment);
            }
            return Ok(None);
        }
        p.chunks[index] = Some(chunk.to_vec());
        if p.chunks.iter().any(Option::is_none) { return Ok(None); }
        let p = self.pending.remove(&key).unwrap();
        let mut frame = Vec::with_capacity(total);
        for chunk in p.chunks.into_iter().flatten() { frame.extend(chunk); }
        Frame::parse(&frame).map_err(|_| FragmentError::Frame)?;
        if self.recent.len() >= MAX_RECENT {
            if let Some(old) = self.recent.iter().min_by_key(|(_, t)| **t).map(|(k,_)| *k){
                self.recent.remove(&old);
            }
        }
        self.recent.insert(key, now);
        Ok(Some(frame))
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame::sample;
    #[test]
    fn reorder_and_replay_across_members() {
        let raw = sample([255;6], [2,0,0,0,0,1], 0x0800, &[7;1500]);
        let parts = split(1,&raw).unwrap();
        assert_eq!(parts.len(),2);
        let mut rx = Reassembler::default();
        let t = Instant::now();
        assert_eq!(rx.push(1,&parts[1],t),Ok(None));
        assert_eq!(rx.push(2,&parts[0],t),Ok(None));
        assert_eq!(rx.push(1,&parts[1],t),Ok(None));
        assert_eq!(rx.push(1,&parts[0],t),Ok(Some(raw.clone())));
        assert_eq!(rx.push(2,&parts[1],t),Ok(Some(raw)));
        assert_eq!(rx.push(1,&parts[0],t),Ok(None));
    }
    #[test]
    fn loss_conflict_and_limits() {
        let raw = sample([255;6],[2,0,0,0,0,1],0x0800,&[0;1500]);
        let mut rx = Reassembler::default();
        let t = Instant::now();
        for id in 0..MAX_PENDING_PER_PEER as u64 {
            assert_eq!(rx.push(1,&split(id,&raw).unwrap()[0],t),Ok(None));
        }
        let parts = split(99,&raw).unwrap();
        assert_eq!(rx.push(1,&parts[0],t),Err(FragmentError::Capacity));
        assert_eq!(rx.push(1,&parts[0],t+TTL),Ok(None));
        let mut corrupt = parts[0].clone();
        *corrupt.last_mut().unwrap() ^= 1;
        assert_eq!(rx.push(1,&corrupt,t+TTL),Err(FragmentError::ConflictingFragment));
        assert_eq!(rx.push(1,&parts[1][..20],t+TTL),Err(FragmentError::Format));
        rx.remove_peer(1);
        assert!(rx.pending.is_empty());
    }
}
