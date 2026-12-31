//! Frames exclude the Ethernet FCS (as returned by TAP).
pub const HEADER_LEN: usize = 14;
pub const MAX_FRAME: usize = 1522; // MTU 1500 + Ethernet header + two VLAN tags
pub type Mac = [u8; 6];
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameError {
    Length,
    Source,
    TruncatedTag,
    TooManyTags,
}
pub fn group(mac: Mac) -> bool { mac[0] & 1 != 0 }
pub fn link_local_control(mac: Mac) -> bool {
    mac[..5] == [0x01, 0x80, 0xc2, 0, 0] && mac[5] <= 0x0f
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Frame<'a> {
    pub destination: Mac,
    pub source: Mac,
    pub vlans: [Option<u16>; 2],
    pub type_or_length: u16,
    pub payload: &'a [u8],
}
impl<'a> Frame<'a> {
    pub fn parse(bytes: &'a [u8]) -> Result<Self, FrameError> {
        if !(HEADER_LEN..=MAX_FRAME).contains(&bytes.len()) {
            return Err(FrameError::Length);
        }
        let destination = bytes[..6].try_into().unwrap();
        let source = bytes[6..12].try_into().unwrap();
        if group(source) || source == [0; 6] { return Err(FrameError::Source); }
        let mut vlans = [None; 2];
        let mut at = 12;
        let mut kind = u16::from_be_bytes([bytes[at], bytes[at + 1]]);
        for slot in &mut vlans {
            if !matches!(kind, 0x8100 | 0x88a8) { break; }
            if bytes.len() < at + 6 { return Err(FrameError::TruncatedTag); }
            *slot = Some(u16::from_be_bytes([bytes[at + 2], bytes[at + 3]]) & 0x0fff);
            at += 4;
            kind = u16::from_be_bytes([bytes[at], bytes[at + 1]]);
        }
        if matches!(kind, 0x8100 | 0x88a8) { return Err(FrameError::TooManyTags); }
        // Reject jumbo frames, allowing only the extra bytes of actual tags.
        if bytes.len() > 1500 + at + 2 { return Err(FrameError::Length); }
        Ok(Self { destination, source, vlans, type_or_length: kind, payload: &bytes[at + 2..] })
    }
}
#[cfg(test)]
pub(crate) fn sample(destination: Mac, source: Mac, ether: u16, payload: &[u8]) -> Vec<u8> {
    let mut bytes = destination.to_vec();
    bytes.extend(source);
    bytes.extend(ether.to_be_bytes());
    bytes.extend(payload);
    bytes
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn vlan_and_non_ip() {
        let v = sample([0xff; 6], [2,0,0,0,0,1], 0x88a8,
            &[0,7,0x81,0,0,9,0x88,0xb5,1,2,3]);
        let f = Frame::parse(&v).unwrap();
        assert_eq!(f.vlans, [Some(7), Some(9)]);
        assert_eq!(f.type_or_length, 0x88b5);
        assert_eq!(f.payload, &[1,2,3]);
        assert_eq!(Frame::parse(&v[..17]), Err(FrameError::TruncatedTag));
        assert!(Frame::parse(&sample([0;6], [1;6], 0x0800, &[])).is_err());
    }
}
