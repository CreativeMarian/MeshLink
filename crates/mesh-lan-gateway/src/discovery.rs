//! Optional, bounded IPv4 UDP broadcast query proxy. This is intentionally not
//! Ethernet forwarding: only configured UDP ports, broadcast destinations and
//! unicast replies to the host's socket. Preserves the actual responder IP.
use super::{bound_socket, Stats, MTU, OUT_LIMIT};
use smoltcp::wire::{IpAddress, Ipv4Packet, UdpPacket};
use socket2::{Protocol, Type};
use std::collections::{HashMap, VecDeque};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::time::{Duration, Instant};
const MAX_PAYLOAD: usize = MTU - 28;
const MAX_FLOWS: usize = 64;
const WINDOW: Duration = Duration::from_secs(8);
const MIN_INTERVAL: Duration = Duration::from_millis(250);
type Key = (SocketAddrV4, u16);
struct Query {
    socket: UdpSocket,
    last: Instant,
}
pub(super) struct Discovery {
    source: Ipv4Addr,
    index: u32,
    network: u32,
    mask: u32,
    broadcast: Ipv4Addr,
    ports: Vec<u16>,
    flows: HashMap<Key, Query>,
    serial: u16,
}
impl Discovery {
    pub fn new(
        source: Ipv4Addr,
        index: u32,
        subnet: Ipv4Addr,
        prefix: u8,
        ports: &[u16],
    ) -> Result<Self, std::io::Error> {
        if !(16..=30).contains(&prefix) || ports.len() > 8 || ports.contains(&0) {
            return Err(std::io::Error::other("无效 UDP 搜房配置"));
        }
        let mask = u32::MAX << (32 - prefix);
        let network = u32::from(subnet);
        if network & mask != network || u32::from(source) & mask != network || !subnet.is_private()
        {
            return Err(std::io::Error::other("搜房必须位于宿主实际私有网段"));
        }
        Ok(Self {
            source,
            index,
            network,
            mask,
            broadcast: Ipv4Addr::from(network | !mask),
            ports: ports.to_vec(),
            flows: HashMap::new(),
            serial: 0,
        })
    }
    fn member(&self, ip: Ipv4Addr) -> bool {
        let v = u32::from(ip);
        v & self.mask == self.network
            && v != self.network
            && ip != self.broadcast
            && ip != self.source
    }
    fn parse<'a>(&self, bytes: &'a [u8]) -> Option<(Key, &'a [u8])> {
        let ip = Ipv4Packet::new_checked(bytes).ok()?;
        if ip.total_len() as usize != bytes.len()
            || !ip.verify_checksum()
            || ip.frag_offset() != 0
            || ip.more_frags()
            || bytes[9] != 17
            || !self.member(ip.src_addr())
            || !(ip.dst_addr() == self.broadcast || ip.dst_addr() == Ipv4Addr::BROADCAST)
        {
            return None;
        }
        let udp = UdpPacket::new_checked(ip.payload()).ok()?;
        if udp.src_port() == 0
            || !self.ports.contains(&udp.dst_port())
            || udp.len() as usize != ip.payload().len()
            || udp.payload().len() > MAX_PAYLOAD
            || !udp.verify_checksum(
                &IpAddress::Ipv4(ip.src_addr()),
                &IpAddress::Ipv4(ip.dst_addr()),
            )
        {
            return None;
        }
        let offset = ip.header_len() as usize + 8;
        Some((
            (
                SocketAddrV4::new(ip.src_addr(), udp.src_port()),
                udp.dst_port(),
            ),
            &bytes[offset..],
        ))
    }
    pub fn input(&mut self, bytes: &[u8], stats: &mut Stats) {
        let Some((key, payload)) = self.parse(bytes) else {
            return;
        };
        let now = Instant::now();
        if self
            .flows
            .get(&key)
            .is_some_and(|q| now.duration_since(q.last) < MIN_INTERVAL)
        {
            stats.discovery_dropped += 1;
            return;
        }
        if !self.flows.contains_key(&key) {
            self.flows
                .retain(|_, q| now.duration_since(q.last) < WINDOW);
            if self.flows.len() >= MAX_FLOWS {
                stats.discovery_dropped += 1;
                return;
            }
            let socket = match bound_socket(self.source, self.index, Type::DGRAM, Protocol::UDP)
                .and_then(|s| {
                    s.set_broadcast(true)?;
                    Ok(UdpSocket::from(s))
                }) {
                Ok(s) => s,
                Err(_) => {
                    stats.discovery_dropped += 1;
                    return;
                }
            };
            self.flows.insert(key, Query { socket, last: now });
        }
        let q = self.flows.get_mut(&key).unwrap();
        q.last = now;
        if q.socket
            .send_to(payload, SocketAddrV4::new(self.broadcast, key.1))
            .is_ok()
        {
            stats.discovery_queries += 1;
        } else {
            stats.discovery_dropped += 1;
        }
    }
    pub fn remove(&mut self, ip: Ipv4Addr) {
        self.flows.retain(|(client, _), _| *client.ip() != ip);
    }
    pub fn tick(&mut self, out: &mut VecDeque<Vec<u8>>, stats: &mut Stats) {
        let now = Instant::now();
        self.flows
            .retain(|_, q| now.duration_since(q.last) < WINDOW);
        let (network, mask, source, broadcast) =
            (self.network, self.mask, self.source, self.broadcast);
        let mut buf = [0u8; MAX_PAYLOAD + 1];
        for ((client, _), q) in &self.flows {
            for _ in 0..8 {
                let Ok((len, SocketAddr::V4(from))) = q.socket.recv_from(&mut buf) else {
                    break;
                };
                let from_ip = *from.ip();
                let v = u32::from(from_ip);
                if len > MAX_PAYLOAD
                    || from.port() == 0
                    || v & mask != network
                    || v == network
                    || from_ip == source
                    || from_ip == broadcast
                    || from_ip == *client.ip()
                {
                    stats.discovery_dropped += 1;
                    continue;
                }
                if out.len() >= OUT_LIMIT {
                    stats.discovery_dropped += 1;
                    break;
                }
                self.serial = self.serial.wrapping_add(1);
                out.push_back(packet(from, *client, &buf[..len], self.serial));
                stats.discovery_replies += 1;
                stats.last_success = Some(from_ip);
            }
        }
    }
}
fn packet(src: SocketAddrV4, dst: SocketAddrV4, data: &[u8], id: u16) -> Vec<u8> {
    let mut p = vec![0; 28 + data.len()];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&((28 + data.len()) as u16).to_be_bytes());
    p[4..6].copy_from_slice(&id.to_be_bytes());
    p[8] = 64;
    p[9] = 17;
    p[12..16].copy_from_slice(&src.ip().octets());
    p[16..20].copy_from_slice(&dst.ip().octets());
    p[20..22].copy_from_slice(&src.port().to_be_bytes());
    p[22..24].copy_from_slice(&dst.port().to_be_bytes());
    p[24..26].copy_from_slice(&((8 + data.len()) as u16).to_be_bytes());
    p[28..].copy_from_slice(data);
    // IPv4 permits UDP checksum zero. IPv4 header checksum is mandatory.
    Ipv4Packet::new_unchecked(&mut p).fill_checksum();
    p
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn accepts_only_configured_broadcast_queries_and_preserves_reply_address() {
        let d = Discovery::new(
            "192.168.10.147".parse().unwrap(),
            0,
            "192.168.10.0".parse().unwrap(),
            24,
            &[27015],
        )
        .unwrap();
        let guest = "192.168.10.201:40000".parse().unwrap();
        let target = "192.168.10.255:27015".parse().unwrap();
        let p = packet(guest, target, b"query", 1);
        assert_eq!(d.parse(&p), Some(((guest, 27015), b"query".as_slice())));
        assert!(d
            .parse(&packet(
                guest,
                "192.168.10.255:53".parse().unwrap(),
                b"query",
                2
            ))
            .is_none());
        assert!(d
            .parse(&packet(
                guest,
                "192.168.10.155:27015".parse().unwrap(),
                b"query",
                3
            ))
            .is_none());
        assert!(d
            .parse(&packet(
                "192.168.11.201:40000".parse().unwrap(),
                target,
                b"query",
                3
            ))
            .is_none());
        let reply = packet("192.168.10.155:27015".parse().unwrap(), guest, b"answer", 4);
        let ip = Ipv4Packet::new_checked(&reply).unwrap();
        assert!(ip.verify_checksum());
        assert_eq!(ip.src_addr(), "192.168.10.155".parse::<Ipv4Addr>().unwrap());
        assert_eq!(
            UdpPacket::new_checked(ip.payload()).unwrap().payload(),
            b"answer"
        );
    }
}
