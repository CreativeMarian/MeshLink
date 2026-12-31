//! Host-side IPv4 TCP/UDP gateway. The remote application connects to the real
//! server IP and arbitrary destination port; native sockets originate on the
//! selected host LAN address. No Windows NAT, proxy ARP, or VM route is needed.
//! This is a split TCP stream, not an Ethernet bridge. Never pretends a Ping
//! succeeded: ICMP echo is forwarded separately using the native IP helper.
use smoltcp::{
    iface::{Config, Interface, SocketHandle, SocketSet},
    phy::{self, Device, DeviceCapabilities, Medium},
    socket::{tcp, udp},
    time::{Duration as StackDuration, Instant as StackInstant},
    wire::{HardwareAddress, IpAddress, IpCidr, IpEndpoint, Ipv4Packet, TcpPacket},
};
use socket2::{Domain, Protocol, Socket, Type};
use std::{
    collections::{HashMap, VecDeque},
    io::{self, Read, Write},
    net::{Ipv4Addr, Shutdown, SocketAddrV4, TcpStream, UdpSocket},
    time::{Duration, Instant},
};

const MTU: usize = 1276; // 20-byte IPv4 header + 1256 (8-byte aligned fragment payload)
const LIMIT: usize = 256; // TCP and UDP flows each; bounded memory and OS sockets
const MAX_DATAGRAM: usize = 65507;
const OUT_LIMIT: usize = 512;
const TCP_BUFFER: usize = 32768;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(12);
const UDP_IDLE: Duration = Duration::from_secs(120);

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
struct Flow {
    client: SocketAddrV4,
    target: SocketAddrV4,
}
fn endpoint(a: SocketAddrV4) -> IpEndpoint {
    IpEndpoint::new(IpAddress::Ipv4(*a.ip()), a.port())
}
fn v4(a: IpEndpoint) -> SocketAddrV4 {
    let IpAddress::Ipv4(ip) = a.addr;
    SocketAddrV4::new(ip, a.port)
}

#[derive(Default)]
struct IpDevice {
    rx: VecDeque<Vec<u8>>,
    tx: VecDeque<Vec<u8>>,
}
struct Rx(Vec<u8>);
struct Tx<'a>(&'a mut VecDeque<Vec<u8>>);
impl phy::RxToken for Rx {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}
impl phy::TxToken for Tx<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut b = vec![0; len];
        let r = f(&mut b);
        self.0.push_back(b);
        r
    }
}
impl Device for IpDevice {
    type RxToken<'a> = Rx;
    type TxToken<'a> = Tx<'a>;
    fn receive(&mut self, _: StackInstant) -> Option<(Rx, Tx<'_>)> {
        if self.tx.len() >= OUT_LIMIT {
            return None;
        }
        Some((Rx(self.rx.pop_front()?), Tx(&mut self.tx)))
    }
    fn transmit(&mut self, _: StackInstant) -> Option<Tx<'_>> {
        (self.tx.len() < OUT_LIMIT).then_some(Tx(&mut self.tx))
    }
    fn capabilities(&self) -> DeviceCapabilities {
        let mut c = DeviceCapabilities::default();
        c.medium = Medium::Ip;
        c.max_transmission_unit = MTU;
        c
    }
}

/// Binding a source address AND an interface keeps LAN traffic independent of
/// system HTTP proxies and VPN/TUN default-route changes. On Windows the index
/// is required in production. Index zero is used only by local socket tests.
fn bound_socket(source: Ipv4Addr, index: u32, ty: Type, proto: Protocol) -> io::Result<Socket> {
    let s = Socket::new(Domain::IPV4, ty, Some(proto))?;
    if index != 0 {
        pin(&s, index)?;
    }
    s.bind(&SocketAddrV4::new(source, 0).into())?;
    s.set_nonblocking(true)?;
    Ok(s)
}
#[cfg(windows)]
fn pin(s: &Socket, index: u32) -> io::Result<()> {
    use std::os::windows::io::AsRawSocket;
    #[link(name = "Ws2_32")]
    extern "system" {
        fn setsockopt(s: usize, level: i32, name: i32, value: *const u8, len: i32) -> i32;
        fn WSAGetLastError() -> i32;
    }
    let idx = index.to_be();
    if unsafe {
        setsockopt(
            s.as_raw_socket() as usize,
            0,
            31,
            (&idx as *const u32).cast(),
            4,
        )
    } == 0
    {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }))
    }
}
#[cfg(not(windows))]
fn pin(_: &Socket, _: u32) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "physical interface binding is Windows-only",
    ))
}
fn connect_pending(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::WouldBlock
        || matches!(e.raw_os_error(), Some(115 | 114 | 10035 | 10036 | 10037))
}
// A peer address can already be visible during a Windows nonblocking connect.
// Wait for socket writability/exception and then inspect SO_ERROR instead.
#[cfg(windows)]
fn poll_connect(stream: &TcpStream) -> io::Result<bool> {
    use std::os::windows::io::AsRawSocket;
    #[repr(C)]
    struct FdSet {
        count: u32,
        handles: [usize; 64],
    }
    #[repr(C)]
    struct Timeval {
        sec: i32,
        usec: i32,
    }
    #[link(name = "Ws2_32")]
    extern "system" {
        fn select(
            nfds: i32,
            read: *mut FdSet,
            write: *mut FdSet,
            except: *mut FdSet,
            timeout: *const Timeval,
        ) -> i32;
        fn WSAGetLastError() -> i32;
    }
    let fd = stream.as_raw_socket() as usize;
    let set = || {
        let mut handles = [0; 64];
        handles[0] = fd;
        FdSet { count: 1, handles }
    };
    let (mut write, mut except) = (set(), set());
    let timeout = Timeval { sec: 0, usec: 0 };
    let n = unsafe { select(0, std::ptr::null_mut(), &mut write, &mut except, &timeout) };
    if n < 0 {
        return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
    }
    if n == 0 {
        return Ok(false);
    }
    if let Some(e) = stream.take_error()? {
        return Err(e);
    }
    if except.count != 0 {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            "native TCP connect exception",
        ));
    }
    Ok(write.count != 0)
}
#[cfg(unix)]
fn poll_connect(stream: &TcpStream) -> io::Result<bool> {
    use std::os::fd::AsRawFd;
    let mut fd = libc::pollfd {
        fd: stream.as_raw_fd(),
        events: libc::POLLOUT,
        revents: 0,
    };
    let n = unsafe { libc::poll(&mut fd, 1, 0) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    if n == 0 {
        return Ok(false);
    }
    if let Some(e) = stream.take_error()? {
        return Err(e);
    }
    if fd.revents & (libc::POLLERR | libc::POLLNVAL) != 0 {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            "native TCP connect exception",
        ));
    }
    Ok(fd.revents & libc::POLLOUT != 0)
}
struct TcpFlow {
    handle: SocketHandle,
    stream: TcpStream,
    started: Instant,
    remote_eof: bool,
    write_closed: bool,
}
struct PendingTcp {
    stream: TcpStream,
    started: Instant,
    syn: Vec<u8>,
    ready: bool,
    failure: Option<io::Error>,
}
struct UdpFlow {
    socket: UdpSocket,
    last: Instant,
}
struct UdpPort {
    handle: SocketHandle,
    last: Instant,
}
#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct Stats {
    pub tcp_flows: usize,
    pub udp_flows: usize,
    pub tcp_connected: u64,
    pub udp_responses: u64,
    pub to_lan_bytes: u64,
    pub from_lan_bytes: u64,
    pub discovery_queries: u64,
    pub discovery_replies: u64,
    pub discovery_dropped: u64,
    pub echo_ok: u64,
    pub echo_failed: u64,
    pub dropped: u64,
    pub failures: u64,
    pub last_error: Option<String>,
    pub last_success: Option<Ipv4Addr>,
}
impl Stats {
    fn error(&mut self, target: SocketAddrV4, e: impl std::fmt::Display) {
        self.failures += 1;
        self.last_error = Some(format!("{target}: {e}"));
    }
}

/// Host-only; construct one per room. The caller must pass only verified member
/// packets addressed to the owner's selected LAN and route replies only to
/// currently connected members. `remove_client` forgets all state before reuse.
pub struct Gateway {
    source: Ipv4Addr,
    index: u32,
    origin: Instant,
    device: IpDevice,
    iface: Interface,
    sockets: SocketSet<'static>,
    tcp: HashMap<Flow, TcpFlow>,
    pending: HashMap<Flow, PendingTcp>,
    udp: HashMap<Flow, UdpFlow>,
    ports: HashMap<SocketAddrV4, UdpPort>,
    stats: Stats,
    echo: echo::Worker,
    discovery: Option<discovery::Discovery>,
    udp_buffer: Vec<u8>,
}
impl Gateway {
    pub fn new(source: Ipv4Addr, index: u32, seed: u64) -> Result<Self, io::Error> {
        // Fail early if the selected interface cannot be used rather than silently
        // routing game traffic through a VPN or different physical adapter.
        drop(bound_socket(source, index, Type::DGRAM, Protocol::UDP)?);
        let origin = Instant::now();
        let mut device = IpDevice::default();
        let mut cfg = Config::new(HardwareAddress::Ip);
        cfg.random_seed = seed;
        let mut iface = Interface::new(cfg, &mut device, StackInstant::from_millis(0));
        iface.update_ip_addrs(|ips| ips.push(IpCidr::new(IpAddress::Ipv4(source), 32)).unwrap());
        iface
            .routes_mut()
            .add_default_ipv4_route(source)
            .map_err(|_| io::Error::other("无法创建内部 IPv4 路由"))?;
        iface.set_any_ip(true);
        Ok(Self {
            source,
            index,
            origin,
            device,
            iface,
            sockets: SocketSet::new(vec![]),
            tcp: HashMap::new(),
            pending: HashMap::new(),
            udp: HashMap::new(),
            ports: HashMap::new(),
            stats: Stats::default(),
            echo: echo::Worker::new(source),
            discovery: None,
            udp_buffer: vec![0; MAX_DATAGRAM],
        })
    }
    fn now(&self) -> StackInstant {
        StackInstant::from_millis(self.origin.elapsed().as_millis() as i64)
    }
    fn poll_stack(&mut self) {
        let now = self.now();
        self.iface.poll(now, &mut self.device, &mut self.sockets);
    }
    pub fn stats(&self) -> Stats {
        let mut s = self.stats.clone();
        s.tcp_flows = self.tcp.len() + self.pending.len();
        s.udp_flows = self.udp.len();
        s
    }
    pub fn pop(&mut self) -> Option<Vec<u8>> {
        self.device.tx.pop_front()
    }
    pub fn enable_discovery(
        &mut self,
        subnet: Ipv4Addr,
        prefix: u8,
        ports: &[u16],
    ) -> io::Result<()> {
        if !ports.is_empty() {
            self.discovery = Some(discovery::Discovery::new(
                self.source,
                self.index,
                subnet,
                prefix,
                ports,
            )?);
        }
        Ok(())
    }
    pub fn discovery_input(&mut self, bytes: &[u8]) {
        if let Some(d) = self.discovery.as_mut() {
            d.input(bytes, &mut self.stats);
        }
    }
    pub fn input(&mut self, bytes: &[u8]) {
        let Ok(ip) = Ipv4Packet::new_checked(bytes) else {
            self.stats.dropped += 1;
            return;
        };
        if !ip.verify_checksum() || ip.total_len() as usize != bytes.len() {
            self.stats.dropped += 1;
            return;
        }
        let proto = bytes[9];
        let payload = ip.payload();
        let src = ip.src_addr();
        let dst = ip.dst_addr();
        if proto == 1 {
            if !self.echo.request(bytes) {
                self.stats.dropped += 1;
            }
            return;
        }
        if !matches!(proto, 6 | 17) {
            self.stats.dropped += 1;
            return;
        }
        // Open native TCP before handing a SYN to smoltcp. Otherwise the virtual
        // TCP handshake could succeed while the actual VM port is unreachable.
        // UDP first fragments create dynamic listeners; the stack reassembles
        // subsequent fragments. TCP SYNs are required to be unfragmented.

        if ip.frag_offset() == 0 {
            if payload.len() < if proto == 6 { 20 } else { 8 } {
                self.stats.dropped += 1;
                return;
            }
            let sport = u16::from_be_bytes([payload[0], payload[1]]);
            let dport = u16::from_be_bytes([payload[2], payload[3]]);
            if sport == 0 || dport == 0 {
                self.stats.dropped += 1;
                return;
            }
            let key = Flow {
                client: SocketAddrV4::new(src, sport),
                target: SocketAddrV4::new(dst, dport),
            };
            if proto == 6 && self.pending.contains_key(&key) {
                // SYN retransmits wait for the real connect. An explicit reset
                // cancels the pending native socket before the member can reuse it.
                if payload[13] & 4 != 0 {
                    self.pending.remove(&key);
                }
                return;
            }
            if proto == 6 && payload[13] & 0x12 == 0x02 && !self.tcp.contains_key(&key) {
                if self.tcp.len() + self.pending.len() >= LIMIT || ip.more_frags() {
                    self.stats.dropped += 1;
                    return;
                }
                let Ok(tcp) = TcpPacket::new_checked(payload) else {
                    self.stats.dropped += 1;
                    return;
                };
                if !tcp.verify_checksum(&IpAddress::Ipv4(src), &IpAddress::Ipv4(dst)) {
                    self.stats.dropped += 1;
                    return;
                }
                match bound_socket(self.source, self.index, Type::STREAM, Protocol::TCP).and_then(
                    |sock| {
                        sock.set_tcp_nodelay(true)?;
                        let ready = match sock.connect(&key.target.into()) {
                            Ok(()) => true,
                            Err(e) if connect_pending(&e) => false,
                            Err(e) => return Err(e),
                        };
                        Ok((TcpStream::from(sock), ready))
                    },
                ) {
                    Ok((stream, ready)) => {
                        self.pending.insert(
                            key,
                            PendingTcp {
                                stream,
                                started: Instant::now(),
                                syn: bytes.to_vec(),
                                ready,
                                failure: None,
                            },
                        );
                    }
                    Err(e) => {
                        self.stats.error(key.target, e);
                        self.feed(bytes);
                    }
                }
                return;
            } else if proto == 17 && !self.ports.contains_key(&key.target) {
                if self.ports.len() >= LIMIT {
                    self.stats.dropped += 1;
                    return;
                }
                let buf = || {
                    udp::PacketBuffer::new(
                        vec![udp::PacketMetadata::EMPTY; 16],
                        vec![0; MAX_DATAGRAM],
                    )
                };
                let mut s = udp::Socket::new(buf(), buf());
                if s.bind(endpoint(key.target)).is_err() {
                    self.stats.dropped += 1;
                    return;
                }
                let handle = self.sockets.add(s);
                self.ports.insert(
                    key.target,
                    UdpPort {
                        handle,
                        last: Instant::now(),
                    },
                );
            }
        }
        self.feed(bytes);
    }
    fn feed(&mut self, bytes: &[u8]) {
        if self.device.rx.len() >= OUT_LIMIT {
            self.stats.dropped += 1;
            return;
        }
        self.device.rx.push_back(bytes.to_vec());
        self.poll_stack();
    }
    fn open_connected(&mut self, key: Flow, p: PendingTcp) {
        let mut s = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0; TCP_BUFFER]),
            tcp::SocketBuffer::new(vec![0; TCP_BUFFER]),
        );
        s.set_timeout(Some(StackDuration::from_secs(300)));
        s.set_keep_alive(Some(StackDuration::from_secs(30)));
        s.set_nagle_enabled(false);
        if s.listen(endpoint(key.target)).is_err() {
            self.stats.dropped += 1;
            return;
        }
        let handle = self.sockets.add(s);
        self.tcp.insert(
            key,
            TcpFlow {
                handle,
                stream: p.stream,
                started: Instant::now(),
                remote_eof: false,
                write_closed: false,
            },
        );
        self.feed(&p.syn);
        if self.sockets.get::<tcp::Socket>(handle).state() == tcp::State::Listen {
            self.drop_tcp(key);
            return;
        }
        self.stats.tcp_connected += 1;
        self.stats.last_success = Some(*key.target.ip());
    }
    fn drop_tcp(&mut self, key: Flow) {
        if let Some(f) = self.tcp.remove(&key) {
            self.sockets.remove(f.handle);
        }
    }
    pub fn remove_client(&mut self, client: Ipv4Addr) {
        let doomed: Vec<_> = self
            .tcp
            .keys()
            .filter(|k| *k.client.ip() == client)
            .copied()
            .collect();
        for k in doomed {
            self.drop_tcp(k);
        }
        self.pending.retain(|k, _| *k.client.ip() != client);
        self.udp.retain(|k, _| *k.client.ip() != client);
        self.device
            .rx
            .retain(|p| p.get(12..16) != Some(client.octets().as_slice()));
        self.device
            .tx
            .retain(|p| p.get(16..20) != Some(client.octets().as_slice()));
        self.echo.remove_client(client);
        if let Some(d) = self.discovery.as_mut() {
            d.remove(client);
        }
        // Discard pending UDP payloads/replies belonging to the departing IP.
        // Recreate listeners on next input; other flows retain native sockets.
        let ports = std::mem::take(&mut self.ports);
        for (_, p) in ports {
            self.sockets.remove(p.handle);
        }
    }
    pub fn tick(&mut self) {
        self.poll_stack();
        let now = Instant::now();
        let mut pending_done = Vec::new();
        for (key, p) in &mut self.pending {
            if !p.ready && p.failure.is_none() {
                match poll_connect(&p.stream) {
                    Ok(true) => p.ready = true,
                    Err(e) => p.failure = Some(e),
                    Ok(false) if p.started.elapsed() > CONNECT_TIMEOUT => {
                        p.failure = Some(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "TCP connect timed out",
                        ))
                    }
                    Ok(false) => {}
                }
            }
            if p.ready || p.failure.is_some() {
                pending_done.push(*key);
            }
        }
        for key in pending_done {
            // Avoid leaving an unmatched listen socket in a backed-up queue.
            if self.device.tx.len() >= OUT_LIMIT || !self.device.rx.is_empty() {
                break;
            }
            let mut p = self.pending.remove(&key).unwrap();
            if let Some(e) = p.failure.take() {
                self.stats.error(key.target, e);
                self.feed(&p.syn);
            } else {
                self.open_connected(key, p);
            }
        }
        let mut remove = Vec::new();
        for (key, f) in &mut self.tcp {
            let s = self.sockets.get_mut::<tcp::Socket>(f.handle);
            if s.state() == tcp::State::Closed {
                remove.push(*key);
                continue;
            }
            if s.state() == tcp::State::Listen {
                if f.started.elapsed() > CONNECT_TIMEOUT {
                    remove.push(*key);
                }
                continue;
            }
            let stream = &mut f.stream;
            if s.can_recv() {
                let r = s.recv(|buf| {
                    let r = stream.write(buf);
                    let n = r.as_ref().copied().unwrap_or(0);
                    (n, r)
                });
                match r {
                    Ok(Ok(n)) => self.stats.to_lan_bytes += n as u64,
                    Ok(Err(e)) if e.kind() != io::ErrorKind::WouldBlock => {
                        self.stats.error(key.target, e);
                        s.abort();
                        continue;
                    }
                    _ => {}
                }
            }
            if !s.may_recv()
                && !f.write_closed
                && !matches!(s.state(), tcp::State::SynReceived | tcp::State::SynSent)
            {
                let _ = stream.shutdown(Shutdown::Write);
                f.write_closed = true;
            }
            if s.can_send() && !f.remote_eof {
                let r = s.send(|buf| {
                    let r = stream.read(buf);
                    let n = r.as_ref().copied().unwrap_or(0);
                    (n, r)
                });
                match r {
                    Ok(Ok(0)) => {
                        f.remote_eof = true;
                        s.close();
                    }
                    Ok(Ok(n)) => self.stats.from_lan_bytes += n as u64,
                    Ok(Err(e)) if e.kind() != io::ErrorKind::WouldBlock => {
                        self.stats.error(key.target, e);
                        s.abort();
                    }
                    _ => {}
                }
            }
        }
        // Poll once before removing aborted sockets so a TCP RST can leave.
        self.poll_stack();
        for k in remove {
            self.drop_tcp(k);
        }
        // UDP is message-oriented: a native connected socket per exact pair of
        // endpoints enforces reply matching and lets many guests reuse ports.
        for (target, p) in &mut self.ports {
            let sock = self.sockets.get_mut::<udp::Socket>(p.handle);
            for _ in 0..16 {
                let Ok((data, meta)) = sock.recv() else {
                    break;
                };
                let key = Flow {
                    client: v4(meta.endpoint),
                    target: *target,
                };
                p.last = now;
                if !self.udp.contains_key(&key) {
                    if self.udp.len() >= LIMIT {
                        self.stats.dropped += 1;
                        continue;
                    }
                    match bound_socket(self.source, self.index, Type::DGRAM, Protocol::UDP)
                        .and_then(|s| {
                            s.connect(&(*target).into())?;
                            Ok(UdpSocket::from(s))
                        }) {
                        Ok(socket) => {
                            self.udp.insert(key, UdpFlow { socket, last: now });
                        }
                        Err(e) => {
                            self.stats.error(*target, e);
                            continue;
                        }
                    }
                }
                let f = self.udp.get_mut(&key).unwrap();
                f.last = now;
                match f.socket.send(data) {
                    Ok(n) => self.stats.to_lan_bytes += n as u64,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => self.stats.dropped += 1,
                    Err(e) => self.stats.error(*target, e),
                }
            }
        }
        let data = &mut self.udp_buffer;
        let mut failed = Vec::new();
        for (key, f) in &mut self.udp {
            if now.duration_since(f.last) >= UDP_IDLE {
                failed.push(*key);
                continue;
            }
            // A departed member can remove listeners. Recreate if a response
            // arrives for another still-active flow without a fresh request.
            if !self.ports.contains_key(&key.target) {
                let buf = || {
                    udp::PacketBuffer::new(
                        vec![udp::PacketMetadata::EMPTY; 16],
                        vec![0; MAX_DATAGRAM],
                    )
                };
                let mut sock = udp::Socket::new(buf(), buf());
                if sock.bind(endpoint(key.target)).is_ok() {
                    self.ports.insert(
                        key.target,
                        UdpPort {
                            handle: self.sockets.add(sock),
                            last: now,
                        },
                    );
                } else {
                    failed.push(*key);
                    continue;
                }
            }
            let p = self.ports.get_mut(&key.target).unwrap();
            let sock = self.sockets.get_mut::<udp::Socket>(p.handle);
            for _ in 0..8 {
                if !sock.can_send() {
                    break;
                }
                match f.socket.recv(data) {
                    Ok(n) => {
                        f.last = now;
                        p.last = now;
                        self.stats.udp_responses += 1;
                        self.stats.last_success = Some(*key.target.ip());
                        self.stats.from_lan_bytes += n as u64;
                        if sock.send_slice(&data[..n], endpoint(key.client)).is_err() {
                            self.stats.dropped += 1;
                            break;
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) => {
                        self.stats.error(key.target, e);
                        failed.push(*key);
                        break;
                    }
                }
            }
        }
        for k in failed {
            self.udp.remove(&k);
        }
        self.ports.retain(|_, p| {
            if now.duration_since(p.last) >= UDP_IDLE {
                self.sockets.remove(p.handle);
                false
            } else {
                true
            }
        });
        self.poll_stack();
        if let Some(d) = self.discovery.as_mut() {
            d.tick(&mut self.device.tx, &mut self.stats);
        }
        while let Some((target, reply)) = self.echo.poll() {
            match reply {
                Some(p) => {
                    self.stats.echo_ok += 1;
                    self.stats.last_success = Some(target);
                    if self.device.tx.len() < OUT_LIMIT {
                        self.device.tx.push_back(p);
                    } else {
                        self.stats.dropped += 1;
                    }
                }
                None => self.stats.echo_failed += 1,
            }
        }
    }
}
mod discovery;
mod echo;

#[cfg(test)]
mod tests {
    use super::*;
    use std::{net::TcpListener, thread};
    struct Client {
        ip: Ipv4Addr,
        iface: Interface,
        device: IpDevice,
        sockets: SocketSet<'static>,
        origin: Instant,
    }
    impl Client {
        fn new(last: u8) -> Self {
            let ip = Ipv4Addr::new(192, 168, 10, last);
            let mut device = IpDevice::default();
            let mut cfg = Config::new(HardwareAddress::Ip);
            cfg.random_seed = u64::from(last);
            let mut iface = Interface::new(cfg, &mut device, StackInstant::from_millis(0));
            iface.update_ip_addrs(|ips| ips.push(IpCidr::new(IpAddress::Ipv4(ip), 24)).unwrap());
            iface
                .routes_mut()
                .add_default_ipv4_route(Ipv4Addr::new(192, 168, 10, 147))
                .unwrap();
            Self {
                ip,
                iface,
                device,
                sockets: SocketSet::new(vec![]),
                origin: Instant::now(),
            }
        }
        fn tcp(&mut self, target: SocketAddrV4) -> SocketHandle {
            let mut s = tcp::Socket::new(
                tcp::SocketBuffer::new(vec![0; 65536]),
                tcp::SocketBuffer::new(vec![0; 65536]),
            );
            s.connect(
                self.iface.context(),
                endpoint(target),
                endpoint(SocketAddrV4::new(self.ip, 32100)),
            )
            .unwrap();
            self.sockets.add(s)
        }
        fn udp(&mut self) -> SocketHandle {
            let b = || udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 16], vec![0; 65536]);
            let mut s = udp::Socket::new(b(), b());
            s.bind(endpoint(SocketAddrV4::new(self.ip, 32100))).unwrap();
            self.sockets.add(s)
        }
        fn pump(&mut self, g: &mut Gateway) {
            self.iface.poll(
                StackInstant::from_millis(self.origin.elapsed().as_millis() as i64),
                &mut self.device,
                &mut self.sockets,
            );
            while let Some(p) = self.device.tx.pop_front() {
                g.input(&p);
            }
        }
    }
    fn cycle(g: &mut Gateway, clients: &mut [Client]) {
        for c in clients.iter_mut() {
            c.pump(g);
        }
        g.tick();
        while let Some(p) = g.pop() {
            for c in clients.iter_mut() {
                if p[16..20] == c.ip.octets() {
                    c.device.rx.push_back(p);
                    break;
                }
            }
        }
        thread::sleep(Duration::from_millis(1));
    }
    fn addr(a: std::net::SocketAddr) -> SocketAddrV4 {
        match a {
            std::net::SocketAddr::V4(a) => a,
            _ => unreachable!(),
        }
    }
    #[test]
    fn actual_native_tcp_two_members_same_source_port_and_half_close() {
        let local = Ipv4Addr::LOCALHOST;
        let target_ip = if cfg!(windows) {
            local
        } else {
            Ipv4Addr::new(127, 0, 0, 2)
        };
        let listener = TcpListener::bind((target_ip, 0)).unwrap();
        let target = addr(listener.local_addr().unwrap());
        let server = thread::spawn(move || {
            let mut workers = vec![];
            for _ in 0..2 {
                let (mut s, peer) = listener.accept().unwrap();
                assert_eq!(peer.ip(), local);
                workers.push(thread::spawn(move || {
                    s.set_read_timeout(Some(Duration::from_secs(8))).unwrap();
                    let mut buf = Vec::new();
                    s.read_to_end(&mut buf).unwrap();
                    s.write_all(&buf).unwrap();
                    s.shutdown(Shutdown::Write).unwrap();
                }));
            }
            for w in workers {
                w.join().unwrap();
            }
        });
        let mut g = Gateway::new(local, 0, 1234).unwrap();
        let mut clients = [Client::new(253), Client::new(254)];
        let handles = [clients[0].tcp(target), clients[1].tcp(target)];
        let payload = [vec![0x17; 45000], vec![0xab; 54000]];
        let mut sent = [0; 2];
        let mut received = [Vec::new(), Vec::new()];
        let mut closed = [false; 2];
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(10) {
            cycle(&mut g, &mut clients);
            for i in 0..2 {
                let s = clients[i].sockets.get_mut::<tcp::Socket>(handles[i]);
                if s.can_send() && sent[i] < payload[i].len() {
                    sent[i] += s.send_slice(&payload[i][sent[i]..]).unwrap();
                }
                if sent[i] == payload[i].len() && !closed[i] {
                    s.close();
                    closed[i] = true;
                }
                if s.can_recv() {
                    s.recv(|b| (b.len(), received[i].extend_from_slice(b)))
                        .unwrap();
                }
            }
            if received == payload {
                break;
            }
        }
        assert_eq!(received[0].len(), payload[0].len(), "{:?}", g.stats());
        assert_eq!(received[1].len(), payload[1].len(), "{:?}", g.stats());
        assert_eq!(received, payload);
        assert_eq!(g.stats().tcp_connected, 2);
        server.join().unwrap();
        g.remove_client(clients[0].ip);
        assert!(!g.tcp.keys().any(|k| *k.client.ip() == clients[0].ip));
    }
    #[test]
    fn actual_native_udp_multi_member_and_fragmented_payload() {
        let local = Ipv4Addr::LOCALHOST;
        let target_ip = if cfg!(windows) {
            local
        } else {
            Ipv4Addr::new(127, 0, 0, 2)
        };
        let server = UdpSocket::bind((target_ip, 0)).unwrap();
        server.set_nonblocking(true).unwrap();
        let target = addr(server.local_addr().unwrap());
        let mut g = Gateway::new(local, 0, 42).unwrap();
        let mut clients = [Client::new(201), Client::new(202)];
        let handles = [clients[0].udp(), clients[1].udp()];
        let payloads = [vec![0xa7; 32], vec![0x29; 3000]];
        for i in 0..2 {
            clients[i]
                .sockets
                .get_mut::<udp::Socket>(handles[i])
                .send_slice(&payloads[i], endpoint(target))
                .unwrap();
        }
        let mut received = [false; 2];
        let mut native = [0u8; 65536];
        let mut peers = std::collections::HashSet::new();
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(6) {
            cycle(&mut g, &mut clients);
            while let Ok((n, peer)) = server.recv_from(&mut native) {
                assert_eq!(peer.ip(), local);
                peers.insert(peer);
                server.send_to(&native[..n], peer).unwrap();
            }
            for i in 0..2 {
                if let Ok((p, m)) = clients[i].sockets.get_mut::<udp::Socket>(handles[i]).recv() {
                    assert_eq!(v4(m.endpoint), target);
                    assert_eq!(p, payloads[i]);
                    received[i] = true;
                }
            }
            if received == [true, true] {
                break;
            }
        }
        assert_eq!(received, [true, true], "{:?}", g.stats());
        assert_eq!(peers.len(), 2);
        assert_eq!(g.stats().udp_responses, 2);
        g.remove_client(clients[0].ip);
        assert_eq!(g.udp.len(), 1);
    }
    #[test]
    fn closed_tcp_port_does_not_report_success() {
        let local = Ipv4Addr::LOCALHOST;
        // Reserve a port without listening. This rules out ephemeral-port reuse
        // causing a local self-connect on Windows.
        let unused = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)).unwrap();
        unused.bind(&SocketAddrV4::new(local, 0).into()).unwrap();
        let target = unused.local_addr().unwrap().as_socket_ipv4().unwrap();
        let mut g = Gateway::new(local, 0, 123).unwrap();
        let mut clients = [Client::new(253)];
        let h = clients[0].tcp(target);
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(5) {
            cycle(&mut g, &mut clients);
            assert_ne!(
                clients[0].sockets.get::<tcp::Socket>(h).state(),
                tcp::State::Established,
                "closed real port must never complete handshake"
            );
            if g.stats().failures > 0
                && clients[0].sockets.get::<tcp::Socket>(h).state() == tcp::State::Closed
            {
                break;
            }
        }
        assert_eq!(g.stats().tcp_connected, 0);
        assert!(g.stats().failures > 0, "{:?}", g.stats());
        assert_eq!(
            clients[0].sockets.get::<tcp::Socket>(h).state(),
            tcp::State::Closed
        );
    }
    #[cfg(windows)]
    #[test]
    fn actual_native_icmp_echo() {
        let local = Ipv4Addr::LOCALHOST;
        let mut g = Gateway::new(local, 0, 42).unwrap();
        let src = Ipv4Addr::new(192, 168, 10, 254);
        let mut p = vec![0; 28];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&28u16.to_be_bytes());
        p[8] = 64;
        p[9] = 1;
        p[12..16].copy_from_slice(&src.octets());
        p[16..20].copy_from_slice(&local.octets());
        p[20] = 8;
        p[24] = 7;
        p[25] = 9;
        let checksum = |p: &[u8]| -> u16 {
            let mut s = 0u32;
            for c in p.chunks(2) {
                s += u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)]) as u32;
            }
            while s >> 16 != 0 {
                s = (s & 65535) + (s >> 16);
            }
            !(s as u16)
        };
        let c = checksum(&p[..20]);
        p[10..12].copy_from_slice(&c.to_be_bytes());
        let c = checksum(&p[20..]);
        p[22..24].copy_from_slice(&c.to_be_bytes());
        g.input(&p);
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(4) {
            g.tick();
            if let Some(reply) = g.pop() {
                assert_eq!(&reply[12..16], &local.octets());
                assert_eq!(&reply[16..20], &src.octets());
                assert_eq!(reply[20], 0);
                assert_eq!(checksum(&reply[20..]), 0);
                assert_eq!(g.stats().echo_ok, 1);
                return;
            }
            thread::sleep(Duration::from_millis(10));
        }
        panic!("native ICMP failed: {:?}", g.stats());
    }
}
