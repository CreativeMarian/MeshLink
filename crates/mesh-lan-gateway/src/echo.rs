//! Echo requests use actual OS ICMP. No synthetic success for an unreachable VM.
use std::{
    collections::HashMap,
    net::Ipv4Addr,
    sync::mpsc::{self, Receiver, SyncSender, TryRecvError},
    thread,
};
fn checksum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    for c in data.chunks(2) {
        sum += u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)]) as u32;
    }
    while sum >> 16 != 0 {
        sum = (sum & 65535) + (sum >> 16);
    }
    !(sum as u16)
}
struct Job {
    client: Ipv4Addr,
    target: Ipv4Addr,
    generation: u64,
    packet: Vec<u8>,
}
pub(super) struct Worker {
    tx: SyncSender<Job>,
    rx: Receiver<(Ipv4Addr, Ipv4Addr, u64, Option<Vec<u8>>)>,
    generations: HashMap<Ipv4Addr, u64>,
}
impl Worker {
    pub fn new(source: Ipv4Addr) -> Self {
        let (tx, jobs) = mpsc::sync_channel::<Job>(16);
        let (done, rx) = mpsc::sync_channel(16);
        thread::spawn(move || {
            while let Ok(job) = jobs.recv() {
                let reply = echo(source, job.target, &job.packet).then(|| reply(&job.packet));
                if done
                    .send((job.client, job.target, job.generation, reply))
                    .is_err()
                {
                    break;
                }
            }
        });
        Self {
            tx,
            rx,
            generations: HashMap::new(),
        }
    }
    pub fn request(&mut self, p: &[u8]) -> bool {
        let h = (p[0] & 15) as usize * 4;
        if p.len() < h + 8
            || u16::from_be_bytes([p[6], p[7]]) & 0x3fff != 0
            || p[h] != 8
            || p[h + 1] != 0
            || checksum(&p[h..]) != 0
            || p.len() > 1280
        {
            return false;
        }
        let client = Ipv4Addr::new(p[12], p[13], p[14], p[15]);
        let target = Ipv4Addr::new(p[16], p[17], p[18], p[19]);
        let generation = *self.generations.entry(client).or_default();
        self.tx
            .try_send(Job {
                client,
                target,
                generation,
                packet: p.to_vec(),
            })
            .is_ok()
    }
    pub fn remove_client(&mut self, client: Ipv4Addr) {
        let g = self.generations.entry(client).or_default();
        *g = g.wrapping_add(1);
    }
    pub fn poll(&mut self) -> Option<(Ipv4Addr, Option<Vec<u8>>)> {
        loop {
            match self.rx.try_recv() {
                Ok((client, target, g, reply)) => {
                    if self.generations.get(&client) == Some(&g) {
                        return Some((target, reply));
                    }
                }
                Err(TryRecvError::Empty | TryRecvError::Disconnected) => return None,
            }
        }
    }
}
fn reply(p: &[u8]) -> Vec<u8> {
    let mut r = p.to_vec();
    let h = (r[0] & 15) as usize * 4;
    r[12..16].copy_from_slice(&p[16..20]);
    r[16..20].copy_from_slice(&p[12..16]);
    r[8] = 64;
    r[10..12].fill(0);
    let c = checksum(&r[..h]);
    r[10..12].copy_from_slice(&c.to_be_bytes());
    r[h] = 0;
    r[h + 2..h + 4].fill(0);
    let c = checksum(&r[h..]);
    r[h + 2..h + 4].copy_from_slice(&c.to_be_bytes());
    r
}
#[cfg(windows)]
fn echo(source: Ipv4Addr, target: Ipv4Addr, packet: &[u8]) -> bool {
    use std::ffi::c_void;
    #[link(name = "iphlpapi")]
    extern "system" {
        fn IcmpCreateFile() -> *mut c_void;
        fn IcmpCloseHandle(handle: *mut c_void) -> i32;
        fn IcmpSendEcho2Ex(
            handle: *mut c_void,
            event: *mut c_void,
            apc: *mut c_void,
            context: *mut c_void,
            src: u32,
            dst: u32,
            data: *const c_void,
            size: u16,
            options: *const c_void,
            reply: *mut c_void,
            reply_size: u32,
            timeout: u32,
        ) -> u32;
    }
    let h = (packet[0] & 15) as usize * 4;
    let data = &packet[h + 8..];
    let mut buffer = vec![0u64; (data.len() + 256).div_ceil(8)];
    unsafe {
        let handle = IcmpCreateFile();
        if handle as isize == -1 || handle.is_null() {
            return false;
        }
        let count = IcmpSendEcho2Ex(
            handle,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            u32::from_ne_bytes(source.octets()),
            u32::from_ne_bytes(target.octets()),
            data.as_ptr().cast(),
            data.len() as u16,
            std::ptr::null(),
            buffer.as_mut_ptr().cast(),
            (buffer.len() * 8) as u32,
            1200,
        );
        IcmpCloseHandle(handle);
        let bytes = buffer[0].to_ne_bytes();
        count > 0
            && bytes[..4] == target.octets()
            && u32::from_ne_bytes(bytes[4..8].try_into().unwrap()) == 0
    }
}
#[cfg(not(windows))]
fn echo(_: Ipv4Addr, _: Ipv4Addr, _: &[u8]) -> bool {
    false
}
