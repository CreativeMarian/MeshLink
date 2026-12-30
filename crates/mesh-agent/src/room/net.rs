//! IPv4/IPv6 双 socket 同时打洞；IPv4 STUN 使用实际房间数据 socket 取得反射候选。
use super::wire::{endpoints, valid_endpoint};
use directlink::ice::stun::{new_txid, StunMessage, StunAttr, BINDING_RESPONSE};
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6, ToSocketAddrs, UdpSocket};
use std::time::{Duration, Instant};

pub struct UdpPair {
    v4: Option<UdpSocket>,
    v6: Option<UdpSocket>,
    hosts: Vec<SocketAddr>,
    servers: Vec<SocketAddrV4>,
    pending: HashMap<[u8;12],SocketAddrV4>,
    pending_since: Instant,
    mapped: HashMap<SocketAddrV4,SocketAddrV4>,
}
impl UdpPair {
    pub fn bind(mut servers:Vec<SocketAddrV4>, public:bool, loopback:bool)->io::Result<Self>{
        let v4=UdpSocket::bind("0.0.0.0:0").ok();
        let v6=(||->io::Result<UdpSocket>{
            let s=socket2::Socket::new(socket2::Domain::IPV6,socket2::Type::DGRAM,Some(socket2::Protocol::UDP))?;
            s.set_only_v6(true)?;
            s.bind(&SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED,0,0,0)).into())?;
            Ok(s.into())
        })().ok();
        if v4.is_none()&&v6.is_none(){return Err(io::Error::new(io::ErrorKind::AddrNotAvailable,"无法创建房间 UDP socket"));}
        for s in [&v4,&v6].into_iter().flatten(){s.set_nonblocking(true)?;}
        let p4=v4.as_ref().and_then(|s|s.local_addr().ok()).map(|a|a.port());
        let p6=v6.as_ref().and_then(|s|s.local_addr().ok()).map(|a|a.port());
        let mut hosts=Vec::new();
        if loopback { if let Some(p)=p4{hosts.push(SocketAddr::new(Ipv4Addr::LOCALHOST.into(),p));} if let Some(p)=p6{hosts.push(SocketAddr::new(Ipv6Addr::LOCALHOST.into(),p));} }
        if let Ok(ifaces)=local_ip_address::list_afinet_netifas(){
            for (name,ip) in ifaces{
                let name=name.to_lowercase();
                if name.contains("meshlink")||name.contains("wintun")||name.contains("loopback")||ip.is_loopback(){continue;}
                let port=if ip.is_ipv6(){p6}else{p4};
                if let Some(p)=port{
                    let a=SocketAddr::new(ip,p);
                    if valid_endpoint(&a) && !hosts.contains(&a){hosts.push(a);}
                }
            }
        }
        // 优先全球可路由 IPv6，其次 ULA；IPv4 host 与 srflx 单独保留名额。
        hosts.sort_by_key(|a| match a.ip(){IpAddr::V6(v) if (v.segments()[0]&0xe000)==0x2000=>0,IpAddr::V6(_)=>1,IpAddr::V4(_)=>2});
        if public && servers.is_empty() {
            for name in ["stun.l.google.com:19302","stun.cloudflare.com:3478"]{
                if let Ok(addrs)=name.to_socket_addrs(){if let Some(SocketAddr::V4(a))=addrs.filter(|a|a.is_ipv4()).next(){servers.push(a);}}
            }
        }
        servers.truncate(4);
        let mut this=Self{v4,v6,hosts,servers,pending:HashMap::new(),pending_since:Instant::now(),mapped:HashMap::new()};
        this.refresh_stun();
        // 初次 gathering 在房间工作线程运行，不阻塞 GUI。
        let deadline=Instant::now()+Duration::from_millis(1200);
        while !this.pending.is_empty() && Instant::now()<deadline {
            for (from,bytes) in this.receive(32){this.handle_stun(from,&bytes);}
            std::thread::sleep(Duration::from_millis(5));
        }
        Ok(this)
    }
    pub fn has_v6(&self)->bool{self.v6.is_some()&&self.hosts.iter().any(SocketAddr::is_ipv6)}
    pub fn candidates(&self)->Vec<SocketAddr>{
        let mut out:Vec<_>=self.hosts.iter().filter(|a|a.is_ipv6()).take(4).copied().collect();
        out.extend(self.mapped.values().take(4).copied().map(SocketAddr::V4));
        out.extend(self.hosts.iter().filter(|a|a.is_ipv4()).take(4).copied());
        endpoints(out)
    }
    pub fn expire_stun(&mut self){
        if self.pending_since.elapsed()>=Duration::from_secs(2) {
            for (_,server) in self.pending.drain(){self.mapped.remove(&server);}
        }
    }
    pub fn refresh_stun(&mut self){
        self.expire_stun();self.pending.clear();self.pending_since=Instant::now();
        for addr in self.servers.clone() {
            let txid=new_txid();
            let req=StunMessage::binding_request(txid).encode();
            if self.send(SocketAddr::V4(addr),&req).is_ok(){self.pending.insert(txid,addr);}
        }
    }
    pub fn handle_stun(&mut self,from:SocketAddr,bytes:&[u8])->bool{
        let Ok(msg)=StunMessage::decode(bytes) else {return false;};
        if msg.msg_type==BINDING_RESPONSE{
            if let Some(server)=self.pending.get(&msg.txid).copied(){
                if from==SocketAddr::V4(server){
                    self.pending.remove(&msg.txid);
                    if let Some(mapped)=msg.get_xor_mapped().or_else(||msg.attrs.iter().find_map(|a|if let StunAttr::Mapped(m)=a{Some(*m)}else{None})){
                        if valid_endpoint(&SocketAddr::V4(mapped)){self.mapped.insert(server,mapped);}
                    }
                }
            }
        }
        true
    }
    pub fn send(&self,to:SocketAddr,data:&[u8])->io::Result<usize>{
        let socket=if to.is_ipv6(){self.v6.as_ref()}else{self.v4.as_ref()};
        socket.ok_or_else(||io::Error::new(io::ErrorKind::AddrNotAvailable,"地址族不可用"))?.send_to(data,to)
    }
    pub fn send_all(&self,targets:&[SocketAddr],data:&[u8],v6_only:bool){
        for &a in targets.iter().filter(|a|!v6_only||a.is_ipv6()){
            if valid_endpoint(&a){let _=self.send(a,data);}
        }
    }
    pub fn receive(&self,per_socket:usize)->Vec<(SocketAddr,Vec<u8>)>{
        let mut out=Vec::new();let mut buf=[0u8;65507];
        for s in [&self.v6,&self.v4].into_iter().flatten(){
            for _ in 0..per_socket{
                match s.recv_from(&mut buf){Ok((n,from))=>out.push((from,buf[..n].to_vec())),Err(_)=>break,}
            }
        }
        out
    }
}
