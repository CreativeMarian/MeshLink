//! IPv4/IPv6 双 socket 同时打洞；IPv4 STUN 使用实际房间数据 socket 取得反射候选。
use super::wire::{endpoints, valid_endpoint};
use super::{network_guard::UplinkPolicy,Trace};
use std::cell::RefCell;
use directlink::ice::stun::{new_txid, StunMessage, StunAttr, BINDING_RESPONSE};
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6, ToSocketAddrs, UdpSocket};
use std::time::{Duration, Instant};

#[derive(Default,Debug)]
struct Traffic{sent_v4:u64,sent_v6:u64,rx_v4:u64,rx_v6:u64,send_errors:u64,receive_errors:u64,excluded:u64,last_error:Option<String>}
#[cfg(windows)]
pub(super) fn pin_socket(socket:&UdpSocket,index:u32,v6:bool)->io::Result<()>{
    use std::os::windows::io::AsRawSocket;
    #[link(name="Ws2_32")]
    extern "system"{
        fn setsockopt(s:usize,level:i32,optname:i32,optval:*const u8,optlen:i32)->i32;
        fn WSAGetLastError()->i32;
    }
    // Winsock IP_UNICAST_IF / IPV6_UNICAST_IF = 31; IPv4 index uses network
    // byte order, IPv6 uses host byte order. This is socket-scoped, not a route write.
    let value=if v6{index}else{index.to_be()};
    let result=unsafe{setsockopt(socket.as_raw_socket() as usize,if v6{41}else{0},31,(&value as *const u32).cast(),4)};
    if result==0{Ok(())}else{Err(io::Error::from_raw_os_error(unsafe{WSAGetLastError()}))}
}
#[cfg(not(windows))]
pub(super) fn pin_socket(_socket:&UdpSocket,_index:u32,_v6:bool)->io::Result<()>{Err(io::Error::new(io::ErrorKind::Unsupported,"Windows only"))}

pub struct UdpPair {
    v4: Option<UdpSocket>,
    v6: Option<UdpSocket>,
    hosts: Vec<SocketAddr>,
    loopback:bool,
    room_networks:Vec<(Ipv4Addr,u8)>,
    policy:Option<UplinkPolicy>,
    traffic:RefCell<Traffic>,
    #[cfg(test)] faults:Option<std::sync::Arc<std::sync::atomic::AtomicU8>>,
    servers: Vec<SocketAddrV4>,
    pending: HashMap<[u8;12],SocketAddrV4>,
    pending_since: Instant,
    mapped: HashMap<SocketAddrV4,SocketAddrV4>,
}
impl UdpPair {
    #[cfg(test)]
    pub fn bind(servers:Vec<SocketAddrV4>, public:bool, loopback:bool)->io::Result<Self>{
        Self::bind_with_policy(servers,public,loopback,None,None)
    }
    pub fn bind_with_policy(mut servers:Vec<SocketAddrV4>,public:bool,loopback:bool,policy:Option<&UplinkPolicy>,trace:Option<&Trace>)->io::Result<Self>{
        let bind_family=|v6:bool|->io::Result<UdpSocket>{
            let socket=if v6{
                let s=socket2::Socket::new(socket2::Domain::IPV6,socket2::Type::DGRAM,Some(socket2::Protocol::UDP))?;
                s.set_only_v6(true)?;
                s.bind(&SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED,0,0,0)).into())?;
                s.into()
            }else{UdpSocket::bind("0.0.0.0:0")?};
            if let Some(p)=policy.filter(|p|p.pin){
                let index=(if v6{p.v6}else{p.v4}).ok_or_else(||io::Error::new(io::ErrorKind::AddrNotAvailable,"没有该地址族的非 TUN 默认出口"))?;
                pin_socket(&socket,index,v6)?;
            }
            socket.set_nonblocking(true)?;
            Ok(socket)
        };
        let v4=bind_family(false);
        let v6=bind_family(true);
        if let Some(t)=trace{
            for (family,res) in [("IPv4",&v4),("IPv6",&v6)]{
                match res{
                    Ok(s)=>t.info("UDP_BIND",format!("{family} UDP 绑定 {:?}，非 TUN 出口绑定={}",s.local_addr().ok(),policy.is_some_and(|p|p.pin))),
                    Err(e)=>t.warn("UDP_BIND_FAILED",format!("{family}: {e}")),
                }
            }
        }
        let v4=v4.ok();let v6=v6.ok();
        if v4.is_none()&&v6.is_none(){return Err(io::Error::new(io::ErrorKind::AddrNotAvailable,"无法建立房间 UDP socket；查看 UDP_BIND_FAILED 和代理出口检测日志"));}
        if public && servers.is_empty() {
            for name in ["stun.l.google.com:19302","stun.cloudflare.com:3478"]{
                if let Ok(addrs)=name.to_socket_addrs(){if let Some(SocketAddr::V4(a))=addrs.filter(|a|a.is_ipv4()).next(){servers.push(a);}}
            }
        }
        servers.truncate(4);
        let mut this=Self{v4,v6,hosts:vec![],loopback,room_networks:vec![],policy:policy.cloned(),traffic:RefCell::new(Traffic::default()),#[cfg(test)] faults:None,servers,pending:HashMap::new(),pending_since:Instant::now(),mapped:HashMap::new()};
        this.refresh_interfaces();this.refresh_stun();
        // 初次 gathering 在房间工作线程运行，不阻塞 GUI。
        let deadline=Instant::now()+Duration::from_millis(1200);
        while !this.pending.is_empty() && Instant::now()<deadline {
            for (from,bytes) in this.receive(32){this.handle_stun(from,&bytes);}
            std::thread::sleep(Duration::from_millis(5));
        }
        Ok(this)
    }
    #[cfg(test)]
    pub fn set_faults(&mut self,flags:std::sync::Arc<std::sync::atomic::AtomicU8>){self.faults=Some(flags);}
    #[cfg(test)]
    fn blocked(&self,v6:bool)->bool{
        let f=self.faults.as_ref().map(|x|x.load(std::sync::atomic::Ordering::Acquire)).unwrap_or(0);
        (f & (if v6{2}else{1}))!=0
    }
    pub fn exclude_room_network(&mut self,subnet:Ipv4Addr,prefix:u8){
        if !self.room_networks.contains(&(subnet,prefix)){self.room_networks.push((subnet,prefix));}
        self.refresh_interfaces();
    }
    fn excluded(&self,addr:SocketAddr)->bool{
        matches!(addr.ip(),IpAddr::V4(ip) if self.room_networks.iter().any(|&(net,prefix)|super::wire::same_net(ip,net,prefix)))
    }
    pub fn refresh_interfaces(&mut self){
        let p4=self.v4.as_ref().and_then(|s|s.local_addr().ok()).map(|a|a.port());
        let p6=self.v6.as_ref().and_then(|s|s.local_addr().ok()).map(|a|a.port());
        let mut hosts=Vec::new();
        if self.loopback{
            if let Some(p)=p4{hosts.push(SocketAddr::new(Ipv4Addr::LOCALHOST.into(),p));}
            if let Some(p)=p6{hosts.push(SocketAddr::new(Ipv6Addr::LOCALHOST.into(),p));}
        }else if self.policy.as_ref().is_some_and(|p|p.pin){
            // Use only addresses belonging to the selected physical uplinks.
            for &ip in &self.policy.as_ref().unwrap().allowed{
                if let Some(port)=if ip.is_ipv6(){p6}else{p4}{
                    let a=SocketAddr::new(ip,port);
                    if valid_endpoint(&a)&&!self.excluded(a)&&!hosts.contains(&a){hosts.push(a);}
                }
            }
        }else if let Ok(ifaces)=local_ip_address::list_afinet_netifas(){
            for (name,ip) in ifaces{
                let name=name.to_lowercase();
                if self.policy.as_ref().is_some_and(|p|p.excluded.contains(&ip)){continue;}
                if name.contains("meshlink")||name.contains("wintun")||name.contains("loopback")||["v2ray","sing-box","mihomo","clash"].iter().any(|s|name.contains(s))||ip.is_loopback(){continue;}
                // Do not feed the room's own overlay subnet back into its UDP transport.
                if matches!(ip,IpAddr::V4(v) if self.room_networks.iter().any(|&(net,prefix)|super::wire::same_net(v,net,prefix))){continue;}
                if let Some(port)=if ip.is_ipv6(){p6}else{p4}{
                    let a=SocketAddr::new(ip,port);
                    if valid_endpoint(&a)&&!hosts.contains(&a){hosts.push(a);}
                }
            }
        }else{return;}
        hosts.sort_by_key(|a|match a.ip(){IpAddr::V6(v) if (v.segments()[0]&0xe000)==0x2000=>0,IpAddr::V6(_)=>1,IpAddr::V4(_)=>2});
        self.hosts=hosts;
    }
    pub fn has_v6(&self)->bool{self.v6.is_some()&&self.hosts.iter().any(SocketAddr::is_ipv6)}
    pub fn candidates(&self)->Vec<SocketAddr>{
        let mut out:Vec<_>=self.hosts.iter().filter(|a|a.is_ipv6()).take(4).copied().collect();
        let mut mapped:Vec<_>=self.mapped.values().copied().collect();mapped.sort();mapped.dedup();
        out.extend(mapped.into_iter().take(4).map(SocketAddr::V4));
        out.extend(self.hosts.iter().filter(|a|a.is_ipv4()).take(4).copied());
        endpoints(out.into_iter().filter(|a|!self.excluded(*a)).collect())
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
            if self.send(SocketAddr::V4(addr),&req).is_ok(){self.pending.insert(txid,addr);}else{self.mapped.remove(&addr);}
        }
    }
    pub fn handle_stun(&mut self,from:SocketAddr,bytes:&[u8])->bool{
        let Ok(msg)=StunMessage::decode(bytes) else {return false;};
        if msg.msg_type==BINDING_RESPONSE{
            if let Some(server)=self.pending.get(&msg.txid).copied(){
                if from==SocketAddr::V4(server){
                    self.pending.remove(&msg.txid);
                    self.mapped.remove(&server);
                    if let Some(mapped)=msg.get_xor_mapped().or_else(||msg.attrs.iter().find_map(|a|if let StunAttr::Mapped(m)=a{Some(*m)}else{None})){
                        if valid_endpoint(&SocketAddr::V4(mapped)){self.mapped.insert(server,mapped);}
                    }
                }
            }
        }
        true
    }
    pub fn diagnostic(&self)->String{
        let mut mapped:Vec<_>=self.mapped.iter().map(|(server,addr)|format!("{server} → {addr}")).collect();mapped.sort();
        let c=self.candidates();
        let global6=c.iter().any(|a|matches!(a.ip(),IpAddr::V6(ip) if ip.segments()[0]&0xe000==0x2000));
        let distinct=self.mapped.values().collect::<std::collections::HashSet<_>>().len();
        let traffic=self.traffic.borrow();
        format!("本地候选={:?}；STUN 服务器={:?} 映射={:?} 待响应={}；全局 IPv6 候选={}；STUN 映射端点差异={}（多映射仅提示可能受 NAT 限制）；UDP 成功发送 v4/v6={}/{} 收到 v4/v6={}/{} 发送错误={} 接收错误={} 路由排除={} 最近错误={:?}",
            c,self.servers,mapped,self.pending.len(),global6,distinct,traffic.sent_v4,traffic.sent_v6,traffic.rx_v4,traffic.rx_v6,traffic.send_errors,traffic.receive_errors,traffic.excluded,traffic.last_error)
    }
    pub fn send(&self,to:SocketAddr,data:&[u8])->io::Result<usize>{
        let result=(||{
            if self.excluded(to){return Err(io::Error::new(io::ErrorKind::InvalidInput,"底层 UDP 端点与虚拟网段冲突"));}
            #[cfg(test)] if self.blocked(to.is_ipv6()){return Err(io::Error::new(io::ErrorKind::NetworkUnreachable,"simulated family outage"));}
            let socket=if to.is_ipv6(){self.v6.as_ref()}else{self.v4.as_ref()};
            socket.ok_or_else(||io::Error::new(io::ErrorKind::AddrNotAvailable,"地址族不可用"))?.send_to(data,to)
        })();
        let mut stats=self.traffic.borrow_mut();
        match &result{
            Ok(_)=>if to.is_ipv6(){stats.sent_v6+=1;}else{stats.sent_v4+=1;},
            Err(e)=>{stats.send_errors+=1;stats.last_error=Some(format!("{to}: {e}"));}
        }
        result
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
                match s.recv_from(&mut buf){
                    Ok((n,from))=>{
                        if self.excluded(from){self.traffic.borrow_mut().excluded+=1;continue;}
                        #[cfg(test)] if self.blocked(from.is_ipv6()){continue;}
                        let mut stats=self.traffic.borrow_mut();if from.is_ipv6(){stats.rx_v6+=1;}else{stats.rx_v4+=1;}drop(stats);
                        out.push((from,buf[..n].to_vec()));
                    }
                    Err(e)=>{if e.kind()!=io::ErrorKind::WouldBlock{let mut stats=self.traffic.borrow_mut();stats.receive_errors+=1;stats.last_error=Some(e.to_string());}break;},
                }
            }
        }
        out
    }
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn overlay_endpoint_cannot_reenter_udp_tunnel(){
        let mut net=UdpPair::bind(vec![],false,true).unwrap();
        net.exclude_room_network(Ipv4Addr::new(127,0,0,0),8);
        net.exclude_room_network(Ipv4Addr::new(192,168,10,155),32);
        assert!(net.excluded("192.168.10.155:12345".parse().unwrap()));
        assert!(!net.excluded("192.168.10.156:12345".parse().unwrap()));
        let dest:SocketAddr="127.0.0.1:12345".parse().unwrap();
        assert_eq!(net.send(dest,b"test").unwrap_err().kind(),io::ErrorKind::InvalidInput);
        assert!(net.candidates().iter().all(|a|!a.is_ipv4()));
    }

    #[test]
    fn stun_failure_or_empty_response_invalidates_old_mapping(){
        let mut net=UdpPair::bind(vec![],false,true).unwrap();
        let server:SocketAddrV4="127.0.0.1:12345".parse().unwrap();
        let mapped:SocketAddrV4="203.0.113.8:4567".parse().unwrap();
        net.mapped.insert(server,mapped);
        let txid=[4;12];
        net.pending.insert(txid,server);
        let response=StunMessage{msg_type:BINDING_RESPONSE,txid,attrs:vec![]}.encode();
        assert!(net.handle_stun(SocketAddr::V4(server),&response));
        assert!(!net.mapped.contains_key(&server));
        net.mapped.insert(server,mapped);
        net.servers.push(server);
        net.exclude_room_network(Ipv4Addr::LOCALHOST,32);
        net.refresh_stun();
        assert!(!net.mapped.contains_key(&server));
        assert!(!valid_endpoint(&"[::ffff:192.168.1.1]:1234".parse().unwrap()));
    }
}
