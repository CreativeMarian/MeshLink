//! IPv4/IPv6 双 socket 同时打洞；双栈 STUN 使用实际房间数据 socket 取得反射候选。
use super::wire::{endpoints, usable_endpoint};
use super::{network_guard::UplinkPolicy,Trace,portmap};
use crate::relay;
use std::cell::RefCell;
use directlink::ice::stun::{new_txid, StunMessage, BINDING_RESPONSE};
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6, ToSocketAddrs, UdpSocket};
use std::time::{Duration, Instant};

#[derive(Default,Debug)]
struct Traffic{transport:TransportStats,sent_v4:u64,sent_v6:u64,rx_v4:u64,rx_v6:u64,peer_rx_v4:u64,peer_rx_v6:u64,relay_rx:u64,send_errors:u64,receive_errors:u64,excluded:u64,last_error:Option<String>}
#[derive(Clone,Copy)]
struct PendingStun { server:SocketAddr, started:Instant, next:Instant, attempts:u8 }
const STUN_DEADLINE:Duration=Duration::from_secs(3);
#[cfg(windows)]
pub(super) fn pin_socket<S:std::os::windows::io::AsRawSocket+?Sized>(socket:&S,index:u32,v6:bool)->io::Result<()>{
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
pub(super) fn pin_socket<S:?Sized>(_socket:&S,_index:u32,_v6:bool)->io::Result<()>{Err(io::Error::new(io::ErrorKind::Unsupported,"Windows only"))}

#[derive(Debug,Default,Clone,serde::Serialize)]
pub struct TransportStats {
    pub direct_tx_bytes:u64, pub direct_rx_bytes:u64,
    pub relay_tx_bytes:u64, pub relay_rx_bytes:u64,
    pub relay_send_errors:u64,
}
pub struct UdpPair {
    relay:Option<relay::Client>,
    mapping:Option<portmap::Worker>,
    mapping_enabled:bool,
    v4: Option<UdpSocket>,
    v6: Option<UdpSocket>,
    hosts: Vec<SocketAddr>,
    loopback:bool,
    room_networks:Vec<(Ipv4Addr,u8)>,
    policy:Option<UplinkPolicy>,
    traffic:RefCell<Traffic>,
    #[cfg(test)] faults:Option<std::sync::Arc<std::sync::atomic::AtomicU8>>,
    servers: Vec<SocketAddr>,
    pending: HashMap<[u8;12],PendingStun>,
    mapped: HashMap<SocketAddr,SocketAddr>,
    stun_timeouts:u64,
    stun_responses:u64,
}
impl UdpPair {
    #[cfg(test)]
    pub fn bind(servers:Vec<SocketAddrV4>, public:bool, loopback:bool)->io::Result<Self>{
        Self::bind_with_policy(servers,public,loopback,None,None,false)
    }
    pub fn bind_with_policy(servers:Vec<SocketAddrV4>,public:bool,loopback:bool,policy:Option<&UplinkPolicy>,trace:Option<&Trace>,allow_relay:bool)->io::Result<Self>{
        let bind_family=|v6:bool|->io::Result<UdpSocket>{
            let socket=if v6{
                let s=socket2::Socket::new(socket2::Domain::IPV6,socket2::Type::DGRAM,Some(socket2::Protocol::UDP))?;
                s.set_only_v6(true)?;
                s.bind(&SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED,0,0,0)).into())?;
                s.into()
            }else{UdpSocket::bind("0.0.0.0:0")?};
            if let Some(p)=policy{
                let index=if v6{p.v6}else{p.v4};
                if let Some(index)=index{pin_socket(&socket,index,v6)?;}
                else if p.pin{return Err(io::Error::new(io::ErrorKind::AddrNotAvailable,"没有该地址族的非 TUN 默认出口"));}
            }
            socket.set_nonblocking(true)?;
            Ok(socket)
        };
        let v4=bind_family(false);
        let v6=bind_family(true);
        if let Some(t)=trace{
            for (family,res) in [("IPv4",&v4),("IPv6",&v6)]{
                match res{
                    Ok(s)=>t.info("UDP_BIND",format!("{family} UDP 绑定 {:?}，出口接口 {:?}",s.local_addr().ok(),policy.and_then(|p|if family=="IPv6"{p.v6}else{p.v4}))),
                    Err(e)=>t.warn("UDP_BIND_FAILED",format!("{family}: {e}")),
                }
            }
        }
        let v4=v4.ok();let v6=v6.ok();
        if v4.is_none()&&v6.is_none()&&!allow_relay{return Err(io::Error::new(io::ErrorKind::AddrNotAvailable,"无法建立房间 UDP socket；查看 UDP_BIND_FAILED 和代理出口检测日志"));}
        let mut servers:Vec<SocketAddr>=endpoints(servers.into_iter().map(SocketAddr::V4).collect()).into_iter().take(if public{2}else{4}).collect();
        // Keep ranked IPv4 services and fill the remaining slots by provider;
        // discover IPv6 endpoints as well instead of assuming a global address is reachable.
        if public {
            for name in ["stun.cloudflare.com:3478","stun.l.google.com:19302","stun1.l.google.com:19302","stun2.l.google.com:19302"]{
                if let Ok(addrs)=name.to_socket_addrs(){
                    let addrs=addrs.collect::<Vec<_>>();
                    for (is_v6,max) in [(false,4),(true,2)]{
                        if servers.iter().filter(|a|a.is_ipv6()==is_v6).count()>=max{continue;}
                        if let Some(a)=addrs.iter().find(|a|a.is_ipv6()==is_v6&&!servers.contains(a)).copied(){servers.push(a);}
                    }
                }
            }
            // Some proxy DNS servers suppress AAAA. These last-observed public
            // STUN endpoints are probes only, never advertised as peer addresses.
            // DNS results always win; actual responses determine reachability.
            if v6.is_some()&&!servers.iter().any(SocketAddr::is_ipv6){
                for fallback in ["[2606:4700:49::]:3478","[2001:4860:4864:5:8000::1]:19302"]{
                    if let Ok(a)=fallback.parse(){servers.push(a);}
                }
                if let Some(t)=trace{t.warn("STUN_IPV6_DNS_FALLBACK","DNS 未返回 IPv6 STUN 地址，尝试最近实测过的备用地址；仅验证真实响应");}
            }
        }
        servers.retain(|a|if a.is_ipv6(){v6.is_some()}else{v4.is_some()});
        let mut this=Self{relay:None,mapping:None,mapping_enabled:false,v4,v6,hosts:vec![],loopback,room_networks:vec![],policy:policy.cloned(),traffic:RefCell::new(Traffic::default()),#[cfg(test)] faults:None,servers,pending:HashMap::new(),mapped:HashMap::new(),stun_timeouts:0,stun_responses:0};
        this.refresh_interfaces();this.refresh_stun();
        // 初次 gathering 在房间工作线程运行，不阻塞 GUI。
        let deadline=Instant::now()+STUN_DEADLINE;
        while !this.pending.is_empty() && Instant::now()<deadline {
            for (from,bytes) in this.receive(32){this.handle_stun(from,&bytes);}
            this.expire_stun();
            std::thread::sleep(Duration::from_millis(5));
        }
        this.expire_stun();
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
        }else if let Some(policy)=&self.policy{
            // The Windows snapshot knows adapter state and default route indexes.
            // Avoid virtual switches and disconnected adapters with plausible-looking addresses.
            for &ip in &policy.allowed{
                if let Some(port)=if ip.is_ipv6(){p6}else{p4}{
                    let a=SocketAddr::new(ip,port);
                    if usable_endpoint(&a)&&!policy.excluded.contains(&ip)&&!self.excluded(a)&&!hosts.contains(&a){hosts.push(a);}
                }
            }
        }else if let Ok(ifaces)=local_ip_address::list_afinet_netifas(){
            for (name,ip) in ifaces{
                let name=name.to_lowercase();
                if name.contains("meshlink")||name.contains("loopback")||super::network_guard::proxy_adapter_name(&name)||ip.is_loopback(){continue;}
                // Do not feed the room's own overlay subnet back into its UDP transport.
                if matches!(ip,IpAddr::V4(v) if self.room_networks.iter().any(|&(net,prefix)|super::wire::same_net(v,net,prefix))){continue;}
                if let Some(port)=if ip.is_ipv6(){p6}else{p4}{
                    let a=SocketAddr::new(ip,port);
                    if usable_endpoint(&a)&&!hosts.contains(&a){hosts.push(a);}
                }
            }
        }else{return;}
        hosts.sort_by_key(|a|match a.ip(){IpAddr::V6(v) if (v.segments()[0]&0xe000)==0x2000=>0,IpAddr::V6(_)=>1,IpAddr::V4(_)=>2});
        self.hosts=hosts;
    }
    pub fn start_mapping(&mut self,enabled:bool,trace:&Trace){
        self.mapping_enabled=enabled;
        if enabled{if let (Some(policy),Some(socket))=(&self.policy,&self.v4){if let Ok(a)=socket.local_addr(){self.mapping=portmap::Worker::start(policy,a.port(),trace.clone());}}}
        trace.info("PORT_MAPPING_START",self.mapping_status());
    }
    pub fn mapping_status(&self)->String{self.mapping.as_ref().map(|m|m.status()).unwrap_or_else(||if self.mapping_enabled{"未检测到可用 IPv4 网关".into()}else{"已关闭".into()})}
    pub fn start_relay(&mut self,address:&str,secret:[u8;32],id:&str,trace:&Trace){
        trace.info("RELAY_START",format!("已启用备用加密中继 {address}"));
        self.relay=Some(relay::Client::start(address.into(),secret,id));
    }
    pub fn relay_enabled(&self)->bool{self.relay.is_some()}
    pub fn relay_online(&self)->bool{self.relay.as_ref().is_some_and(|r|r.online())}
    pub fn relay_error(&self)->Option<String>{self.relay.as_ref().and_then(|r|r.last_error())}
    pub fn ipv6_stun_verified(&self)->bool{self.mapped.values().any(SocketAddr::is_ipv6)}
    pub fn nat_v4_mappings(&self)->usize{self.mapped.values().filter(|a|a.is_ipv4()).collect::<std::collections::HashSet<_>>().len()}
    pub fn has_v6(&self)->bool{self.v6.is_some()&&self.candidates().iter().any(|a|a.is_ipv6()&&!relay::is_relay(*a))}
    pub fn candidates(&self)->Vec<SocketAddr>{
        // Prefer IPv6 addresses actually reflected by STUN over unverified IPv6
        // privacy addresses; leave independent IPv4 and LAN candidate slots.
        let mut mapped:Vec<_>=self.mapped.values().copied().collect();mapped.sort();mapped.dedup();
        let mut v6:Vec<_>=mapped.iter().filter(|a|a.is_ipv6()).copied().collect();
        v6.extend(self.hosts.iter().filter(|a|a.is_ipv6()).copied());v6=endpoints(v6);
        let mut out=Vec::new();
        // Keep relay and explicit router mapping inside the bounded candidate list.
        if let Some(r)=&self.relay{out.push(r.own());}
        if let Some(a)=self.mapping.as_ref().and_then(|m|m.candidate()){out.push(a);}
        out.extend(v6.into_iter().take(4));
        out.extend(mapped.into_iter().filter(|a|a.is_ipv4()).take(4));
        out.extend(self.hosts.iter().filter(|a|a.is_ipv4()).take(4).copied());
        endpoints(out.into_iter().filter(|a|!self.excluded(*a)).collect())
    }
    /// Retransmit the same transaction on the actual room socket. A single
    /// lost datagram must not cause an otherwise usable mapping to be omitted.
    pub fn expire_stun(&mut self){
        let now=Instant::now();
        let mut expired=Vec::new();let mut retry=Vec::new();
        for (&txid,pending) in &mut self.pending{
            if now.saturating_duration_since(pending.started)>=STUN_DEADLINE{
                expired.push((txid,pending.server));
            }else if pending.attempts<3&&now>=pending.next{
                pending.attempts+=1;
                pending.next=now+Duration::from_millis(500u64*pending.attempts as u64);
                retry.push((txid,pending.server));
            }
        }
        for (txid,server) in expired{self.pending.remove(&txid);self.mapped.remove(&server);self.stun_timeouts+=1;}
        for (txid,server) in retry{let _=self.send(server,&StunMessage::binding_request(txid).encode());}
    }
    pub fn refresh_stun(&mut self){
        self.expire_stun();
        for addr in self.servers.clone() {
            if self.pending.values().any(|p|p.server==addr){continue;}
            let txid=new_txid();
            let req=StunMessage::binding_request(txid).encode();
            if self.send(addr,&req).is_ok(){
                let now=Instant::now();self.pending.insert(txid,PendingStun{server:addr,started:now,next:now+Duration::from_millis(500),attempts:1});
            }else{self.mapped.remove(&addr);}
        }
    }
    pub fn stun_interval(&self)->Duration{
        if [false,true].into_iter().any(|v6|self.servers.iter().any(|s|s.is_ipv6()==v6)&&!self.mapped.keys().any(|s|s.is_ipv6()==v6)){
            Duration::from_secs(5)
        }else{Duration::from_secs(12)}
    }
    pub fn handle_stun(&mut self,from:SocketAddr,bytes:&[u8])->bool{
        let Ok(msg)=StunMessage::decode(bytes) else {return false;};
        if msg.msg_type==BINDING_RESPONSE{
            if let Some(pending)=self.pending.get(&msg.txid).copied(){
                if from==pending.server{
                    self.pending.remove(&msg.txid);
                    self.mapped.remove(&from);
                    if let Some(mapped)=msg.mapped_endpoint().filter(|a|a.is_ipv6()==from.is_ipv6()&&usable_endpoint(a)){
                        self.mapped.insert(from,mapped);self.stun_responses+=1;
                    }
                }
            }
        }
        true
    }
    /// Keep critical counters at the beginning, so long IPv6 candidate arrays
    /// cannot hide actual UDP receive statistics in the bounded trace.
    pub fn diagnostic(&self)->String{
        let traffic=self.traffic.borrow();
        let v4=self.mapped.values().filter(|a|a.is_ipv4()).collect::<std::collections::HashSet<_>>().len();
        let v6=self.mapped.values().filter(|a|a.is_ipv6()).collect::<std::collections::HashSet<_>>().len();
        format!("UDP 成功发送 v4/v6={}/{} 收到 v4/v6={}/{} 非 STUN UDP 收到 v4/v6={}/{} 发送错误={} 接收错误={} 路由排除={}；STUN 已响应={} 超时={} 待响应={}；有效 IPv4/IPv6 反射候选={}/{}；最近错误={:?}",
            traffic.sent_v4,traffic.sent_v6,traffic.rx_v4,traffic.rx_v6,traffic.peer_rx_v4,traffic.peer_rx_v6,traffic.send_errors,traffic.receive_errors,traffic.excluded,self.stun_responses,self.stun_timeouts,self.pending.len(),v4,v6,traffic.last_error)
    }
    pub fn no_peer_datagrams(&self)->bool{
        let stats=self.traffic.borrow();stats.peer_rx_v4==0&&stats.peer_rx_v6==0&&stats.relay_rx==0
    }
    pub fn transport_stats(&self)->TransportStats{self.traffic.borrow().transport.clone()}
    pub fn record_peer_receive(&self,from:SocketAddr,len:usize){
        let mut stats=self.traffic.borrow_mut();
        if relay::is_relay(from){stats.relay_rx+=1;stats.transport.relay_rx_bytes+=len as u64;}else{stats.transport.direct_rx_bytes+=len as u64;if from.is_ipv6(){stats.peer_rx_v6+=1;}else{stats.peer_rx_v4+=1;}}
    }
    pub fn candidate_diagnostic(&self)->String{
        let mut mapped:Vec<_>=self.mapped.iter().map(|(server,addr)|format!("{server} → {addr}")).collect();mapped.sort();
        format!("本地候选={:?}；STUN 服务={:?} 映射={:?}；端口映射={}；备用中继启用={} 在线={} 收到={} 错误={:?}",self.candidates(),self.servers,mapped,self.mapping_status(),self.relay_enabled(),self.relay_online(),self.traffic.borrow().relay_rx,self.relay_error())
    }
    pub fn send(&self,to:SocketAddr,data:&[u8])->io::Result<usize>{
        if relay::is_relay(to){let result=self.relay.as_ref().ok_or_else(||io::Error::new(io::ErrorKind::NotConnected,"relay disabled")).and_then(|r|r.send(to,data));let mut stats=self.traffic.borrow_mut();match &result{Ok(n)=>stats.transport.relay_tx_bytes+=*n as u64,Err(_)=>stats.transport.relay_send_errors+=1};return result;}
        let result=(||{
            if !usable_endpoint(&to){return Err(io::Error::new(io::ErrorKind::InvalidInput,"底层 UDP 端点不是可用路由地址"));}
            if self.excluded(to){return Err(io::Error::new(io::ErrorKind::InvalidInput,"底层 UDP 端点与虚拟网段冲突"));}
            #[cfg(test)] if self.blocked(to.is_ipv6()){return Err(io::Error::new(io::ErrorKind::NetworkUnreachable,"simulated family outage"));}
            let socket=if to.is_ipv6(){self.v6.as_ref()}else{self.v4.as_ref()};
            socket.ok_or_else(||io::Error::new(io::ErrorKind::AddrNotAvailable,"地址族不可用"))?.send_to(data,to)
        })();
        let mut stats=self.traffic.borrow_mut();
        match &result{
            Ok(n)=>{stats.transport.direct_tx_bytes+=*n as u64;if to.is_ipv6(){stats.sent_v6+=1;}else{stats.sent_v4+=1;}},
            Err(e)=>{stats.send_errors+=1;stats.last_error=Some(format!("{to}: {e}"));}
        }
        result
    }
    pub fn send_all(&self,targets:&[SocketAddr],data:&[u8],v6_only:bool){
        for &a in targets.iter().filter(|a|!v6_only||a.is_ipv6()){
            if usable_endpoint(&a){let _=self.send(a,data);}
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
        if let Some(r)=&self.relay{for _ in 0..per_socket{if let Some(frame)=r.receive(){out.push(frame);}else{break;}}}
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
    fn log_repro_filters_apipa_and_prioritizes_verified_ipv6(){
        let mut net=UdpPair::bind(vec![],false,true).unwrap();
        net.hosts=vec!["169.254.202.24:52448".parse().unwrap(),"192.168.10.147:49817".parse().unwrap(),"[2408:abcd::2]:49818".parse().unwrap()];
        let server="[2001:db8::1]:3478".parse().unwrap();
        let mapped="[2408:abcd::1]:49818".parse().unwrap();
        net.mapped.insert(server,mapped);
        let candidates=net.candidates();
        assert_eq!(candidates.first(),Some(&mapped));assert!(!candidates.iter().any(|a|matches!(a.ip(),IpAddr::V4(v) if v.is_link_local())));
        assert!(candidates.contains(&"192.168.10.147:49817".parse().unwrap()));
    }
    #[test]
    fn stun_retries_lost_first_packet_using_same_transaction(){
        let receiver=UdpSocket::bind("127.0.0.1:0").unwrap();
        receiver.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let server=receiver.local_addr().unwrap();let mut net=UdpPair::bind(vec![],false,true).unwrap();
        net.servers.push(server);net.refresh_stun();
        let mut buf=[0u8;1024];let (n,_)=receiver.recv_from(&mut buf).unwrap();
        let first=StunMessage::decode(&buf[..n]).unwrap();
        net.pending.get_mut(&first.txid).unwrap().next=Instant::now();
        net.expire_stun();
        let (n,_)=receiver.recv_from(&mut buf).unwrap();
        assert_eq!(StunMessage::decode(&buf[..n]).unwrap().txid,first.txid);
        assert_eq!(net.pending.get(&first.txid).unwrap().attempts,2);
    }
    #[test]
    fn accepts_ipv6_mapping_only_from_matching_stun_server(){
        use directlink::ice::stun::StunAttr;
        let mut net=UdpPair::bind(vec![],false,true).unwrap();
        let server:SocketAddr="[2001:db8::1]:3478".parse().unwrap();
        let mapped:SocketAddrV6="[2408:abcd::2]:52449".parse().unwrap();
        let wrong:SocketAddr="[2001:db8::2]:3478".parse().unwrap();
        let txid=[4;12];
        net.pending.insert(txid,PendingStun{server,started:Instant::now(),next:Instant::now(),attempts:1});
        let response=StunMessage{msg_type:BINDING_RESPONSE,txid,attrs:vec![StunAttr::XorMappedV6(mapped)]}.encode();
        assert!(net.handle_stun(wrong,&response));assert!(net.mapped.is_empty());
        assert!(net.handle_stun(server,&response));assert_eq!(net.mapped.get(&server),Some(&SocketAddr::V6(mapped)));
        assert_eq!(net.stun_responses,1);assert!(net.no_peer_datagrams());
    }
    #[test]
    fn stun_failure_or_empty_response_invalidates_old_mapping(){
        let mut net=UdpPair::bind(vec![],false,true).unwrap();
        let server:SocketAddr="127.0.0.1:12345".parse().unwrap();
        let mapped:SocketAddr="203.0.113.8:4567".parse().unwrap();
        net.mapped.insert(server,mapped);
        let txid=[4;12];
        net.pending.insert(txid,PendingStun{server,started:Instant::now(),next:Instant::now(),attempts:1});
        let response=StunMessage{msg_type:BINDING_RESPONSE,txid,attrs:vec![]}.encode();
        assert!(net.handle_stun(server,&response));
        assert!(!net.mapped.contains_key(&server));
        net.mapped.insert(server,mapped);
        net.servers.push(server);
        net.exclude_room_network(Ipv4Addr::LOCALHOST,32);
        net.refresh_stun();
        assert!(!net.mapped.contains_key(&server));
        assert!(!usable_endpoint(&"[::ffff:192.168.1.1]:1234".parse().unwrap()));
    }
}
