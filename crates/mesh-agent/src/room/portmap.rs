//! Finite UDP mappings on the selected IPv4 uplink gateway. PCP, NAT-PMP, then UPnP IGD.
//! Never change router DHCP, DNS or system routing. CGNAT mappings are not
//! advertised as Internet-reachable candidates.
use super::{net::pin_socket,network_guard::UplinkPolicy,Trace};
use std::{io,net::{IpAddr,Ipv4Addr,Ipv6Addr,SocketAddr,UdpSocket},sync::{Arc,Mutex,atomic::{AtomicBool,Ordering}},thread,time::{Duration,Instant}};
mod upnp;
const LIFETIME:u32=180;
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
enum Protocol{Pcp,NatPmp,Upnp}
#[derive(Clone,Copy,Debug)]
struct Lease{protocol:Protocol,address:SocketAddr,lifetime:u32,nonce:[u8;12]}
pub(super) fn public(ip:Ipv4Addr)->bool{
    let [a,b,c,_]=ip.octets();
    !(ip.is_private()||ip.is_loopback()||ip.is_link_local()||ip.is_multicast()||ip.is_unspecified()||ip.is_broadcast()||a==0||a>=224||a==100&&(64..=127).contains(&b)||a==192&&b==0&&c<=2||a==198&&(b==18||b==19||b==51&&c==100)||a==203&&b==0&&c==113)
}
fn request(socket:&UdpSocket,bytes:&[u8])->io::Result<Vec<u8>>{
    let mut buffer=[0;1024];
    for _ in 0..2{
        socket.send(bytes)?;
        match socket.recv(&mut buffer){Ok(n)=>return Ok(buffer[..n].to_vec()),Err(e) if matches!(e.kind(),io::ErrorKind::TimedOut|io::ErrorKind::WouldBlock)=>{},Err(e)=>return Err(e)}
    }
    Err(io::Error::new(io::ErrorKind::TimedOut,"gateway mapping timeout"))
}
fn invalid()->io::Error{io::Error::new(io::ErrorKind::InvalidData,"gateway refused or returned invalid mapping")}
fn pcp(socket:&UdpSocket,local:Ipv4Addr,port:u16,external:u16,nonce:[u8;12],life:u32)->io::Result<Lease>{
    let mut p=[0u8;60];p[0]=2;p[1]=1;p[4..8].copy_from_slice(&life.to_be_bytes());
    p[8..24].copy_from_slice(&local.to_ipv6_mapped().octets());p[24..36].copy_from_slice(&nonce);p[36]=17;
    p[40..42].copy_from_slice(&port.to_be_bytes());p[42..44].copy_from_slice(&external.to_be_bytes());
    let r=request(socket,&p)?;
    if r.len()<60||r[0]!=2||r[1]!=129||r[3]!=0||r[24..36]!=nonce||r[36]!=17||r[40..42]!=port.to_be_bytes(){return Err(invalid());}
    let lifetime=u32::from_be_bytes(r[4..8].try_into().unwrap());let ext=u16::from_be_bytes(r[42..44].try_into().unwrap());
    let ip=Ipv6Addr::from(<[u8;16]>::try_from(&r[44..60]).unwrap()).to_ipv4_mapped().ok_or_else(invalid)?;
    if life!=0&&(lifetime==0||ext==0){return Err(invalid());}
    Ok(Lease{protocol:Protocol::Pcp,address:SocketAddr::new(ip.into(),ext),lifetime,nonce})
}
fn natpmp(socket:&UdpSocket,port:u16,external:u16,life:u32)->io::Result<Lease>{
    let ip=if life!=0{
        let r=request(socket,&[0,0])?;
        if r.len()!=12||r[..4]!=[0,128,0,0]{return Err(invalid());}
        Ipv4Addr::new(r[8],r[9],r[10],r[11])
    }else{Ipv4Addr::UNSPECIFIED};
    let mut p=[0u8;12];p[1]=1;p[4..6].copy_from_slice(&port.to_be_bytes());p[6..8].copy_from_slice(&external.to_be_bytes());p[8..12].copy_from_slice(&life.to_be_bytes());
    let r=request(socket,&p)?;
    if r.len()!=16||r[..4]!=[0,129,0,0]||r[8..10]!=port.to_be_bytes(){return Err(invalid());}
    let ext=u16::from_be_bytes(r[10..12].try_into().unwrap());let lifetime=u32::from_be_bytes(r[12..16].try_into().unwrap());
    if life!=0&&(ext==0||lifetime==0){return Err(invalid());}
    Ok(Lease{protocol:Protocol::NatPmp,address:SocketAddr::new(ip.into(),ext),lifetime,nonce:[0;12]})
}
#[derive(Clone)]
struct Status{message:String,candidate:Option<SocketAddr>,expires:Instant}
pub(super) struct Worker{state:Arc<Mutex<Status>>,stop:Arc<AtomicBool>,worker:Option<thread::JoinHandle<()>>}
impl Worker{
    pub fn start(policy:&UplinkPolicy,port:u16,trace:Trace)->Option<Self>{
        let gateway=policy.gateway_v4?;let index=policy.v4?;
        let state=Arc::new(Mutex::new(Status{message:"正在检测路由器端口映射".into(),candidate:None,expires:Instant::now()}));
        let stop=Arc::new(AtomicBool::new(false));let (st,quit)=(state.clone(),stop.clone());
        let worker=thread::spawn(move||{
            let result=(||->io::Result<()>{
                let sock=UdpSocket::bind("0.0.0.0:0")?;pin_socket(&sock,index,false)?;
                sock.connect((gateway,5351))?;sock.set_read_timeout(Some(Duration::from_millis(350)))?;
                let IpAddr::V4(local)=sock.local_addr()?.ip()else{return Err(invalid());};
                let mut nonce=[0;12];getrandom::getrandom(&mut nonce).map_err(|_|invalid())?;
                let mut lease=None;let mut igd:Option<upnp::Igd>=None;
                while !quit.load(Ordering::Acquire){
                    let result=match lease{
                        Some(Lease{protocol:Protocol::Pcp,address,nonce,..})=>pcp(&sock,local,port,address.port(),nonce,LIFETIME),
                        Some(Lease{protocol:Protocol::NatPmp,address,..})=>natpmp(&sock,port,address.port(),LIFETIME),
                        Some(Lease{protocol:Protocol::Upnp,address,..})=>igd.as_ref().ok_or_else(invalid).and_then(|router|router.map(port,address.port(),LIFETIME)).map(|address|Lease{protocol:Protocol::Upnp,address,lifetime:LIFETIME,nonce}),
                        None=>pcp(&sock,local,port,port,nonce,LIFETIME).or_else(|_|natpmp(&sock,port,port,LIFETIME)).or_else(|e|{
                            trace.info("PORT_MAPPING_UPNP",format!("PCP/NAT-PMP 未成功 ({e})，尝试物理网关 UPnP IGD"));
                            let router=upnp::Igd::discover(gateway,local,index,nonce)?;
                            let address=router.map(port,port,LIFETIME)?;igd=Some(router);
                            Ok(Lease{protocol:Protocol::Upnp,address,lifetime:LIFETIME,nonce})
                        }),
                    };
                    let pause=match result{
                        Ok(l)=>{
                            let candidate=match l.address.ip(){IpAddr::V4(ip) if public(ip)=>Some(l.address),_=>None};
                            let message=format!("{:?}: {}{}",l.protocol,l.address,if candidate.is_none(){"（上游私网/CGNAT，不能保证公网可达）"}else{""});
                            trace.info("PORT_MAPPING",&message);
                            *st.lock().unwrap()=Status{message,candidate,expires:Instant::now()+Duration::from_secs(l.lifetime as u64)};
                            lease=Some(l);(l.lifetime/2).clamp(1,60)
                        }
                        Err(e)=>{
                            trace.warn("PORT_MAPPING_FAILED",format!("网关 {gateway}: {e}；继续 UDP/STUN 或备用中继"));
                            let mut state=st.lock().unwrap();state.message=format!("路由器映射未确认：{e}");state.candidate=None;
                            // Keep ownership for cleanup and retry; never forget a live lease.
                            15
                        }
                    };
                    let until=Instant::now()+Duration::from_secs(pause as u64);
                    while !quit.load(Ordering::Acquire)&&Instant::now()<until{thread::sleep(Duration::from_millis(100));}
                }
                if let Some(l)=lease{
                    let result=match l.protocol{Protocol::Pcp=>pcp(&sock,local,port,l.address.port(),l.nonce,0),Protocol::NatPmp=>natpmp(&sock,port,0,0),Protocol::Upnp=>igd.as_ref().ok_or_else(invalid).and_then(|router|router.release(l.address.port(),port)).map(|_|l)};
                    trace.info("PORT_MAPPING_RELEASE",if result.is_ok(){"已释放端口租约"}else{"释放未确认，有限租约将自动过期"});
                }
                Ok(())
            })();
            if let Err(e)=result{trace.warn("PORT_MAPPING_FAILED",e.to_string());st.lock().unwrap().message=format!("无法检测路由器：{e}");}
        });
        Some(Self{state,stop,worker:Some(worker)})
    }
    pub fn candidate(&self)->Option<SocketAddr>{let s=self.state.lock().unwrap();if Instant::now()<s.expires{s.candidate}else{None}}
    pub fn status(&self)->String{self.state.lock().unwrap().message.clone()}
}
impl Drop for Worker{fn drop(&mut self){self.stop.store(true,Ordering::Release);if let Some(w)=self.worker.take(){let _=w.join();}}}
#[cfg(test)]
mod tests{
    use super::*;
    #[test]fn rejects_cgnat_and_private(){for ip in ["100.64.1.2","192.168.10.1","169.254.1.2","127.0.0.1","203.0.113.1"]{assert!(!public(ip.parse().unwrap()));}assert!(public("8.8.8.8".parse().unwrap()));}
    #[test]fn pcp_lease_and_delete(){
        let server=UdpSocket::bind("127.0.0.1:0").unwrap();server.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let client=UdpSocket::bind("127.0.0.1:0").unwrap();client.connect(server.local_addr().unwrap()).unwrap();client.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
        let t=thread::spawn(move||{for life in [LIFETIME,0]{let mut b=[0;60];let (n,from)=server.recv_from(&mut b).unwrap();assert_eq!(n,60);assert_eq!(u32::from_be_bytes(b[4..8].try_into().unwrap()),life);b[1]=129;b[42..44].copy_from_slice(&40000u16.to_be_bytes());b[44..60].copy_from_slice(&Ipv4Addr::new(8,8,8,8).to_ipv6_mapped().octets());server.send_to(&b,from).unwrap();}});
        let l=pcp(&client,Ipv4Addr::LOCALHOST,1234,1234,[5;12],LIFETIME).unwrap();assert_eq!(l.address,"8.8.8.8:40000".parse().unwrap());
        assert_eq!(pcp(&client,Ipv4Addr::LOCALHOST,1234,l.address.port(),l.nonce,0).unwrap().lifetime,0);t.join().unwrap();
    }
}
