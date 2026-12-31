//! UPnP IGD fallback: discover only the selected real gateway, use bounded
//! HTTP requests, and never request an infinite mapping or overwrite a rule.
use super::{io,invalid,Ipv4Addr,SocketAddr,Duration,Instant,UdpSocket};
use std::{io::{BufRead,BufReader,Read,Write},net::TcpStream};
use quick_xml::{Reader,events::Event};
use url::Url;
const MAX_BODY:usize=256*1024;
const IO:Duration=Duration::from_millis(800);
#[derive(Clone,Debug)]
pub(super) struct Igd{gateway:Ipv4Addr,control:Url,service:String,local:Ipv4Addr,index:Option<u32>,description:String}
fn local_url(url:&Url,gateway:Ipv4Addr)->bool{
    url.scheme()=="http"&&url.host_str().and_then(|h|h.parse::<Ipv4Addr>().ok())==Some(gateway)&&url.username().is_empty()&&url.password().is_none()&&url.fragment().is_none()
}
fn http(url:&Url,gateway:Ipv4Addr,local:Ipv4Addr,index:Option<u32>,method:&str,soap:Option<(&str,&str)>)->io::Result<(u16,String)>{
    if !local_url(url,gateway){return Err(invalid());}
    let port=url.port_or_known_default().ok_or_else(invalid)?;
    let mut socket:TcpStream=if let Some(index)=index{
        // UPnP SOAP must follow the same physical adapter as SSDP. Binding
        // only the source IP is not enough when TUN installs competing routes.
        let socket=socket2::Socket::new(socket2::Domain::IPV4,socket2::Type::STREAM,Some(socket2::Protocol::TCP))?;
        socket.bind(&SocketAddr::new(local.into(),0).into())?;
        super::pin_socket(&socket,index,false)?;
        socket.connect_timeout(&SocketAddr::new(gateway.into(),port).into(),IO)?;
        socket.into()
    }else{TcpStream::connect_timeout(&SocketAddr::new(gateway.into(),port),IO)?};
    socket.set_read_timeout(Some(IO))?;socket.set_write_timeout(Some(IO))?;
    let path=if let Some(q)=url.query(){format!("{}?{q}",url.path())}else{url.path().to_owned()};
    let mut request=format!("{method} {path} HTTP/1.0\r\nHost: {gateway}:{port}\r\nConnection: close\r\n");
    if let Some((action,body))=soap{request.push_str(&format!("Content-Type: text/xml; charset=\"utf-8\"\r\nSOAPAction: \"{action}\"\r\nContent-Length: {}\r\n\r\n{body}",body.len()));}else{request.push_str("\r\n");}
    socket.write_all(request.as_bytes())?;
    let mut reader=BufReader::new(socket);let mut line=String::new();
    fn read_line(reader:&mut impl BufRead,line:&mut String)->io::Result<()>{line.clear();if reader.take(8193).read_line(line)?==0||line.len()>8192||!line.ends_with('\n'){return Err(invalid());}Ok(())}
    read_line(&mut reader,&mut line)?;
    let status=line.split_whitespace().nth(1).and_then(|s|s.parse::<u16>().ok()).ok_or_else(invalid)?;
    let mut length=None;let mut chunked=false;let mut headers=0;
    loop{read_line(&mut reader,&mut line)?;headers+=line.len();if headers>16384{return Err(invalid());}if line.trim().is_empty(){break;}
        if let Some((name,v))=line.split_once(':'){
            if name.eq_ignore_ascii_case("Content-Length"){length=Some(v.trim().parse::<usize>().map_err(|_|invalid())?);}
            if name.eq_ignore_ascii_case("Transfer-Encoding"){chunked=v.trim().eq_ignore_ascii_case("chunked");}
        }
    }
    let mut body=Vec::new();
    if chunked{loop{read_line(&mut reader,&mut line)?;let n=usize::from_str_radix(line.trim().split(';').next().unwrap_or(""),16).map_err(|_|invalid())?;if n==0{break;}if n>MAX_BODY-body.len(){return Err(invalid());}let offset=body.len();body.resize(offset+n,0);reader.read_exact(&mut body[offset..])?;let mut end=[0;2];reader.read_exact(&mut end)?;if end!=*b"\r\n"{return Err(invalid());}}}
    else if let Some(n)=length{if n>MAX_BODY{return Err(invalid());}body.resize(n,0);reader.read_exact(&mut body)?;}
    else{reader.take(MAX_BODY as u64+1).read_to_end(&mut body)?;if body.len()>MAX_BODY{return Err(invalid());}}
    Ok((status,String::from_utf8(body).map_err(|_|invalid())?))
}
fn xml_field(xml:&str,tag:&[u8])->Option<String>{
    let mut r=Reader::from_str(xml);r.config_mut().trim_text(true);
    loop{match r.read_event().ok()?{Event::Start(e) if e.local_name().as_ref()==tag=>{let text=r.read_text(e.name()).ok()?;return Some(quick_xml::escape::unescape(&text.decode().ok()?).ok()?.into_owned());},Event::Eof=>return None,_=>{}}}
}
fn service(xml:&str,description:&Url,gateway:Ipv4Addr)->Option<(Url,String)>{
    let base=xml_field(xml,b"URLBase").and_then(|s|Url::parse(&s).ok()).filter(|u|local_url(u,gateway)).unwrap_or_else(||description.clone());
    let mut r=Reader::from_str(xml);r.config_mut().trim_text(true);let mut list=Vec::new();
    loop{match r.read_event().ok()?{Event::Start(e) if e.local_name().as_ref()==b"service"=>{
        let raw=r.read_text(e.name()).ok()?;let inner=raw.decode().ok()?;
        let Some(kind)=xml_field(&inner,b"serviceType")else{continue;};let Some(control)=xml_field(&inner,b"controlURL")else{continue;};
        let rank=match kind.as_str(){"urn:schemas-upnp-org:service:WANIPConnection:2"=>0,"urn:schemas-upnp-org:service:WANIPConnection:1"=>1,"urn:schemas-upnp-org:service:WANPPPConnection:1"=>2,_=>continue};
        if let Ok(url)=base.join(&control){if local_url(&url,gateway){list.push((rank,url,kind));}}
    },Event::Eof=>break,_=>{}}}
    list.sort_by_key(|(rank,_,_)|*rank);list.into_iter().next().map(|(_,u,k)|(u,k))
}
fn location(buf:&[u8],gateway:Ipv4Addr)->Option<Url>{
    let data=std::str::from_utf8(buf).ok()?;if !data.lines().next()?.starts_with("HTTP/1.1 200"){return None;}
    data.lines().filter_map(|s|s.split_once(':')).find(|(k,_)|k.eq_ignore_ascii_case("location")).and_then(|(_,v)|Url::parse(v.trim()).ok()).filter(|u|local_url(u,gateway))
}
impl Igd{
    pub fn discover(gateway:Ipv4Addr,local:Ipv4Addr,index:u32,nonce:[u8;12])->io::Result<Self>{
        let socket=UdpSocket::bind((local,0))?;super::pin_socket(&socket,index,false)?;socket.set_read_timeout(Some(Duration::from_millis(200)))?;
        let multicast=Ipv4Addr::new(239,255,255,250);socket.set_multicast_ttl_v4(1)?;
        let raw=socket2::SockRef::from(&socket);raw.set_multicast_if_v4(&local)?;
        for target in ["urn:schemas-upnp-org:device:InternetGatewayDevice:1","urn:schemas-upnp-org:device:InternetGatewayDevice:2","urn:schemas-upnp-org:service:WANIPConnection:1"]{
            let request=format!("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: {target}\r\n\r\n");
            let _=socket.send_to(request.as_bytes(),(multicast,1900));let _=socket.send_to(request.as_bytes(),(gateway,1900));
        }
        let deadline=Instant::now()+Duration::from_millis(1600);let mut seen=Vec::new();let mut buf=[0u8;8192];
        while Instant::now()<deadline{match socket.recv_from(&mut buf){Ok((n,src)) if src.ip()==std::net::IpAddr::V4(gateway)=>{
            let Some(url)=location(&buf[..n],gateway)else{continue;};if seen.contains(&url){continue;}seen.push(url.clone());
            if let Ok((200,xml))=http(&url,gateway,local,Some(index),"GET",None){if let Some((control,service))=service(&xml,&url,gateway){
                let description=format!("MeshLink-{}",nonce.iter().map(|b|format!("{b:02x}")).collect::<String>());
                return Ok(Self{gateway,control,service,local,index:Some(index),description});
            }}
        },Ok(_)=>{},Err(e) if matches!(e.kind(),io::ErrorKind::TimedOut|io::ErrorKind::WouldBlock)=>{},Err(e)=>return Err(e)}}
        Err(io::Error::new(io::ErrorKind::TimedOut,"未发现物理网关的 UPnP IGD 服务"))
    }
    fn action(&self,name:&str,args:&str)->io::Result<(u16,String)>{
        let action=format!("{}#{name}",self.service);
        let body=format!("<?xml version=\"1.0\"?><s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\"><s:Body><u:{name} xmlns:u=\"{}\">{args}</u:{name}></s:Body></s:Envelope>",self.service);
        http(&self.control,self.gateway,self.local,self.index,"POST",Some((&action,&body)))
    }
    fn external(&self)->io::Result<Ipv4Addr>{let (code,xml)=self.action("GetExternalIPAddress","")?;if code!=200{return Err(invalid());}xml_field(&xml,b"NewExternalIPAddress").and_then(|s|s.parse().ok()).ok_or_else(invalid)}
    fn key(port:u16)->String{format!("<NewRemoteHost></NewRemoteHost><NewExternalPort>{port}</NewExternalPort><NewProtocol>UDP</NewProtocol>")}
    fn owned(&self,external:u16,internal:u16)->io::Result<Option<bool>>{
        let (code,xml)=self.action("GetSpecificPortMappingEntry",&Self::key(external))?;
        if code==200{Ok(Some(xml_field(&xml,b"NewInternalClient").and_then(|s|s.parse::<Ipv4Addr>().ok())==Some(self.local)&&xml_field(&xml,b"NewInternalPort").and_then(|s|s.parse::<u16>().ok())==Some(internal)&&xml_field(&xml,b"NewPortMappingDescription").as_deref()==Some(self.description.as_str())))}
        else if xml_field(&xml,b"errorCode").as_deref()==Some("714"){Ok(None)}else{Err(invalid())}
    }
    pub fn map(&self,internal:u16,preferred:u16,life:u32)->io::Result<SocketAddr>{
        if life==0{return Err(invalid());}
        let ip=self.external()?;
        if !super::public(ip){return Err(io::Error::other(format!("UPnP 网关 WAN {ip} 为私网/CGNAT，不能提供公网映射")));}
        let mut random=[0;2];getrandom::getrandom(&mut random).map_err(|_|invalid())?;
        for external in [preferred,49152+u16::from_be_bytes(random)%16383]{
            if self.owned(external,internal)?==Some(false){continue;}
            let args=format!("{}<NewInternalPort>{internal}</NewInternalPort><NewInternalClient>{}</NewInternalClient><NewEnabled>1</NewEnabled><NewPortMappingDescription>{}</NewPortMappingDescription><NewLeaseDuration>{life}</NewLeaseDuration>",Self::key(external),self.local,self.description);
            let (code,xml)=self.action("AddPortMapping",&args)?;
            if code==200{return Ok(SocketAddr::new(ip.into(),external));}
            // Permanent-only routers (725) are deliberately not accepted.
            if xml_field(&xml,b"errorCode").as_deref()==Some("718"){continue;}
            return Err(io::Error::other(format!("UPnP IGD 拒绝有限租约: {}",xml_field(&xml,b"errorCode").unwrap_or_else(||code.to_string()))));
        }
        Err(io::Error::other("UPnP UDP 端口已被其他应用占用"))
    }
    pub fn release(&self,external:u16,internal:u16)->io::Result<()>{if self.owned(external,internal)?!=Some(true){return Ok(());}let (code,_)=self.action("DeletePortMapping",&Self::key(external))?;if code!=200{return Err(invalid());}Ok(())}
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test]fn discovery_only_gateway(){let gw=Ipv4Addr::new(192,168,1,1);let url=Url::parse("http://192.168.1.1:5000/root.xml").unwrap();assert!(location(b"HTTP/1.1 200 OK\r\nLOCATION: http://192.168.1.1:5000/root.xml\r\n",gw).is_some());assert!(location(b"HTTP/1.1 200 OK\r\nLOCATION: http://192.168.1.2/other.xml\r\n",gw).is_none());let xml="<root><service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType><controlURL>/upnp/control</controlURL></service></root>";assert_eq!(service(xml,&url,gw).unwrap().0.as_str(),"http://192.168.1.1:5000/upnp/control");assert_eq!(xml_field("<x:Fault><x:errorCode>714</x:errorCode></x:Fault>",b"errorCode").as_deref(),Some("714"));}
    #[test]
    fn finite_mapping_and_owned_release_against_fake_igd(){
        use std::{net::TcpListener,thread};
        let server=TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint=server.local_addr().unwrap();
        let fake=thread::spawn(move||{
            let mut active=false;
            // External IP, existing-entry check, add, ownership check, delete.
            for _ in 0..5{
                let (mut socket,_)=server.accept().unwrap();socket.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
                let mut reader=BufReader::new(socket.try_clone().unwrap());let mut headers=String::new();
                loop{let mut line=String::new();reader.read_line(&mut line).unwrap();if line.trim().is_empty(){break;}headers.push_str(&line);}
                let len=headers.lines().find_map(|s|s.strip_prefix("Content-Length: ")).unwrap().parse::<usize>().unwrap();let mut bytes=vec![0;len];reader.read_exact(&mut bytes).unwrap();let body=String::from_utf8(bytes).unwrap();
                let (status,response)=if headers.contains("#GetExternalIPAddress"){
                    ("200 OK","<NewExternalIPAddress>8.8.8.8</NewExternalIPAddress>")
                }else if headers.contains("#GetSpecificPortMappingEntry"){
                    if active{("200 OK","<NewInternalClient>127.0.0.1</NewInternalClient><NewInternalPort>51999</NewInternalPort><NewPortMappingDescription>MeshLink-test</NewPortMappingDescription>")}
                    else{("500 Internal Server Error","<errorCode>714</errorCode>")}
                }else if headers.contains("#AddPortMapping"){
                    assert!(body.contains("<NewLeaseDuration>180</NewLeaseDuration>"));assert!(body.contains("<NewInternalPort>51999</NewInternalPort>"));assert!(!active);active=true;("200 OK","")
                }else{assert!(headers.contains("#DeletePortMapping"));assert!(active);active=false;("200 OK","")};
                write!(socket,"HTTP/1.0 {status}\r\nContent-Length: {}\r\n\r\n{response}",response.len()).unwrap();
            }
            assert!(!active);
        });
        let router=Igd{gateway:Ipv4Addr::LOCALHOST,control:Url::parse(&format!("http://{endpoint}/control")).unwrap(),service:"urn:schemas-upnp-org:service:WANIPConnection:1".into(),local:Ipv4Addr::LOCALHOST,index:None,description:"MeshLink-test".into()};
        let mapped=router.map(51999,51999,180).unwrap();assert_eq!(mapped,"8.8.8.8:51999".parse().unwrap());router.release(51999,51999).unwrap();fake.join().unwrap();
    }

}
