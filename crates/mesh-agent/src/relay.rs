//! Optional opaque room relay. The room host remains the only IPAM and
//! Noise responder. The relay has no virtual network or decryption keys.
use sha2::{Digest,Sha256};
mod websocket;
use std::{collections::HashMap,io::{self,Read,Write},net::{Ipv6Addr,SocketAddr,TcpListener,TcpStream,ToSocketAddrs,Shutdown},sync::{Arc,Mutex,atomic::{AtomicBool,AtomicUsize,Ordering},mpsc::{self,SyncSender,Receiver,TrySendError}},thread,time::{Duration,Instant}};
type Node=[u8;8];
type Room=[u8;32];
type Frame=(Node,Vec<u8>);
const PREFIX:[u8;8]=[0xfd,0x4d,0x4c,0x32,0x72,0x6c,0x79,0];
const MAX_FRAME:usize=65507;
const QUEUE:usize=128;
const MAX_CONNECTIONS:usize=256;
fn node(id:&str)->Node{Sha256::digest(id.as_bytes())[..8].try_into().unwrap()}
fn token(secret:&[u8;32])->Room{let mut h=Sha256::new();h.update(b"MeshLink relay v1");h.update(secret);h.finalize().into()}
fn endpoint(id:Node)->SocketAddr{
    let mut bytes=[0;16];bytes[..8].copy_from_slice(&PREFIX);bytes[8..].copy_from_slice(&id);
    SocketAddr::new(Ipv6Addr::from(bytes).into(),1)
}
pub fn address_for(id:&str)->SocketAddr{endpoint(node(id))}
fn node_at(addr:SocketAddr)->Option<Node>{
    if let SocketAddr::V6(v)=addr{let raw=v.ip().octets();if v.port()==1&&raw[..8]==PREFIX{return Some(raw[8..].try_into().unwrap());}}
    None
}
pub fn is_relay(addr:SocketAddr)->bool{node_at(addr).is_some()}
pub fn rank(addr:SocketAddr)->u8{if is_relay(addr){2}else if addr.is_ipv6(){0}else{1}}
pub fn valid_address(s:&str)->bool{
    if s.starts_with("wss://")||s.starts_with("ws://"){return websocket::config(s).is_some();}
    if s.len()>253||s.is_empty(){return false;}
    if let Ok(a)=s.parse::<SocketAddr>(){return a.port()!=0&&!a.ip().is_unspecified()&&!a.ip().is_multicast();}
    let Some((host,port))=s.rsplit_once(':')else{return false;};
    port.parse::<u16>().is_ok_and(|p|p!=0)&&!host.is_empty()&&host.split('.').all(|label|!label.is_empty()&&label.len()<=63&&label.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'-')&&!label.starts_with('-')&&!label.ends_with('-'))
}
fn invalid()->io::Error{io::Error::new(io::ErrorKind::InvalidData,"invalid relay frame")}
fn write_frame(s:&mut TcpStream,frame:Option<&Frame>)->io::Result<()>{
    if let Some((id,data))=frame{
        if data.is_empty()||data.len()>MAX_FRAME{return Err(invalid());}
        s.write_all(&((data.len()+8) as u32).to_be_bytes())?;s.write_all(id)?;s.write_all(data)
    }else{s.write_all(&[0;4])}
}
fn read_frame(s:&mut TcpStream)->io::Result<Option<Frame>>{
    let mut len=[0;4];s.read_exact(&mut len)?;let len=u32::from_be_bytes(len) as usize;
    if len==0{return Ok(None);}if !(9..=MAX_FRAME+8).contains(&len){return Err(invalid());}
    let mut id=[0;8];s.read_exact(&mut id)?;let mut data=vec![0;len-8];s.read_exact(&mut data)?;Ok(Some((id,data)))
}
fn configure(s:&TcpStream)->io::Result<()>{
    // Listener polling uses nonblocking mode; on Windows accepted sockets
    // can inherit that flag. Frame readers use blocking, bounded I/O.
    s.set_nonblocking(false)?;s.set_nodelay(true)?;s.set_read_timeout(Some(Duration::from_secs(40)))?;s.set_write_timeout(Some(Duration::from_secs(3)))}
fn write_loop(mut s:TcpStream,rx:&Receiver<Frame>,stop:&AtomicBool)->io::Result<()>{
    let mut last=Instant::now();
    while !stop.load(Ordering::Acquire){
        match rx.recv_timeout(Duration::from_millis(100)){
            Ok(frame)=>{write_frame(&mut s,Some(&frame))?;last=Instant::now();}
            Err(mpsc::RecvTimeoutError::Disconnected)=>break,
            Err(mpsc::RecvTimeoutError::Timeout)=>if last.elapsed()>=Duration::from_secs(10){write_frame(&mut s,None)?;last=Instant::now();},
        }
    }
    Ok(())
}
type Registry=Arc<Mutex<HashMap<(Room,Node),SyncSender<Frame>>>>;
fn session(mut stream:TcpStream,registry:Registry)->io::Result<()>{
    configure(&stream)?;stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    let mut hello=[0;44];stream.read_exact(&mut hello)?;
    if &hello[..4]!=b"MLR1"{return Err(invalid());}
    let room:Room=hello[4..36].try_into().unwrap();let id:Node=hello[36..].try_into().unwrap();
    let (tx,rx)=mpsc::sync_channel(QUEUE);
    {
        let mut r=registry.lock().unwrap();
        if r.contains_key(&(room,id))||r.keys().filter(|(k,_)|*k==room).count()>=32{return Err(io::Error::new(io::ErrorKind::AlreadyExists,"room full or node already online"));}
        r.insert((room,id),tx);
    }
    let result=(||->io::Result<()>{
        stream.write_all(b"OK")?;configure(&stream)?;
        let mut reader=stream.try_clone()?;let socket=stream.try_clone()?;
        let stopped=AtomicBool::new(false);
        thread::scope(|scope|{
            let flag=&stopped;
            scope.spawn(move||{let _=write_loop(stream,&rx,flag);flag.store(true,Ordering::Release);let _=socket.shutdown(Shutdown::Both);});
            let result=(||->io::Result<()>{while !stopped.load(Ordering::Acquire){
                if let Some((target,data))=read_frame(&mut reader)?{
                    if target==id{continue;}
                    let r=registry.lock().unwrap();
                    if let Some(tx)=r.get(&(room,target)){let _=tx.try_send((id,data));}
                }
            }Ok(())})();
            stopped.store(true,Ordering::Release);let _=reader.shutdown(Shutdown::Both);result
        })
    })();
    registry.lock().unwrap().remove(&(room,id));result
}
/// The listening address is supplied by the operator. Never connect to
/// arbitrary destinations on behalf of clients, and bound per-peer queues.
pub fn serve(listener:TcpListener,stop:&AtomicBool)->io::Result<()>{
    listener.set_nonblocking(true)?;
    let registry:Registry=Arc::new(Mutex::new(HashMap::new()));
    let count=Arc::new(AtomicUsize::new(0));
    while !stop.load(Ordering::Acquire){
        match listener.accept(){
            Ok((socket,_))=>{
                if count.fetch_add(1,Ordering::AcqRel)>=MAX_CONNECTIONS{count.fetch_sub(1,Ordering::AcqRel);continue;}
                let r=registry.clone();let count=count.clone();
                thread::spawn(move||{let _=session(socket,r);count.fetch_sub(1,Ordering::AcqRel);});
            }
            Err(e) if e.kind()==io::ErrorKind::WouldBlock=>thread::sleep(Duration::from_millis(20)),
            Err(e)=>return Err(e),
        }
    }
    Ok(())
}
pub struct Client{
    own:SocketAddr,online:Arc<AtomicBool>,last_error:Arc<Mutex<Option<String>>>,stop:Arc<AtomicBool>,tx:SyncSender<Frame>,rx:Receiver<Frame>,worker:Option<thread::JoinHandle<()>>,
}
impl Client{
    pub fn start(address:String,secret:[u8;32],id:&str)->Self{
        let id=node(id);let room=token(&secret);let (tx,mut outgoing)=mpsc::sync_channel(QUEUE);let (incoming,rx)=mpsc::sync_channel(QUEUE);
        let online=Arc::new(AtomicBool::new(false));let stop=Arc::new(AtomicBool::new(false));
        let (live,quit)=(online.clone(),stop.clone());
        let last_error=Arc::new(Mutex::new(None));let failure=last_error.clone();
        let worker=thread::spawn(move||{
            let mut proxy_first=false;
            while !quit.load(Ordering::Acquire){
                // Discard packets queued for a prior TCP connection.
                while outgoing.try_recv().is_ok(){}
                let result=if websocket::config(&address).is_some(){
                    websocket::run(&address,&room,&id,proxy_first,&live,&quit,&mut outgoing,&incoming)
                }else{ (||->io::Result<()>{
                    let mut stream=if proxy_first{proxy(&address).or_else(|_|connect(&address))?}else{connect(&address).or_else(|_|proxy(&address))?};
                    configure(&stream)?;stream.set_read_timeout(Some(Duration::from_secs(4)))?;
                    let mut hello=b"MLR1".to_vec();hello.extend_from_slice(&room);hello.extend_from_slice(&id);stream.write_all(&hello)?;
                    let mut ack=[0;2];stream.read_exact(&mut ack)?;if &ack!=b"OK"{return Err(invalid());}
                    configure(&stream)?;
                    let mut reader=stream.try_clone()?;let socket=stream.try_clone()?;
                    live.store(true,Ordering::Release);
                    let stopped=AtomicBool::new(false);
                    thread::scope(|scope|{
                        let flag=&stopped;let quit=&quit;let outgoing=&mut outgoing;
                        scope.spawn(move||{
                            let mut last=Instant::now();
                            while !flag.load(Ordering::Acquire)&&!quit.load(Ordering::Acquire){
                                let result=match outgoing.recv_timeout(Duration::from_millis(100)){
                                    Ok(frame)=>{last=Instant::now();write_frame(&mut stream,Some(&frame))}
                                    Err(mpsc::RecvTimeoutError::Disconnected)=>break,
                                    Err(mpsc::RecvTimeoutError::Timeout)=>if last.elapsed()>=Duration::from_secs(10){last=Instant::now();write_frame(&mut stream,None)}else{Ok(())},
                                };
                                if result.is_err(){break;}
                            }
                            flag.store(true,Ordering::Release);let _=socket.shutdown(Shutdown::Both);
                        });
                        while !stopped.load(Ordering::Acquire)&&!quit.load(Ordering::Acquire){
                            match read_frame(&mut reader){
                                Ok(Some(frame))=>{let _=incoming.try_send(frame);}
                                Ok(None)=>{},
                                Err(_)=>break,
                            }
                        }
                        stopped.store(true,Ordering::Release);let _=reader.shutdown(Shutdown::Both);
                    });
                    Ok(())
                })() };
                *failure.lock().unwrap()=result.err().map(|e|e.to_string());
                live.store(false,Ordering::Release);proxy_first=!proxy_first;
                for _ in 0..10{if quit.load(Ordering::Acquire){break;}thread::sleep(Duration::from_millis(100));}
            }
        });
        Self{own:endpoint(id),online,last_error,stop,tx,rx,worker:Some(worker)}
    }
    pub fn own(&self)->SocketAddr{self.own}
    pub fn online(&self)->bool{self.online.load(Ordering::Acquire)}
    pub fn last_error(&self)->Option<String>{if self.online(){None}else{self.last_error.lock().unwrap().clone()}}
    pub fn send(&self,to:SocketAddr,data:&[u8])->io::Result<usize>{
        let id=node_at(to).ok_or_else(invalid)?;
        if !self.online()||data.is_empty()||data.len()>MAX_FRAME{return Err(io::Error::new(io::ErrorKind::NotConnected,"relay unavailable"));}
        self.tx.try_send((id,data.to_vec())).map_err(|e|match e{TrySendError::Full(_)=>io::Error::new(io::ErrorKind::WouldBlock,"relay queue full"),TrySendError::Disconnected(_)=>io::Error::new(io::ErrorKind::NotConnected,"relay closed")})?;
        Ok(data.len())
    }
    pub fn receive(&self)->Option<(SocketAddr,Vec<u8>)>{self.rx.try_recv().ok().map(|(id,data)|(endpoint(id),data))}
}
impl Drop for Client{
    fn drop(&mut self){self.stop.store(true,Ordering::Release);
        // DNS / connect may still be blocked; no room resources are held by
        // the worker and stop terminates the TCP writer within its timeout.
        if self.worker.as_ref().is_some_and(|w|w.is_finished()){if let Some(w)=self.worker.take(){let _=w.join();}}
    }
}
fn connect(address:&str)->io::Result<TcpStream>{
    let mut err=io::Error::new(io::ErrorKind::AddrNotAvailable,"relay address unavailable");
    for addr in address.to_socket_addrs()?.take(4){
        match TcpStream::connect_timeout(&addr,Duration::from_secs(2)){Ok(s)=>return Ok(s),Err(e)=>err=e}
    }
    Err(err)
}

fn proxy(address:&str)->io::Result<TcpStream>{controller_client::connect_room_relay_via_proxy(address).map_err(|e|io::Error::other(e.to_string()))}
