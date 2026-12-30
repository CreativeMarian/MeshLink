//! Actual Agent + Windows named pipes, no Controller or external services.
use mesh_agent::{spawn_service,AgentConfig,OverlayKind};
use mesh_ipc::{build_request,PipeClient,Response};
use serde_json::{json,Value};
use std::net::{Ipv4Addr,TcpListener};
use std::sync::{Arc,atomic::{AtomicBool,AtomicU64,Ordering}};
use std::time::{Duration,Instant,SystemTime,UNIX_EPOCH};

fn req(ui:&mut PipeClient,id:&AtomicU64,cmd:&str,payload:Option<Value>)->Response{
    let request=build_request(id,cmd,payload.as_ref()).unwrap();
    ui.request_timeout(&request,Duration::from_secs(8)).expect("real named-pipe bridge")
}
fn ok(ui:&mut PipeClient,id:&AtomicU64,cmd:&str,payload:Option<Value>)->Value{
    let r=req(ui,id,cmd,payload);
    assert!(r.ok,"{cmd}: {:?}",r.error);r.data.unwrap_or(Value::Null)
}
fn until(mut f:impl FnMut()->bool){let start=Instant::now();while !f(){
    assert!(start.elapsed()<Duration::from_secs(25),"Room IPC time limit");std::thread::sleep(Duration::from_millis(100));
}}
#[test]
fn three_agents_room_via_gui_ipc_works_without_controller(){
    let tag=SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let dir=std::env::temp_dir().join(format!("meshlink-room-ipc-{tag}"));
    // A listener that closes every connection proves no Controller registration is available.
    let reject=TcpListener::bind("127.0.0.1:0").unwrap();reject.set_nonblocking(true).unwrap();
    let unavailable=format!("http://{}",reject.local_addr().unwrap());
    let done=Arc::new(AtomicBool::new(false));let stop=done.clone();
    let reject_thread=std::thread::spawn(move||while !stop.load(Ordering::Acquire){
        if let Ok((conn,_))=reject.accept(){drop(conn);}else{std::thread::sleep(Duration::from_millis(5));}
    });
    let config=|n|AgentConfig{controller_url:unavailable.clone(),overlay:OverlayKind::Mock,data_dir:dir.join(format!("agent-{n}")),allow_data_relay:false,auto_stun:false,..Default::default()};
    let names:Vec<_>=(0..3).map(|i|format!(r"\\.\pipe\meshlink-room-{tag}-{i}")).collect();
    let (a,sa)=spawn_service(config(0),&names[0]).unwrap();let (b,sb)=spawn_service(config(1),&names[1]).unwrap();let (c,sc)=spawn_service(config(2),&names[2]).unwrap();
    let mut uis:Vec<_>=names.iter().map(|n|PipeClient::connect(n,Duration::from_secs(8)).unwrap()).collect();
    let id=AtomicU64::new(1);
    ok(&mut uis[0],&id,"CreateRoomAdvanced",Some(json!({"options":{"short_code":"00987654","network":{"cidr":"10.77.8.0/23","host_ip":"10.77.8.9"},"lan":{"target_ip":"192.168.10.155","gateway_ip":"192.168.10.147","auto_nat":false}}})));
    let mut code=String::new();let mut short=String::new();
    until(||{let v=ok(&mut uis[0],&id,"GetRoomStatus",None);if let (Some(value),Some(s))=(v["code"].as_str(),v["short_code"].as_str()){code=value.to_owned();short=s.to_owned();true}else{false}});
    assert!(code.starts_with("ML2-"));assert_eq!(short,"00987654");
    let diag=ok(&mut uis[0],&id,"GetDiagnostics",None);
    assert!(diag["room"]["code"].is_null()&&diag["room"]["short_code"].is_null(),"diagnostics must not expose invite");
    ok(&mut uis[1],&id,"JoinRoom",Some(json!({"code":format!("meshlink://room/{code}")})));
    ok(&mut uis[2],&id,"JoinRoomConfigured",Some(json!({"code":short,"local_ip":"10.77.9.201"})));
    until(||uis.iter_mut().all(|ui|{
        let v=ok(ui,&id,"GetRoomStatus",None);v["state"]=="CONNECTED"&&v["members"].as_array().is_some_and(|x|x.len()==3)
    }));
    let old=req(&mut uis[0],&id,"CreateQuickSession",None);
    assert!(!old.ok,"legacy connection must not steal a Room v2 overlay");
    assert_eq!(old.error.unwrap().code,"AGENT_BUSY");
    let ip1:Ipv4Addr=ok(&mut uis[1],&id,"GetRoomStatus",None)["local_ip"].as_str().unwrap().parse().unwrap();
    let ip2:Ipv4Addr=ok(&mut uis[2],&id,"GetRoomStatus",None)["local_ip"].as_str().unwrap().parse().unwrap();
    assert_eq!(ip2,"10.77.9.201".parse::<Ipv4Addr>().unwrap());
    let packet=mesh_agent::icmp::echo_request(ip1,ip2);
    b.mock_overlay().unwrap().inject_outgoing(packet.clone());let overlay=c.mock_overlay().unwrap();
    until(||overlay.take_injected().contains(&packet));
    let server="192.168.10.155".parse::<Ipv4Addr>().unwrap();
    let direct=mesh_agent::icmp::echo_request(ip2,server);
    overlay.inject_outgoing(direct.clone());
    let host_overlay=a.mock_overlay().unwrap();
    until(||host_overlay.take_injected().contains(&direct));
    let reply=mesh_agent::icmp::echo_request(server,ip2);
    host_overlay.inject_outgoing(reply.clone());until(||overlay.take_injected().contains(&reply));
    assert_eq!(overlay.lan_routes(),vec![(server,32)]);
    ok(&mut uis[0],&id,"LeaveRoom",None);
    until(||!uis.iter_mut().skip(1).any(|ui|ok(ui,&id,"GetRoomStatus",None)["active"]==true));
    // A second room uses the new same-subnet request, with no supplied code.
    ok(&mut uis[0],&id,"CreateRoomAdvanced",Some(json!({"options":{"same_lan":{"cidr":"192.168.10.0/24","host_lan_ip":"192.168.10.147","pool_start":"192.168.10.200","pool_end":"192.168.10.220"}}})));
    let mut random=String::new();
    until(||{let v=ok(&mut uis[0],&id,"GetRoomStatus",None);if let Some(s)=v["short_code"].as_str(){random=s.into();v["same_lan"]==true}else{false}});
    assert_eq!(random.len(),8);assert!(random.bytes().all(|b|b.is_ascii_digit()));
    ok(&mut uis[1],&id,"JoinRoomConfigured",Some(json!({"code":random,"local_ip":"192.168.10.201"})));
    until(||{let v=ok(&mut uis[1],&id,"GetRoomStatus",None);v["state"]=="CONNECTED"&&v["local_ip"]=="192.168.10.201"});
    let guest="192.168.10.201".parse::<Ipv4Addr>().unwrap();
    let client_overlay=b.mock_overlay().unwrap();
    let direct=mesh_agent::icmp::echo_request(guest,server);
    client_overlay.inject_outgoing(direct.clone());
    until(||host_overlay.take_injected().contains(&direct));
    let reply=mesh_agent::icmp::echo_request(server,guest);
    host_overlay.inject_outgoing(reply.clone());until(||client_overlay.take_injected().contains(&reply));
    assert!(host_overlay.lan_routes().contains(&(guest,32)));
    ok(&mut uis[1],&id,"LeaveRoom",None);
    until(||!host_overlay.lan_routes().contains(&(guest,32)));
    ok(&mut uis[0],&id,"LeaveRoom",None);
    for ui in &mut uis{ok(ui,&id,"Shutdown",None);}
    drop(uis);sa.stop();sb.stop();sc.stop();drop((sa,sb,sc,a,b,c));
    done.store(true,Ordering::Release);reject_thread.join().unwrap();let _=std::fs::remove_dir_all(dir);
}
