//! Explicit L3 VM bridge: the guest uses a reserved room IP, and Windows on the
//! host routes it to the VM's real IP. Only the elected VM is translated; the
//! existing room data plane remains direct-only. No Ethernet bridging/ARP.
use super::wire::{self,RoomNetwork};
use mesh_ipc::proto::VmBridgeOptions;
use serde::Serialize;
use std::net::Ipv4Addr;
use std::time::{Duration,Instant};
use std::io::Read;
use std::process::{Command,Stdio};

#[derive(Debug,Clone,Serialize)]
pub struct BridgeStatus {
    pub virtual_ip:Ipv4Addr,
    pub target_ip:Ipv4Addr,
    pub gateway_ip:Ipv4Addr,
    pub windows_route:String,
    pub linux_route:String,
}
pub fn validate(network:&RoomNetwork,config:&VmBridgeOptions)->Result<(),String>{
    if network.vm_alias!=Some(config.virtual_ip){
        return Err("虚拟机映射 IP 与房间设置不一致".into());
    }
    if !config.target_ip.is_private()||network.contains(config.target_ip){
        return Err("虚拟机实际 IP 必须是房间网段之外的局域网私有 IP".into());
    }
    if let Some(ip)=config.gateway_ip{
        if !ip.is_private()||network.contains(ip)||ip==config.target_ip{
            return Err("宿主机 LAN 网卡 IP 必须位于虚拟机的实际网段，并与虚拟机地址不同".into());
        }
    }
    Ok(())
}
/// Longest directly connected prefix; ambiguity must be resolved by specifying
/// the host-side IPv4 in the room settings.
fn gateway_for(target:Ipv4Addr,requested:Option<Ipv4Addr>,interfaces:&[(Ipv4Addr,u8,u32)])->Result<(Ipv4Addr,u32),String>{
    let mut list:Vec<_>=interfaces.iter().copied().filter(|(ip,prefix,_)|
        *ip!=target && ip.is_private() && (1..=31).contains(prefix)
        && requested.is_none_or(|want|want==*ip) && wire::same_net(*ip,target,*prefix)).collect();
    list.sort_by_key(|(_,p,idx)|(std::cmp::Reverse(*p),*idx));
    let Some((ip,prefix,index))=list.first().copied()else{
        return Err("宿主机没有与虚拟机实际 IP 直连的 IPv4 网卡，请检查桥接网卡和地址".into());
    };
    if list.iter().skip(1).any(|(i,p,x)|*p==prefix&&(*i!=ip||*x!=index)){
        return Err("有多个可达虚拟机的 LAN 地址，请手动指定宿主机 LAN 网卡 IP".into());
    }
    Ok((ip,index))
}
fn status(net:RoomNetwork,config:&VmBridgeOptions,gateway_ip:Ipv4Addr)->BridgeStatus{
    BridgeStatus{
        virtual_ip:config.virtual_ip,target_ip:config.target_ip,gateway_ip,
        windows_route:format!("route add {} mask {} {}",net.subnet,Ipv4Addr::from(wire::mask(net.prefix)),gateway_ip),
        linux_route:format!("sudo ip route add {} via {}",net.cidr(),gateway_ip),
    }
}
pub struct BridgeRuntime {
    pub info:BridgeStatus,
    _lease:Option<ForwardingLease>,
}
impl BridgeRuntime{
    pub fn activate(net:RoomNetwork,config:VmBridgeOptions,mock:bool)->Result<Self,String>{
        validate(&net,&config)?;
        if mock{
            let gateway=config.gateway_ip.ok_or("Mock 网桥需要显式 LAN 网卡 IP")?;
            return Ok(Self{info:status(net,&config,gateway),_lease:None});
        }
        let interfaces=mesh_vnic::local_ipv4_interfaces().map_err(|e|format!("枚举宿主 IPv4 网卡失败: {e}"))?;
        let (gateway,index)=gateway_for(config.target_ip,config.gateway_ip,&interfaces)?;
        let room_indexes:Vec<_>=interfaces.iter().filter(|(ip,_,_)|*ip==net.host).map(|(_,_,i)|*i).collect();
        if room_indexes.len()!=1||room_indexes[0]==index{
            return Err("未找到独立的 MeshLink 与虚拟机 LAN 网卡".into());
        }
        // A pre-existing more specific route must not take VM packets to a
        // VPN/default gateway. Accept only the selected on-link interface.
        let route=powershell(&format!(
            "$r=@(Find-NetRoute -RemoteIPAddress '{}' | Where-Object {{ $_.DestinationPrefix }}); if($r.Count -ne 1){{throw 'Cannot determine unique route'}}; Write-Output (\"$($r[0].InterfaceIndex)|$($r[0].NextHop)\")",
            config.target_ip))?;
        if route.trim()!=format!("{index}|0.0.0.0"){
            return Err(format!("虚拟机没有经选定 LAN 网卡直连：实际路由 {route}"));
        }
        let mut lease=ForwardingLease{changes:vec![]};
        lease.enable(room_indexes[0],net.host)?;
        lease.enable(index,gateway)?;
        Ok(Self{info:status(net,&config,gateway),_lease:Some(lease)})
    }
}
/// Run a narrowly scoped local Windows network cmdlet. Only typed IPv4 and
/// OS interface indexes enter the command, and output is drained while waiting
/// so the host worker can time out instead of hanging during room shutdown.
fn powershell(script:&str)->Result<String,String>{
    let mut cmd=Command::new("powershell.exe");
    #[cfg(windows)] {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    let mut child=cmd.args(["-NoProfile","-NonInteractive","-Command"])
        .arg(format!("$ErrorActionPreference='Stop'; {script}"))
        .stdout(Stdio::piped()).stderr(Stdio::piped()).spawn()
        .map_err(|e|format!("启动 Windows 网络配置失败: {e}"))?;
    let mut stdout=child.stdout.take().ok_or("无 PowerShell 输出")?;
    let mut stderr=child.stderr.take().ok_or("无 PowerShell 错误输出")?;
    let out=std::thread::spawn(move||{let mut b=Vec::new();let _=stdout.read_to_end(&mut b);b});
    let err=std::thread::spawn(move||{let mut b=Vec::new();let _=stderr.read_to_end(&mut b);b});
    let deadline=Instant::now()+Duration::from_secs(20);
    let status=loop{
        match child.try_wait(){
            Ok(Some(s))=>break Some(s),
            Ok(None) if Instant::now()<deadline=>std::thread::sleep(Duration::from_millis(25)),
            _=>{let _=child.kill();let _=child.wait();break None;}
        }
    };
    let stdout=String::from_utf8_lossy(&out.join().unwrap_or_default()).trim().to_owned();
    let stderr=String::from_utf8_lossy(&err.join().unwrap_or_default()).trim().to_owned();
    if status.is_some_and(|s|s.success()){Ok(stdout)}else{
        Err(format!("虚拟机桥接网络配置失败（请检查管理员权限及网卡）：{}",if stderr.is_empty(){"命令失败或超时"}else{&stderr}))
    }
}
struct ForwardingLease{changes:Vec<(u32,Ipv4Addr)>}
impl ForwardingLease{
    fn enable(&mut self,index:u32,ip:Ipv4Addr)->Result<(),String>{
        let old=powershell(&format!("(Get-NetIPInterface -InterfaceIndex {index} -AddressFamily IPv4 -PolicyStore ActiveStore).Forwarding"))?;
        match old.trim(){
            "Enabled"=>Ok(()),
            "Disabled"=>{
                // Register before writing so a partially failed operation also gets cleanup.
                self.changes.push((index,ip));
                powershell(&format!("Set-NetIPInterface -InterfaceIndex {index} -AddressFamily IPv4 -PolicyStore ActiveStore -Forwarding Enabled; (Get-NetIPInterface -InterfaceIndex {index} -AddressFamily IPv4 -PolicyStore ActiveStore).Forwarding"))
                    .and_then(|v|if v.trim()=="Enabled"{Ok(())}else{Err("网卡 IPv4 转发未启用".into())})
            }
            _=>Err(format!("无法确定接口 {index} 的原始转发设置")),
        }
    }
}
impl Drop for ForwardingLease{
    fn drop(&mut self){
        for (index,ip) in self.changes.drain(..).rev(){
            let result=powershell(&format!("if(Get-NetIPAddress -InterfaceIndex {index} -IPAddress '{ip}' -AddressFamily IPv4 -ErrorAction SilentlyContinue){{Set-NetIPInterface -InterfaceIndex {index} -AddressFamily IPv4 -PolicyStore ActiveStore -Forwarding Disabled}}"));
            if let Err(e)=result{tracing::warn!(error=%e,"VM bridge forwarding restore failed");}
        }
    }
}

/// RFC1624 one's-complement adjustment for changing a 32-bit IP address in a
/// TCP/UDP pseudo header. Handles fragments (only the first contains L4).
fn adjust(sum:u16,old:Ipv4Addr,new:Ipv4Addr)->u16{
    let a=old.octets();let b=new.octets();
    let mut n=u32::from(!sum);
    for i in [0,2]{
        n+=u32::from(!u16::from_be_bytes([a[i],a[i+1]]))+u32::from(u16::from_be_bytes([b[i],b[i+1]]));
    }
    while n>>16!=0{n=(n&0xffff)+(n>>16);}
    !(n as u16)
}
fn patch_header(packet:&mut [u8],source:bool,old:Ipv4Addr,new:Ipv4Addr,quoted:bool)->Option<()>{
    if packet.len()<20||packet[0]>>4!=4{return None;}
    let header=(packet[0]&15)as usize*4;
    if header<20||header>packet.len(){return None;}
    let offset=if source{12}else{16};
    if packet[offset..offset+4]!=old.octets(){return None;}
    let fragment=u16::from_be_bytes([packet[6],packet[7]])&0x1fff;
    if fragment==0{
        let pos=match packet[9]{6=>Some(header+16),17=>Some(header+6),_=>None};
        if let Some(pos)=pos{
            if packet.len()>=pos+2{
                let sum=u16::from_be_bytes([packet[pos],packet[pos+1]]);
                if packet[9]!=17||sum!=0{
                    let sum=adjust(sum,old,new);
                    let sum=if packet[9]==17&&sum==0{0xffff}else{sum};
                    packet[pos..pos+2].copy_from_slice(&sum.to_be_bytes());
                }
            }else if !quoted{return None;}
        }
    }
    packet[offset..offset+4].copy_from_slice(&new.octets());
    packet[10]=0;packet[11]=0;
    let sum=mesh_vnic::icmp_checksum(&packet[..header]);
    packet[10..12].copy_from_slice(&sum.to_be_bytes());Some(())
}
/// Translate one selected VM address; preserve guest IP and ports, so the VM
/// can initiate traffic back to a guest via its explicit return route.
pub fn translate(bytes:&[u8],source:bool,old:Ipv4Addr,new:Ipv4Addr)->Option<Vec<u8>>{
    wire::ipv4(bytes)?;
    let mut packet=bytes.to_vec();
    let header=(packet[0]&15)as usize*4;
    let frag=u16::from_be_bytes([packet[6],packet[7]]);
    patch_header(&mut packet,source,old,new,false)?;
    // ICMP error messages quote the reverse packet. Map the inner address and
    // checksum too (PMTU, unreachable); echo payload has no pseudo header.
    if packet[9]==1&&frag&0x1fff==0&&packet.len()>=header+8{
        if matches!(packet[header],3|4|5|11|12){
            if frag&0x2000!=0{return None;}
            let _=patch_header(&mut packet[header+8..],!source,old,new,true);
            packet[header+2]=0;packet[header+3]=0;
            let sum=mesh_vnic::icmp_checksum(&packet[header..]);
            packet[header+2..header+4].copy_from_slice(&sum.to_be_bytes());
        }
    }
    Some(packet)
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test]fn gateway_auto_and_explicit_selection(){
        let a="192.168.56.1".parse().unwrap();let b="192.168.56.2".parse().unwrap();let vm="192.168.56.10".parse().unwrap();
        assert_eq!(gateway_for(vm,None,&[(a,24,7)]).unwrap(),(a,7));
        assert!(gateway_for(vm,None,&[(a,24,7),(b,24,8)]).is_err());
        assert_eq!(gateway_for(vm,Some(b),&[(a,24,7),(b,24,8)]).unwrap(),(b,8));
    }
    fn pseudo_sum(p:&[u8])->u16{
        let h=(p[0]&15)as usize*4;let mut data=Vec::new();
        data.extend_from_slice(&p[12..20]);data.extend_from_slice(&[0,p[9]]);
        data.extend_from_slice(&((p.len()-h) as u16).to_be_bytes());data.extend_from_slice(&p[h..]);
        mesh_vnic::icmp_checksum(&data)
    }
    fn packet(src:Ipv4Addr,dst:Ipv4Addr,protocol:u8)->Vec<u8>{
        let mut p=vec![0u8;if protocol==6{44}else{32}];p[0]=0x45;
        let len=p.len() as u16;p[2..4].copy_from_slice(&len.to_be_bytes());p[8]=64;p[9]=protocol;
        p[12..16].copy_from_slice(&src.octets());p[16..20].copy_from_slice(&dst.octets());
        p[20..22].copy_from_slice(&27015u16.to_be_bytes());p[22..24].copy_from_slice(&27016u16.to_be_bytes());
        let pos=if protocol==6{p[32]=0x50;36}else{p[24..26].copy_from_slice(&12u16.to_be_bytes());26};
        let sum=pseudo_sum(&p);p[pos..pos+2].copy_from_slice(&sum.to_be_bytes());
        let sum=mesh_vnic::icmp_checksum(&p[..20]);p[10..12].copy_from_slice(&sum.to_be_bytes());p
    }
    #[test]fn two_way_tcp_udp_alias_checksums(){
        let guest="10.77.0.8".parse().unwrap();let alias="10.77.0.200".parse().unwrap();let actual="192.168.56.8".parse().unwrap();
        for proto in [6,17]{
            let p=packet(guest,alias,proto);assert_eq!(pseudo_sum(&p),0);
            let translated=translate(&p,false,alias,actual).unwrap();
            assert_eq!(wire::ipv4(&translated),Some((guest,actual)));
            assert_eq!(mesh_vnic::icmp_checksum(&translated[..20]),0);assert_eq!(pseudo_sum(&translated),0);
            let reply=translate(&packet(actual,guest,proto),true,actual,alias).unwrap();
            assert_eq!(wire::ipv4(&reply),Some((alias,guest)));assert_eq!(pseudo_sum(&reply),0);
        }
    }
    #[test]fn udp_zero_checksum_and_echo(){
        let guest="10.77.0.8".parse().unwrap();let alias="10.77.0.200".parse().unwrap();let actual="192.168.56.8".parse().unwrap();
        let mut p=packet(guest,alias,17);p[26..28].fill(0);
        let new=translate(&p,false,alias,actual).unwrap();assert_eq!(&new[26..28],&[0,0]);
        let echo=crate::icmp::echo_request(guest,alias);
        let new=translate(&echo,false,alias,actual).unwrap();assert_eq!(wire::ipv4(&new),Some((guest,actual)));
        assert_eq!(mesh_vnic::icmp_checksum(&new[20..]),0);
    }
    // Actual Windows IPv4 router + two independent Wintun interfaces.
    // The second Wintun emulates the physical VM-facing NIC; the test does
    // not mock Windows forwarding or demand an external hypervisor.
    #[test]
    #[ignore]
    fn windows_vm_forwarding_smoke(){
        use mesh_vnic::{MeshVnic,VnicConfig};
        let addr=|s:&str|s.parse::<Ipv4Addr>().unwrap();
        let host=addr("10.219.178.1");let guest=addr("10.219.178.2");
        let alias=addr("10.219.178.10");let gateway=addr("10.219.179.1");let target=addr("10.219.179.2");
        let network=RoomNetwork::from_cidr("10.219.178.0/24",host,Some(alias)).unwrap();
        let config=|name:&str,ip,subnet|VnicConfig{
            adapter_name:name.into(),tunnel_type:"MeshLink".into(),ring_capacity:0x400000,
            virtual_ip:ip,prefix_len:24,overlay_net:subnet,overlay_prefix:24,tx_queue_len:1024,
            shutdown_timeout:Duration::from_secs(5),requested_guid:None,
        };
        let dll=std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../third_party/wintun/bin/amd64/wintun.dll");
        let mut room=MeshVnic::create_room_with_dll(&dll,config("MeshLinkBridgeRoomSmoke",host,network.subnet)).expect("create room adapter");
        let mut lan=MeshVnic::create_room_with_dll(&dll,config("MeshLinkBridgeLanSmoke",gateway,addr("10.219.179.0"))).expect("create VM-side adapter");
        let vm=BridgeRuntime::activate(network,VmBridgeOptions{virtual_ip:alias,target_ip:target,gateway_ip:Some(gateway)},false).expect("enable Windows IPv4 forwarding");
        room.add_peer_route(guest).unwrap();
        let request=packet(guest,alias,17);
        let outgoing=translate(&request,false,alias,target).unwrap();
        room.send(outgoing.clone()).unwrap();
        let observe=|nic:&MeshVnic,src,dst|{
            let deadline=Instant::now()+Duration::from_secs(10);
            while Instant::now()<deadline{
                if let Some(p)=nic.recv_timeout(Duration::from_millis(200)).unwrap(){
                    if wire::ipv4(&p)==Some((src,dst))&&p.get(9)==Some(&17){return p;}
                }
            }
            panic!("Windows failed to forward {src} -> {dst}");
        };
        let received=observe(&lan,guest,target);
        assert_eq!(pseudo_sum(&received),0);
        let reply=packet(target,guest,17);
        lan.send(reply).unwrap();
        let returned=observe(&room,target,guest);
        let translated=translate(&returned,true,target,alias).unwrap();
        assert_eq!(wire::ipv4(&translated),Some((alias,guest)));
        assert_eq!(pseudo_sum(&translated),0);
        drop(vm);lan.stop().unwrap();room.stop().unwrap();
        println!("Actual Windows IPv4 forwarding and VM alias round trip PASS");
    }

}
