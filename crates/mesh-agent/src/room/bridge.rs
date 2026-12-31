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
/// Real LAN mode keeps the actual server IP on both directions. The plan
/// is computed before advertising the room and contains only an on-link
/// RFC1918 target or subnet selected by the host.
#[derive(Clone,Copy)]
pub struct LanPlan{
    pub route:wire::LanRoute,
    gateway:Ipv4Addr,index:u32,auto_nat:bool,zero_config:bool,
}
impl LanPlan{
    pub(super) fn interface_index(&self)->u32{self.index}
    pub(super) fn gateway_binding(&self)->Option<(Ipv4Addr,u32)>{self.zero_config.then_some((self.gateway,self.index))}
    pub fn prepare(net:RoomNetwork,config:&mesh_ipc::proto::LanRouteOptions,mock:bool)->Result<Self,String>{
        if !config.target_ip.is_private()||net.contains(config.target_ip){return Err("游戏服务端实际 IP 必须位于房间虚拟网段之外的私有 LAN".into());}
        let interfaces=if mock{
            vec![(config.gateway_ip.ok_or("Mock 真实 LAN 需要宿主 LAN IP")?,24,1)]
        }else{mesh_vnic::local_ipv4_interfaces().map_err(|e|format!("枚举宿主 IPv4 网卡失败: {e}"))?};
        let (gateway,index)=gateway_for(config.target_ip,config.gateway_ip,&interfaces)?;
        if net.contains(gateway){return Err("真实 LAN 网卡与房间虚拟网段重叠".into());}
        let physical_prefix=interfaces.iter().find(|(ip,_,i)|*ip==gateway&&*i==index).ok_or("LAN 网卡已改变")?.1;
        let physical_subnet=Ipv4Addr::from(u32::from(gateway)&wire::mask(physical_prefix));
        if physical_prefix<31&&(config.target_ip==physical_subnet||config.target_ip==Ipv4Addr::from(u32::from(physical_subnet)|!wire::mask(physical_prefix))){return Err("游戏服务端实际 IP 不能为 LAN 网段地址或广播地址".into());}
        let (subnet,prefix)=if !config.whole_lan{(config.target_ip,32)}else if let Some(cidr)=config.cidr.as_deref().filter(|s|!s.trim().is_empty()){
            let (a,p)=cidr.trim().split_once('/').ok_or("实际 LAN 网段格式示例 192.168.10.0/24")?;
            (a.parse::<Ipv4Addr>().map_err(|_|"实际 LAN IPv4 非法")?,p.parse::<u8>().map_err(|_|"实际 LAN 前缀非法")?)
        }else{(physical_subnet,physical_prefix)};
        let route=wire::LanRoute{subnet,prefix,target:config.target_ip};
        route.validate(net)?;
        if prefix<physical_prefix||!wire::same_net(subnet,physical_subnet,physical_prefix){
            return Err("路由网段必须完全位于宿主机选定的直连 LAN 内".into());
        }
        Ok(Self{route,gateway,index,auto_nat:config.auto_nat,zero_config:config.zero_config})
    }
}
#[derive(Debug,Clone,Serialize)]
pub struct LanStatus{
    pub route_cidr:String,pub target_ip:Ipv4Addr,pub gateway_ip:Ipv4Addr,
    pub return_mode:String,pub warning:Option<String>,
    pub windows_route:String,pub linux_route:String,
}
pub struct LanRuntime{pub info:LanStatus,_nat:Option<NatLease>,_forwarding:Option<ForwardingLease>}
impl LanRuntime{
    pub fn activate(net:RoomNetwork,plan:LanPlan,room_id:&str,mock:bool)->Result<Self,String>{
        let mut info=LanStatus{
            route_cidr:plan.route.cidr(),target_ip:plan.route.target,gateway_ip:plan.gateway,
            return_mode:if plan.zero_config{"gateway"}else{"route"}.into(),warning:None,
            windows_route:format!("route add {} mask {} {}",net.subnet,Ipv4Addr::from(wire::mask(net.prefix)),plan.gateway),
            linux_route:format!("sudo ip route add {} via {}",net.cidr(),plan.gateway),
        };
        if mock{return Ok(Self{info,_nat:None,_forwarding:None});}
        let interfaces=mesh_vnic::local_ipv4_interfaces().map_err(|e|e.to_string())?;
        let room_indexes:Vec<_>=interfaces.iter().filter(|(ip,_,_)|*ip==net.host).map(|(_,_,i)|*i).collect();
        if room_indexes.len()!=1||room_indexes[0]==plan.index{return Err("未找到独立的 MeshLink 与实际 LAN 网卡".into());}
        let result=powershell(&format!(
            "$r=@(Find-NetRoute -RemoteIPAddress '{}' | Where-Object {{ $_.DestinationPrefix }}); if($r.Count -ne 1){{throw 'Cannot determine unique route'}}; Write-Output (\"$($r[0].InterfaceIndex)|$($r[0].NextHop)\")",
            plan.route.target))?;
        if result.trim()!=format!("{}|0.0.0.0",plan.index){return Err(format!("游戏服务器不经选定网卡直连：{result}"));}
        if plan.zero_config{return Ok(Self{info,_nat:None,_forwarding:None});}
        let mut forwarding=ForwardingLease{changes:vec![]};
        forwarding.enable(room_indexes[0],net.host)?;
        forwarding.enable(plan.index,plan.gateway)?;
        let nat=if plan.auto_nat{
            match NatLease::create(net,room_id){
                Ok(lease)=>{info.return_mode="nat".into();Some(lease)}
                Err(e)=>{info.warning=Some(format!("自动 NAT 不可用，未修改其他 NAT。请在游戏服务端添加回程路由：{e}"));None}
            }
        }else{None};
        Ok(Self{info,_nat:nat,_forwarding:Some(forwarding)})
    }
}
/// WinNAT has one internal prefix on many Windows versions. Never change
/// or delete pre-existing NATs (e.g. Hyper-V or Docker). Only remove our own.
struct NatLease{name:String,prefix:String}
impl NatLease{
    fn create(net:RoomNetwork,room_id:&str)->Result<Self,String>{
        if room_id.len()!=32||!room_id.bytes().all(|b|b.is_ascii_hexdigit()){return Err("无效房间标识".into());}
        // Do not register a cleanup lease until absence of all NATs is proven.
        powershell("if(@(Get-NetNat).Count -ne 0){throw 'Existing Windows NAT detected'}")?;
        let lease=Self{name:format!("MeshLinkRoom-{room_id}"),prefix:net.cidr()};
        let result=powershell(&format!("if(@(Get-NetNat).Count -ne 0){{throw 'Existing Windows NAT detected'}}; New-NetNat -Name '{}' -InternalIPInterfaceAddressPrefix '{}' | Out-Null; (Get-NetNat -Name '{}').InternalIPInterfaceAddressPrefix",lease.name,lease.prefix,lease.name));
        match result{
            Ok(v) if v.trim()==lease.prefix=>Ok(lease),
            Ok(_)=>Err("Windows 未确认该 NAT 配置".into()),
            Err(e)=>Err(e),
        }
    }
}
impl Drop for NatLease{
    fn drop(&mut self){
        if let Err(e)=powershell(&format!("$n=Get-NetNat -Name '{}' -ErrorAction SilentlyContinue; if($n -and $n.InternalIPInterfaceAddressPrefix -eq '{}'){{$n | Remove-NetNat -Confirm:$false}}",self.name,self.prefix)){
            tracing::warn!(error=%e,"LAN NAT cleanup failed");
        }
    }
}

/// Run a narrowly scoped local Windows network cmdlet. Only typed IPv4 and
/// OS interface indexes enter the command, and output is drained while waiting
/// so the host worker can time out instead of hanging during room shutdown.
pub(super) fn powershell(script:&str)->Result<String,String>{
    let mut cmd=Command::new("powershell.exe");
    #[cfg(windows)] {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    let mut child=cmd.args(["-NoProfile","-NonInteractive","-Command"])
        .arg(format!("$ErrorActionPreference='Stop'; [Console]::OutputEncoding=[System.Text.Encoding]::UTF8; {script}"))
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
// IPs may disappear/change during a network fault. Restore by the original
// stable adapter GUID, not by the presence of the previous IPv4 address.
fn adapter_guid(index:u32,ip:Ipv4Addr)->Result<String,String>{
    let guid=powershell(&format!("if(-not (Get-NetIPAddress -InterfaceIndex {index} -IPAddress '{ip}' -AddressFamily IPv4 -ErrorAction SilentlyContinue)){{throw 'Adapter address changed'}}; [string]((Get-NetAdapter -IncludeHidden -InterfaceIndex {index}).InterfaceGuid)"))?;
    let guid=guid.trim().trim_start_matches('{').trim_end_matches('}');
    if guid.len()!=36||!guid.bytes().enumerate().all(|(i,b)|if [8,13,18,23].contains(&i){b==b'-'}else{b.is_ascii_hexdigit()}){
        return Err("无法读取网卡稳定标识，拒绝修改转发设置".into());
    }
    Ok(guid.to_owned())
}
// Recheck immediately before a property write: an interface index can be
// reused after a driver or VPN reconnect. GUID and IPv4 must still match.
fn assert_adapter_script(index:u32,ip:Ipv4Addr,guid:&str)->String{
    format!("$a=Get-NetAdapter -IncludeHidden -InterfaceIndex {index}; if(([string]$a.InterfaceGuid -ne '{guid}' -and [string]$a.InterfaceGuid -ne '{{{guid}}}') -or -not (Get-NetIPAddress -InterfaceIndex {index} -IPAddress '{ip}' -AddressFamily IPv4 -ErrorAction SilentlyContinue)){{throw 'Adapter identity changed'}}; ")
}
fn restore_interface(guid:&str,property:&str)->Result<(),String>{
    // property is only an internal fixed constant.
    powershell(&format!("$a=@(Get-NetAdapter -IncludeHidden | Where-Object {{ [string]$_.InterfaceGuid -eq '{guid}' -or [string]$_.InterfaceGuid -eq '{{{guid}}}' }}); if($a.Count -ne 1){{throw 'Original adapter unavailable'}}; Set-NetIPInterface -InterfaceIndex ($a[0].InterfaceIndex) -AddressFamily IPv4 -PolicyStore ActiveStore -{property} Disabled")).map(|_|())
}
struct ForwardingLease{changes:Vec<String>}
impl ForwardingLease{
    fn enable(&mut self,index:u32,ip:Ipv4Addr)->Result<(),String>{
        let guid=adapter_guid(index,ip)?;
        let old=powershell(&format!("(Get-NetIPInterface -InterfaceIndex {index} -AddressFamily IPv4 -PolicyStore ActiveStore).Forwarding"))?;
        match old.trim(){
            "Enabled"=>Ok(()),
            "Disabled"=>{
                let check=assert_adapter_script(index,ip,&guid);
                self.changes.push(guid);
                powershell(&format!("{check}Set-NetIPInterface -InterfaceIndex {index} -AddressFamily IPv4 -PolicyStore ActiveStore -Forwarding Enabled; (Get-NetIPInterface -InterfaceIndex {index} -AddressFamily IPv4 -PolicyStore ActiveStore).Forwarding"))
                    .and_then(|v|if v.trim()=="Enabled"{Ok(())}else{Err("网卡 IPv4 转发未启用".into())})
            }
            _=>Err(format!("无法确定接口 {index} 的原始转发设置")),
        }
    }
}
impl Drop for ForwardingLease{
    fn drop(&mut self){
        for guid in self.changes.drain(..).rev(){
            if let Err(e)=restore_interface(&guid,"Forwarding"){tracing::warn!(error=%e,"VM bridge forwarding restore failed");}
        }
    }
}

/// Same-subnet IPv4 bridge: Wintun is L3, so the room host uses a
/// non-overlapping transit network and owns a /32 route plus proxy ARP
/// entry for each remote guest on the actual LAN interface.
#[derive(Clone,Copy)]
pub struct SameLanPlan{
    pub network:RoomNetwork,
    pub transit:RoomNetwork,
    index:u32,
    start:Ipv4Addr,
    end:Ipv4Addr,
    zero_config:bool,
    reserved_pool:bool,
    pub(super) discovery_ports:[u16;8],
}
impl SameLanPlan{
    pub(super) fn interface_index(&self)->u32{self.index}
    pub(super) fn gateway_binding(&self)->Option<(Ipv4Addr,u32)>{self.zero_config.then_some((self.network.host,self.index))}
    pub fn prepare(config:&mesh_ipc::proto::SameLanOptions,mock:bool)->Result<Self,String>{
        let (subnet,prefix)=config.cidr.trim().split_once('/').ok_or("请输入规范 LAN 网段，如 192.168.10.0/24")?;
        let subnet:Ipv4Addr=subnet.parse().map_err(|_|"无效 LAN IPv4 网段")?;
        let prefix:u8=prefix.parse().map_err(|_|"无效 LAN 前缀")?;
        if !(16..=30).contains(&prefix)||u32::from(subnet)&wire::mask(prefix)!=u32::from(subnet){return Err("LAN 网段必须是规范的 /16–/30 网段地址".into());}
        let interfaces=if mock{
            vec![(config.host_lan_ip.ok_or("Mock 需要宿主 LAN IP")?,prefix,1)]
        }else{mesh_vnic::local_ipv4_interfaces().map_err(|e|e.to_string())?};
        let candidates:Vec<_>=interfaces.iter().copied().filter(|(ip,p,_)|*p==prefix&&wire::same_net(*ip,subnet,prefix)&&config.host_lan_ip.is_none_or(|x|x==*ip)).collect();
        let [(host,_,index)]=candidates.as_slice()else{return Err("没有唯一匹配的宿主 LAN 网卡：请填写实际网段与宿主网卡 IP（不是虚拟机服务端 IP）".into());};
        let network=RoomNetwork::from_cidr(&config.cidr,*host,None)?;
        let last=u32::from(network.broadcast())-1;
        let first=u32::from(network.subnet)+1;
        let (start,end)=match(config.pool_start,config.pool_end){
            (None,None)=>(Ipv4Addr::from(last.saturating_sub(31).max(first)),Ipv4Addr::from(last)),
            (Some(s),Some(e)) if network.usable(s)&&network.usable(e)&&s<=e&&u32::from(e)-u32::from(s)<256=>(s,e),
            _=>return Err("地址池须在实际 LAN 内，起止地址有效，最多 256 个地址".into()),
        };
        if start==end && start==*host{return Err("地址池不能只包含房主地址".into());}
        let reserved_pool=config.pool_start.is_some();
        if reserved_pool&&start<=*host&&*host<=end{return Err("预留成员地址池不能包含房主实际 IP".into());}
        if config.discovery_ports.len()>8||config.discovery_ports.contains(&0)||config.discovery_ports.iter().enumerate().any(|(i,p)|config.discovery_ports[..i].contains(p))||(!config.zero_config&&!config.discovery_ports.is_empty()){return Err("UDP 搜房仅支持免配置模式，最多 8 个有效端口".into());}
        let mut discovery_ports=[0;8];discovery_ports[..config.discovery_ports.len()].copy_from_slice(&config.discovery_ports);
        let seed=wire::random::<1>()?[0];
        let transit=(0..=255u8).find_map(|i|{
            let third=seed.wrapping_add(i);
            let n=Ipv4Addr::new(10,253,third,0);
            if wire::same_net(subnet,n,prefix.min(24))||interfaces.iter().any(|(ip,p,_)|wire::same_net(*ip,n,(*p).min(24))){return None;}
            Some(RoomNetwork{subnet:n,prefix:24,host:Ipv4Addr::new(10,253,third,1),vm_alias:None})
        }).ok_or("无法找到不冲突的内部转发网段")?;
        Ok(Self{network,transit,index:*index,start,end,zero_config:config.zero_config,reserved_pool,discovery_ports})
    }
}
#[derive(Debug,Clone,Serialize)]
pub struct SameLanStatus{
    pub cidr:String,
    pub host_lan_ip:Ipv4Addr,
    pub pool_start:Ipv4Addr,
    pub pool_end:Ipv4Addr,
    pub proxy_count:usize,
    pub return_mode:String,
    pub reserved_pool:bool,
    pub proxy_warning:Option<String>,
}
/// These Windows IP Helper APIs take IPv4 values in network byte order.
/// Only successful creations own an entry; never delete existing entries.
#[cfg(windows)]
#[link(name="iphlpapi")]
unsafe extern "system"{
    fn SendARP(dest:u32,src:u32,mac:*mut u32,len:*mut u32)->u32;
    fn CreateProxyArpEntry(address:u32,mask:u32,index:u32)->u32;
    fn DeleteProxyArpEntry(address:u32,mask:u32,index:u32)->u32;
}
struct ProxyArpLease{ip:Ipv4Addr,index:u32,mock:bool}
impl ProxyArpLease{
    fn create(ip:Ipv4Addr,index:u32,mock:bool)->Result<Self,String>{
        if !mock{
            #[cfg(windows)] {
                let code=unsafe{CreateProxyArpEntry(u32::from_ne_bytes(ip.octets()),u32::MAX,index)};
                if code!=0{return Err(format!("Windows 代理 ARP 创建失败 ({code})，请确认实际 LAN 网卡支持代理 ARP；可改用真实 LAN 路由模式"));}
            }
            #[cfg(not(windows))] return Err("同网段桥接需要 Windows".into());
        }
        Ok(Self{ip,index,mock})
    }
}
impl Drop for ProxyArpLease{
    fn drop(&mut self){
        if !self.mock{
            #[cfg(windows)]{
                let code=unsafe{DeleteProxyArpEntry(u32::from_ne_bytes(self.ip.octets()),u32::MAX,self.index)};
                if code!=0{tracing::warn!(ip=%self.ip,code,"proxy ARP cleanup failed");}
            }
        }
    }
}
fn arp_free(ip:Ipv4Addr,host:Ipv4Addr,mock:bool)->Result<bool,String>{
    if mock{return Ok(true);}
    if mesh_vnic::local_ipv4_interfaces().map_err(|e|e.to_string())?.iter().any(|(a,_,_)|*a==ip){return Ok(false);}
    #[cfg(windows)]{
        let mut mac=[0u32;2];let mut len=6;
        let code=unsafe{SendARP(u32::from_ne_bytes(ip.octets()),u32::from_ne_bytes(host.octets()),mac.as_mut_ptr(),&mut len)};
        // ERROR_BAD_NET_NAME: no ARP response on Windows Vista and later.
        // On any other error, do not assume the address is free.
        return match code{0=>Ok(false),67=>Ok(true),_=>Err(format!("无法检测 LAN IP {ip} 是否重复（ARP 错误 {code}）"))};
    }
    #[cfg(not(windows))] Err("ARP 检测仅支持 Windows".into())
}
struct WeakHostLease{guid:String,receive:bool,send:bool}
impl WeakHostLease{
    fn enable(index:u32,ip:Ipv4Addr)->Result<Self,String>{
        let guid=adapter_guid(index,ip)?;
        let old=powershell(&format!("$i=Get-NetIPInterface -InterfaceIndex {index} -AddressFamily IPv4 -PolicyStore ActiveStore; Write-Output (\"$($i.WeakHostReceive)|$($i.WeakHostSend)\")"))?;
        let (receive,send)=match old.trim(){"Enabled|Enabled"=>(false,false),"Disabled|Enabled"=>(true,false),"Enabled|Disabled"=>(false,true),"Disabled|Disabled"=>(true,true),_=>return Err("无法读取 Windows 弱主机模式".into())};
        let lease=Self{guid,receive,send};
        if receive||send{let check=assert_adapter_script(index,ip,&lease.guid);powershell(&format!("{check}Set-NetIPInterface -InterfaceIndex {index} -AddressFamily IPv4 -PolicyStore ActiveStore -WeakHostReceive Enabled -WeakHostSend Enabled"))?;}
        Ok(lease)
    }
}
impl Drop for WeakHostLease{
    fn drop(&mut self){
        for (changed,prop) in [(self.receive,"WeakHostReceive"),(self.send,"WeakHostSend")]{
            if changed{if let Err(e)=restore_interface(&self.guid,prop){tracing::warn!(error=%e,"weak host restore failed");}}
        }
    }
}
pub struct SameLanRuntime{
    plan:SameLanPlan,
    mock:bool,
    proxies:std::collections::HashMap<Ipv4Addr,ProxyArpLease>,
    installed:std::collections::HashSet<Ipv4Addr>,
    weak:Option<WeakHostLease>,
    forwarding:Option<ForwardingLease>,
    guard:Option<super::network_guard::NetworkGuard>,
    fault:Option<String>,
    proxy_warning:Option<String>,
}
impl SameLanRuntime{
    pub fn activate(plan:SameLanPlan,mock:bool)->Result<Self,String>{
        // Creating an empty room never changes physical adapter forwarding.
        Ok(Self{plan,mock,proxies:Default::default(),installed:Default::default(),weak:None,forwarding:None,guard:None,fault:None,proxy_warning:None})
    }
    pub(super) fn set_guard(&mut self,guard:Option<super::network_guard::NetworkGuard>){self.guard=guard;}
    pub(super) fn take_fault(&mut self)->Option<String>{self.fault.take()}
    fn verify_guard(&mut self)->Result<(),String>{
        if let Some(guard)=&self.guard{
            if let Err(e)=guard.verify(){self.fault=Some(e.clone());return Err(e);}
        }
        Ok(())
    }
    fn enable_forwarding(&mut self)->Result<(),String>{
        if self.mock||self.weak.is_some(){return Ok(());}
        self.verify_guard()?;
        let plan=self.plan;
        let interfaces=mesh_vnic::local_ipv4_interfaces().map_err(|e|e.to_string())?;
        let indexes:Vec<_>=interfaces.iter().filter(|(ip,p,_)|*ip==plan.transit.host&&*p==plan.transit.prefix).map(|(_,_,i)|*i).collect();
        let [index]=indexes.as_slice()else{return Err("未找到内部转发网卡".into());};
        if *index==plan.index{return Err("房主 LAN 与内部转发网卡不可相同".into());}
        let connection=powershell(&format!("(Get-NetIPInterface -InterfaceIndex {} -AddressFamily IPv4 -PolicyStore ActiveStore).ConnectionState",plan.index))?;
        if connection.trim()!="Connected"{return Err("房主实际 LAN 网卡未连接".into());}
        let forwarding=if plan.zero_config{None}else{let mut lease=ForwardingLease{changes:vec![]};lease.enable(*index,plan.transit.host)?;lease.enable(plan.index,plan.network.host)?;Some(lease)};
        let weak=WeakHostLease::enable(*index,plan.transit.host)?;
        self.verify_guard()?;
        self.weak=Some(weak);self.forwarding=forwarding;
        Ok(())
    }
    fn idle_cleanup(&mut self){
        if self.installed.is_empty(){self.weak.take();self.forwarding.take();self.proxy_warning=None;}
    }
    pub fn choose(&self,preferred:Option<Ipv4Addr>,used:impl Fn(Ipv4Addr)->bool)->Result<Ipv4Addr,String>{
        let available=|ip|self.plan.network.member(ip)&&ip!=self.plan.network.host&&!used(ip)&&!self.installed.contains(&ip);
        if let Some(ip)=preferred{
            if !available(ip)||!arp_free(ip,self.plan.network.host,self.mock)?{return Err(format!("指定 IP {ip} 已占用、不可用或不在房间网段"));}
            return Ok(ip);
        }
        // Bound synchronous ARP probes to keep the room responsive.
        for ip in (u32::from(self.plan.end).saturating_sub(255).max(u32::from(self.plan.start))..=u32::from(self.plan.end)).rev().map(Ipv4Addr::from).filter(|ip|available(*ip)).take(6){
            if arp_free(ip,self.plan.network.host,self.mock)?{return Ok(ip);}
        }
        Err("未找到空闲自动分配 IP，请调整地址池或手动指定未占用 IP".into())
    }
    pub fn install(&mut self,overlay:&super::Overlay,ip:Ipv4Addr)->Result<(),String>{
        if self.installed.contains(&ip){return Ok(());}
        if !arp_free(ip,self.plan.network.host,self.mock)?{return Err(format!("IP {ip} 在加入期间已被 LAN 设备占用"));}
        // Confirm this /32 is safe before any physical-interface changes.
        overlay.lock().unwrap().add_lan_route(ip,32).map_err(|e|e.to_string())?;
        if let Err(e)=self.enable_forwarding(){
            self.fault.get_or_insert(e.clone());
            let _=overlay.lock().unwrap().remove_lan_route(ip,32);
            self.idle_cleanup();
            return Err(e);
        }
        if self.plan.zero_config{self.installed.insert(ip);return Ok(());}
        let result=(||{
            match ProxyArpLease::create(ip,self.plan.index,self.mock){
                Ok(lease)=>{
                    // If the first real forwarding activation disrupted an
                    // uplink, remove the proxy and /32 before leaving the room.
                    if self.proxies.is_empty(){
                        if let Err(e)=self.verify_guard(){
                            drop(lease);let _=overlay.lock().unwrap().remove_lan_route(ip,32);return Err(e);
                        }
                    }
                    self.proxies.insert(ip,lease);self.installed.insert(ip);Ok(())
                }
                Err(e)=>{
                    // A VM with an explicit return route does not need proxy ARP.
                    // Keep the installed /32 and forwarding for this mode, but
                    // report that physical peers require the generated route.
                    self.proxy_warning=Some(format!("代理 ARP 未能创建，需配置虚拟机回程路由：{e}"));
                    if let Err(e)=self.verify_guard(){let _=overlay.lock().unwrap().remove_lan_route(ip,32);return Err(e);}
                    self.installed.insert(ip);Ok(())
                }
            }
        })();
        if result.is_err(){self.idle_cleanup();}
        result
    }
    pub fn release(&mut self,overlay:&super::Overlay,ip:Ipv4Addr){
        self.proxies.remove(&ip);
        if self.installed.remove(&ip){
            if let Err(e)=overlay.lock().unwrap().remove_lan_route(ip,32){tracing::warn!(error=%e,ip=%ip,"same-LAN route cleanup failed");}
        }
        self.idle_cleanup();
    }
    pub fn status(&self)->SameLanStatus{
        SameLanStatus{cidr:self.plan.network.cidr(),host_lan_ip:self.plan.network.host,pool_start:self.plan.start,pool_end:self.plan.end,proxy_count:self.proxies.len(),return_mode:if self.plan.zero_config{"gateway"}else{"route"}.into(),reserved_pool:self.plan.reserved_pool,proxy_warning:self.proxy_warning.clone()}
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

    #[test]
    fn lan_plan_selects_single_real_target_or_subnet(){
        let ip=|s:&str|s.parse::<Ipv4Addr>().unwrap();
        let n=RoomNetwork::from_cidr("10.77.0.0/24",ip("10.77.0.1"),None).unwrap();
        let mut opt=mesh_ipc::proto::LanRouteOptions{target_ip:ip("192.168.10.155"),gateway_ip:Some(ip("192.168.10.147")),whole_lan:false,cidr:None,auto_nat:true,zero_config:false};
        assert_eq!(LanPlan::prepare(n,&opt,true).unwrap().route.cidr(),"192.168.10.155/32");
        opt.whole_lan=true;
        assert_eq!(LanPlan::prepare(n,&opt,true).unwrap().route.cidr(),"192.168.10.0/24");
        opt.cidr=Some("192.168.0.0/16".into());
        assert!(LanPlan::prepare(n,&opt,true).is_err());
    }
    #[test]
    #[ignore]
    fn windows_real_lan_forwarding_smoke(){
        use mesh_vnic::{MeshVnic,VnicConfig};
        let ip=|s:&str|s.parse::<Ipv4Addr>().unwrap();
        let host=ip("10.219.178.1");let guest=ip("10.219.178.2");
        let gateway=ip("10.219.179.1");let target=ip("10.219.179.2");
        let network=RoomNetwork::from_cidr("10.219.178.0/24",host,None).unwrap();
        let config=|name:&str,addr,subnet|VnicConfig{
            adapter_name:name.into(),tunnel_type:"MeshLink".into(),ring_capacity:0x400000,virtual_ip:addr,
            prefix_len:24,overlay_net:subnet,overlay_prefix:24,tx_queue_len:1024,
            shutdown_timeout:Duration::from_secs(5),requested_guid:None,
        };
        let dll=std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../third_party/wintun/bin/amd64/wintun.dll");
        let mut room=MeshVnic::create_room_with_dll(&dll,config("MeshLinkRealLanRoom",host,network.subnet)).expect("create room adapter");
        let mut lan=MeshVnic::create_room_with_dll(&dll,config("MeshLinkRealLanSide",gateway,ip("10.219.179.0"))).expect("create LAN adapter");
        let plan=LanPlan::prepare(network,&mesh_ipc::proto::LanRouteOptions{target_ip:target,gateway_ip:Some(gateway),whole_lan:false,cidr:None,auto_nat:false,zero_config:false},false).unwrap();
        let runtime=LanRuntime::activate(network,plan,"11111111111111111111111111111111",false).expect("enable IPv4 forwarding");
        room.add_peer_route(guest).unwrap();
        let observe=|nic:&MeshVnic,src,dst|{
            let deadline=Instant::now()+Duration::from_secs(10);
            while Instant::now()<deadline{
                if let Some(p)=nic.recv_timeout(Duration::from_millis(200)).unwrap(){
                    if wire::ipv4(&p)==Some((src,dst))&&p.get(9)==Some(&17){return p;}
                }
            }
            panic!("Windows failed to forward {src} -> {dst}");
        };
        room.send(packet(guest,target,17)).unwrap();
        assert_eq!(pseudo_sum(&observe(&lan,guest,target)),0);
        lan.send(packet(target,guest,17)).unwrap();
        assert_eq!(pseudo_sum(&observe(&room,target,guest)),0);
        drop(runtime);lan.stop().unwrap();room.stop().unwrap();
        // On a fresh guest adapter, an actual host route outside the room is
        // installed and used by a real Windows UDP socket.
        let local=ip("10.221.178.3");let server=ip("192.168.243.55");
        let mut guest_nic=MeshVnic::create_room_with_dll(&dll,config("MeshLinkRealLanGuest",local,ip("10.221.178.0"))).expect("guest adapter");
        guest_nic.add_room_lan_route(server,32).unwrap();
        assert!(guest_nic.routes_via_self().unwrap().contains(&(server,32)));
        let socket=std::net::UdpSocket::bind((local,0)).unwrap();
        let marker=b"meshlink-original-server-address";
        let deadline=Instant::now()+Duration::from_secs(8);
        let mut captured=false;
        while Instant::now()<deadline{
            let _=socket.send_to(marker,(server,27191));
            if let Some(p)=guest_nic.recv_timeout(Duration::from_millis(200)).unwrap(){
                if wire::ipv4(&p)==Some((local,server))&&p.windows(marker.len()).any(|x|x==marker){captured=true;break;}
            }
        }
        assert!(captured,"real Windows UDP must use the installed original-IP host route");
        guest_nic.stop().unwrap();
        println!("Actual LAN packet forwarding and Windows original-IP host route PASS");
    }

    #[test]
    #[ignore]
    fn windows_same_lan_transit_forwarding_smoke(){
        use mesh_vnic::{MeshVnic,VnicConfig};
        let ip=|s:&str|s.parse::<Ipv4Addr>().unwrap();
        let physical=ip("10.218.179.1");let guest=ip("10.218.179.201");let server=ip("10.218.179.155");
        let config=|name:&str,net:RoomNetwork|VnicConfig{
            adapter_name:name.into(),tunnel_type:"MeshLink".into(),ring_capacity:0x400000,virtual_ip:net.host,
            prefix_len:net.prefix,overlay_net:net.subnet,overlay_prefix:net.prefix,tx_queue_len:1024,
            shutdown_timeout:Duration::from_secs(5),requested_guid:None,
        };
        let dll=std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../third_party/wintun/bin/amd64/wintun.dll");
        let net=RoomNetwork::from_cidr("10.218.179.0/24",physical,None).unwrap();
        let mut lan=MeshVnic::create_room_with_dll(&dll,config("MeshLinkSameLanSide",net)).unwrap();
        let plan=SameLanPlan::prepare(&mesh_ipc::proto::SameLanOptions{cidr:net.cidr(),host_lan_ip:Some(physical),pool_start:None,pool_end:None,zero_config:false,discovery_ports:vec![]},false).unwrap();
        let mut room=MeshVnic::create_room_with_dll(&dll,config("MeshLinkSameLanTransit",plan.transit)).unwrap();
        let previous=powershell(&format!("(Get-NetIPInterface -InterfaceIndex {} -AddressFamily IPv4 -PolicyStore ActiveStore).Forwarding",plan.index)).unwrap();
        let mut runtime=SameLanRuntime::activate(plan,false).expect("prepare Windows same-prefix routing");
        assert!(runtime.forwarding.is_none(),"empty room must not touch physical forwarding");
        assert_eq!(powershell(&format!("(Get-NetIPInterface -InterfaceIndex {} -AddressFamily IPv4 -PolicyStore ActiveStore).Forwarding",plan.index)).unwrap(),previous);
        runtime.enable_forwarding().expect("enable Windows same-prefix routing only when needed");
        // Wintun has no Ethernet ARP. This test exercises the actual Windows
        // /32 routing and forwarding, not physical proxy ARP response.
        room.add_room_lan_route(guest,32).unwrap();
        let observe=|nic:&MeshVnic,src,dst|{
            let deadline=Instant::now()+Duration::from_secs(10);
            while Instant::now()<deadline{
                if let Some(p)=nic.recv_timeout(Duration::from_millis(200)).unwrap(){
                    if wire::ipv4(&p)==Some((src,dst))&&p.get(9)==Some(&17){return p;}
                }
            }
            panic!("Windows failed same-LAN forwarding {src} -> {dst}");
        };
        room.send(packet(guest,server,17)).unwrap();
        assert_eq!(pseudo_sum(&observe(&lan,guest,server)),0);
        lan.send(packet(server,guest,17)).unwrap();
        assert_eq!(pseudo_sum(&observe(&room,server,guest)),0);
        room.remove_room_lan_route(guest,32).unwrap();
        assert!(!room.routes_via_self().unwrap().contains(&(guest,32)));
        drop(runtime);
        assert_eq!(powershell(&format!("(Get-NetIPInterface -InterfaceIndex {} -AddressFamily IPv4 -PolicyStore ActiveStore).Forwarding",plan.index)).unwrap(),previous,"restore the original physical IPv4 forwarding setting");
        room.stop().unwrap();lan.stop().unwrap();
        println!("Same-subnet Windows forwarding without address rewrite PASS (ARP requires physical LAN test)");
    }

    // Actual Windows IP stack sends a real native UDP socket on the selected
    // Wintun LAN side. No VM route, proxy ARP, or WinNAT is involved. The VM
    // side returns to the host's native source IP, not the room member.
    #[test]
    #[ignore]
    fn windows_zero_config_gateway_smoke(){
        use mesh_vnic::{MeshVnic,VnicConfig};
        let ip=|s:&str|s.parse::<Ipv4Addr>().unwrap();
        let physical=ip("10.217.179.1");let guest=ip("10.217.179.201");let server=ip("10.217.179.155");
        let dll=std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../third_party/wintun/bin/amd64/wintun.dll");
        let cfg=VnicConfig{adapter_name:"MeshLinkZeroConfigLan".into(),tunnel_type:"MeshLink".into(),ring_capacity:0x400000,virtual_ip:physical,prefix_len:24,overlay_net:ip("10.217.179.0"),overlay_prefix:24,tx_queue_len:1024,shutdown_timeout:Duration::from_secs(5),requested_guid:None};
        let mut lan=MeshVnic::create_room_with_dll(&dll,cfg).unwrap();
        let plan=SameLanPlan::prepare(&mesh_ipc::proto::SameLanOptions{cidr:"10.217.179.0/24".into(),host_lan_ip:Some(physical),pool_start:None,pool_end:None,zero_config:true,discovery_ports:vec![]},false).unwrap();
        assert_eq!(plan.gateway_binding(),Some((physical,plan.index)));
        let previous=powershell(&format!("(Get-NetIPInterface -InterfaceIndex {} -AddressFamily IPv4 -PolicyStore ActiveStore).Forwarding",plan.index)).unwrap();
        let mut g=mesh_lan_gateway::Gateway::new(physical,plan.index,1234).expect("native socket on selected LAN adapter");
        let request=packet(guest,server,17);g.input(&request);let deadline=Instant::now()+Duration::from_secs(10);let mut got=false;
        while Instant::now()<deadline{g.tick();if let Some(p)=lan.recv_timeout(Duration::from_millis(100)).unwrap(){if wire::ipv4(&p)==Some((physical,server))&&p.get(9)==Some(&17){
            assert_eq!(pseudo_sum(&p),0);let mut reply=packet(server,physical,17);reply[20..22].copy_from_slice(&p[22..24]);reply[22..24].copy_from_slice(&p[20..22]);reply[26..28].fill(0);let sum=pseudo_sum(&reply);reply[26..28].copy_from_slice(&sum.to_be_bytes());lan.send(reply).unwrap();got=true;break;
        }}}
        assert!(got,"native LAN UDP not observed: {:?}",g.stats());let deadline=Instant::now()+Duration::from_secs(8);let mut returned=false;
        while Instant::now()<deadline{g.tick();if let Some(p)=g.pop(){if wire::ipv4(&p)==Some((server,guest))&&p.get(9)==Some(&17){assert_eq!(pseudo_sum(&p),0);assert_eq!(&p[22..24],&27015u16.to_be_bytes());returned=true;break;}}std::thread::sleep(Duration::from_millis(10));}
        assert!(returned,"native LAN UDP return missing: {:?}",g.stats());assert_eq!(g.stats().udp_responses,1);
        assert_eq!(powershell(&format!("(Get-NetIPInterface -InterfaceIndex {} -AddressFamily IPv4 -PolicyStore ActiveStore).Forwarding",plan.index)).unwrap(),previous,"zero-config must not change LAN forwarding");
        drop(g);lan.stop().unwrap();println!("Actual Windows LAN socket return without proxy ARP / VM route PASS");
    }

    #[test]
    fn explicitly_reserved_pool_cannot_include_host(){
        let ip=|s:&str|s.parse::<Ipv4Addr>().unwrap();
        let mut opt=mesh_ipc::proto::SameLanOptions{cidr:"192.168.10.0/24".into(),host_lan_ip:Some(ip("192.168.10.147")),pool_start:Some(ip("192.168.10.140")),pool_end:Some(ip("192.168.10.150")),zero_config:true,discovery_ports:vec![]};
        assert!(SameLanPlan::prepare(&opt,true).is_err());opt.pool_start=Some(ip("192.168.10.200"));opt.pool_end=Some(ip("192.168.10.207"));let p=SameLanPlan::prepare(&opt,true).unwrap();let r=SameLanRuntime::activate(p,true).unwrap();assert_eq!(r.status().return_mode,"gateway");assert!(r.status().reserved_pool);assert_eq!(r.status().proxy_count,0);
    }

    // Optional real WinNAT test: only the ephemeral runner, never remove an
    // existing NAT. If unavailable, the product reports the manual route.
    #[test]
    #[ignore]
    fn windows_real_lan_auto_nat_smoke(){
        use mesh_vnic::{MeshVnic,VnicConfig};
        let ip=|s:&str|s.parse::<Ipv4Addr>().unwrap();
        let host=ip("10.220.178.1");let guest=ip("10.220.178.2");
        let gateway=ip("10.220.179.1");let target=ip("10.220.179.2");
        let network=RoomNetwork::from_cidr("10.220.178.0/24",host,None).unwrap();
        let config=|name:&str,addr,subnet|VnicConfig{
            adapter_name:name.into(),tunnel_type:"MeshLink".into(),ring_capacity:0x400000,virtual_ip:addr,
            prefix_len:24,overlay_net:subnet,overlay_prefix:24,tx_queue_len:1024,
            shutdown_timeout:Duration::from_secs(5),requested_guid:None,
        };
        let dll=std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../third_party/wintun/bin/amd64/wintun.dll");
        let mut room=MeshVnic::create_room_with_dll(&dll,config("MeshLinkNatRoomSmoke",host,network.subnet)).expect("create room adapter");
        let mut lan=MeshVnic::create_room_with_dll(&dll,config("MeshLinkNatLanSmoke",gateway,ip("10.220.179.0"))).expect("create LAN adapter");
        let plan=LanPlan::prepare(network,&mesh_ipc::proto::LanRouteOptions{target_ip:target,gateway_ip:Some(gateway),whole_lan:false,cidr:None,auto_nat:true,zero_config:false},false).unwrap();
        let runtime=LanRuntime::activate(network,plan,"22222222222222222222222222222222",false).expect("enable IPv4 forwarding");
        assert_eq!(runtime.info.return_mode,"nat","WinNAT unavailable: {:?}",runtime.info.warning);
        room.add_peer_route(guest).unwrap();
        room.send(packet(guest,target,17)).unwrap();
        let observe=|nic:&MeshVnic,src,dst|{
            let deadline=Instant::now()+Duration::from_secs(10);
            while Instant::now()<deadline{
                if let Some(p)=nic.recv_timeout(Duration::from_millis(200)).unwrap(){
                    if wire::ipv4(&p)==Some((src,dst))&&p.get(9)==Some(&17){return p;}
                }
            }
            panic!("WinNAT failed to translate {src} -> {dst}");
        };
        let outbound=observe(&lan,gateway,target);
        assert_eq!(pseudo_sum(&outbound),0);
        let mut reply=packet(target,gateway,17);
        reply[20..22].copy_from_slice(&outbound[22..24]);
        reply[22..24].copy_from_slice(&outbound[20..22]);
        reply[26..28].fill(0);
        let sum=pseudo_sum(&reply);reply[26..28].copy_from_slice(&sum.to_be_bytes());
        lan.send(reply).unwrap();
        let inbound=observe(&room,target,guest);
        assert_eq!(pseudo_sum(&inbound),0);
        assert_eq!(&inbound[22..24],&27015u16.to_be_bytes());
        drop(runtime);lan.stop().unwrap();room.stop().unwrap();
        println!("Actual WinNAT UDP original server address round trip PASS");
    }

}
