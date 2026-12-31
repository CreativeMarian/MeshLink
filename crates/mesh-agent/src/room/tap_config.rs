//! Dedicated TAP setup for the experimental desktop Ethernet mode.
//! Only the reserved adapter may be changed. Host bridge configuration remains
//! explicit and pre-existing; never bridge an Internet uplink automatically.
use serde::{Deserialize,Serialize};
use std::net::Ipv4Addr;
use super::wire::{RoomNetwork,same_net};

pub(crate) const TAP_NAME:&str="MeshLink Ethernet";
pub(crate) const BRIDGE_NAME:&str="MeshLink Bridge";
/// Classification is advisory only. Driver descriptions cannot prove a VM
/// or hypervisor's virtual switch forwards downstream Ethernet MACs.
pub(crate) fn adapter_family(description:&str)->&'static str{
    let d=description.to_ascii_lowercase();
    if d.contains("vmware"){"VMware"}else if d.contains("hyper-v")||d.contains("hyper v"){"Hyper-V"}else if d.contains("virtualbox"){"VirtualBox"}else if d.contains("tap-windows"){"TAP 实验端口"}else{"其他专用网卡"}
}


#[derive(Debug,Clone,Serialize,Deserialize)]
pub(crate) struct AdapterInfo{
    pub name:String,pub guid:String,pub index:u32,pub description:String,
    pub status:String,pub bridge_member:bool,pub dhcp:bool,pub router_discovery:bool,
    pub default_route:bool,pub dns:Vec<String>,pub ipv4:Vec<Address>,
    #[serde(default)] pub persistent_ipv4:Vec<Address>,
}
#[derive(Debug,Clone,Serialize,Deserialize)]
pub(crate) struct Address{pub ip:Ipv4Addr,pub prefix:u8,#[serde(default)] pub preferred:bool}
#[derive(Debug,Clone,Serialize,Deserialize)]
pub(crate) struct Inventory{pub tap:Option<AdapterInfo>,pub bridge:Option<AdapterInfo>,#[serde(default)] pub vm_lan:Option<AdapterInfo>,#[serde(default)] pub bridge_members:Vec<String>,#[serde(default)] pub bridge_count:usize,#[serde(default)] pub bridge_state_ok:bool}

pub(crate) fn normalized_guid(raw:&str)->Result<String,String>{
    let s=raw.strip_prefix('{').and_then(|v|v.strip_suffix('}')).unwrap_or(raw);
    if s.len()!=36||!s.bytes().enumerate().all(|(i,b)|if matches!(i,8|13|18|23){b==b'-'}else{b.is_ascii_hexdigit()}){
        return Err("TAP 网卡 GUID 无效".into());
    }
    Ok(s.to_ascii_lowercase())
}
impl Inventory{
    pub(crate) fn tap(&self)->Result<&AdapterInfo,String>{
        let a=self.tap.as_ref().ok_or("未找到专用 TAP 网卡 MeshLink Ethernet，请按二层网桥教程安装并准备网卡")?;
        if a.name!=TAP_NAME||!a.description.to_ascii_lowercase().contains("tap-windows")||a.index==0{
            return Err("专用网卡名称或驱动不匹配，拒绝使用普通网卡或其他 VPN".into());
        }
        normalized_guid(&a.guid)?;
        if a.status.eq_ignore_ascii_case("Disabled")||a.status.eq_ignore_ascii_case("Not Present"){
            return Err("MeshLink Ethernet 已禁用或不存在".into());
        }
        if a.default_route||a.dhcp||a.router_discovery||!a.dns.is_empty(){
            return Err("专用 TAP 必须无默认/分流路由、无 DHCP、无 IPv6 路由器发现和 DNS；请按教程准备".into());
        }
        Ok(a)
    }
    pub(crate) fn guest(&self)->Result<&AdapterInfo,String>{
        let a=self.tap()?;
        if !self.bridge_state_ok{return Err("不能确认 Windows 二层网桥绑定状态；请使用支持 netsh bridge 的 Windows 版本".into());}
        if a.bridge_member||self.bridge.is_some(){
            return Err("加入二层房间的专用 TAP 不得加入 Windows 网桥".into());
        }
        if a.ipv4.iter().any(|ip|!ip.ip.is_link_local()){
            return Err("专用 TAP 已有 IPv4 地址；请先清理该网卡残留地址，MeshLink 不覆盖已有配置".into());
        }
        Ok(a)
    }
    pub(crate) fn host(&self,network:RoomNetwork)->Result<&AdapterInfo,String>{
        self.host_check(network,true)
    }
    pub(crate) fn host_preflight(&self,network:RoomNetwork)->Result<&AdapterInfo,String>{
        self.host_check(network,false)
    }
    fn host_check(&self,network:RoomNetwork,require_live:bool)->Result<&AdapterInfo,String>{
        let a=self.tap()?;
        let b=self.bridge.as_ref().ok_or("缺少专用 Windows 网桥 MeshLink Bridge；请按教程连接专用 VM 网卡与 TAP")?;
        let vm=self.vm_lan.as_ref().ok_or("缺少专用 VM 网卡 MeshLink VM LAN")?;
        if !self.bridge_state_ok||self.bridge_count!=1||self.bridge_members.len()!=2||!vm.bridge_member
            || vm.index==b.index||vm.index==a.index||vm.default_route||vm.dhcp||vm.router_discovery||!vm.dns.is_empty(){
            return Err("无法确认网桥仅包含 TAP 与专用 VM 网卡，拒绝使用其他网卡".into());
        }
        let expected=[normalized_guid(&a.guid)?,normalized_guid(&vm.guid)?];
        let members=self.bridge_members.iter().map(|g|normalized_guid(g)).collect::<Result<Vec<_>,_>>()?;
        if expected[0]==expected[1]||!expected.iter().all(|g|members.contains(g)){return Err("网桥成员 GUID 与专用网卡不匹配".into());}
        let desc=b.description.to_ascii_lowercase();
        if b.name!=BRIDGE_NAME||b.index==a.index||normalized_guid(&b.guid).is_err()
            || !(desc.contains("bridge")||desc.contains("multiplexor"))||!a.bridge_member{
            return Err("无法确认专用 Windows 网桥与 TAP 的桥接状态".into());
        }
        let live=b.status.eq_ignore_ascii_case("Up");
        // NDIS may report DHCP as enabled while both bridge ports are idle,
        // even with a persisted manual address. Only permit that pre-open
        // state if the exact static address is persisted, with no default
        // routes, DNS, IPv6 discovery, or additional addresses. Room bring_up
        // then rechecks the live address and DHCP after opening TAP.
        if b.default_route||b.router_discovery||!b.dns.is_empty()||
            ((require_live||live)&&b.dhcp)||
            b.status.eq_ignore_ascii_case("Disabled")||b.status.eq_ignore_ascii_case("Not Present"){
            return Err("专用网桥不能承载上网默认路由、DHCP、IPv6 路由器发现或 DNS".into());
        }
        let exact=|ip:&Address|ip.ip==network.host&&ip.prefix==network.prefix;
        let active=b.ipv4.iter().filter(|ip|!ip.ip.is_link_local()).collect::<Vec<_>>();
        let persistent=b.persistent_ipv4.iter().filter(|ip|!ip.ip.is_link_local()).collect::<Vec<_>>();
        if active.iter().any(|ip|!exact(ip))||persistent.iter().any(|ip|!exact(ip)){
            return Err("专用网桥存在其他静态 IPv4，拒绝覆盖".into());
        }
        if require_live {
            if !live||active.len()!=1||!active[0].preferred{
                return Err(format!("专用网桥地址 {}/{} 尚未激活或重复地址检测失败",network.host,network.prefix));
            }
        }else if (live&&active.len()!=1)||(!live&&persistent.len()!=1){
            return Err(format!("请在专用网桥上预配置房主地址 {}/{}",network.host,network.prefix));
        }
        if a.ipv4.iter().any(|ip|!ip.ip.is_link_local()){return Err("房主 TAP 不能同时拥有独立静态 IPv4，地址应配置在网桥上".into());}
        Ok(a)
    }
}
pub(crate) fn guest_overlap(network:RoomNetwork,addresses:impl IntoIterator<Item=(Ipv4Addr,u8,u32)>,tap_index:u32)->bool{
    addresses.into_iter().any(|(ip,prefix,index)|index!=tap_index&&!ip.is_loopback()&&!ip.is_link_local()&&!ip.is_unspecified()
        &&same_net(ip,network.subnet,prefix.min(network.prefix)))
}

#[cfg(windows)]
pub(crate) fn inventory()->Result<Inventory,String>{
    // Exact names, no caller-controlled shell interpolation.
    let script=format!("{}\n{}",include_str!("../../../../scripts/ethernet-bridge-state.ps1"),r#"
$bridgeStateOk=$false
$ports=@();$bridgeGuids=@()
try{
  $ports=@(Get-MeshLinkBridgePorts)
  $bridgeGuids=@(Get-MeshLinkBridgeGuids)
  $bridgeStateOk=$true
}catch{}
function Read-Adapter([string]$name) {
  $a=@(Get-NetAdapter -IncludeHidden | Where-Object { $_.Name -ceq $name })
  if ($a.Count -eq 0) { return $null }
  if ($a.Count -ne 1) { throw 'Duplicate adapter name' }
  $a=$a[0]; $idx=$a.InterfaceIndex
  $ipif=@(Get-NetIPInterface -InterfaceIndex $idx -PolicyStore ActiveStore -ErrorAction SilentlyContinue)
  $bind=@(Get-NetAdapterBinding -Name $name -IncludeHidden -AllBindings -ErrorAction Stop)
  $port=@($ports | Where-Object {([Guid]$_.guid) -eq ([Guid]$a.InterfaceGuid)})
  $member=($port.Count -eq 1 -and $port[0].member)
  $v4bound=[bool](@($bind | Where-Object { $_.ComponentID -eq 'ms_tcpip' -and $_.Enabled }).Count)
  $v6bound=[bool](@($bind | Where-Object { $_.ComponentID -eq 'ms_tcpip6' -and $_.Enabled }).Count)
  $ips=@(Get-NetIPAddress -InterfaceIndex $idx -AddressFamily IPv4 -PolicyStore ActiveStore -ErrorAction SilentlyContinue | ForEach-Object { @{ip=[string]$_.IPAddress; prefix=[int]$_.PrefixLength;preferred=[bool]($_.AddressState -eq 'Preferred')} })
  $persist=@(Get-NetIPAddress -InterfaceIndex $idx -AddressFamily IPv4 -PolicyStore PersistentStore -ErrorAction SilentlyContinue | Where-Object PrefixOrigin -eq 'Manual' | ForEach-Object { @{ip=[string]$_.IPAddress; prefix=[int]$_.PrefixLength; preferred=$false} })
  $routes=@(Get-NetRoute -InterfaceIndex $idx -PolicyStore ActiveStore -ErrorAction SilentlyContinue | Where-Object { $_.DestinationPrefix -in @('0.0.0.0/0','0.0.0.0/1','128.0.0.0/1','::/0','::/1','8000::/1') })
  $dns=@(Get-DnsClientServerAddress -InterfaceIndex $idx -ErrorAction SilentlyContinue | ForEach-Object { $_.ServerAddresses } | Where-Object { $_ -and $_ -notlike 'fec0:0:0:ffff::*' })
  [PSCustomObject]@{name=[string]$a.Name;guid=[string]$a.InterfaceGuid;index=[int]$idx;description=[string]$a.InterfaceDescription;status=[string]$a.Status;bridge_member=[bool]$member;dhcp=[bool]((!$member -or $v4bound) -and @($ipif | Where-Object { $_.AddressFamily -eq 'IPv4' -and $_.Dhcp -eq 'Enabled' }).Count);router_discovery=[bool]((!$member -or $v6bound) -and @($ipif | Where-Object { $_.AddressFamily -eq 'IPv6' -and $_.RouterDiscovery -ne 'Disabled' }).Count);default_route=[bool]$routes.Count;dns=[string[]]$dns;ipv4=$ips;persistent_ipv4=$persist}
}
[PSCustomObject]@{tap=(Read-Adapter 'MeshLink Ethernet');bridge=(Read-Adapter 'MeshLink Bridge');vm_lan=(Read-Adapter 'MeshLink VM LAN');bridge_state_ok=$bridgeStateOk;bridge_count=$bridgeGuids.Count;bridge_members=[string[]]@($ports | Where-Object member | ForEach-Object {$_.guid})} | ConvertTo-Json -Depth 6 -Compress
"#);
    let raw=super::bridge::powershell(&script)?;
    serde_json::from_str(&raw).map_err(|e|format!("无法读取 TAP 网卡配置：{e}"))
}
#[cfg(not(windows))]
pub(crate) fn inventory()->Result<Inventory,String>{Err("二层 TAP 实验模式目前仅支持 Windows".into())}

// Read only the reserved TAP by its GUID; never enumerate or change a VM's addresses.
#[cfg(windows)]
pub(crate) fn guest_ipv6_addresses(guid:&str)->Result<Vec<std::net::Ipv6Addr>,String>{
    let guid=normalized_guid(guid)?;
    let script=format!(r#"$a=@(Get-NetAdapter -IncludeHidden | Where-Object {{ $_.Name -ceq 'MeshLink Ethernet' -and ([Guid]$_.InterfaceGuid) -eq ([Guid]'{guid}') }});if($a.Count -ne 1){{throw 'TAP identity changed'}}
$ips=@(Get-NetIPAddress -InterfaceIndex $a[0].InterfaceIndex -AddressFamily IPv6 -PolicyStore ActiveStore -ErrorAction SilentlyContinue | Where-Object {{ $_.AddressState -in @('Preferred','Tentative','Deprecated') }} | Select-Object -ExpandProperty IPAddress)
ConvertTo-Json -InputObject $ips -Compress"#);
    let raw=super::bridge::powershell(&script)?;let ips:Vec<String>=serde_json::from_str(&raw).map_err(|e|format!("IPv6 地址读取失败：{e}"))?;
    let mut out:Vec<std::net::Ipv6Addr>=ips.iter().filter_map(|s|s.split('%').next()?.parse().ok()).filter(|ip:&std::net::Ipv6Addr|!ip.is_unspecified()&&!ip.is_multicast()&&!ip.is_loopback()).collect();out.sort();out.dedup();out.truncate(16);Ok(out)
}

// Only the IP that MeshLink added to this exact interface is removed.
// DHCP is already disabled, so New-NetIPAddress cannot implicitly change it.
// ActiveStore is nonpersistent; no default gateway, DNS or metric is written.
#[cfg(windows)]
pub(crate) struct AddressLease {guid:String,index:u32,ip:Ipv4Addr,prefix:u8,armed:bool}
#[cfg(windows)]
impl AddressLease{
    fn identify(&self)->String{
        format!("$a=Get-NetAdapter -IncludeHidden -InterfaceIndex {}; if($a.Name -cne 'MeshLink Ethernet' -or ([string]$a.InterfaceGuid).Trim([char[]]'{{}}') -ne '{}' -or $a.InterfaceDescription -notlike '*TAP-Windows*'){{throw 'Dedicated TAP identity changed'}}; ",self.index,self.guid)
    }
    pub(crate) fn acquire(adapter:&AdapterInfo,network:RoomNetwork,ip:Ipv4Addr)->Result<Self,String>{
        let mut lease=Self{guid:normalized_guid(&adapter.guid)?,index:adapter.index,ip,prefix:network.prefix,armed:false};
        // Check directly before mutation, including binding and third-party changes.
        let current=inventory()?;
        let now=current.guest()?;
        if normalized_guid(&now.guid)?!=lease.guid||now.index!=lease.index{return Err("专用 TAP 标识发生变化".into());}
        let local=mesh_vnic::local_ipv4_interfaces().map_err(|e|e.to_string())?;
        if guest_overlap(network,local,lease.index){return Err("二层房间网段与客户端其他网卡重叠，请更换客户端网络或使用真实 LAN 单 IP 路由".into());}
        if !network.usable(ip){return Err("分配的 TAP IPv4 非法".into());}
        let script=format!("{} if((Get-NetIPInterface -InterfaceIndex {} -AddressFamily IPv4 -PolicyStore ActiveStore).Dhcp -ne 'Disabled'){{throw 'DHCP changed'}}; if(Get-NetIPAddress -InterfaceIndex {} -IPAddress '{}' -AddressFamily IPv4 -ErrorAction SilentlyContinue){{throw 'Address already present'}}; New-NetIPAddress -InterfaceIndex {} -IPAddress '{}' -PrefixLength {} -PolicyStore ActiveStore -AddressFamily IPv4 | Out-Null",
            lease.identify(),lease.index,lease.index,ip,lease.index,ip,lease.prefix);
        // Do not remove an address on a failed creation: another process may
        // have won the race. A command timeout is reported for manual review.
        super::bridge::powershell(&script).map_err(|e|format!("TAP IPv4 创建失败（若超时，请检查专用网卡残留地址）：{e}"))?;
        lease.armed=true;
        let dad=format!("{} for($n=0;$n -lt 25;$n++){{ $ip=Get-NetIPAddress -InterfaceIndex {} -IPAddress '{}' -AddressFamily IPv4 -PolicyStore ActiveStore; if($ip.AddressState -eq 'Preferred'){{return}}; if($ip.AddressState -in @('Duplicate','Invalid')){{throw 'IPv4 DAD conflict'}}; Start-Sleep -Milliseconds 200 }}; throw 'IPv4 DAD did not complete'",lease.identify(),lease.index,ip);
        if let Err(e)=super::bridge::powershell(&dad){
            let cleanup=lease.release();
            return Err(format!("TAP IPv4 重复地址检测失败：{e}{}",cleanup.err().map(|e|format!("；清理失败：{e}")).unwrap_or_default()));
        }
        Ok(lease)
    }
    pub(crate) fn release(&mut self)->Result<(),String>{
        if !self.armed{return Ok(());}
        let script=format!("{} $ip=Get-NetIPAddress -InterfaceIndex {} -IPAddress '{}' -AddressFamily IPv4 -PolicyStore ActiveStore -ErrorAction SilentlyContinue | Where-Object {{ $_.PrefixLength -eq {} -and $_.PrefixOrigin -eq 'Manual' }}; if($ip){{$ip | Remove-NetIPAddress -Confirm:$false}}",self.identify(),self.index,self.ip,self.prefix);
        super::bridge::powershell(&script)?;
        self.armed=false;Ok(())
    }
}
#[cfg(windows)]
impl Drop for AddressLease{fn drop(&mut self){if let Err(e)=self.release(){tracing::warn!(error=%e,"TAP managed address cleanup failed");}}}

#[cfg(test)]
mod tests{
    use super::*;
    fn adapter(name:&str,index:u32,desc:&str)->AdapterInfo{
        AdapterInfo{name:name.into(),guid:format!("01234567-89ab-cdef-0123-{index:012}"),index,description:desc.into(),status:"Disconnected".into(),bridge_member:false,dhcp:false,router_discovery:false,default_route:false,dns:vec![],ipv4:vec![],persistent_ipv4:vec![]}
    }
    fn network()->RoomNetwork{RoomNetwork::from_cidr("192.168.10.0/24","192.168.10.147".parse().unwrap(),None).unwrap()}
    #[test]fn dedicated_tap_guest_and_host_validation(){
        let mut i=Inventory{tap:Some(adapter(TAP_NAME,3,"TAP-Windows Adapter V9")),bridge:None,vm_lan:None,bridge_members:vec![],bridge_count:0,bridge_state_ok:true};
        assert!(i.guest().is_ok());assert!(i.host(network()).is_err());
        i.tap.as_mut().unwrap().dhcp=true;assert!(i.guest().is_err());i.tap.as_mut().unwrap().dhcp=false;
        i.tap.as_mut().unwrap().router_discovery=true;assert!(i.guest().is_err());i.tap.as_mut().unwrap().router_discovery=false;
        i.tap.as_mut().unwrap().default_route=true;assert!(i.guest().is_err());i.tap.as_mut().unwrap().default_route=false;
        i.tap.as_mut().unwrap().ipv4.push(Address{ip:network().host,prefix:24,preferred:true});assert!(i.guest().is_err());i.tap.as_mut().unwrap().ipv4.clear();
        i.tap.as_mut().unwrap().bridge_member=true;
        let mut b=adapter(BRIDGE_NAME,4,"Microsoft MAC Bridge Miniport");b.status="Up".into();b.ipv4.push(Address{ip:network().host,prefix:24,preferred:true});
        i.bridge=Some(b);
        let mut vm=adapter("MeshLink VM LAN",5,"Virtual VM LAN");vm.bridge_member=true;
        i.bridge_members=vec![i.tap.as_ref().unwrap().guid.clone(),vm.guid.clone()];
        i.vm_lan=Some(vm);i.bridge_count=1;assert!(i.host(network()).is_ok());assert!(i.guest().is_err());
        {let b=i.bridge.as_mut().unwrap();b.status="Disconnected".into();b.dhcp=true;b.persistent_ipv4=b.ipv4.clone();b.ipv4[0].preferred=false;}
        assert!(i.host_preflight(network()).is_ok());assert!(i.host(network()).is_err());
        i.bridge.as_mut().unwrap().persistent_ipv4.clear();assert!(i.host_preflight(network()).is_err());
        {let b=i.bridge.as_mut().unwrap();b.status="Up".into();b.dhcp=false;b.ipv4[0].preferred=true;}
        assert!(i.host(network()).is_ok());
        i.bridge_members.push("01234567-89ab-cdef-0123-000000000006".into());assert!(i.host(network()).is_err());i.bridge_members.pop();
        i.bridge.as_mut().unwrap().default_route=true;assert!(i.host(network()).is_err());
        i.tap.as_mut().unwrap().description="Intel Wi-Fi".into();assert!(i.tap().is_err());
    }
    #[test]fn overlap_and_guid_are_strict(){
        assert!(normalized_guid("'{abc}';exit").is_err());
        let addr="192.168.10.5".parse().unwrap();
        assert!(guest_overlap(network(),[(addr,24,7)],3));
        assert!(!guest_overlap(network(),[(addr,24,3)],3));
        assert!(!guest_overlap(network(),[("192.168.11.5".parse().unwrap(),24,7)],3));
    }
}

#[cfg(all(test,windows))]
#[test]
#[ignore = "Requires isolated signed TAP-Windows6 test adapter; no other network is modified"]
fn native_managed_guest_address_lifecycle(){
    use crate::overlay::{ManagedTapOverlay,OverlayBackend,OverlayConfig};
    let i=inventory().expect("enumerate adapters");
    let a=i.guest().expect("dedicated isolated test TAP");
    let ip="172.30.251.201".parse().unwrap();
    let subnet="172.30.251.0".parse().unwrap();
    let mut tap=ManagedTapOverlay::new(a.guid.clone(),false).unwrap();
    tap.bring_up(OverlayConfig{adapter_name:TAP_NAME.into(),tunnel_type:"Ethernet".into(),local_ip:ip,subnet,prefix:24}).expect("open real TAP and acquire actual IPv4");
    assert_eq!(tap.local_ip(),Some(ip));
    assert_ne!(tap.ethernet_mac().unwrap(),[0;6]);
    assert!(inventory().unwrap().tap().unwrap().ipv4.iter().any(|a|a.ip==ip&&a.prefix==24));
    tap.teardown().expect("remove just the leased address and disconnect TAP");
    assert!(tap.local_ip().is_none());
    assert!(!inventory().unwrap().tap().unwrap().ipv4.iter().any(|a|a.ip==ip));
    tap.teardown().expect("idempotent teardown");
}

#[cfg(all(test,windows))]
#[test]
#[ignore = "Requires an isolated Windows bridge with two dedicated signed TAP ports"]
fn native_host_bridge_ethernet_round_trip(){
    use std::time::{Duration,Instant};
    let network=RoomNetwork::from_cidr("172.30.251.0/24","172.30.251.147".parse().unwrap(),None).unwrap();
    let vm_guid=std::env::var("MESHLINK_VM_TAP_TEST_GUID").expect("second isolated TAP GUID");
    let host_guid=std::env::var("MESHLINK_TAP_TEST_GUID").expect("dedicated room TAP GUID");
    let vm_guid=normalized_guid(&vm_guid).unwrap();
    let host_guid=normalized_guid(&host_guid).unwrap();
    assert_ne!(vm_guid,host_guid);
    // Bring both fresh test ports up BEFORE writing their IP policy. Some
    // Windows builds keep the disconnected TAP in DHCP mode regardless of
    // Set-NetIPInterface or netsh. Close the handles before NDIS rebinds them.
    if std::env::var("MESHLINK_NATIVE_BRIDGE_SETUP").as_deref()==Ok("1"){
        let mut vm=mesh_l2::tap::Tap::open(&vm_guid).expect("open VM-side TAP port");
        let mut host=mesh_l2::tap::Tap::open(&host_guid).expect("open room-side TAP port");
        let path=std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/prepare-ethernet-bridge.ps1");
        let setup=r#"
$ErrorActionPreference='Stop'
$vmGuid=[Guid]$env:MESHLINK_VM_TAP_TEST_GUID
$tapGuid=[Guid]$env:MESHLINK_TAP_TEST_GUID
foreach($role in @(@{Name='MeshLink Ethernet';Guid=$tapGuid},@{Name='MeshLink VM LAN';Guid=$vmGuid})){
  $a=Get-NetAdapter -Name $role.Name
  if(([Guid]$a.InterfaceGuid) -ne $role.Guid -or $a.InterfaceDescription -notlike '*TAP-Windows*'){throw 'Test adapter identity changed'}
  for($n=0;$n -lt 20 -and $a.Status -ne 'Up';$n++){Start-Sleep -Milliseconds 500;$a=Get-NetAdapter -Name $role.Name}
  if($a.Status -ne 'Up'){throw "Test TAP did not report connected media: $($role.Name)"}
  $idx=$a.InterfaceIndex
  if($role.Name -eq 'MeshLink VM LAN'){
    $other=@(Get-NetIPAddress -AddressFamily IPv4 -PolicyStore ActiveStore | Where-Object {$_.InterfaceIndex -ne $idx -and $_.IPAddress -like '172.30.251.*'})
    if($other.Count){throw 'Isolated test subnet collision'}
    New-NetIPAddress -InterfaceIndex $idx -IPAddress '172.30.251.147' -PrefixLength 24 -AddressFamily IPv4 | Out-Null
  }
  Set-NetIPInterface -InterfaceIndex $idx -AddressFamily IPv4 -Dhcp Disabled
  Set-NetIPInterface -InterfaceIndex $idx -AddressFamily IPv6 -RouterDiscovery Disabled
  Set-DnsClientServerAddress -InterfaceIndex $idx -ResetServerAddresses
  Get-NetIPInterface -InterfaceIndex $idx -PolicyStore ActiveStore | Format-Table InterfaceAlias,AddressFamily,Dhcp,RouterDiscovery | Out-Host
}
"#;
        let output=std::process::Command::new("powershell.exe")
            .args(["-NoProfile","-NonInteractive","-ExecutionPolicy","Bypass","-Command",setup])
            .env("MESHLINK_NATIVE_BRIDGE_SCRIPT",&path)
            .output().expect("run actual bridge setup");
        eprintln!("port preparation:\n{}\n{}",String::from_utf8_lossy(&output.stdout),String::from_utf8_lossy(&output.stderr));
        assert!(output.status.success(),"native port IP preparation failed");
        host.disconnect().expect("release pre-rebind room TAP");vm.disconnect().expect("release pre-rebind VM TAP");
        drop(host);drop(vm);
        let output=std::process::Command::new("powershell.exe")
            .args(["-NoProfile","-NonInteractive","-ExecutionPolicy","Bypass","-Command","& $env:MESHLINK_NATIVE_BRIDGE_SCRIPT -VmAdapterGuid ([Guid]$env:MESHLINK_VM_TAP_TEST_GUID) -HostIPv4 172.30.251.147 -PrefixLength 24 -Confirm:$false"])
            .env("MESHLINK_NATIVE_BRIDGE_SCRIPT",&path)
            .output().expect("run actual bridge setup");
        eprintln!("bridge setup:\n{}\n{}",String::from_utf8_lossy(&output.stdout),String::from_utf8_lossy(&output.stderr));
        assert!(output.status.success(),"native bridge setup failed");
    }
    let mut vm=mesh_l2::tap::Tap::open(&vm_guid).expect("reopen VM-side TAP after bridge rebind");
    let mut host=mesh_l2::tap::Tap::open(&host_guid).expect("reopen room-side TAP after bridge rebind");
    let deadline=Instant::now()+Duration::from_secs(20);
    let i=loop{
        let i=inventory().expect("enumerate configured bridge");
        match i.host(network){Ok(_)=>break i,Err(e)=>{assert!(Instant::now()<deadline,"bridge did not activate after re-open: {e}; {i:?}");std::thread::sleep(Duration::from_millis(300));}}
    };
    let a=i.host(network).expect("verify isolated host bridge");
    assert_eq!(normalized_guid(&a.guid).unwrap(),host_guid);
    // The device MAC may be adopted as the Windows bridge's own MAC.
    // Use downstream endpoint MACs, as would a real VM and remote client.
    let vm_mac=[2,0x4d,0x4c,0x56,0,1];
    let guest_mac=[2,0x4d,0x4c,0x47,0,1];
    assert_ne!(vm_mac,vm.mac());assert_ne!(guest_mac,host.mac());
    let mut arp=mesh_l2::arp::probe(vm_mac,"172.30.251.201".parse().unwrap()).unwrap();
    arp.resize(60,0);
    let deadline=Instant::now()+Duration::from_secs(30);
    loop{
        vm.write_frame(&arp,Duration::from_secs(1)).expect("inject ARP from VM-side TAP");
        if host.read_frame(Duration::from_millis(500)).expect("receive bridged Ethernet").is_some_and(|f|f.len()>=42&&f[..42]==arp[..42]){break;}
        assert!(Instant::now()<deadline,"Windows bridge never delivered actual ARP broadcast");
    }
    let mut frame=vm_mac.to_vec();frame.extend(guest_mac);frame.extend([0x88,0xb5]);frame.extend([0x6a;46]);
    let deadline=Instant::now()+Duration::from_secs(10);
    loop{
        host.write_frame(&frame,Duration::from_secs(1)).expect("inject opaque Ethernet unicast from host TAP");
        if vm.read_frame(Duration::from_millis(300)).expect("receive return frame").is_some_and(|f|f==frame){break;}
        assert!(Instant::now()<deadline,"Windows bridge never delivered actual unicast");
    }
    let mut reverse=guest_mac.to_vec();reverse.extend(vm_mac);reverse.extend([0x88,0xb5]);reverse.extend([0x3c;46]);
    let deadline=Instant::now()+Duration::from_secs(10);
    loop{
        vm.write_frame(&reverse,Duration::from_secs(1)).expect("inject VM-origin opaque Ethernet unicast");
        if host.read_frame(Duration::from_millis(300)).expect("receive VM-origin unicast").is_some_and(|f|f==reverse){break;}
        assert!(Instant::now()<deadline,"Windows bridge never delivered reverse unicast");
    }
    host.disconnect().expect("close host TAP without changing persistent bridge");
    vm.disconnect().expect("close VM-side TAP");
}

#[cfg(all(test,windows))]
fn native_udp_frame(src_mac:[u8;6],dst_mac:[u8;6],src:Ipv4Addr,dst:Ipv4Addr,src_port:u16,dst_port:u16,body:&[u8])->Vec<u8>{
    let mut out=dst_mac.to_vec();out.extend(src_mac);out.extend([8,0]);
    let ip_len=(28+body.len()) as u16;
    let mut ip=[0u8;20];ip[0]=0x45;ip[2..4].copy_from_slice(&ip_len.to_be_bytes());
    ip[8]=64;ip[9]=17;ip[12..16].copy_from_slice(&src.octets());ip[16..20].copy_from_slice(&dst.octets());
    let mut sum=ip.chunks_exact(2).map(|p|u16::from_be_bytes([p[0],p[1]]) as u32).sum::<u32>();
    while sum>0xffff{sum=(sum&0xffff)+(sum>>16);}
    ip[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
    out.extend(ip);out.extend(src_port.to_be_bytes());out.extend(dst_port.to_be_bytes());out.extend(((8+body.len()) as u16).to_be_bytes());
    out.extend([0,0]); // UDP checksum optional for IPv4.
    out.extend(body);out.resize(out.len().max(60),0);out
}

#[cfg(all(test,windows))]
#[test]
#[ignore = "Requires the isolated bridge created by native_host_bridge_ethernet_round_trip"]
fn native_host_bridge_room_round_trip(){
    use crate::overlay::{EthernetMock,ManagedTapOverlay};
    use directlink::crypto::StaticIdentity;
    use std::{path::PathBuf,sync::{Arc,Mutex},time::{Duration,Instant}};
    let host_guid=normalized_guid(&std::env::var("MESHLINK_TAP_TEST_GUID").expect("room TAP GUID")).unwrap();
    let vm_guid=normalized_guid(&std::env::var("MESHLINK_VM_TAP_TEST_GUID").expect("VM TAP GUID")).unwrap();
    let vm_ip:Ipv4Addr="172.30.251.155".parse().unwrap();
    let host_ip:Ipv4Addr="172.30.251.147".parse().unwrap();
    let mut vm=mesh_l2::tap::Tap::open(&vm_guid).expect("VM-facing native TAP");
    let pool=Arc::new(super::signal::SignalPool::new(PathBuf::new(),false));
    let host=super::RoomService::new(pool.clone());
    let guest=super::RoomService::new(pool.clone());
    let duplicate=super::RoomService::new(pool);
    let gen=|id|Arc::new(StaticIdentity::generate(id).unwrap());
    let h:super::Overlay=Arc::new(Mutex::new(Box::new(ManagedTapOverlay::new(host_guid,true).unwrap())));
    let g=EthernetMock::default();
    let g_backend:super::Overlay=Arc::new(Mutex::new(Box::new(g.clone())));
    host.create_ethernet_pooled("172.30.251.0/24",host_ip,gen("native-bridge-host"),h,TAP_NAME.into(),vec![],false,true,false,None,
        Some(("172.30.251.201".parse().unwrap(),"172.30.251.210".parse().unwrap()))).expect("create room with real host TAP");
    let deadline=Instant::now()+Duration::from_secs(60);
    let code=loop{
        let s=host.status();
        assert_ne!(s.state,"FAILED","native bridge host failed: {:?}",s.error);
        if s.state=="WAITING"&&s.code.is_some(){if let Some(code)=s.short_code{break code;}}
        assert!(Instant::now()<deadline,"native host did not create a ready eight-digit room: {:?}",s.error);
        std::thread::sleep(Duration::from_millis(100));
    };
    assert_eq!(code.len(),8);
    // Observe the actual active DHCPDISCOVER emitted through the real bridge.
    // Emulate two distinct DHCP servers on the isolated VM TAP, but never
    // accept a lease or change the Windows adapter's static IPv4 policy.
    let deadline=Instant::now()+Duration::from_secs(20);
    let mut observed=Vec::new();
    let bootp=loop{
        if let Some(raw)=vm.read_frame(Duration::from_millis(300)).expect("native DHCP discovery RX"){
            if raw.len()>=292&&raw[12..14]==[8,0]&&raw[34..38]==[0,68,0,67]&&raw[42]==1&&raw[278..282]==[99,130,83,99]&&raw[282..285]==[53,1,1]{break raw[42..].to_vec();}
            if observed.len()<20{observed.push((raw.len(),raw[..raw.len().min(42)].to_vec()));}
        }
        let status=host.status();
        assert_ne!(status.state,"FAILED","host stopped before DHCP discovery: {:?}",status.error);
        assert!(Instant::now()<deadline,"DHCPDISCOVER did not reach actual VM port: {:?}; observed {:?}",status.ethernet_diagnostics,observed);
    };
    let mut offers=Vec::new();for i in 1..=2u8{let server=Ipv4Addr::new(172,30,251,160+i);let mac=[2,0x4d,0x4c,0x44,0,i];let mut b=bootp.clone();b[0]=2;b[16..20].copy_from_slice(&[172,30,251,180+i]);b[240..250].copy_from_slice(&[53,1,2,54,4,172,30,251,160+i,255]);offers.push(native_udp_frame(mac,[255;6],server,Ipv4Addr::BROADCAST,67,68,&b));}
    let deadline=Instant::now()+Duration::from_secs(10);loop{for f in &offers{vm.write_frame(f,Duration::from_secs(1)).expect("native DHCP offer injection");}
        let d=host.status().ethernet_diagnostics.unwrap_or_default();if d["dhcp_multiple"].as_bool()==Some(true)&&d["dhcp_servers"].as_array().is_some_and(|s|s.iter().filter(|v|v["matched_probe"].as_bool()==Some(true)).count()==2){break;}
        assert!(Instant::now()<deadline,"native DHCP multi-server detection failed: {d}");std::thread::sleep(Duration::from_millis(100));}
    guest.join(&code,gen("native-bridge-guest"),g_backend,"Mock".into(),vec![],false,true).expect("join actual encrypted UDP room by code");
    let deadline=Instant::now()+Duration::from_secs(60);
    let guest_ip=loop{
        let s=guest.status();let h=host.status();
        assert_ne!(h.state,"FAILED","native bridge host failed: {:?}",h.error);
        assert_ne!(s.state,"FAILED","native bridge guest failed: {:?}",s.error);
        if s.state=="CONNECTED"&&h.members.len()==2{break s.local_ip.expect("assigned room IP");}
        assert!(Instant::now()<deadline,"native bridge room did not connect: {:?} {:?}",h.error,s.error);
        std::thread::sleep(Duration::from_millis(100));
    };
    assert!((201..=210).contains(&guest_ip.octets()[3]));
    let guest_mac=[2,0,0,0,0,99];
    let vm_mac=[2,0x4d,0x4c,0x56,0,2];
    let mut arp=mesh_l2::arp::probe(guest_mac,vm_ip).unwrap();arp.resize(60,0);
    // Remote guest -> actual encrypted room -> native room TAP -> Windows
    // bridge -> VM-facing TAP. No packet is injected directly into the host
    // overlay by the test. The guest NIC is mocked; all host-side bridging is real.
    let deadline=Instant::now()+Duration::from_secs(15);
    loop{
        g.outgoing(arp.clone());
        if vm.read_frame(Duration::from_millis(300)).expect("VM-side bridged RX").is_some_and(|f|f.len()>=42&&f[..42]==arp[..42]){break;}
        assert!(Instant::now()<deadline,"remote guest ARP never reached Windows bridge VM port");
    }
    // ARP response from an actual downstream MAC, then direct UDP traffic
    // using the VM's original address; no IP alias or NAT on this path.
    let mut arp_reply=mesh_l2::arp::probe(vm_mac,guest_ip).unwrap();
    arp_reply[..6].copy_from_slice(&guest_mac);
    arp_reply[20..22].copy_from_slice(&[0,2]);
    arp_reply[28..32].copy_from_slice(&vm_ip.octets());
    arp_reply[32..38].copy_from_slice(&guest_mac);
    arp_reply.resize(60,0);
    let deadline=Instant::now()+Duration::from_secs(15);
    loop{
        vm.write_frame(&arp_reply,Duration::from_secs(1)).expect("VM ARP reply injection");
        if g.incoming().iter().any(|f|f.len()>=42&&f[..42]==arp_reply[..42]){break;}
        assert!(Instant::now()<deadline,"VM's original IP/MAC ARP reply did not reach remote guest");
        std::thread::sleep(Duration::from_millis(50));
    }
    let request=native_udp_frame(guest_mac,vm_mac,guest_ip,vm_ip,45001,27015,b"MESHLINK-TEST-UDP-REQUEST");
    let deadline=Instant::now()+Duration::from_secs(15);
    loop{
        g.outgoing(request.clone());
        if vm.read_frame(Duration::from_millis(300)).expect("VM-side native UDP RX").is_some_and(|f|f==request){break;}
        assert!(Instant::now()<deadline,"remote guest UDP did not reach original VM address");
    }
    let response=native_udp_frame(vm_mac,guest_mac,vm_ip,guest_ip,27015,45001,b"MESHLINK-TEST-UDP-RESPONSE");
    let broadcast=native_udp_frame(vm_mac,[255;6],vm_ip,Ipv4Addr::new(172,30,251,255),27015,27015,b"MESHLINK-TEST-DISCOVERY");
    let mut reply=guest_mac.to_vec();reply.extend(vm_mac);reply.extend([0x08,0x00]);reply.extend(crate::icmp::echo_request(vm_ip,guest_ip));reply.resize(reply.len().max(60),0);
    let mut mtu=guest_mac.to_vec();mtu.extend(vm_mac);mtu.extend([0x88,0xb5]);mtu.extend([0x4d;1500]);
    for frame in [&response,&broadcast,&reply,&mtu]{
        let deadline=Instant::now()+Duration::from_secs(15);
        loop{
            vm.write_frame(frame,Duration::from_secs(1)).expect("VM-side Ethernet injection");
            if g.incoming().contains(frame){break;}
            assert!(Instant::now()<deadline,"VM-origin Ethernet never reached the remote guest");
            std::thread::sleep(Duration::from_millis(50));
        }
    }
    // A guest and the VM-facing port simultaneously probe the same IPv6
    // address. Verify the real bridge transports the actual DAD NS frame and
    // the host's address competition detector names its two MACs.
    let target:std::net::Ipv6Addr="fe80::dead:beef".parse().unwrap();let probe=mesh_l2::control::dad_probe(guest_mac,target).unwrap();
    let deadline=Instant::now()+Duration::from_secs(10);loop{g.outgoing(probe.clone());if vm.read_frame(Duration::from_millis(300)).expect("native DAD RX").is_some_and(|f|f==probe){break;}assert!(Instant::now()<deadline,"guest DAD did not reach real VM port");}
    let other=mesh_l2::control::dad_probe(vm_mac,target).unwrap();let deadline=Instant::now()+Duration::from_secs(8);loop{vm.write_frame(&other,Duration::from_secs(1)).expect("inject competing VM DAD");let d=host.status().ethernet_diagnostics.unwrap_or_default();if d["dad_conflicts"].as_array().is_some_and(|a|a.iter().any(|c|c["address"].as_str()==Some(target.to_string().as_str()))){assert!(d["mac_count"].as_u64().unwrap_or(0)>=3);break;}assert!(Instant::now()<deadline,"native DAD competition not detected: {d}");std::thread::sleep(Duration::from_millis(100));}
    // A real VM port answers a conflict probe with a unicast ARP claim.
    // The address is within the pool but distinct from the admitted guest.
    let occupied=if guest_ip==Ipv4Addr::new(172,30,251,209){Ipv4Addr::new(172,30,251,208)}else{Ipv4Addr::new(172,30,251,209)};
    let duplicate_backend:super::Overlay=Arc::new(Mutex::new(Box::new(EthernetMock::default())));
    duplicate.join_configured(&code,Some(occupied),gen("native-bridge-duplicate"),duplicate_backend,"Mock".into(),vec![],false,true).expect("join requesting a VM-occupied address");
    let deadline=Instant::now()+Duration::from_secs(30);
    let mut replies=0;
    loop{
        let s=duplicate.status();let h=host.status();
        assert_ne!(h.state,"FAILED","host failed during native ARP admission: {:?}",h.error);
        assert_ne!(s.state,"CONNECTED","native ARP conflict did not prevent duplicate address admission");
        if s.state=="FAILED"{assert!(replies>0,"no actual ARP conflict probe reached VM port");assert!(s.error.as_deref().is_some_and(|e|e.contains("冲突")),"unexpected duplicate failure: {:?}",s.error);break;}
        if let Some(raw)=vm.read_frame(Duration::from_millis(300)).expect("receive VM-side ARP probe"){
            if let Some(probe)=mesh_l2::arp::Arp::parse(&raw).filter(|a|a.operation==1&&a.sender_ip.is_unspecified()&&a.target_ip==occupied){
                let mut claim=mesh_l2::arp::probe(vm_mac,occupied).unwrap();
                claim[..6].copy_from_slice(&probe.sender_mac);claim[20..22].copy_from_slice(&[0,2]);
                claim[28..32].copy_from_slice(&occupied.octets());claim[32..38].copy_from_slice(&probe.sender_mac);claim[38..42].fill(0);claim.resize(60,0);
                vm.write_frame(&claim,Duration::from_secs(1)).expect("inject unicast occupied-IP ARP claim through actual bridge");replies+=1;
            }
        }
        assert!(Instant::now()<deadline,"physical ARP conflict not rejected; replies={replies}");
    }
    assert_eq!(host.status().members.len(),2);
    duplicate.leave();guest.leave();host.leave();
    assert!(!host.status().active && !guest.status().active);
    assert_eq!(host.status().state,"CLOSED","{:?}",host.status().error);
    vm.disconnect().expect("disconnect isolated VM TAP");
    println!("Actual UDP/Noise room, eight-digit join, ARP reply, original VM IP UDP, UDP discovery broadcast, ICMP, full-MTU Ethernet unicast duplicate-IP ARP response, active dual DHCP discovery and IPv6 DAD competition crossed the real Windows bridge");
}

#[cfg(all(test,windows))]
#[test]
#[ignore = "Requires the isolated bridge created by native_host_bridge_ethernet_round_trip"]
fn native_remove_dedicated_bridge(){
    let vm_guid=normalized_guid(&std::env::var("MESHLINK_VM_TAP_TEST_GUID").expect("VM TAP GUID")).unwrap();
    let host_guid=normalized_guid(&std::env::var("MESHLINK_TAP_TEST_GUID").expect("room TAP GUID")).unwrap();
    let i=inventory().expect("enumerate real bridge");
    let bridge=i.bridge.expect("dedicated bridge before explicit removal");
    let path=std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/remove-ethernet-bridge.ps1");
    let script=r#"
$ErrorActionPreference='Stop'
function Uplinks { @(Get-NetRoute -PolicyStore ActiveStore | Where-Object DestinationPrefix -in @('0.0.0.0/0','::/0') | ForEach-Object {"$($_.InterfaceIndex):$($_.DestinationPrefix):$($_.NextHop)"} | Sort-Object -Unique) }
$before=@(Uplinks)
& $env:MESHLINK_REMOVE_SCRIPT -VmAdapterGuid ([Guid]$env:MESHLINK_VM_TAP_TEST_GUID) -BridgeAdapterGuid ([Guid]$env:MESHLINK_BRIDGE_TEST_GUID) -Confirm:$false
$after=@(Uplinks)
if(($before -join '|') -ne ($after -join '|')){throw 'Removal changed unrelated default routes'}
"#;
    let output=std::process::Command::new("powershell.exe")
        .args(["-NoProfile","-NonInteractive","-ExecutionPolicy","Bypass","-Command",script])
        .env("MESHLINK_REMOVE_SCRIPT",path).env("MESHLINK_BRIDGE_TEST_GUID",&bridge.guid)
        .output().expect("native removal script");
    eprintln!("bridge removal:\n{}\n{}",String::from_utf8_lossy(&output.stdout),String::from_utf8_lossy(&output.stderr));
    assert!(output.status.success(),"native dedicated bridge removal failed");
    let mut vm=mesh_l2::tap::Tap::open(&vm_guid).expect("reopen VM-side TAP after removal");
    let mut host=mesh_l2::tap::Tap::open(&host_guid).expect("reopen room-side TAP after removal");
    let deadline=std::time::Instant::now()+std::time::Duration::from_secs(15);
    let i=loop{
        let i=inventory().expect("inventory after removal");
        if i.guest().is_ok()&&i.vm_lan.as_ref().is_some_and(|a|a.ipv4.iter().any(|ip|ip.ip==Ipv4Addr::new(172,30,251,147)&&ip.prefix==24&&ip.preferred)){break i;}
        assert!(std::time::Instant::now()<deadline,"restored VM IP not active: {i:?}");
        std::thread::sleep(std::time::Duration::from_millis(300));
    };
    assert!(i.bridge.is_none() && i.bridge_count==0 && i.bridge_state_ok);
    assert!(i.guest().is_ok());
    let vm_adapter=i.vm_lan.expect("VM-side adapter preserved");
    assert!(!vm_adapter.bridge_member && !vm_adapter.default_route);
    assert!(vm_adapter.ipv4.iter().any(|a|a.ip==Ipv4Addr::new(172,30,251,147)&&a.prefix==24));
    vm.disconnect().expect("close VM TAP");
    host.disconnect().expect("close host TAP");
}

#[cfg(test)]
#[test]
fn vm_adapter_family_classification_is_advisory(){assert_eq!(adapter_family("VMware Virtual Ethernet Adapter for VMnet1"),"VMware");assert_eq!(adapter_family("Hyper-V Virtual Ethernet Adapter"),"Hyper-V");assert_eq!(adapter_family("VirtualBox Host-Only Ethernet Adapter"),"VirtualBox");assert_eq!(adapter_family("Intel Wi-Fi"),"其他专用网卡");}
