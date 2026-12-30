//! Read-only protection for real Windows uplinks during room activation.
//! Never repair or rewrite a third-party interface, route, DHCP or proxy.
use serde::Deserialize;
use std::{sync::mpsc, time::Duration};

#[derive(Clone,Debug,Deserialize,PartialEq,Eq)]
struct Adapter {
    index:u32,
    guid:String,
    name:String,
    description:String,
    up:bool,
}
#[derive(Clone,Debug,Deserialize,PartialEq,Eq)]
struct Address { index:u32, ip:String, prefix:u8 }
#[derive(Clone,Debug,Deserialize,PartialEq,Eq)]
struct Route { index:u32, alias:String, prefix:String, next:String, metric:u32 }
#[derive(Clone,Debug,Deserialize)]
struct Snapshot { adapters:Vec<Adapter>, addresses:Vec<Address>, routes:Vec<Route>, ip_interfaces:Vec<IpInterface>, dns:Vec<Dns> }
#[derive(Clone,Debug,Deserialize,PartialEq,Eq)]
struct IpInterface { index:u32, family:String, metric:u32, dhcp:String, automatic_metric:String }
#[derive(Clone,Debug,Deserialize,PartialEq,Eq)]
struct Dns { index:u32, family:String, servers:Vec<String> }

fn looks_tun(a:&Adapter)->bool {
    let name=a.name.to_ascii_lowercase();
    let desc=a.description.to_ascii_lowercase();
    ["wintun","sing-box","mihomo","clash","v2ray","wireguard","warp tunnel"]
        .iter().any(|s|name.contains(s)||desc.contains(s))
        || name=="tun" || name.starts_with("tun-")
}
fn owned(a:&Adapter,name:&str)->bool{a.name.eq_ignore_ascii_case(name)}
fn snapshot()->Result<Snapshot,String>{
    let raw=super::bridge::powershell(r#"
$a=@(Get-NetAdapter -IncludeHidden | ForEach-Object {
    [PSCustomObject]@{index=[int]$_.InterfaceIndex;guid=[string]$_.InterfaceGuid;name=[string]$_.Name;description=[string]$_.InterfaceDescription;up=($_.Status -eq 'Up')}
})
$i=@(Get-NetIPAddress -AddressFamily IPv4 -PolicyStore ActiveStore | ForEach-Object {
    [PSCustomObject]@{index=[int]$_.InterfaceIndex;ip=[string]$_.IPAddress;prefix=[int]$_.PrefixLength}
})
$r=@(Get-NetRoute -PolicyStore ActiveStore | Where-Object {
    $_.DestinationPrefix -in @('0.0.0.0/0','0.0.0.0/1','128.0.0.0/1','::/0','::/1','8000::/1')
} | ForEach-Object {
    [PSCustomObject]@{index=[int]$_.InterfaceIndex;alias=[string]$_.InterfaceAlias;prefix=[string]$_.DestinationPrefix;next=[string]$_.NextHop;metric=[int]$_.RouteMetric}
})
$p=@(Get-NetIPInterface -PolicyStore ActiveStore | ForEach-Object {
    [PSCustomObject]@{index=[int]$_.InterfaceIndex;family=[string]$_.AddressFamily;metric=[uint32]$_.InterfaceMetric;dhcp=[string]$_.Dhcp;automatic_metric=[string]$_.AutomaticMetric}
})
$d=@(Get-DnsClientServerAddress | ForEach-Object {
    [PSCustomObject]@{index=[int]$_.InterfaceIndex;family=[string]$_.AddressFamily;servers=[string[]]@($_.ServerAddresses | Where-Object { $_ -ne $null -and $_ -ne '' })}
})
[PSCustomObject]@{adapters=$a;addresses=$i;routes=$r;ip_interfaces=$p;dns=$d} | ConvertTo-Json -Depth 5 -Compress
"#)?;
    serde_json::from_str(&raw).map_err(|e|format!("无法读取 Windows 网卡与默认路由快照：{e}"))
}
#[derive(Clone)]
pub(super) struct NetworkGuard { original:Snapshot, adapter:String }
impl NetworkGuard {
    /// Foreign active TUNs may share Wintun driver installation state with
    /// MeshLink. Until coexistence is confirmed on real hardware, fail closed;
    /// never stop or reconfigure a proxy on the user's behalf.
    pub(super) fn begin(adapter:&str)->Result<Self,String>{
        Self::from_snapshot(adapter,snapshot()?)
    }
    fn from_snapshot(adapter:&str,original:Snapshot)->Result<Self,String>{
        for a in &original.adapters {
            if owned(a,adapter) {
                let d=a.description.to_ascii_lowercase();
                if !d.contains("wintun")&&!d.contains("meshlink"){
                    return Err(format!("同名网卡 {} 不是 MeshLink 虚拟网卡，拒绝创建房间",a.name));
                }
                if a.up{return Err(format!("检测到正在运行的同名网卡 {}，请先退出旧版 MeshLink",a.name));}
            } else if a.up&&looks_tun(a) {
                return Err(format!("网络保护：检测到其他活动 TUN/VPN 网卡 {}。请先关闭代理软件的 TUN 模式（可保留系统代理），再创建或加入；暂不修改该网卡。",a.name));
            }
        }
        if original.routes.iter().any(|r|r.alias.eq_ignore_ascii_case(adapter)){
            return Err("网络保护：残留 MeshLink 默认或分流路由，请先正常退出旧版本并重启电脑".into());
        }
        Ok(Self{original,adapter:adapter.into()})
    }
    pub(super) fn check_lan(&self,index:u32)->Result<(),String>{
        let a=self.original.adapters.iter().find(|a|a.index==index&&a.up)
            .ok_or("所选实际 LAN 网卡未连接，拒绝修改转发配置")?;
        if owned(a,&self.adapter)||looks_tun(a){
            return Err("实际 LAN 必须是连接游戏服务器的网卡，不可选择 MeshLink 或代理 TUN/VPN 网卡".into());
        }
        Ok(())
    }
    pub(super) fn verify(&self)->Result<(),String>{
        let current=snapshot().map_err(|e|format!("网络保护：无法确认现有网卡与路由完好，已中止房间并尝试回收配置：{e}"))?;
        self.compare(&current)
    }
    /// Keep read-only checks off the real-time game packet loop.
    pub(super) fn watch(&self)->NetworkWatch{
        let guard=self.clone();
        let (stop_tx,stop_rx)=mpsc::channel();
        let (fault_tx,fault_rx)=mpsc::channel();
        std::thread::spawn(move||{
            while matches!(stop_rx.recv_timeout(Duration::from_secs(8)),Err(mpsc::RecvTimeoutError::Timeout)){
                if let Err(e)=guard.verify(){let _=fault_tx.send(e);break;}
            }
        });
        NetworkWatch{stop:stop_tx,fault:fault_rx}
    }
    fn compare(&self,now:&Snapshot)->Result<(),String>{
        let err=|detail:String|format!("网络保护：{detail}；已中止本次房间配置并尝试回收 MeshLink 自己的修改。请检查网络，必要时重启电脑。");
        for prev in self.original.adapters.iter().filter(|a|a.up&&!owned(a,&self.adapter)){
            if !now.adapters.iter().any(|a|a.up&&a.guid==prev.guid&&a.index==prev.index){
                return Err(err(format!("网卡 {} 不再正常连接",prev.name)));
            }
            for iface in self.original.ip_interfaces.iter().filter(|iface|iface.index==prev.index){
                if !now.ip_interfaces.contains(iface){return Err(err(format!("网卡 {} 的 DHCP 或接口优先级发生变化",prev.name)));}
            }
            for dns in self.original.dns.iter().filter(|dns|dns.index==prev.index){
                if !now.dns.contains(dns){return Err(err(format!("网卡 {} 的 DNS 设置发生变化",prev.name)));}
            }
            for ip in self.original.addresses.iter().filter(|ip|ip.index==prev.index){
                if !now.addresses.contains(ip){return Err(err(format!("网卡 {} 的原有地址 {} 发生变化",prev.name,ip.ip)));}
            }
        }
        for route in &self.original.routes{
            if !now.routes.contains(route){return Err(err(format!("原有默认/分流路由 {} 经 {} 发生变化",route.prefix,route.alias)));}
        }
        if now.routes.iter().any(|r|r.alias.eq_ignore_ascii_case(&self.adapter)||now.adapters.iter().any(|a|owned(a,&self.adapter)&&a.index==r.index)){
            return Err(err("虚拟网卡出现意外默认/分流路由".into()));
        }
        if let Some(route)=now.routes.iter().find(|route|!self.original.routes.contains(route)){
            return Err(err(format!("出现新的默认/分流路由 {} 经 {}",route.prefix,route.alias)));
        }
        if let Some(a)=now.adapters.iter().find(|a|a.up&&!owned(a,&self.adapter)&&looks_tun(a)){
            return Err(err(format!("检测到其他活动 TUN/VPN 网卡 {}",a.name)));
        }
        Ok(())
    }
}

pub(super) struct NetworkWatch {stop:mpsc::Sender<()>,fault:mpsc::Receiver<String>}
impl NetworkWatch{
    pub(super) fn fault(&self)->Option<String>{self.fault.try_recv().ok()}
}
impl Drop for NetworkWatch{fn drop(&mut self){let _=self.stop.send(());}}

#[cfg(test)]
mod tests{
    use super::*;
    fn adapter(index:u32,name:&str,description:&str)->Adapter{
        Adapter{index,guid:format!("guid-{index}"),name:name.into(),description:description.into(),up:true}
    }
    fn baseline()->Snapshot{
        Snapshot{
            adapters:vec![adapter(4,"Ethernet","Intel Ethernet"),adapter(7,"Wi-Fi","Wireless LAN"),adapter(9,"vEthernet","Hyper-V Virtual Ethernet Adapter")],
            addresses:vec![Address{index:4,ip:"192.168.10.147".into(),prefix:24}],
            routes:vec![Route{index:4,alias:"Ethernet".into(),prefix:"0.0.0.0/0".into(),next:"192.168.10.1".into(),metric:0}],
            ip_interfaces:vec![IpInterface{index:4,family:"IPv4".into(),metric:25,dhcp:"Enabled".into(),automatic_metric:"Enabled".into()}],
            dns:vec![Dns{index:4,family:"IPv4".into(),servers:vec!["192.168.10.1".into()]}],
        }
    }
    #[test]fn network_guard_allows_only_room_additions(){
        let prev=baseline();let guard=NetworkGuard::from_snapshot("MeshLink",prev.clone()).unwrap();
        let mut next=prev;next.adapters.push(adapter(12,"MeshLink","MeshLink Tunnel"));
        next.addresses.push(Address{index:12,ip:"10.77.0.1".into(),prefix:24});
        assert!(guard.compare(&next).is_ok());
        assert!(guard.check_lan(4).is_ok());assert!(guard.check_lan(9).is_ok());assert!(guard.check_lan(12).is_err());
    }
    #[test]fn network_guard_detects_missing_adapter_address_and_route(){
        let prev=baseline();let guard=NetworkGuard::from_snapshot("MeshLink",prev.clone()).unwrap();
        let mut next=prev.clone();next.adapters[0].up=false;assert!(guard.compare(&next).unwrap_err().contains("Ethernet"));
        let mut next=prev.clone();next.addresses.clear();assert!(guard.compare(&next).unwrap_err().contains("原有地址"));
        let mut next=prev.clone();next.routes.clear();assert!(guard.compare(&next).unwrap_err().contains("默认/分流路由"));
        let mut next=prev;next.routes.push(Route{index:12,alias:"MeshLink".into(),prefix:"0.0.0.0/0".into(),next:"0.0.0.0".into(),metric:0});assert!(guard.compare(&next).unwrap_err().contains("意外默认"));
    }
    #[test]fn network_guard_preserves_dhcp_dns_and_interface_metric(){
        let prev=baseline();let guard=NetworkGuard::from_snapshot("MeshLink",prev.clone()).unwrap();
        let mut next=prev.clone();next.ip_interfaces[0].metric=5;assert!(guard.compare(&next).unwrap_err().contains("优先级"));
        let mut next=prev.clone();next.ip_interfaces[0].dhcp="Disabled".into();assert!(guard.compare(&next).unwrap_err().contains("DHCP"));
        let mut next=prev.clone();next.dns[0].servers.clear();assert!(guard.compare(&next).unwrap_err().contains("DNS"));
        let mut next=prev;next.routes.push(Route{index:7,alias:"Wi-Fi".into(),prefix:"0.0.0.0/0".into(),next:"192.168.20.1".into(),metric:1});assert!(guard.compare(&next).unwrap_err().contains("新的默认"));
    }
    #[test]fn network_guard_refuses_active_foreign_tun_or_name_collision(){
        let mut s=baseline();s.adapters.push(adapter(12,"sing-box","Wintun Userspace Tunnel"));
        assert!(NetworkGuard::from_snapshot("MeshLink",s.clone()).is_err());
        s.adapters[3].up=false;assert!(NetworkGuard::from_snapshot("MeshLink",s.clone()).is_ok());
        s.adapters.push(adapter(13,"MeshLink","Intel Ethernet"));assert!(NetworkGuard::from_snapshot("MeshLink",s).is_err());
    }
    #[cfg(windows)]
    #[test]
    #[ignore]
    fn windows_room_uplink_guard_smoke(){
        use mesh_vnic::{MeshVnic,VnicConfig};
        use std::net::Ipv4Addr;
        let name="MeshLinkUplinkGuardSmoke";
        let guard=NetworkGuard::begin(name).expect("snapshot active Windows adapters and routes");
        let mut nic=MeshVnic::create_room_with_dll(
            &std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../third_party/wintun/bin/amd64/wintun.dll"),
            VnicConfig{adapter_name:name.into(),tunnel_type:"MeshLink".into(),ring_capacity:0x400000,
                virtual_ip:Ipv4Addr::new(10,252,199,1),prefix_len:24,overlay_net:Ipv4Addr::new(10,252,199,0),
                overlay_prefix:24,tx_queue_len:1024,shutdown_timeout:Duration::from_secs(5),requested_guid:None}
        ).expect("create isolated room adapter");
        guard.verify().expect("room creation must preserve physical adapters, IPv4 addresses and default routes");
        assert!(nic.routes_via_self().unwrap().iter().all(|(_,prefix)|*prefix!=0));
        nic.stop().unwrap();
        guard.verify().expect("room cleanup must preserve original uplink");
        println!("Windows room uplink snapshot preserved before/after real Wintun lifecycle");
    }
    #[test]fn network_guard_detects_split_route_and_new_tun(){
        let mut prev=baseline();prev.routes.push(Route{index:4,alias:"Ethernet".into(),prefix:"0.0.0.0/1".into(),next:"192.168.10.1".into(),metric:5});
        let guard=NetworkGuard::from_snapshot("MeshLink",prev.clone()).unwrap();
        let mut next=prev.clone();next.routes[1].metric=1;assert!(guard.compare(&next).is_err());
        let mut next=prev;next.adapters.push(adapter(15,"sing-box","Wintun"));assert!(guard.compare(&next).is_err());
    }
}
