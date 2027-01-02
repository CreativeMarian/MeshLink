//! Read-only protection for real Windows uplinks during room activation.
//! Never repair or rewrite a third-party interface, route, DHCP or proxy.
use serde::Deserialize;
use std::{net::IpAddr,sync::mpsc, time::Duration};
use super::Trace;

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
struct Snapshot { adapters:Vec<Adapter>, addresses:Vec<Address>, routes:Vec<Route>, ip_interfaces:Vec<IpInterface>, dns:Vec<Dns>,
    #[serde(default)] ipv6_addresses:Vec<Address>, #[serde(default)] proxy_processes:Vec<String>, #[serde(default)] system_proxy:bool, #[serde(default)] env_proxy:bool, #[serde(default)] firewall_profiles:Vec<String> }
#[derive(Clone,Debug)]
pub(super) struct UplinkPolicy{
    // Strict bypass when a foreign TUN is active; otherwise a missing family may use local automatic routing.
    pub pin:bool,
    pub v4:Option<u32>,
    pub gateway_v4:Option<std::net::Ipv4Addr>,
    pub v6:Option<u32>,
    pub allowed:Vec<IpAddr>,
    pub excluded:Vec<IpAddr>,
}

#[derive(Clone,Debug,Deserialize,PartialEq,Eq)]
struct IpInterface { index:u32, family:String, metric:u32, dhcp:String, automatic_metric:String }
#[derive(Clone,Debug,Deserialize,PartialEq,Eq)]
struct Dns { index:u32, family:String, servers:Vec<String> }

/// Windows proxy adapters use inconsistent names, e.g. sing-box, sing_box,
/// singbox_tun, TUN-1, and Wintun. Normalize separators before matching.
pub(super) fn proxy_adapter_name(raw:&str)->bool{
    let lower=raw.to_ascii_lowercase();
    let compact:String=lower.chars().filter(|c|c.is_ascii_alphanumeric()).collect();
    ["wintun","singbox","mihomo","clash","v2ray","wireguard","warptunnel","tailscale","openvpn","tapwindows","tun2socks","nekoray","hiddify"]
        .iter().any(|needle|compact.contains(needle))
        || lower.split(|c:char|!c.is_ascii_alphanumeric()).any(|part|part=="tun"||part.strip_prefix("tun").is_some_and(|tail|!tail.is_empty()&&tail.bytes().all(|b|b.is_ascii_digit())))
}
fn looks_tun(a:&Adapter)->bool{proxy_adapter_name(&a.name)||proxy_adapter_name(&a.description)}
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
$i6=@(Get-NetIPAddress -AddressFamily IPv6 -PolicyStore ActiveStore -ErrorAction SilentlyContinue | Where-Object { $_.AddressState -in @('Preferred','Deprecated') -and -not $_.SkipAsSource } | ForEach-Object {
    [PSCustomObject]@{index=[int]$_.InterfaceIndex;ip=[string]$_.IPAddress;prefix=[int]$_.PrefixLength}
})
$proxy=@(Get-Process -Name 'v2rayN','sing-box','xray','mihomo','clash','clash-meta','clash-verge','nekoray','hiddify','warp-svc' -ErrorAction SilentlyContinue | Select-Object -ExpandProperty ProcessName -Unique)
$settings=Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' -ErrorAction SilentlyContinue
$systemProxy=([int]$settings.ProxyEnable -eq 1 -or [bool]$settings.AutoConfigURL)
$envProxy=[bool]($env:HTTP_PROXY -or $env:HTTPS_PROXY -or $env:ALL_PROXY)
$fw=@(Get-NetFirewallProfile -ErrorAction SilentlyContinue | ForEach-Object { "$($_.Name): enabled=$($_.Enabled), inbound=$($_.DefaultInboundAction), outbound=$($_.DefaultOutboundAction)" })
[PSCustomObject]@{adapters=$a;addresses=$i;ipv6_addresses=$i6;routes=$r;ip_interfaces=$p;dns=$d;proxy_processes=$proxy;system_proxy=$systemProxy;env_proxy=$envProxy;firewall_profiles=$fw} | ConvertTo-Json -Depth 5 -Compress
"#)?;
    serde_json::from_str(&raw).map_err(|e|format!("无法读取 Windows 网卡与默认路由快照：{e}"))
}
fn direct_index(snapshot:&Snapshot,adapter:&str,v6:bool)->Option<u32>{
    let prefix=if v6{"::/0"}else{"0.0.0.0/0"};
    let family=if v6{"IPv6"}else{"IPv4"};
    let addresses=if v6{&snapshot.ipv6_addresses}else{&snapshot.addresses};
    snapshot.routes.iter().filter(|r|r.prefix==prefix
        && snapshot.adapters.iter().any(|a|a.index==r.index&&a.up&&!owned(a,adapter)&&!looks_tun(a))
        && addresses.iter().any(|a|a.index==r.index&&a.ip.parse::<IpAddr>().ok().is_some_and(|ip|{
            !ip.is_unspecified()&&!ip.is_loopback()&&!ip.is_multicast()&&match ip{
                IpAddr::V4(ip)=>!ip.is_link_local(),
                IpAddr::V6(ip)=>(ip.segments()[0]&0xffc0)!=0xfe80,
            }
        })))
        .min_by_key(|r|(r.metric.saturating_add(snapshot.ip_interfaces.iter().find(|i|i.index==r.index&&i.family==family).map(|i|i.metric).unwrap_or(u32::MAX/2)),r.index))
        .map(|r|r.index)
}
fn uplink_policy(snapshot:&Snapshot,adapter:&str)->UplinkPolicy{uplink_policy_scoped(snapshot,adapter,None)}
fn uplink_policy_scoped(snapshot:&Snapshot,adapter:&str,scope:Option<&BridgeScope>)->UplinkPolicy{
    let room_owned=|a:&Adapter|owned(a,adapter)||scope.is_some_and(|s|s.matches(a));
    let foreign:Vec<_>=snapshot.adapters.iter().filter(|a|!room_owned(a)&&looks_tun(a)).collect();
    let pin=foreign.iter().any(|a|a.up);
    // Even without a proxy TUN, prefer a real, active default-route adapter.
    // APIPA, disconnected interfaces and virtual switches without a default
    // route must not be preferred ahead of the actual internet uplink.
    let v4=direct_index(snapshot,adapter,false);
    let v6=direct_index(snapshot,adapter,true);
    let excluded=snapshot.addresses.iter().chain(&snapshot.ipv6_addresses)
        .filter(|a|foreign.iter().any(|x|x.index==a.index)||snapshot.adapters.iter().any(|x|room_owned(x)&&x.index==a.index))
        .filter_map(|a|a.ip.parse().ok()).collect();
    let allowed_for=|a:&Address,index:Option<u32>| {
        snapshot.adapters.iter().any(|x|x.index==a.index&&x.up&&!room_owned(x)&&!looks_tun(x))
            && match index{Some(i)=>i==a.index,None=>!pin}
    };
    let allowed=snapshot.addresses.iter().filter(|a|allowed_for(a,v4))
        .chain(snapshot.ipv6_addresses.iter().filter(|a|allowed_for(a,v6)))
        .filter_map(|a|a.ip.parse().ok()).collect();
    let gateway_v4=snapshot.routes.iter().filter(|r|Some(r.index)==v4&&r.prefix=="0.0.0.0/0")
        .filter_map(|r|r.next.parse::<std::net::Ipv4Addr>().ok().filter(|ip|!ip.is_unspecified()&&!ip.is_loopback()&&!ip.is_multicast()).map(|ip|(r.metric,ip)))
        .min_by_key(|(metric,_)|*metric).map(|(_,ip)|ip);
    UplinkPolicy{pin,v4,v6,allowed,excluded,gateway_v4}
}

// A Windows bridge rebinds its two isolated ports as TAP media changes.
// A host-room scope is granted only after the actual netsh bridge inventory
// and exact GUIDs have been checked. Never infer this scope from names alone.
#[derive(Clone,Debug)]
struct BridgeScope {
    tap:Adapter, bridge:Adapter, vm:Adapter,
    network:super::wire::RoomNetwork,
    active:bool,
}
fn same_adapter(a:&Adapter,b:&Adapter)->bool{
    a.index==b.index && a.name==b.name && a.guid.trim_matches(|c|c=='{'||c=='}').eq_ignore_ascii_case(b.guid.trim_matches(|c|c=='{'||c=='}'))
}
impl BridgeScope{
    fn matches(&self,a:&Adapter)->bool{[&self.tap,&self.bridge,&self.vm].iter().any(|p|same_adapter(p,a))}
    fn index(&self,index:u32)->bool{[self.tap.index,self.bridge.index,self.vm.index].contains(&index)}
    fn validate_snapshot(&self,s:&Snapshot)->Result<(),String>{
        for port in [&self.tap,&self.bridge,&self.vm]{
            if !s.adapters.iter().any(|a|same_adapter(a,port)){return Err(format!("专用网桥成员 {} 标识变化",port.name));}
        }
        if s.routes.iter().any(|r|self.index(r.index)){return Err("专用网桥出现默认/分流路由".into());}
        if s.dns.iter().any(|d|self.index(d.index)&&d.servers.iter().any(|ip|!ip.starts_with("fec0:0:0:ffff:"))){
            return Err("专用网桥出现非预期 DNS".into());
        }
        let allowed_ip=|a:&Address|a.ip.parse::<std::net::Ipv4Addr>().ok().is_some_and(|ip|ip.is_link_local()||
            (a.index!=self.tap.index&&ip==self.network.host&&a.prefix==self.network.prefix));
        if s.addresses.iter().any(|a|self.index(a.index)&&!allowed_ip(a)){return Err("专用网桥出现非预期 IPv4".into());}
        if self.active{
            if !s.adapters.iter().any(|a|same_adapter(a,&self.bridge)&&a.up){return Err("专用网桥链路已断开".into());}
            if !s.addresses.iter().any(|a|a.index==self.bridge.index&&a.ip==self.network.host.to_string()&&a.prefix==self.network.prefix){
                return Err("专用网桥房主 IPv4 已失效".into());
            }
            if !s.ip_interfaces.iter().any(|i|i.index==self.bridge.index&&i.family=="IPv4"&&i.dhcp.eq_ignore_ascii_case("Disabled")){
                return Err("专用网桥 IPv4 DHCP 状态异常".into());
            }
        }
        Ok(())
    }
}
#[derive(Clone)]
pub(super) struct NetworkGuard { original:Snapshot, adapter:String, scope:Option<BridgeScope> }
impl NetworkGuard {
    /// Detect proxy/TUN on both hosts and clients before opening the room sockets.
    /// Only our UDP socket is pinned to a non-TUN route. Never mutate a proxy
    /// adapter, system DNS, metrics, default routes or third-party settings.
    pub(super) fn begin(adapter:&str)->Result<Self,String>{
        Self::from_snapshot(adapter,snapshot()?)
    }
    pub(super) fn begin_logged(adapter:&str,trace:&Trace,allow_relay:bool)->Result<Self,String>{
        let original=snapshot()?;
        let tun:Vec<_>=original.adapters.iter().filter(|a|a.up&&!owned(a,adapter)&&looks_tun(a)).map(|a|format!("{} (#{} / {})",a.name,a.index,a.description)).collect();
        trace.info("PROXY_DETECTED",format!("系统代理/PAC={}；环境代理={}；代理进程={:?}；活动 TUN/VPN={:?}",original.system_proxy,original.env_proxy,original.proxy_processes,tun));
        trace.info("FIREWALL_STATUS",format!("Windows 防火墙配置（只读；不代表具体 UDP 端口是否可达）={:?}",original.firewall_profiles));
        let policy=uplink_policy(&original,adapter);
        trace.info("PROXY_POLICY",if policy.pin{
            format!("检测到活动 TUN；MeshLink UDP 仅使用非 TUN 默认出口：IPv4 接口 {:?}、IPv6 接口 {:?}；候选源地址 {:?}",policy.v4,policy.v6,policy.allowed)
        }else{format!("未发现活动 TUN：按有效默认路由选择 IPv4 接口 {:?}、IPv6 接口 {:?}；源地址 {:?}；仅绑定本程序 UDP，不改变系统代理或路由。",policy.v4,policy.v6,policy.allowed)});
        for (family,index) in [("IPv4",policy.v4),("IPv6",policy.v6)] {
            if let Some(index)=index{
                let name=original.adapters.iter().find(|a|a.index==index).map(|a|a.name.as_str()).unwrap_or("?");
                trace.info("UDP_UPLINK",format!("{family} 实际出口 {name} (#{index})"));
            }else{trace.warn("UDP_UPLINK",format!("{family} 无非 TUN 默认路由，{}",if policy.pin{"禁用该地址族"}else{"仅尝试 Windows 自动局域网选路"}));}
        }
        Self::from_snapshot_with_relay(adapter,original,allow_relay)
    }
    /// TAP is pre-installed and explicitly selected by both name and GUID.
    /// Unlike temporary Wintun, it may already be up. Never change its binding.
    pub(super) fn begin_tap_logged(adapter:&str,guid:&str,trace:&Trace,allow_relay:bool,host_network:Option<super::wire::RoomNetwork>)->Result<Self,String>{
        let original=snapshot()?;
        let scope=if let Some(network)=host_network{
            let inventory=super::tap_config::inventory()?;
            let tap=inventory.host_preflight(network)?;
            if super::tap_config::normalized_guid(&tap.guid)?!=super::tap_config::normalized_guid(guid)?{return Err("专用 TAP GUID 不匹配".into());}
            let verified=|info:&super::tap_config::AdapterInfo|->Result<Adapter,String>{
                let guid=super::tap_config::normalized_guid(&info.guid)?;
                original.adapters.iter().find(|a|a.index==info.index&&a.name==info.name&&
                    super::tap_config::normalized_guid(&a.guid).ok().as_deref()==Some(guid.as_str())).cloned().ok_or("网桥网卡标识发生变化".into())
            };
            let scope=BridgeScope{tap:verified(tap)?,bridge:verified(inventory.bridge.as_ref().ok_or("专用网桥不存在")?)?,
                vm:verified(inventory.vm_lan.as_ref().ok_or("VM 专用网卡不存在")?)?,network,active:false};
            scope.validate_snapshot(&original)?;
            trace.info("TAP_BRIDGE_SCOPE",format!("已核对专用网桥 #{} 及 VM 端口 #{}；仅允许专用端口正常媒体/接口优先级变化，其他网卡保持原状",scope.bridge.index,scope.vm.index));
            Some(scope)
        }else{None};
        let guard=Self::from_tap_snapshot_scoped(adapter,guid,original,allow_relay,scope)?;
        let policy=guard.uplink_policy();
        trace.info("TAP_GUARD",format!("已核对专用 TAP 网卡 {adapter}，没有默认/分流路由；非 TAP 出口 v4={:?}, v6={:?}",policy.v4,policy.v6));
        Ok(guard)
    }
    fn from_tap_snapshot(adapter:&str,guid:&str,original:Snapshot,allow_relay:bool)->Result<Self,String>{
        Self::from_tap_snapshot_scoped(adapter,guid,original,allow_relay,None)
    }
    fn from_tap_snapshot_scoped(adapter:&str,guid:&str,original:Snapshot,allow_relay:bool,scope:Option<BridgeScope>)->Result<Self,String>{
        let norm=|s:&str|s.trim_matches(|c|c=='{'||c=='}').to_ascii_lowercase();
        let a=original.adapters.iter().find(|a|owned(a,adapter)&&norm(&a.guid)==norm(guid))
            .ok_or("选定 TAP 网卡名称与 GUID 不匹配")?;
        let desc=a.description.to_ascii_lowercase();
        if !(desc.contains("tap-windows")||desc.contains("tap-windows6")){
            return Err("选中网卡不是 TAP-Windows6；拒绝打开物理网卡".into());
        }
        if original.routes.iter().any(|r|r.index==a.index||r.alias.eq_ignore_ascii_case(adapter)){
            return Err("专用 TAP 网卡已有默认/分流路由，拒绝启用二层实验模式".into());
        }
        if let Some(scope)=&scope{
            if !same_adapter(a,&scope.tap){return Err("网桥范围 TAP 标识不匹配".into());}
            scope.validate_snapshot(&original)?;
        }else if original.ip_interfaces.iter().any(|i|i.index==a.index&&i.family=="IPv4"&&i.dhcp.eq_ignore_ascii_case("Enabled")){
            return Err("实验 TAP 必须预配置静态地址且禁用 DHCP，暂不支持自动 DHCP 配置".into());
        }
        let policy=uplink_policy_scoped(&original,adapter,scope.as_ref());
        if !allow_relay&&policy.pin&&policy.v4.is_none()&&policy.v6.is_none(){
            return Err("未检测到可用的独立非 TAP/TUN 网络出口".into());
        }
        Ok(Self{original,adapter:adapter.into(),scope})
    }
    pub(super) fn uplink_policy(&self)->UplinkPolicy{uplink_policy_scoped(&self.original,&self.adapter,self.scope.as_ref())}
    pub(super) fn diagnostics(&self)->serde_json::Value{
        let policy=self.uplink_policy();let s=&self.original;
        let describe=|idx:Option<u32>|idx.and_then(|i|s.adapters.iter().find(|a|a.index==i)).map(|a|serde_json::json!({"index":a.index,"name":a.name}));
        let foreign:Vec<_>=s.adapters.iter().filter(|a|a.up&&!owned(a,&self.adapter)&&!self.scope.as_ref().is_some_and(|x|x.matches(a))&&looks_tun(a)).map(|a|a.name.clone()).collect();
        serde_json::json!({"tun_active":policy.pin,"tun_adapters":foreign,"proxy_processes":s.proxy_processes,"system_proxy":s.system_proxy,"env_proxy":s.env_proxy,"ipv4":describe(policy.v4),"ipv6":describe(policy.v6),"dedicated_bridge":self.scope.is_some(),"policy":"non_tun_udp","bridge_platform":self.scope.as_ref().map(|x|super::tap_config::adapter_family(&x.vm.description))})
    }
    fn from_snapshot(adapter:&str,original:Snapshot)->Result<Self,String>{Self::from_snapshot_with_relay(adapter,original,false)}
    fn from_snapshot_with_relay(adapter:&str,original:Snapshot,allow_relay:bool)->Result<Self,String>{
        for a in &original.adapters {
            if owned(a,adapter) {
                let d=a.description.to_ascii_lowercase();
                if !d.contains("wintun")&&!d.contains("meshlink"){
                    return Err(format!("同名网卡 {} 不是 MeshLink 虚拟网卡，拒绝创建房间",a.name));
                }
                if a.up{return Err(format!("检测到正在运行的同名网卡 {}，请先退出旧版 MeshLink",a.name));}
            }
        }
        let policy=uplink_policy(&original,adapter);
        if !allow_relay&&policy.pin&&policy.v4.is_none()&&policy.v6.is_none(){
            return Err("检测到活动 TUN/VPN，但没有可用的非 TUN 默认出口。为避免断网，本次未创建虚拟网卡；请关闭 TUN 或在代理软件中恢复实际网卡的默认出口后重试。".into());
        }
        if original.routes.iter().any(|r|r.alias.eq_ignore_ascii_case(adapter)){
            return Err("网络保护：残留 MeshLink 默认或分流路由，请先正常退出旧版本并重启电脑".into());
        }
        Ok(Self{original,adapter:adapter.into(),scope:None})
    }
    pub(super) fn check_lan(&self,index:u32)->Result<(),String>{
        let a=self.original.adapters.iter().find(|a|a.index==index&&a.up)
            .ok_or("所选实际 LAN 网卡未连接，拒绝修改转发配置")?;
        if owned(a,&self.adapter)||self.scope.as_ref().is_some_and(|s|s.matches(a))||looks_tun(a){
            return Err("实际 LAN 必须是连接游戏服务器的网卡，不可选择 MeshLink 或代理 TUN/VPN 网卡".into());
        }
        Ok(())
    }
    pub(super) fn verify(&self)->Result<(),String>{
        let current=snapshot().map_err(|e|format!("网络保护：无法确认现有网卡与路由完好，已中止房间并尝试回收配置：{e}"))?;
        self.compare(&current)?;
        if let Some(scope)=&self.scope{
            let i=super::tap_config::inventory()?;
            let tap=if scope.active{i.host(scope.network)?}else{i.host_preflight(scope.network)?};
            let check=|a:&super::tap_config::AdapterInfo,b:&Adapter|a.index==b.index&&a.name==b.name&&
                super::tap_config::normalized_guid(&a.guid).ok()==super::tap_config::normalized_guid(&b.guid).ok();
            if !check(tap,&scope.tap)||!i.bridge.as_ref().is_some_and(|a|check(a,&scope.bridge))||!i.vm_lan.as_ref().is_some_and(|a|check(a,&scope.vm)){
                return Err("网络保护：专用网桥成员发生变化".into());
            }
        }
        Ok(())
    }
    pub(super) fn after_overlay_up(&mut self)->Result<(),String>{
        if let Some(scope)=self.scope.as_mut(){scope.active=true;}
        self.verify()
    }
    /// Keep read-only checks off the real-time game packet loop.
    pub(super) fn watch(&self)->NetworkWatch{
        self.start_watch(None)
    }
    pub(super) fn watch_single_server(&self,index:u32,trace:&Trace)->NetworkWatch{
        self.start_watch(Some((index,trace.clone())))
    }
    // Only the running /32 gateway watch gets its own mutable DNS baseline.
    // Startup, TAP and other adapters still use the strict comparison.
    fn check_gateway_snapshot(&mut self,now:&Snapshot,index:u32)->Result<bool,String>{
        let mut candidate=self.clone();
        let mut changed=false;
        for old in candidate.original.dns.iter_mut().filter(|d|d.index==index){
            if let Some(new)=now.dns.iter().find(|d|d.index==index && d.family==old.family){
                if old.servers!=new.servers{
                    old.servers.clone_from(&new.servers);
                    changed=true;
                }
            }
        }
        if !changed || self.scope.is_some() || !now.dns.iter().any(|d|d.index==index && !d.servers.is_empty()){
            self.compare(now)?;
            return Ok(false);
        }
        candidate.compare(now)?;
        self.original.dns=candidate.original.dns;
        Ok(true)
    }
    fn start_watch(&self,gateway:Option<(u32,Trace)>)->NetworkWatch{
        let mut guard=self.clone();
        let (stop_tx,stop_rx)=mpsc::channel();
        let (fault_tx,fault_rx)=mpsc::channel();
        std::thread::spawn(move||{
            while matches!(stop_rx.recv_timeout(Duration::from_secs(8)),Err(mpsc::RecvTimeoutError::Timeout)){
                let result=if let Some((index,trace))=&gateway{
                    snapshot().map_err(|e|format!("网络保护：无法检查当前网卡与路由：{e}"))
                        .and_then(|now|guard.check_gateway_snapshot(&now,*index))
                        .map(|changed|if changed{
                            trace.warn("LAN_DNS_REFRESH",format!("宿主网卡 #{index} 的 DNS 列表已变化，地址和路由检查通过，继续单 IP 转发。请确认 DNS 变更符合预期。"));
                        })
                }else{guard.verify()};
                if let Err(e)=result{let _=fault_tx.send(e);break;}
            }
        });
        NetworkWatch{stop:stop_tx,fault:fault_rx}
    }
    fn compare(&self,now:&Snapshot)->Result<(),String>{
        let err=|detail:String|format!("网络保护：{detail}；已中止本次房间配置并尝试回收 MeshLink 自己的修改。请检查网络，必要时重启电脑。");
        if let Some(scope)=&self.scope{scope.validate_snapshot(now).map_err(&err)?;}
        for prev in self.original.adapters.iter().filter(|a|a.up&&!owned(a,&self.adapter)&&!self.scope.as_ref().is_some_and(|s|s.matches(a))){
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
        if now.routes.iter().any(|r|r.alias.eq_ignore_ascii_case(&self.adapter)||now.adapters.iter().any(|a|(owned(a,&self.adapter)||self.scope.as_ref().is_some_and(|s|s.matches(a)))&&a.index==r.index)){
            return Err(err("虚拟网卡出现意外默认/分流路由".into()));
        }
        if let Some(route)=now.routes.iter().find(|route|!self.original.routes.contains(route)){
            return Err(err(format!("出现新的默认/分流路由 {} 经 {}",route.prefix,route.alias)));
        }
        if let Some(a)=now.adapters.iter().find(|a|a.up&&!owned(a,&self.adapter)&&!self.scope.as_ref().is_some_and(|s|s.matches(a))&&looks_tun(a)&&!self.original.adapters.iter().any(|old|old.up&&old.guid==a.guid&&old.index==a.index)){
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
    #[test]
    fn tap_requires_matching_driver_guid_and_no_default_route(){
        let mut s=baseline();
        s.adapters.push(adapter(20,"MeshLink Lab TAP","TAP-Windows Adapter V9"));
        let guid=s.adapters.last().unwrap().guid.clone();
        assert!(NetworkGuard::from_tap_snapshot("MeshLink Lab TAP",&guid,s.clone(),false).is_ok());
        assert!(NetworkGuard::from_tap_snapshot("MeshLink Lab TAP","different",s.clone(),false).is_err());
        let mut bad=s.clone();
        bad.adapters.last_mut().unwrap().description="Intel Ethernet".into();
        assert!(NetworkGuard::from_tap_snapshot("MeshLink Lab TAP",&guid,bad,false).is_err());
        s.routes.push(Route{index:20,alias:"MeshLink Lab TAP".into(),prefix:"0.0.0.0/0".into(),next:"10.77.0.1".into(),metric:1});
        assert!(NetworkGuard::from_tap_snapshot("MeshLink Lab TAP",&guid,s,false).is_err());
    }
    fn baseline()->Snapshot{
        Snapshot{
            adapters:vec![adapter(4,"Ethernet","Intel Ethernet"),adapter(7,"Wi-Fi","Wireless LAN"),adapter(9,"vEthernet","Hyper-V Virtual Ethernet Adapter")],
            addresses:vec![Address{index:4,ip:"192.168.10.147".into(),prefix:24}],
            routes:vec![Route{index:4,alias:"Ethernet".into(),prefix:"0.0.0.0/0".into(),next:"192.168.10.1".into(),metric:0}],
            ip_interfaces:vec![IpInterface{index:4,family:"IPv4".into(),metric:25,dhcp:"Enabled".into(),automatic_metric:"Enabled".into()}],
            dns:vec![Dns{index:4,family:"IPv4".into(),servers:vec!["192.168.10.1".into()]}],
            ipv6_addresses:vec![],proxy_processes:vec![],system_proxy:false,env_proxy:false,firewall_profiles:vec![],
        }
    }
    #[test]fn isolated_bridge_media_transition_does_not_exempt_uplink(){
        let mut s=baseline();
        let tap=adapter(20,"MeshLink Ethernet","TAP-Windows Adapter V9");
        let vm=adapter(21,"MeshLink VM LAN","TAP-Windows Adapter V9");
        let bridge=adapter(22,"MeshLink Bridge","Microsoft Network Adapter Multiplexor Driver");
        s.adapters.extend([tap.clone(),vm.clone(),bridge.clone()]);
        s.addresses.push(Address{index:22,ip:"172.30.251.147".into(),prefix:24});
        s.ip_interfaces.push(IpInterface{index:22,family:"IPv4".into(),metric:75,dhcp:"Disabled".into(),automatic_metric:"Enabled".into()});
        let network=super::super::wire::RoomNetwork::from_cidr("172.30.251.0/24","172.30.251.147".parse().unwrap(),None).unwrap();
        let scope=BridgeScope{tap:tap.clone(),vm:vm.clone(),bridge:bridge.clone(),network,active:false};
        let mut guard=NetworkGuard::from_tap_snapshot_scoped(&tap.name,&tap.guid,s.clone(),false,Some(scope)).unwrap();
        assert!(!guard.uplink_policy().pin);assert_eq!(guard.uplink_policy().v4,Some(4));
        assert!(guard.uplink_policy().excluded.contains(&IpAddr::V4(network.host)));
        let mut next=s.clone();next.ip_interfaces[1].metric=25;next.ip_interfaces[1].dhcp="Enabled".into();
        assert!(guard.compare(&next).is_ok());
        guard.scope.as_mut().unwrap().active=true;assert!(guard.compare(&next).is_err());
        next.ip_interfaces[1].dhcp="Disabled".into();assert!(guard.compare(&next).is_ok());
        let mut changed=next.clone();changed.ip_interfaces[0].metric=5;assert!(guard.compare(&changed).is_err());
        let mut changed=next.clone();changed.adapters.iter_mut().find(|a|a.index==21).unwrap().guid="another-interface".into();assert!(guard.compare(&changed).is_err());
        let mut changed=next.clone();changed.addresses.push(Address{index:22,ip:"172.30.251.99".into(),prefix:24});assert!(guard.compare(&changed).is_err());
        let mut changed=next.clone();changed.routes.push(Route{index:22,alias:bridge.name,prefix:"0.0.0.0/0".into(),next:"172.30.251.1".into(),metric:0});assert!(guard.compare(&changed).is_err());
        let mut changed=next;changed.dns.push(Dns{index:21,family:"IPv4".into(),servers:vec!["192.168.10.1".into()]});assert!(guard.compare(&changed).is_err());
    }
    #[test]fn scoped_ethernet_uplink_pins_foreign_tun_not_vm_or_tap(){
        for description in ["VMware Virtual Ethernet Adapter for VMnet1","Hyper-V Virtual Ethernet Adapter"]{
            let mut s=baseline();
            let tap=adapter(20,"MeshLink Ethernet","TAP-Windows Adapter V9");
            let vm=adapter(21,"MeshLink VM LAN",description);
            let bridge=adapter(22,"MeshLink Bridge","Microsoft Network Adapter Multiplexor Driver");
            s.adapters.extend([tap.clone(),vm.clone(),bridge.clone(),adapter(44,"singbox_tun","Wintun Userspace Tunnel")]);
            s.addresses.extend([Address{index:22,ip:"172.30.251.147".into(),prefix:24},Address{index:44,ip:"172.18.0.1".into(),prefix:30}]);
            s.ip_interfaces.push(IpInterface{index:22,family:"IPv4".into(),metric:75,dhcp:"Disabled".into(),automatic_metric:"Enabled".into()});
            for prefix in ["0.0.0.0/1","128.0.0.0/1"]{s.routes.push(Route{index:44,alias:"singbox_tun".into(),prefix:prefix.into(),next:"172.18.0.2".into(),metric:0});}
            s.proxy_processes.push("v2rayN".into());s.system_proxy=true;
            let network=super::super::wire::RoomNetwork::from_cidr("172.30.251.0/24","172.30.251.147".parse().unwrap(),None).unwrap();
            let scope=BridgeScope{tap:tap.clone(),vm,bridge,network,active:true};
            let guard=NetworkGuard::from_tap_snapshot_scoped(&tap.name,&tap.guid,s.clone(),false,Some(scope)).unwrap();
            let policy=guard.uplink_policy();
            assert!(policy.pin);assert_eq!(policy.v4,Some(4));
            assert!(policy.excluded.contains(&"172.18.0.1".parse().unwrap()));assert!(policy.excluded.contains(&IpAddr::V4(network.host)));
            let d=guard.diagnostics();assert_eq!(d["tun_active"].as_bool(),Some(true));assert_eq!(d["ipv4"]["index"].as_u64(),Some(4));
            assert_eq!(d["bridge_platform"].as_str(),Some(super::super::tap_config::adapter_family(description)));
            assert!(guard.compare(&s).is_ok());
            s.routes.retain(|r|r.index!=4);assert!(guard.compare(&s).is_err());
        }
    }
    #[test]fn single_server_dns_refresh_is_scoped_and_transactional(){
        let prev=baseline();
        let mut guard=NetworkGuard::from_snapshot("MeshLink",prev.clone()).unwrap();
        let mut next=prev.clone();
        next.dns[0].servers=vec!["192.168.10.2".into()];
        assert!(guard.compare(&next).is_err());
        assert!(guard.check_gateway_snapshot(&next,7).is_err());
        let mut bad=next.clone();
        bad.routes.clear();
        assert!(guard.check_gateway_snapshot(&bad,4).unwrap_err().contains("路由"));
        assert!(guard.compare(&prev).is_ok());
        bad=next.clone();
        bad.ip_interfaces[0].metric+=1;
        assert!(guard.check_gateway_snapshot(&bad,4).is_err());
        bad=next.clone();
        bad.addresses.clear();
        assert!(guard.check_gateway_snapshot(&bad,4).is_err());
        assert!(guard.check_gateway_snapshot(&next,4).unwrap());
        assert!(!guard.check_gateway_snapshot(&next,4).unwrap());
        next.dns[0].servers.clear();
        assert!(guard.check_gateway_snapshot(&next,4).is_err());
        next.dns.clear();
        assert!(guard.check_gateway_snapshot(&next,4).is_err());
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
    #[test]fn network_guard_pins_foreign_tun_to_real_uplink_or_fails_closed(){
        let mut s=baseline();s.adapters.push(adapter(12,"sing-box","Wintun Userspace Tunnel"));
        s.addresses.push(Address{index:12,ip:"172.19.0.1".into(),prefix:30});
        s.routes.push(Route{index:12,alias:"sing-box".into(),prefix:"0.0.0.0/0".into(),next:"172.19.0.2".into(),metric:0});
        let guard=NetworkGuard::from_snapshot("MeshLink",s.clone()).unwrap();
        let policy=guard.uplink_policy();
        assert!(policy.pin);assert_eq!(policy.v4,Some(4));assert_eq!(policy.v6,None);
        assert!(policy.allowed.contains(&"192.168.10.147".parse().unwrap()));
        assert!(policy.excluded.contains(&"172.19.0.1".parse().unwrap()));
        assert!(guard.compare(&s).is_ok());assert!(guard.check_lan(12).is_err());
        let mut broken=s.clone();broken.routes.retain(|r|r.index==12);
        assert!(NetworkGuard::from_snapshot("MeshLink",broken).is_err());
        s.adapters[3].up=false;assert!(!NetworkGuard::from_snapshot("MeshLink",s.clone()).unwrap().uplink_policy().pin);
        s.adapters.push(adapter(13,"MeshLink","Intel Ethernet"));assert!(NetworkGuard::from_snapshot("MeshLink",s).is_err());
    }
    #[test]fn log_repro_singbox_tun_is_not_a_physical_uplink(){
        let mut s=baseline();
        s.adapters.push(adapter(44,"singbox_tun","Virtual Network Adapter"));
        s.addresses.push(Address{index:44,ip:"172.18.0.1".into(),prefix:30});
        s.routes.push(Route{index:44,alias:"singbox_tun".into(),prefix:"0.0.0.0/0".into(),next:"172.18.0.2".into(),metric:0});
        s.ip_interfaces.push(IpInterface{index:44,family:"IPv4".into(),metric:0,dhcp:"Disabled".into(),automatic_metric:"Disabled".into()});
        s.proxy_processes=vec!["sing-box".into(),"v2rayN".into(),"xray".into()];s.system_proxy=true;
        let guard=NetworkGuard::from_snapshot("MeshLink",s.clone()).unwrap();let policy=guard.uplink_policy();
        assert!(policy.pin);assert_eq!(policy.v4,Some(4));assert_eq!(policy.gateway_v4,Some("192.168.10.1".parse().unwrap()));
        assert!(policy.excluded.contains(&"172.18.0.1".parse().unwrap()));assert!(!policy.allowed.contains(&"172.18.0.1".parse().unwrap()));assert!(guard.check_lan(44).is_err());
        for name in ["singbox_tun","sing_box","Sing-Box","TUN-1","Wintun","tun1"]{assert!(proxy_adapter_name(name),"{name}");}
        assert!(!proxy_adapter_name("Intel Ethernet Controller"));assert!(!proxy_adapter_name("WLAN"));
    }
    #[test]fn proxy_process_without_tun_still_selects_real_default_route(){
        let mut s=baseline();s.system_proxy=true;s.env_proxy=true;s.proxy_processes.push("v2rayN".into());
        let policy=NetworkGuard::from_snapshot("MeshLink",s).unwrap().uplink_policy();
        assert!(!policy.pin);assert_eq!(policy.v4,Some(4));assert_eq!(policy.v6,None);
    }
    #[test]fn real_uplink_candidate_excludes_disconnected_and_non_uplink_interfaces(){
        let mut s=baseline();
        s.adapters[1].up=false;
        s.addresses.push(Address{index:7,ip:"169.254.202.24".into(),prefix:16});
        s.addresses.push(Address{index:9,ip:"172.18.0.1".into(),prefix:16});
        s.ipv6_addresses.push(Address{index:4,ip:"2408:abcd::1".into(),prefix:64});
        s.routes.push(Route{index:4,alias:"Ethernet".into(),prefix:"::/0".into(),next:"fe80::1".into(),metric:10});
        let p=uplink_policy(&s,"MeshLink");
        assert_eq!((p.v4,p.v6),(Some(4),Some(4)));
        assert!(p.allowed.contains(&"192.168.10.147".parse().unwrap()));
        assert!(p.allowed.contains(&"2408:abcd::1".parse().unwrap()));
        assert!(!p.allowed.contains(&"172.18.0.1".parse().unwrap()));
        assert!(!p.allowed.contains(&"169.254.202.24".parse().unwrap()));
    }
    #[cfg(windows)]
    #[test]
    #[ignore]
    fn windows_room_uplink_guard_smoke(){
        use mesh_vnic::{MeshVnic,VnicConfig};
        use std::net::Ipv4Addr;
        let name="MeshLinkUplinkGuardSmoke";
        let guard=NetworkGuard::begin(name).expect("snapshot active Windows adapters and routes");
        let original=&guard.original;
        if let Some(index)=direct_index(original,name,false){
            let socket=std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
            super::super::net::pin_socket(&socket,index,false).expect("pin IPv4 UDP to actual Windows uplink");
            println!("IPv4 UDP socket pinned to interface {index}");
        }
        if let Some(index)=direct_index(original,name,true){
            let socket=std::net::UdpSocket::bind("[::]:0").unwrap();
            super::super::net::pin_socket(&socket,index,true).expect("pin IPv6 UDP to actual Windows uplink");
            println!("IPv6 UDP socket pinned to interface {index}");
        }
        guard.verify().expect("socket pinning must not change system routes");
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
