//! Overlay 数据面后端（用户规格七：Wintun 只有 MeshAgentService 能创建和持有）。
//!
//! 两个实现共用同一 trait：
//! - [`WintunOverlay`]：生产路径，包装 [`mesh_vnic::MeshVnic`]（本 crate 是
//!   系统唯一经 MeshVnic 接触 Wintun 的服务层）；
//! - [`MockOverlay`]：自动集成测试 / MVP Gate（用户规格十三）用——模拟 Windows
//!   协议栈行为：注入包若为 ICMP Echo Request 则自动应答（内核语义），
//!   使加密 ping 全链路可在无管理员/无 DLL 环境自动验证。
//!
//! 数据流（规格七）：
//! - 上行：Overlay RX（本机协议栈要发出去的包）→ Noise encrypt → DirectLink；
//! - 下行：DirectLink → Noise decrypt → Overlay TX（注入本机协议栈）。

use mesh_common::{ErrorCode, MeshError};
use std::collections::VecDeque;
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// bring_up 输入：Controller IPAM 下发的 Overlay 地址信息（规格六：不硬编码 .2/.3）。
#[derive(Debug, Clone)]
pub struct OverlayConfig {
    pub adapter_name: String,
    /// Wintun tunnel type（与 VnicParams 默认一致）
    pub tunnel_type: String,
    /// 本机 Overlay IPv4（Controller 分配）
    pub local_ip: Ipv4Addr,
    /// 会话独占网段（如 10.88.7.0）
    pub subnet: Ipv4Addr,
    pub prefix: u8,
}

/// Overlay 后端统一接口（Agent 编排层唯一依赖形态）。
pub trait OverlayBackend: Send {
    fn is_ethernet(&self)->bool{false}
    fn tap_guid(&self)->Option<&str>{None}
    fn ethernet_mac(&self)->Option<mesh_l2::frame::Mac>{None}
    fn ethernet_ipv6_addresses(&self)->Result<Vec<std::net::Ipv6Addr>,String>{Ok(vec![])}
    /// 创建/配置 Overlay 接口 + 本机 IP（幂等：已 up 时返回 Ok）。
    fn bring_up(&mut self, cfg: OverlayConfig) -> Result<(), MeshError>;
    /// Room-specific group traffic policy. Mock and custom backends can keep their existing behavior.
    fn bring_up_room(&mut self,cfg:OverlayConfig)->Result<(),MeshError>{self.bring_up(cfg)}
    /// 注入一个 L3 包到本机协议栈（下行：Noise 解密后）。
    fn send_packet(&self, pkt: &[u8]) -> Result<(), MeshError>;
    /// 取走本机协议栈要发出的一个 L3 包（上行：加密发送前）；`Ok(None)` = 暂无。
    fn recv_timeout(&self, timeout: Duration) -> Result<Option<Vec<u8>>, MeshError>;
    /// 安装对端 /32 主机路由（规格八：仅对端 Overlay IP，绝不抢默认路由）。
    fn add_peer_route(&mut self, peer: Ipv4Addr) -> Result<(), MeshError>;
    fn remove_peer_route(&mut self, peer: Ipv4Addr) -> Result<(), MeshError>;
    /// Explicit real LAN destination prefix for Room clients only.
    fn add_lan_route(&mut self,_subnet:Ipv4Addr,_prefix:u8)->Result<(),MeshError>{
        Err(MeshError::new(ErrorCode::ConfigInvalid,"此网络后端不支持真实 LAN 路由"))
    }
    fn remove_lan_route(&mut self,_subnet:Ipv4Addr,_prefix:u8)->Result<(),MeshError>{Ok(())}
    /// 已安装的对端 /32 路由（诊断）。
    fn routes_installed(&self) -> Vec<Ipv4Addr>;
    /// 本机 Overlay IP（未 up = None）。
    fn local_ip(&self) -> Option<Ipv4Addr>;
    /// 拆除接口（回收 /32 路由随 MeshVnic stop 统一完成）。
    fn teardown(&mut self) -> Result<(), MeshError>;
    /// 实现标识（诊断输出："wintun" | "mock"）。
    fn kind(&self) -> &'static str;
}

fn overlay_err(context: &str, e: impl std::fmt::Display) -> MeshError {
    MeshError::new(ErrorCode::VnicOverlaySetupFailed, format!("{context}: {e}"))
}

// ---------------------------------------------------------------------------
// Wintun（生产）
// ---------------------------------------------------------------------------

/// 生产 Overlay：唯一持有 MeshVnic（= Wintun adapter/session）的层。
pub struct WintunOverlay {
    vnic: Option<mesh_vnic::MeshVnic>,
    ip: Option<Ipv4Addr>,
}

impl Default for WintunOverlay {
    fn default() -> Self {
        Self { vnic: None, ip: None }
    }
}

impl WintunOverlay {
    /// 当前 VNIC 只读统计（诊断）。
    pub fn stats(&self) -> Option<mesh_vnic::VnicStats> {
        self.vnic.as_ref().map(|v| v.stats())
    }
}

impl WintunOverlay {
    fn bring_up_with_group(&mut self, cfg: OverlayConfig, allow_group:bool) -> Result<(), MeshError> {
        if self.vnic.as_ref().is_some_and(|v| v.is_running()) {
            return Ok(()); // 幂等
        }
        // 与 VnicParams::default() 一致的 ring/queue/超时（config-manager 默认）。
        let vnic_cfg = mesh_vnic::VnicConfig {
            adapter_name: cfg.adapter_name,
            tunnel_type: cfg.tunnel_type,
            ring_capacity: 0x400000,
            virtual_ip: cfg.local_ip,
            prefix_len: cfg.prefix.min(30), // on-link 前缀（/24 会话网段）
            overlay_net: cfg.subnet,
            overlay_prefix: cfg.prefix,
            tx_queue_len: 1024,
            shutdown_timeout: Duration::from_secs(5),
            requested_guid: None, // M0 模式 A（同名复用即 crash recovery）
        };
        let vnic = if allow_group { mesh_vnic::MeshVnic::create_room(vnic_cfg) }else{mesh_vnic::MeshVnic::create(vnic_cfg)}
            .map_err(|e| overlay_err("Wintun Overlay 启动失败", e))?;
        self.ip = Some(cfg.local_ip);
        self.vnic = Some(vnic);
        Ok(())
    }

}
impl OverlayBackend for WintunOverlay {
    fn bring_up(&mut self,cfg:OverlayConfig)->Result<(),MeshError>{self.bring_up_with_group(cfg,false)}
    fn bring_up_room(&mut self,cfg:OverlayConfig)->Result<(),MeshError>{self.bring_up_with_group(cfg,true)}
    fn send_packet(&self, pkt: &[u8]) -> Result<(), MeshError> {
        let v = self.vnic.as_ref().ok_or_else(|| {
            MeshError::new(ErrorCode::VnicOverlaySetupFailed, "Overlay 未启动（Wintun）")
        })?;
        v.send(pkt.to_vec()).map_err(|e| overlay_err("Overlay TX 失败", e))
    }

    fn recv_timeout(&self, timeout: Duration) -> Result<Option<Vec<u8>>, MeshError> {
        let v = self.vnic.as_ref().ok_or_else(|| {
            MeshError::new(ErrorCode::VnicOverlaySetupFailed, "Overlay 未启动（Wintun）")
        })?;
        v.recv_timeout(timeout).map_err(|e| overlay_err("Overlay RX 失败", e))
    }

    fn add_peer_route(&mut self, peer: Ipv4Addr) -> Result<(), MeshError> {
        let v = self.vnic.as_ref().ok_or_else(|| {
            MeshError::new(ErrorCode::VnicOverlaySetupFailed, "Overlay 未启动（Wintun）")
        })?;
        v.add_peer_route(peer).map_err(|e| overlay_err("安装对端 /32 路由失败", e))
    }

    fn remove_peer_route(&mut self, peer: Ipv4Addr)->Result<(),MeshError>{
        if let Some(v)=&self.vnic{v.remove_peer_route(peer).map_err(|e|overlay_err("回收对端路由失败",e))?;}
        Ok(())
    }

    fn add_lan_route(&mut self,subnet:Ipv4Addr,prefix:u8)->Result<(),MeshError>{
        let v=self.vnic.as_ref().ok_or_else(||MeshError::new(ErrorCode::VnicOverlaySetupFailed,"Overlay 未启动"))?;
        v.add_room_lan_route(subnet,prefix).map_err(|e|overlay_err("安装真实 LAN 路由失败",e))
    }

    fn remove_lan_route(&mut self,subnet:Ipv4Addr,prefix:u8)->Result<(),MeshError>{
        if let Some(v)=self.vnic.as_ref(){v.remove_room_lan_route(subnet,prefix).map_err(|e|overlay_err("回收 LAN 路由失败",e))?;}
        Ok(())
    }
    fn routes_installed(&self) -> Vec<Ipv4Addr> {
        self.vnic.as_ref().map(|v| v.installed_peer_routes()).unwrap_or_default()
    }

    fn local_ip(&self) -> Option<Ipv4Addr> {
        self.ip
    }

    fn teardown(&mut self) -> Result<(), MeshError> {
        self.ip = None;
        if let Some(mut v) = self.vnic.take() {
            v.stop().map_err(|e| overlay_err("Wintun Overlay 停止失败", e))?;
        }
        Ok(())
    }

    fn kind(&self) -> &'static str {
        "wintun"
    }
}

// ---------------------------------------------------------------------------
// Mock（自动集成测试 / MVP Gate）
// ---------------------------------------------------------------------------

#[derive(Default)]
struct MockState {
    up: bool,
    local_ip: Option<Ipv4Addr>,
    subnet: Option<Ipv4Addr>,
    prefix: u8,
    routes: Vec<Ipv4Addr>,
    lan_routes:Vec<(Ipv4Addr,u8)>,
    /// 本机"协议栈"待发出（recv_timeout 取走 → 上行加密）
    outbound: VecDeque<Vec<u8>>,
    /// 已注入本机"协议栈"（send_packet 写入 → 测试断言）
    injected: Vec<Vec<u8>>,
    stats: (u64, u64), // (injected, drained)
}

/// Mock Overlay：模拟 Windows TCP/IP 栈对 Agent 的两个方向。
///
/// - `send_packet`（下行注入）：记录到 `injected`；若为 ICMP Echo Request 且
///   dst == 本机 Overlay IP → 内核语义自动应答（应答进 `outbound`，
///   模拟协议栈主动发包）；
/// - `recv_timeout`（上行取走）：弹出 `outbound`；
/// - 测试通过 [`MockOverlay::inject_outgoing`] 模拟本机应用发起的流量
///   （如 ping 对端），用 [`MockOverlay::take_injected`] 断言注入结果。
pub struct MockOverlay {
    state: Arc<Mutex<MockState>>,
}

impl Default for MockOverlay {
    fn default() -> Self {
        Self { state: Arc::new(Mutex::new(MockState::default())) }
    }
}

impl MockOverlay {
    pub fn lan_routes(&self)->Vec<(Ipv4Addr,u8)>{self.state.lock().unwrap().lan_routes.clone()}

    /// 测试驱动：模拟本机协议栈/应用发出一个 L3 包（对端收方视角 = 加密上行）。
    pub fn inject_outgoing(&self, pkt: Vec<u8>) {
        let mut s = self.state.lock().unwrap();
        if s.up {
            s.outbound.push_back(pkt);
        }
    }

    /// 测试断言：已注入本机协议栈的全部包（按序），取出后清空。
    pub fn take_injected(&self) -> Vec<Vec<u8>> {
        std::mem::take(&mut self.state.lock().unwrap().injected)
    }

    /// Mock 迷你栈是否 up。
    pub fn is_up(&self) -> bool {
        self.state.lock().unwrap().up
    }
}

impl OverlayBackend for MockOverlay {
    fn bring_up(&mut self, cfg: OverlayConfig) -> Result<(), MeshError> {
        let mut s = self.state.lock().unwrap();
        if s.up {
            return Ok(());
        }
        s.up = true;
        s.local_ip = Some(cfg.local_ip);
        s.subnet = Some(cfg.subnet);
        s.prefix = cfg.prefix;
        Ok(())
    }

    fn send_packet(&self, pkt: &[u8]) -> Result<(), MeshError> {
        let mut s = self.state.lock().unwrap();
        if !s.up {
            return Err(MeshError::new(ErrorCode::VnicOverlaySetupFailed, "Overlay 未启动（Mock）"));
        }
        s.injected.push(pkt.to_vec());
        s.stats.0 += 1;
        // 内核语义：任意发给本机 Overlay IP 的 Echo Request → 自动应答
        // （不限 id——用户 ping 与 Agent 冒烟同路径，真实栈行为）
        let local = s.local_ip;
        drop(s);
        if let Some(local_ip) = local {
            let dst = pkt.get(16..20).map(|b| Ipv4Addr::new(b[0], b[1], b[2], b[3]));
            if dst == Some(local_ip) {
                if let Some(reply) = crate::icmp::kernel_echo_reply_for(pkt) {
                    self.inject_outgoing(reply);
                }
            }
        }
        Ok(())
    }

    fn recv_timeout(&self, timeout: Duration) -> Result<Option<Vec<u8>>, MeshError> {
        let deadline = std::time::Instant::now() + timeout;
        loop {
            {
                let mut s = self.state.lock().unwrap();
                if !s.up {
                    return Err(MeshError::new(ErrorCode::VnicOverlaySetupFailed, "Overlay 未启动（Mock）"));
                }
                if let Some(pkt) = s.outbound.pop_front() {
                    s.stats.1 += 1;
                    return Ok(Some(pkt));
                }
            }
            if std::time::Instant::now() >= deadline {
                return Ok(None);
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    fn add_peer_route(&mut self, peer: Ipv4Addr) -> Result<(), MeshError> {
        let mut s = self.state.lock().unwrap();
        if !s.up {
            return Err(MeshError::new(ErrorCode::VnicOverlaySetupFailed, "Overlay 未启动（Mock）"));
        }
        // 规格八策略校验（与 MeshVnic 同口径）：peer 必须在会话网段内
        let (net, prefix) = (s.subnet, s.prefix);
        if let (Some(net), prefix) = (net, prefix) {
            if prefix > 0 {
                let mask = u32::MAX << (32 - prefix.min(32) as u32);
                let in_net = (u32::from(peer) & mask) == (u32::from(net) & mask);
                if !in_net {
                    return Err(MeshError::new(
                        ErrorCode::ConfigInvalid,
                        format!("{peer} 不在 overlay 网段 {net}/{prefix} 内（规格八）"),
                    ));
                }
            }
        }
        if !s.routes.contains(&peer) {
            s.routes.push(peer);
        }
        Ok(())
    }

    fn remove_peer_route(&mut self,peer:Ipv4Addr)->Result<(),MeshError>{
        self.state.lock().unwrap().routes.retain(|p|*p!=peer);Ok(())
    }

    fn add_lan_route(&mut self,subnet:Ipv4Addr,prefix:u8)->Result<(),MeshError>{
        let mut s=self.state.lock().unwrap();
        if !s.up{return Err(MeshError::new(ErrorCode::VnicOverlaySetupFailed,"Overlay 未启动（Mock）"));}
        if !s.lan_routes.contains(&(subnet,prefix)){s.lan_routes.push((subnet,prefix));}
        Ok(())
    }

    fn remove_lan_route(&mut self,subnet:Ipv4Addr,prefix:u8)->Result<(),MeshError>{
        self.state.lock().unwrap().lan_routes.retain(|r|*r!=(subnet,prefix));Ok(())
    }
    fn routes_installed(&self) -> Vec<Ipv4Addr> {
        self.state.lock().unwrap().routes.clone()
    }

    fn local_ip(&self) -> Option<Ipv4Addr> {
        self.state.lock().unwrap().local_ip
    }

    fn teardown(&mut self) -> Result<(), MeshError> {
        let mut s = self.state.lock().unwrap();
        s.up = false;
        s.local_ip = None;
        s.subnet = None;
        s.routes.clear();
        s.lan_routes.clear();
        s.outbound.clear();
        s.injected.clear();
        Ok(())
    }

    fn kind(&self) -> &'static str {
        "mock"
    }
}

/// 共享句柄（测试从 Agent 外部驱动 Mock）。
///
/// MockOverlay 内部是 `Arc<Mutex<...>>`，clone 出的句柄指向同一迷你栈；
/// Agent 持有的 trait 对象与测试句柄操作同一状态。
impl Clone for MockOverlay {
    fn clone(&self) -> Self {
        Self { state: Arc::clone(&self.state) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(local: Ipv4Addr) -> OverlayConfig {
        OverlayConfig {
            adapter_name: "MeshLink-Test".into(),
            tunnel_type: "MeshLink".into(),
            local_ip: local,
            subnet: Ipv4Addr::new(10, 88, 7, 0),
            prefix: 24,
        }
    }

    #[test]
    fn mock_lifecycle_route_policy_and_echo_auto_reply() {
        let mut ov = MockOverlay::default();
        assert!(ov.local_ip().is_none());
        ov.bring_up(cfg(Ipv4Addr::new(10, 88, 7, 1))).unwrap();
        assert_eq!(ov.local_ip(), Some(Ipv4Addr::new(10, 88, 7, 1)));

        // 规格八：网段内允许、网段外拒绝
        ov.add_peer_route(Ipv4Addr::new(10, 88, 7, 2)).unwrap();
        assert!(ov.add_peer_route(Ipv4Addr::new(10, 88, 8, 2)).is_err());
        assert_eq!(ov.routes_installed(), vec![Ipv4Addr::new(10, 88, 7, 2)]);

        // 内核语义：Echo Request → 自动应答（等会注入 outbound）
        let req = crate::icmp::echo_request(Ipv4Addr::new(10, 88, 7, 2), Ipv4Addr::new(10, 88, 7, 1));
        ov.send_packet(&req).unwrap();
        let injected = ov.take_injected();
        assert_eq!(injected.len(), 1, "请求必须注入本机栈");
        let got = ov.recv_timeout(Duration::from_millis(200)).unwrap().expect("自动应答必须出现");
        assert!(crate::icmp::is_smoke_reply(&got));

        // 幂等 bring_up / teardown 后收发拒绝
        ov.bring_up(cfg(Ipv4Addr::new(10, 88, 7, 1))).unwrap();
        ov.teardown().unwrap();
        assert!(ov.recv_timeout(Duration::from_millis(10)).is_err());
        assert!(ov.send_packet(&req).is_err());
        assert!(!ov.is_up());
    }

    #[test]
    fn mock_clone_shares_stack() {
        let mut ov = MockOverlay::default();
        ov.bring_up(cfg(Ipv4Addr::new(10, 88, 7, 1))).unwrap();
        let handle = ov.clone();
        handle.inject_outgoing(vec![1, 2, 3]);
        let got = ov.recv_timeout(Duration::from_millis(50)).unwrap();
        assert_eq!(got, Some(vec![1, 2, 3]));
    }
}

// Experimental dedicated Ethernet backend for development builds. IPs and the
// host bridge must be configured outside MeshLink; no physical NIC bindings,
// default routes, DHCP, guest IP address or firewall rules are changed here.
#[cfg(windows)]
pub struct ManualTapOverlay {
    guid:String,
    expected_ip:Ipv4Addr,
    tap:Mutex<Option<mesh_l2::tap::Tap>>,
    ip:Option<Ipv4Addr>,
}
#[cfg(windows)]
impl ManualTapOverlay {
    pub fn new(guid:String,expected_ip:Ipv4Addr)->Self{
        Self{guid,expected_ip,tap:Mutex::new(None),ip:None}
    }
}
#[cfg(windows)]
impl OverlayBackend for ManualTapOverlay {
    fn is_ethernet(&self)->bool{true}
    fn tap_guid(&self)->Option<&str>{Some(&self.guid)}
    fn ethernet_mac(&self)->Option<mesh_l2::frame::Mac>{self.tap.lock().unwrap().as_ref().map(|t|t.mac())}
    fn bring_up(&mut self,cfg:OverlayConfig)->Result<(),MeshError>{
        if cfg.local_ip!=self.expected_ip{
            return Err(overlay_err("Ethernet TAP",format!("预配置 IP {} 与分配 IP {} 不一致；实验模式不自动改地址",self.expected_ip,cfg.local_ip)));
        }
        let mut tap=self.tap.lock().unwrap();
        if tap.is_none(){*tap=Some(mesh_l2::tap::Tap::open(&self.guid).map_err(|e|overlay_err("TAP 启动失败",e))?);}
        self.ip=Some(cfg.local_ip);
        Ok(())
    }
    fn send_packet(&self,pkt:&[u8])->Result<(),MeshError>{
        self.tap.lock().unwrap().as_mut().ok_or_else(||overlay_err("TAP","未启动"))?
            .write_frame(pkt,Duration::from_millis(100)).map_err(|e|overlay_err("TAP TX",e))
    }
    fn recv_timeout(&self,timeout:Duration)->Result<Option<Vec<u8>>,MeshError>{
        self.tap.lock().unwrap().as_mut().ok_or_else(||overlay_err("TAP","未启动"))?
            .read_frame(timeout).map_err(|e|overlay_err("TAP RX",e))
    }
    fn add_peer_route(&mut self,_:Ipv4Addr)->Result<(),MeshError>{
        Err(overlay_err("TAP","Ethernet 模式不安装独立 IPv4 主机路由"))
    }
    fn remove_peer_route(&mut self,_:Ipv4Addr)->Result<(),MeshError>{Ok(())}
    fn routes_installed(&self)->Vec<Ipv4Addr>{vec![]}
    fn local_ip(&self)->Option<Ipv4Addr>{self.ip}
    fn teardown(&mut self)->Result<(),MeshError>{
        self.ip=None;
        if let Some(mut tap)=self.tap.lock().unwrap().take(){
            tap.disconnect().map_err(|e|overlay_err("TAP 断开失败",e))?;
        }
        Ok(())
    }
    fn kind(&self)->&'static str{"tap"}
}

#[cfg(test)]
#[derive(Clone,Default)]
pub(crate) struct EthernetMock(MockOverlay);
#[cfg(test)]
impl EthernetMock {
    pub(crate) fn outgoing(&self,frame:Vec<u8>){self.0.inject_outgoing(frame);}
    pub(crate) fn incoming(&self)->Vec<Vec<u8>>{self.0.take_injected()}
}
#[cfg(test)]
impl OverlayBackend for EthernetMock {
    fn is_ethernet(&self)->bool{true}
    fn ethernet_mac(&self)->Option<mesh_l2::frame::Mac>{Some([2,0,0,0,0,99])}
    fn bring_up(&mut self,cfg:OverlayConfig)->Result<(),MeshError>{self.0.bring_up(cfg)}
    fn send_packet(&self,pkt:&[u8])->Result<(),MeshError>{
        let mut s=self.0.state.lock().unwrap();
        if !s.up{return Err(overlay_err("Ethernet mock","not up"));}
        s.injected.push(pkt.to_vec());Ok(())
    }
    fn recv_timeout(&self,t:Duration)->Result<Option<Vec<u8>>,MeshError>{self.0.recv_timeout(t)}
    fn add_peer_route(&mut self,_:Ipv4Addr)->Result<(),MeshError>{Err(overlay_err("Ethernet mock","unexpected IPv4 route"))}
    fn remove_peer_route(&mut self,_:Ipv4Addr)->Result<(),MeshError>{Err(overlay_err("Ethernet mock","unexpected IPv4 route removal"))}
    fn routes_installed(&self)->Vec<Ipv4Addr>{vec![]}
    fn local_ip(&self)->Option<Ipv4Addr>{self.0.local_ip()}
    fn teardown(&mut self)->Result<(),MeshError>{self.0.teardown()}
    fn kind(&self)->&'static str{"ethernet-mock"}
}

// Desktop Ethernet backend. The host opens an already configured dedicated
// bridge port; a guest acquires only its assigned IPv4 in the ActiveStore.
#[cfg(windows)]
pub(crate) struct ManagedTapOverlay {
    guid:String,
    host:bool,
    inner:Option<ManualTapOverlay>,
    lease:Option<crate::room::tap_config::AddressLease>,
    ipv6_addresses:Result<Vec<std::net::Ipv6Addr>,String>,
}
#[cfg(windows)]
impl ManagedTapOverlay {
    pub(crate) fn new(guid:String,host:bool)->Result<Self,String>{
        Ok(Self{guid:crate::room::tap_config::normalized_guid(&guid)?,host,inner:None,lease:None,ipv6_addresses:Ok(vec![])})
    }
}
#[cfg(windows)]
impl OverlayBackend for ManagedTapOverlay {
    fn is_ethernet(&self)->bool{true}
    fn tap_guid(&self)->Option<&str>{Some(&self.guid)}
    fn ethernet_mac(&self)->Option<mesh_l2::frame::Mac>{self.inner.as_ref().and_then(|i|i.ethernet_mac())}
    fn ethernet_ipv6_addresses(&self)->Result<Vec<std::net::Ipv6Addr>,String>{self.ipv6_addresses.clone()}
    fn bring_up(&mut self,cfg:OverlayConfig)->Result<(),MeshError>{
        use crate::room::tap_config::{self,TAP_NAME};
        if let Some(inner)=&self.inner{
            return if inner.local_ip()==Some(cfg.local_ip){Ok(())}else{Err(overlay_err("TAP","会话地址不得改变"))};
        }
        let network=crate::room::wire::RoomNetwork{subnet:cfg.subnet,prefix:cfg.prefix,
            // RoomService has already validated the authenticated assignment.
            host:cfg.local_ip,
            vm_alias:None};
        network.validate().map_err(|e|overlay_err("TAP",e))?;
        let i=tap_config::inventory().map_err(|e|overlay_err("TAP",e))?;
        let a=if self.host{i.host_preflight(network)}else{i.guest()}.map_err(|e|overlay_err("TAP 预检",e))?;
        if cfg.adapter_name!=TAP_NAME||tap_config::normalized_guid(&a.guid).ok().as_deref()!=Some(self.guid.as_str()){
            return Err(overlay_err("TAP","专用网卡标识发生变化"));
        }
        if self.host{
            let bridge=i.bridge.as_ref().ok_or_else(||overlay_err("TAP","专用网桥不存在"))?;
            let local=mesh_vnic::local_ipv4_interfaces().map_err(|e|overlay_err("TAP",e))?;
            if tap_config::guest_overlap(network,local,bridge.index){
                return Err(overlay_err("TAP","房主专用网桥网段与其他网卡重叠；不要把现有上网网段自动改成二层模式"));
            }
        }
        let mut inner=ManualTapOverlay::new(self.guid.clone(),cfg.local_ip);
        inner.bring_up(cfg.clone())?;
        // A newly attached TAP can take a few seconds to bring the Windows
        // bridge up and complete host-IP duplicate detection. Never start the
        // room until the live bridge is proven to be the original isolated
        // two-port bridge and the exact host IPv4 is Preferred.
        if self.host {
            let deadline=std::time::Instant::now()+Duration::from_secs(15);
            loop {
                let ready=tap_config::inventory().and_then(|now|{
                    let tap=now.host(network)?;
                    if tap_config::normalized_guid(&tap.guid)?!=self.guid{
                        return Err("专用 TAP 标识发生变化".into());
                    }
                    let b=now.bridge.as_ref().ok_or("专用网桥不存在")?;
                    let expected=i.bridge.as_ref().ok_or("专用网桥不存在")?;
                    if tap_config::normalized_guid(&b.guid)?!=tap_config::normalized_guid(&expected.guid)?{
                        return Err("专用网桥标识发生变化".into());
                    }
                    let local=mesh_vnic::local_ipv4_interfaces().map_err(|e|e.to_string())?;
                    if tap_config::guest_overlap(network,local,b.index){return Err("网桥网段与其他网卡重叠".into());}
                    Ok(())
                });
                match ready{
                    Ok(())=>break,
                    Err(e) if std::time::Instant::now()>=deadline=>{let _=inner.teardown();return Err(overlay_err("TAP 网桥激活",e));}
                    Err(_)=>std::thread::sleep(Duration::from_millis(250)),
                }
            }
        }
        // Closing the device on lease failure also disconnects media explicitly.
        if !self.host {
            match tap_config::AddressLease::acquire(a,network,cfg.local_ip){
                Ok(l)=>self.lease=Some(l),
                Err(e)=>{let _=inner.teardown();return Err(overlay_err("TAP",e));}
            }
        }
        if !self.host{self.ipv6_addresses=tap_config::guest_ipv6_addresses(&self.guid);}
        self.inner=Some(inner);Ok(())
    }
    fn send_packet(&self,pkt:&[u8])->Result<(),MeshError>{self.inner.as_ref().ok_or_else(||overlay_err("TAP","未启动"))?.send_packet(pkt)}
    fn recv_timeout(&self,t:Duration)->Result<Option<Vec<u8>>,MeshError>{self.inner.as_ref().ok_or_else(||overlay_err("TAP","未启动"))?.recv_timeout(t)}
    fn add_peer_route(&mut self,_:Ipv4Addr)->Result<(),MeshError>{Err(overlay_err("TAP","二层房间不配置额外成员路由"))}
    fn remove_peer_route(&mut self,_:Ipv4Addr)->Result<(),MeshError>{Ok(())}
    fn routes_installed(&self)->Vec<Ipv4Addr>{vec![]}
    fn local_ip(&self)->Option<Ipv4Addr>{self.inner.as_ref().and_then(|i|i.local_ip())}
    fn teardown(&mut self)->Result<(),MeshError>{
        self.ipv6_addresses=Ok(vec![]);
        let address=self.lease.take().map(|mut l|l.release()).transpose();
        let device=self.inner.take().map(|mut i|i.teardown()).transpose();
        address.map_err(|e|overlay_err("TAP IPv4 回收",e))?;
        device?;Ok(())
    }
    fn kind(&self)->&'static str{"tap"}
}
#[cfg(windows)]
impl Drop for ManagedTapOverlay{fn drop(&mut self){let _=self.teardown();}}
