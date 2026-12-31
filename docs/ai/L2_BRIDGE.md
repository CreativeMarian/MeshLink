# 完整二层 Ethernet 网桥（独立开发，不属于 v0.4.0 正式版）

## 目标与结构

不改变已验证的房主原生 IPv4 网关。Wintun 处理的是 IP 包，不能称为真正的 Ethernet 二层网桥。新增独立 TAP 数据面：

```mermaid
flowchart LR
  A[成员 A TAP] <-->|加密 Ethernet 分片| H[房主学习型交换机]
  B[成员 B TAP] <-->|加密 Ethernet 分片| H
  H <--> T[房主 TAP]
  T <--> W[专用 Windows 网桥]
  W <--> V[任意系统的游戏 VM / LAN 设备]
```

房主仍负责八位码、成员状态及星形转发；公网服务仅充当信令或可选加密中继。完整 Ethernet 模式允许 ARP、DHCP、IPv6 邻居发现、广播、组播、非 IP 协议和同网段多个设备通信，无需指定游戏端口。二层扩展将 LAN 的广播域一并扩展，故需使用专用 VM 网段，禁止两个物理网络间同时建立第二条桥接路径。

## 本阶段代码

- `mesh-l2::frame`：MAC、EtherType/长度及最多双 VLAN 标签，允许标准 MTU 帧，不包含 FCS；过滤异常源 MAC。
- `mesh-l2::arp`：构造不占用候选地址的 ARP Probe，检测实际 LAN 设备声明候选 IP 与并发探测冲突；接入房主异步 IPAM：预留候选地址，通过房主 TAP 发送三次 ARP 探测并等待静默期，发现冲突时自动尝试其它候选或拒绝指定 IP；仅实际可见的 ARP 活动可检测，不能保证静默设备不占用。
- `mesh-l2::switch`：房主学习交换机，MAC/VLAN 表、已知单播、未知单播泛洪、广播/组播、32 端口上限、MAC 老化、成员 MAC 锁定、离开立即清表；不转发 STP/LLDP/EAPOL 等保留控制 MAC。
- `mesh-l2::fragment`：1024 字节载荷分片、乱序重组、每成员内存上限、超时清理、重复片段检查、短时最近完成 ID 记录。要求外层加密认证与重放保护。
- `mesh-l2::plane`：结合交换与分片的房主/成员 Ethernet 转发接口；内存三端测试包含 ARP 广播、VM 原字节最大帧回包、成员离开。
- `mesh-l2::tap`：已有 TAP-Windows6 设备 GUID 打开、MAC 读取、媒体状态及重叠读写；无网络绑定、无默认路由修改、无驱动自动安装。Windows 编译与真实 TAP 测试分离。已增加 ManualTapOverlay 后端，按名称/GUID 核对专用 TAP，拒绝默认路由和 DHCP；静态 IP 与宿主桥接仍由开发者预配置。

- `room::ethernet`：接入现有 Noise IK 加密帧格式的实验适配层，新增独立数据类型 10；会话 ID 绑定交换端口，重连/离开清理。三端真实加密通道（内存传输）测试覆盖 ARP 广播、IPv6 最大帧反序、重放拒绝及会话替换。已挂载到房间实际 UDP/WSS 事件循环的实验入口，独立 v6 邀请与 READY 协商；常规客户端后端拒绝加入二层房间，不改变旧 IPv4 连接模式。新增实际本机 UDP 多人测试（Ethernet mock 替代物理网卡），覆盖八位码、广播、最大帧、移除成员及模式冲突。另添加本地 WebSocket 中继无 UDP 时的 Ethernet 广播和满 MTU 帧测试，恢复 UDP 后检查成员 IP 与交换状态不变；实际 Cloudflare WSS/TLS 跨网验证仍待进行。

## 尚待完成（不得作为正式用户功能宣传）

1. Room 正式入口：完成 UI/IPC 的新模式接入和明确的驱动/专用网卡选择流程；实验 API 已支持 v6 邀请、八位码、现有 UDP/WSS 传输与成员生命周期。
2. 驱动供应及可恢复网桥配置：使用经过验证、签名的 TAP 驱动；只选择明确授权的专用网卡，避免操作 Wi-Fi/TUN 和默认路由。宿主真实网桥使用专用 VM vSwitch/有线网卡；先做地址冲突、网络回滚验证。
3. IP 获取策略：独立 DHCP 或静态同网段 IP；实际 ARP 探测的真机验证、DHCP 广播是否允许、IPv6 DAD 及多个 DHCP 服务器提示。不能仅靠 MAC 表替代 IP 冲突检测。
4. 新模式的 GUI、部署教程和诊断，包括 TAP、网络桥接、双向 ARP/DHCP、实际业务流量与广播速率。
5. 现场验收：两台 Windows 主机 + 任意系统 VM，在独立有线/虚拟网卡网络上测试 ARP、TCP、UDP、IPv6、广播发现、MTU、多人、断线重连、丢包乱序、中继以及退出后的网卡/默认路由恢复。未经这些验证，不启用正式版模式。

## 运行单元检查

```sh
cargo test --locked -p mesh-l2
```

Windows 有专用 TAP 设备时，可设置 `MESHLINK_TAP_TEST_GUID` 后运行 ignored 的 `native_open_disconnect`；该测试不创建 Windows 网桥，也不等同于真实跨网联机。
