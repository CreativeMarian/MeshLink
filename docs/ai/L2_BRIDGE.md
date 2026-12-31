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

## 桌面开发预览：一次性专用网卡准备

本分支的创建页已增加「完整二层网桥（实验）」；八位连接码和备用链接会让 Windows 桌面客户端自动识别 Ethernet 房间并选择专用 TAP。不会尝试使用 Wintun 处理二层帧，也不会降级成不兼容的 L3 房间。

- 驱动与工具：从 [OpenVPN 官方社区下载页](https://openvpn.net/community-downloads/) 获取具有有效发行者签名的 Windows 安装程序，选择 TAP-Windows6（不是 Wintun/DCO）。本项目没有重新打包驱动、关闭驱动签名检查或启动 OpenVPN 服务。签名版 `tapctl.exe` 安装后可在管理员 PowerShell 运行随包的 `prepare-ethernet-tap.ps1`，仅创建名为 `MeshLink Ethernet` 的新 TAP，配置无默认出口的 IP 接口；已有同名网卡会明确拒绝重复创建。
- 房主：在 Windows 网络连接界面将专用 TAP 与仅用于 VM 的独立虚拟/有线网卡桥接，把桥接接口命名为 `MeshLink Bridge`。开发包亦提供实验性 `prepare-ethernet-bridge.ps1`：显式把专用 VM 网卡命名为 `MeshLink VM LAN`，获取其 GUID（`Get-NetAdapter -Name "MeshLink VM LAN"`），以管理员运行 `./prepare-ethernet-bridge.ps1 -VmAdapterGuid <GUID> -HostIPv4 192.168.10.147 -PrefixLength 24`；支持 `-WhatIf` 预检，使用系统 netsh，若不能识别网卡编号则拒绝创建，需要回到手动方式。只在独立网段、未有其它 Windows 网桥的实验环境使用。**不要选择 Wi-Fi、当前默认出口、代理 TUN、正在承载其他业务的网卡。** 在专用桥接接口设置原始 LAN 房主 IP/前缀，不设置默认网关与 DNS，禁用 IPv4 DHCP 和 IPv6 RouterDiscovery；TAP 成员不设置额外 IPv4。程序只读检查 TAP 驱动、GUID、桥接绑定、桥接地址及是否有默认/分流路由。此条件尚待多种 Windows 版本与 VM 平台现场验证。
- 地址池：创建房间必须给出实际网段、桥接接口现有房主 IPv4 及预留起止地址。提前排除路由器或虚拟交换机 DHCP 池、主机和 VM 的固定地址。房主只在该池分配，探测实际 LAN ARP，手动 IP 也必须属于池。
- 客户端：只准备独立 TAP，不创建桥接。IPAM 在认证分配后于 Windows ActiveStore 添加 IPv4 和网段前缀，等待系统 DAD 通过，才向房主确认网卡就绪。退出时回收该 GUID、接口、地址、前缀对应的临时 IP 并断开 TAP；不会修改代理、网关、DNS 或其他地址。强制杀进程/PowerShell 超时时仍可能残留临时地址，重启可清理 ActiveStore，或检查专用 TAP 后手动清理。若本机其他网卡与房间网段重叠，拒绝连接并推荐单 IP 真实 LAN 路由。
- GUI：内置检测按钮、模式说明、独立教程与 Ethernet 收发/失败计数、日志和错误反馈。显示已连接仅指房间数据通道与 TAP IP 配置就绪，不表示物理 VM 已经收到数据。

## 尚待完成（不得作为正式用户功能宣传）

1. 正式入口验收：实验 UI/IPC 已连接；需要在真实 Windows 网桥上实测自动检测与配置，未完成前保持实验标记。
2. 驱动供应及可恢复网桥配置：提供已安装签名 tapctl 的独立 TAP 创建脚本，CI 尝试验证官方签名驱动及真实 TAP 临时 IP 生命周期；仍需研究无需手工预安装的正式驱动分发及 GUI 一键创建、恢复专用 Windows 网桥（已添加独立预检和实验脚本，等待真实测试），不自动改动 Wi-Fi/TUN 和默认出口。
3. IP 获取策略：已接入房主预留池、客户端自动或指定 IP 与 Windows DAD 临时地址；不是 DHCP 自动分配。仍需物理 ARP 探测和 DHCP 发现/策略、多 DHCP 服务器提示、IPv6 DAD 真机验证。
4. GUI、部署教程与诊断已接入；仍需细化二层交换表、实际广播速率与端到端业务可达性，区分网络桥接真实状态。
5. 现场验收：两台 Windows 主机 + 任意系统 VM，在独立有线/虚拟网卡网络上测试 ARP、TCP、UDP、IPv6、广播发现、MTU、多人、断线重连、丢包乱序、中继以及退出后的网卡/默认路由恢复。未经这些验证，不启用正式版模式。

## 运行单元检查

```sh
cargo test --locked -p mesh-l2
```

Windows 有专用 TAP 设备时，可设置 `MESHLINK_TAP_TEST_GUID` 后运行 ignored 的 `native_open_disconnect`；该测试不创建 Windows 网桥，也不等同于真实跨网联机。
