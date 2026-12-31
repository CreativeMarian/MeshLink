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

- 驱动与工具：点击创建页或加入页的「准备专用 TAP」，确认管理员操作。已有官方签名 tapctl 时直接创建专用网卡；否则从 [OpenVPN 官方社区下载页](https://openvpn.net/community-downloads/) 对应的固定签名 MSI 管理提取 tapctl，并下载官方 TAP-Windows6 9.27.0 签名驱动包，使用目录签名校验及 Windows 驱动仓库暂存，不执行 OpenVPN 服务/GUI/Wintun/DCO 安装。仅新建名为 MeshLink Ethernet 的 TAP，已有同名网卡不会覆盖。独立 Windows CI 已验证该签名驱动准备流程、只新建一个 TAP、重复准备不创建额外网卡，以及真实 TAP 临时 IPv4 生命周期。网络受限时可以手动安装官方 TAP-Windows6（不是 Wintun/DCO），使用附带的 prepare-ethernet-tap.ps1。开发包亦包含 install-ethernet-driver.ps1，可管理员运行。
- 房主：将独立 VM 专用宿主网卡命名为 MeshLink VM LAN，确认其不承担 Internet、默认路由、DNS、DHCP 或 IPv6 路由器发现。填写实际网段和房主 IP，点击「配置专用网桥」，明确确认后由管理员助手尝试创建 MeshLink Bridge。开发包亦提供实验性 prepare-ethernet-bridge.ps1，支持 -WhatIf，调用系统 netsh，并依据 GUID 验证恰好两块已选网卡属于唯一新桥；不依赖某个驱动绑定组件名称。**不要选择 Wi-Fi、当前默认出口、代理 TUN、正在承载其他业务的网卡。** 若无法识别当前 Windows 的桥查询格式，禁止自动创建或使用二层房间，不绕过预检。也可在 Windows 网络连接界面手动建立这两块专用网卡的网桥，命名 MeshLink Bridge。网桥上设置原始 LAN 房主 IP/前缀，不设置默认网关与 DNS，禁用 IPv4 DHCP 和 IPv6 RouterDiscovery；TAP 成员不设置额外 IPv4。Windows 创建网桥时可能重新绑定 NDIS 并暂时断开 TAP；新流程在确认唯一网桥及两端 GUID 后临时激活专用 TAP，配置静态地址并检查 DHCP 禁用和 IP 地址状态，退出管理操作后释放临时句柄。房主创建房间时再打开 TAP，重新验证真实网桥的地址、成员、默认路由和 DAD。网桥为一次性持久配置，正常退出房间只断开 TAP，不破坏 VM 网络，也不修改原上网接口。若不再使用，在无活动房间时点击「拆除专用网桥」；仅验证为两块专用成员的唯一 MeshLink Bridge 才允许拆除，并将原网桥 IPv4 迁回 MeshLink VM LAN，不操作上网网卡。开发包亦附带 remove-ethernet-bridge.ps1；该显式拆除和原 IPv4 恢复已通过 Windows 双 TAP 原生测试。
- 地址池：创建房间必须给出实际网段、桥接接口现有房主 IPv4 及预留起止地址。提前排除路由器或虚拟交换机 DHCP 池、主机和 VM 的固定地址。房主只在该池分配，探测实际 LAN ARP，手动 IP 也必须属于池。
- 客户端：只准备独立 TAP，不创建桥接。IPAM 在认证分配后于 Windows ActiveStore 添加 IPv4 和网段前缀，等待系统 DAD 通过，才向房主确认网卡就绪。退出时回收该 GUID、接口、地址、前缀对应的临时 IP 并断开 TAP；不会修改代理、网关、DNS 或其他地址。强制杀进程/PowerShell 超时时仍可能残留临时地址，重启可清理 ActiveStore，或检查专用 TAP 后手动清理。若本机其他网卡与房间网段重叠，拒绝连接并推荐单 IP 真实 LAN 路由。
- GUI：内置驱动准备、网桥配置、检测按钮、模式说明、独立教程与 Ethernet 收发/失败计数、日志和错误反馈。准备操作只在手动点击后运行；不由八位码或邀请触发。创建/加入及更新期间互斥。辅助操作日志保存在 %LOCALAPPDATA%/MeshLink/logs/ethernet/。显示已连接仅指房间数据通道与 TAP IP 配置就绪，不表示物理 VM 已经收到数据。

## 现场部署与验收清单

房主需要选择一块**独立的 VM 网络宿主网卡**（例如专门用于该 VM 的 host-only / internal 虚拟交换网络；具体创建方式由对应虚拟机软件决定）。游戏 VM 的网卡接入这条独立网络，保留其业务 IPv4；房主软件运行于宿主机。不能直接把正在承担 Internet 的 Wi-Fi/以太网默认出口或代理 TUN 作为桥接端口。若原游戏 VM 与上网网卡共用 192.168.10.0/24，优先使用 v0.4.0 已验证的同网段/真实 LAN 路由模式，或另行规划不重叠的独立 VM 网段后再启用二层。

1. 例如专用网段为 172.30.251.0/24，VM 使用 172.30.251.155，桥接宿主地址 172.30.251.147，预留成员池 172.30.251.201–210。此处仅示例，必须替换为实际不冲突的地址。
2. 房主准备专用 TAP 并配置专用网桥；检测页面在空闲状态可以显示持久地址，只有开启房间后网桥的实时地址与链路检查通过才开始组网。
3. 成员准备专用 TAP，用随机八位码加入，无需审批；成员地址由房主池分配或指定，游戏直接连接 VM 原地址。检查 ARP、Ping（若允许 ICMP）、游戏 TCP/UDP 服务端口及局域网广播发现。
4. 实际验证成员 → VM、VM → 成员、多个成员间的原 IP 通信。分别测试直连和备用中继，同时观察宿主 Internet、Wi-Fi 和代理 TUN 是否保持可用。
5. 退出房间后检查成员临时 IP 已回收、网桥持久配置仍存在；若明确拆除网桥，核对 VM 专用宿主网卡地址恢复和其他默认路由不变。

## Windows 原生自动化验收（2027-01-01）

[GitHub Actions 53005067705](https://github.com/CreativeMarian/MeshLink/actions/runs/53005067705)，源码提交 `88d91e3`，`native-tap` 作业通过：

- 真实 TAP 打开、零超时非阻塞读取及临时 IPv4 生命周期。
- 创建唯一 Windows 专用网桥，两块 TAP 用不同下游 MAC 实测 ARP 广播和双向单播。
- 完整 UDP/Noise 房间：实际随机八位码加入、分配成员 IP、VM 原地址 ARP/UDP 双向通信、UDP 广播发现、ICMP、满 MTU Ethernet 帧，以及真实 VM 侧端口向独立探测 MAC 返回单播 ARP 时拒绝重复 IP。
- 退出房间并显式拆除专用网桥，原宿主 VM 网卡恢复 IPv4，非专用默认路由保持一致。

原生 CI 使用两块真实 TAP 模拟房主/VM 侧的 Ethernet 端口，客户端网卡使用模拟后端；它验证 Windows 网桥和数据面的真实帧转发，**不是两台用户电脑或真实 VMware/Hyper-V 虚拟机的现场验收**。本模式继续标记为实验版。

## 尚待完成（不得作为正式用户功能宣传）

1. 正式入口验收：实验 UI/IPC 已连接；脚本及底层网桥已通过原生 CI；仍需不同 Windows/虚拟机网络环境中的桌面操作与现场验收，保持实验标记。
2. 驱动供应及可恢复网桥配置：已提供不安装 OpenVPN 服务的签名驱动准备脚本、GUI 专用 TAP/网桥配置入口、真实 TAP 生命周期与 native bridge CI；签名驱动准备及真实 TAP 生命周期已通过；真实双 TAP 网桥端到端验收与持久配置显式回退已通过；仍需不同 VM 平台现场验证。不自动改动 Wi-Fi/TUN 和默认出口。
3. IP 获取策略：已接入房主预留池、客户端自动或指定 IP 与 Windows DAD 临时地址；不是 DHCP 自动分配。真实双 TAP 网桥的单播 ARP 冲突拒绝已通过；仍需实际物理 VM ARP、DHCP 发现/策略、多 DHCP 服务器提示、IPv6 DAD 真机验证。
4. GUI、部署教程与诊断已接入；仍需细化二层交换表、实际广播速率与端到端业务可达性，区分网络桥接真实状态。
5. 现场验收：两台 Windows 主机 + 任意系统 VM，在独立有线/虚拟网卡网络上测试 ARP、TCP、UDP、IPv6、广播发现、MTU、多人、断线重连、丢包乱序、中继以及退出后的网卡/默认路由恢复。未经这些验证，不启用正式版模式。

## 运行单元检查

```sh
cargo test --locked -p mesh-l2
```

Windows 有专用 TAP 设备时，可设置 `MESHLINK_TAP_TEST_GUID` 后运行 ignored 的 `native_open_disconnect`；该测试不创建 Windows 网桥，也不等同于真实跨网联机。
