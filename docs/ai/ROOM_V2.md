# Room v2：房主自主多人虚拟局域网

## 使用
- 首次使用虚拟网卡若遇到访问拒绝或权限错误，请退出，以管理员身份启动 MeshLink（不会自动提升整个 UI 权限）。
- 正式版启动 Agent 时独立发现、测量公共信令服务，每小时刷新；无可用项时每 60 秒重新探测；创建/加入房间不需要旧 Controller 注册成功。
- 开发版：首页「创建房间」进入配置，创建后房主获得虚拟 IP 与固定 8 位数字连接码（含前导零），复制数字发送给成员。
- 成员粘贴同一连接码加入，最多 32 人（房主 + 31 客户端）。房主退出则关闭整个房间。
- 8 位码使用临时 MQTT 查询/应答与同 LAN UDP 查询，由在线房主返回完整邀请，不需要中心数据库；房主退出即失效。查询失败可复制备用完整链接 meshlink://room/ML2-…；NSIS 安装器自动注册当前用户的 URL handler，便携版执行 register-room-link.ps1 注册。已运行时转交给现有窗口，不自动退出当前房间或自动加入。
- 游戏/应用使用分配的 IPv4 虚拟网卡地址连接；L3 IPv4 单播与房间内 IPv4 组播/广播尽力转发；Room 模式单独启用 Wintun group 包，旧版策略不变。不会修改系统默认路由，也不是以太网二层桥接。游戏仍须通过原生 IPv4 虚拟网卡通信；并非所有依赖物理网卡广播/二层发现的游戏均可自动搜房。
- 旧双人连接、好友、设备等继续兼容，但不能与多人房间同时占用同一虚拟网卡。

## 自定义虚拟 IP 与桥接虚拟机（开发版）
- 示例：虚拟机桥接物理 LAN，实际地址 192.168.1.50，Windows 宿主 LAN 地址 192.168.1.100。MeshLink 运行在宿主 Windows 上。
- 创建时打开自定义网段，设置 10.77.0.0/24、房主 IP 10.77.0.1、游戏服务端虚拟 IP 10.77.0.10、虚拟机实际 IP 192.168.1.50。宿主 LAN 网卡自动检测，存在歧义时手动指定。
- 创建房间后在虚拟机内部执行一次回程路由命令（管理员权限）。Windows：`route add 10.77.0.0 mask 255.255.255.0 192.168.1.100`。Linux：`sudo ip route add 10.77.0.0/24 via 192.168.1.100`。命令不是永久路由，虚拟机重启后可能要重设；请按实际地址调整。退出房间可删除该回程路由。
- 客户端输入 8 位码，留空客户端 IP 则自动分配，或指定如 10.77.0.20。游戏内以 10.77.0.10 和正常游戏端口连接，无需在虚拟机安装 MeshLink。游戏服务端需监听其实际 LAN 地址或所有接口；使用实际 IP 而非代理虚拟 IP 绑定服务。
- 此功能为 L3 地址映射/IPv4 双向路由，不是二层 Ethernet 桥接；不会把房间广播转发到真实 VM 网络。仅映射明确选择的虚拟机，保留客户端源 IP。虚拟机需安装回程路由；Windows 宿主需要管理员权限。房间退出恢复 MeshLink 修改的接口转发状态。不改默认路由。真实计算机/虚拟机场景尚需联机验证。
- 数字码不是强密钥；公共服务仅传加密查询，公共 MQTT 无 SLA。新版客户端才能通过数字码和自定义网段加入，备用完整链接仍支持默认房间格式。

## 数据面和控制面
房主为唯一房间管理者，默认权威分配 10.89.x.0/24 中的地址（或自定义 RFC1918 /16–/30 私有网段），控制成员列表和数据转发。
每个客户端建立到房主的独立 Noise IK UDP 通道，客户端互访由房主转发，绝不经公共 MQTT/STUN 数据中继。
IPv6 和 IPv4 UDP 使用独立 socket；优先实际测试 IPv6（全球可路由/ULA 候选），500ms 后并行 IPv4。
IPv4 使用当前房间真实 socket 获取 STUN 外网映射并双方主动打洞。每条候选需通过 Noise 加密挑战/响应验证有效性；优先 IPv6，活动路径连续 6 秒未见有效流量则切到已验证端点，IPv6/同族优质路径稳定 5 秒之后回切。网络接口每 12 秒重扫；失联 8 秒展示重连中，25 秒后可自动重建握手，保留原 IP，最长 90 秒。不可达明确报错，绝不自动切换第三方数据中继。
双 CGNAT、对称 NAT、IPv6 防火墙等环境仍可能无法直连；需要真实异网测试。IPv6 指承载通道，虚拟网卡业务包仍为 IPv4。

## 公共 MQTT 信令服务
- 清单：config/public-signaling.json，程序先从 main 分支 raw 文件 HTTPS 更新，未合并时回退本开发分支清单，再回退内置和缓存。
- 启动、每小时读取清单、缓存、种子，真实 TLS 建连、MQTT 订阅与发布回环延迟探测；仅成功项进入排名。
- 每房间选最多 3 个服务，排名在前，未响应备用地址在后。邀请中的三个服务为锚点，活跃房间同时最多追加三个当前优选服务，定时替换非锚点服务；信令并发冗余发布、断线退避重连。新分享的连接码自动更新候选和池，房间 ID/密钥不改变。
- 这些公共端点主要面向测试、体验，并无可用性或生产 SLA 保证；勿当作永久稳定基础设施。实际可用由客户端每次探测决定。
- MESHLINK_SIGNAL_CATALOG_URL 指定替代 HTTPS JSON 清单；MESHLINK_SIGNAL_BROKERS 指定逗号分隔 TLS MQTT host:port（空字符串关闭公共 MQTT）。
- 公共 MQTT 仅传短小加密协商消息，STUN 用于地址发现；业务数据不走任何公共服务。

## 界面
玻璃质感浅色仪表盘、墨色胶囊导航、黄绿和暖陶土色创建/加入卡片、渐变信令状态面板；房间列表、虚拟 IP、连接路径、可用公共信令与复制连接码均接入真实 IPC。适配较窄窗口；旧入口独立于主房间流程。

## 验证状态
Windows GitHub Actions run 52775509576（commit 75a130d）已通过 workspace check、IPC 19、overlay-router 16、Room 10、N2N 3、五套 UI 契约及 release 编译。Room 测试包含 32 节点真实本机 UDP+MockOverlay、房间满员第 33 人拒绝、IPv6 故障切换至 IPv4 后恢复、主动断开重连保持虚拟 IP、广播/组播扇出。
后续 Windows run 52779360461 已验证实际 Edge 1160×780 和 640×780 布局、真实 Wintun 广播/组播烟测；IPC 偶发问题发现并修正（ERROR_PIPE_CONNECTED 实际为 535，新增抢先连接、立即停止回归）。Windows run 52780649065 已通过 IPC 21、overlay-router 16、mesh-vnic 34、Tauri UI Rust 11、Room 10、Edge 布局和真实 Wintun 测试；实际公共 MQTT 回环测得 EMQX 76.4ms、HiveMQ 95.8ms（仅该运行机当时测量）。多 Agent IPC 测试暴露启动期间 WinError 2，已增加有界重试和回归；新 CI 结果以 Actions 记录为准。跨运营商/双 CGNAT 和真实游戏联机仍需用户两地设备，不以本机 mock 测试替代。
构建脚本本地生成 ZIP/SHA256，已装 NSIS 时可通过 -Installer 生成安装包。普通开发 CI 不发布产物；正式版本通过单独的受限发布步骤生成 Windows x64 安装包、便携包及 SHA256 校验清单，经验证后发布到 GitHub Releases。

建议在 Windows 项目根目录执行：
```powershell
cargo test -p mesh-ipc --locked
cargo test -p mesh-agent --lib room:: --locked
cargo check -p meshlink-ui --locked
cargo test -p mesh-vnic --lib --locked
cargo test -p meshlink-ui --bin MeshLink --locked
.\scripts\check-ui-render.ps1
.\scripts\build-windows.ps1 -RoomOnly -Installer
Get-ChildItem apps/meshlink-ui/tests/*.test.js | ForEach-Object { node $_.FullName; if ($LASTEXITCODE -ne 0) { throw "UI test failed" } }
```
完成上述构建后，至少使用三台设备测试同 LAN、跨运营商 IPv6 和纯 IPv4 CGNAT。记录实际路径、虚拟 IP、成员互访和房主退出。
