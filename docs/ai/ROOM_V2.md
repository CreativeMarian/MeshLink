# MeshLink：房主自主多人局域网

## 使用与产品方向
- Windows 宿主运行 MeshLink，允许游戏服务端继续运行在 Windows 或 Linux 桥接虚拟机中。以管理员身份启动 MeshLink，以便创建 Wintun 及 Windows 转发路由。
- 首页独立进入「创建房间」和「加入房间」；「连接方式」独立展示三种模式及限制。房主建房时后端随机生成 8 位数字连接码，保留前导零；不设置自定义码。对在线目录进行冲突检测并在发现冲突时自动重选；公共服务分区无法保证绝对全局唯一。
- 客户端输入连接码，选择自动 IP 或指定同网段 IP。房主负责 IP 分配、成员管理、数据转发；最多 32 人（房主 + 31 客户端）。房主退出即关闭房间。
- 8 位码使用临时公共 MQTT 信令与同 LAN UDP 查询；备用完整邀请链接仍可作为目录故障恢复方式。公共服务只处理发现及信令，不转发游戏流量。没有额外业务服务器。
- Windows 桌面产品仅开放多人房间 IPC，启动免 Controller 注册；原有旧双人/好友/Controller 代码仅留作内部兼容及回归测试，不在桌面入口提供。

## 紧急网络保护（用户反馈创建房间后物理网卡失效）
- 现场故障根因仍需故障机的网卡/路由状态确认；不要将本机 Wintun 模拟测试当作物理网卡验证。
- 房主及客户端在创建虚拟网卡前进行只读网卡、IPv4 地址及默认/分流路由快照，检测异常则拒绝或中止组网并回收本房间对象；建立后后台定时复检，不阻塞业务数据泵。遇到其他活动 TUN/VPN 网卡暂时禁止创建/加入，用户可关闭 TUN 并保留普通系统代理，软件不修改代理设置。
- 已按随包 Wintun 0.14.1 头文件修正驱动调用约定；在网卡配置和路由写入前核对 Wintun LUID、Windows 接口索引及名称，标识无效或不匹配即取消写入。
- 同时检查原有接口优先级、DHCP、DNS 与默认路由；Windows 构建的预览包在强制真实 Wintun 回归通过后才上传。此保护不是实机 Wi-Fi/TUN 共存通过证明。
- 同网段桥接空房间不启用物理 IPv4 转发，首位经过握手验证的成员加入时才开启；最后一名成员离开恢复原有转发状态。恢复按稳定网卡 GUID 匹配，不依赖网卡原 IP 仍存在。
- 真实 LAN 路由默认不创建 WinNAT，优先显示手动回程命令；自动 NAT 仍可明确勾选。房间网段不得覆盖现有路由下一跳及相同或更具体的第三方路由。
- 若当前电脑仍异常，先正常退出房间和 MeshLink，再关闭后台程序；必要时重启 Windows。不全局重置 TCP/IP、不自动启用/禁用其他网卡或删除第三方路由。故障时保留 Windows Get-NetAdapter / Get-NetIPConfiguration / route print 输出用于定位。

## 模式一：同网段 IPv4 桥接（桥接虚拟机推荐）
例如实际 LAN 192.168.10.0/24，宿主 LAN IP 192.168.10.147，桥接虚拟机 IP 192.168.10.155；地址都可自行修改。
1. 房主选择「同网段 IPv4 桥接」，填实际 LAN CIDR，宿主机 LAN IPv4 留空自动识别或手动指定。不是游戏服务端虚拟机 IP。
2. 建议从路由器 DHCP 池排除并预留一段空闲地址作为远程成员地址池（如 192.168.10.200–230）；未填则默认使用网段最后 32 个可用主机地址，排除房主并探测占用。
3. 客户端加入时自动 IP 或指定 192.168.10.201 等同网段未占用地址。游戏内直接连接实际 VM IPv4 和原游戏端口，无需别名，不要求修改游戏服务配置。
4. 实现使用非重叠内部 Wintun 网段，每个远程成员安装 /32 路由及 Windows 原生 Proxy ARP，宿主和虚拟机使用真实同网段源/目标 IP 双向转发；正常情况下无需 VM 回程静态路由或 NAT。退出删除本房间拥有的代理 ARP/路由并恢复本房间修改的网卡转发设置。
5. 房主检测在线成员及 LAN ARP 响应，错误或重复拒绝；无法保证检测已关机、未来 DHCP 分配、静默的设备，因此需预留地址池。局域网网卡必须支持代理 ARP；不支持时明确报错，改用真实 LAN 路由。
6. 本模式是 IPv4 同网段代理桥接，不是完整二层以太网延伸，不支持真实物理网卡广播/ARP 透传搜房。客户端本地网段若与房主实际网段重叠，则不能直接创建相同前缀的虚拟接口，改用模式三单 IP 路由（目标不能与本机 IP 相同）。

## 模式二：独立虚拟局域网
房主自定义私有 CIDR 与自身虚拟 IP，客户端自动或手动使用同网段地址；适合所有玩家均安装 MeshLink 的游戏。支持房间内成员单播及尽力组播/广播，不访问真实物理 LAN。

## 模式三：真实 LAN 路由
独立虚拟网段，房主提供游戏服务真实 IP 或整个实际 LAN。客户端直接填真实服务器 IP；宿主使用 Windows IPv4 转发，并可尝试 WinNAT，失败显示 Windows/Linux VM 回程路由指令。若物理网段重叠，选择单 IP 路由。历史 Windows CI 的 WinNAT 返回系统错误 122，因此自动 NAT 不能保证适用于每台电脑。

## v2rayN / TUN 和游戏连接诊断
诊断页输入服务器实际 IPv4 即可检查 Windows Find-NetRoute 选择的网卡、源 IP、目的前缀、下一跳，提示疑似活动 TUN 网卡和常见代理进程。识别基于名称，可能不完整。远程客户端的游戏目的地址应路由到 MeshLink；若进入 v2rayN/sing-box TUN，请关闭 TUN 再组网；当前紧急保护临时禁止其他活动 TUN/VPN 网卡共存，普通系统代理可保留。仅规则 DIRECT 不一定绕过虚拟网卡。工具不会修改代理或系统默认路由。输入真实 TCP 登录端口则执行有界连接检测，显示是否可达、延迟和源 IP。TCP 端口通不代表游戏协议登录成功；LaTale 的 EncryptPacket 断言可能与连接、客户端版本或游戏协议有关，需实际测量后判断。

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
玻璃质感浅色仪表盘、墨色胶囊导航、黄绿和暖陶土色创建/加入卡片、渐变信令状态面板；房间列表、虚拟 IP、连接路径、可用公共信令与复制连接码均接入真实 IPC。适配较窄窗口；旧版入口已从桌面产品移除。内置离线「使用教程」可从主导航、设置、连接方式卡片、建房表单和诊断进入，涵盖三种模式、加入步骤、地址示例、Windows/Linux 回程和 TUN 排查。打开教程不切换或关闭活动房间。界面统一玻璃卡片、连接模式色彩、响应式导航和表单；真实成员人数/容量进度、按实测延迟排序的信令数、三种模式拓扑以及复制/操作反馈均直接取现有状态，不模拟连通性。

## 验证状态
Windows GitHub Actions run 52775509576（commit 75a130d）已通过 workspace check、IPC 19、overlay-router 16、Room 10、N2N 3、五套 UI 契约及 release 编译。Room 测试包含 32 节点真实本机 UDP+MockOverlay、房间满员第 33 人拒绝、IPv6 故障切换至 IPv4 后恢复、主动断开重连保持虚拟 IP、广播/组播扇出。
后续 Windows run 52779360461 已验证实际 Edge 1160×780 和 640×780 布局、真实 Wintun 广播/组播烟测；IPC 偶发问题发现并修正（ERROR_PIPE_CONNECTED 实际为 535，新增抢先连接、立即停止回归）。Windows run 52780649065 已通过 IPC 21、overlay-router 16、mesh-vnic 34、Tauri UI Rust 11、Room 10、Edge 布局和真实 Wintun 测试；实际公共 MQTT 回环测得 EMQX 76.4ms、HiveMQ 95.8ms（仅该运行机当时测量）。多 Agent IPC 测试暴露启动期间 WinError 2，已增加有界重试和回归；新 CI 结果以 Actions 记录为准。跨运营商/双 CGNAT 和真实游戏联机仍需用户两地设备，不以本机 mock 测试替代。
构建脚本本地生成 ZIP/SHA256，已装 NSIS 时可通过 -Installer 生成安装包。普通开发 CI 提供测试用 Windows 便携包，不发布正式版本；正式版本通过单独的受限发布步骤生成 Windows x64 安装包、便携包及 SHA256 校验清单，经验证后发布到 GitHub Releases。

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
本次新增同网段原始地址双向转发、重复 IP、自动 IP、路由回收和真实 Windows Wintun 同前缀转发测试；实际物理网卡的代理 ARP 响应、DHCP 地址池、v2rayN TUN 并存和远程游戏登录仍需真实用户设备验证。完成构建后，至少使用三台设备测试同 LAN、跨运营商 IPv6 及纯 IPv4 CGNAT。
