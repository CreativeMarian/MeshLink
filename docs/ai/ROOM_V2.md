# Room v2：房主自主多人虚拟局域网

## 使用
- 正式版启动 Agent 时独立发现、测量公共信令服务，每小时刷新；创建/加入房间不需要旧 Controller 注册成功。
- 首页「创建房间」成为房主。房主获得虚拟 IP 和 ML2- 开头的完整连接码；复制发给成员。
- 成员粘贴同一连接码加入，最多 32 人（房主 + 31 客户端）。房主退出则关闭整个房间。
- 当前连接码不是旧版本六位码：它携带房间标识、协商参数、房主公钥与直连候选，避免依赖中心房间码数据库。支持解析 meshlink://room/ML2-… 形式；目前未注册系统 URI handler。
- 游戏/应用使用分配的 IPv4 虚拟网卡地址连接；L3 IP unicast 与房间内组播/广播尽力转发，不是以太网二层桥接。
- 旧双人连接、好友、设备等继续兼容，但不能与多人房间同时占用同一虚拟网卡。

## 数据面和控制面
房主为唯一房间管理者，权威分配 10.89.x.0/24 中的地址，控制成员列表和数据转发。
每个客户端建立到房主的独立 Noise IK UDP 通道，客户端互访由房主转发，绝不经公共 MQTT/STUN 数据中继。
IPv6 和 IPv4 UDP 使用独立 socket；优先实际测试 IPv6（全球可路由/ULA 候选），500ms 后并行 IPv4。
IPv4 使用当前房间真实 socket 获取 STUN 外网映射并双方主动打洞；不可达则明确超时，不自动切换第三方数据中继。
双 CGNAT、对称 NAT、IPv6 防火墙等环境仍可能无法直连；需要真实异网测试。IPv6 指承载通道，虚拟网卡业务包仍为 IPv4。

## 公共 MQTT 信令服务
- 清单：config/public-signaling.json，程序默认从 main 分支 raw 文件 HTTPS 更新（开发分支尚未合并时使用内置和缓存）。
- 启动、每小时读取清单、缓存、种子，真实 TLS 建连、MQTT 订阅与发布回环延迟探测；仅成功项进入排名。
- 每房间选最多 3 个服务，排名在前，未响应备用地址在后。邀请绑定该组服务，信令并发冗余发布；断线退避重连。新房间采用最新排名。
- 这些公共端点主要面向测试、体验，并无可用性或生产 SLA 保证；勿当作永久稳定基础设施。实际可用由客户端每次探测决定。
- MESHLINK_SIGNAL_CATALOG_URL 指定替代 HTTPS JSON 清单；MESHLINK_SIGNAL_BROKERS 指定逗号分隔 TLS MQTT host:port（空字符串关闭公共 MQTT）。
- 公共 MQTT 仅传短小加密协商消息，STUN 用于地址发现；业务数据不走任何公共服务。

## 界面
玻璃质感浅色仪表盘、墨色胶囊导航、黄绿和暖陶土色创建/加入卡片、渐变信令状态面板；房间列表、虚拟 IP、连接路径、可用公共信令与复制连接码均接入真实 IPC。适配较窄窗口；旧入口独立于主房间流程。

## 验证状态
本次已通过 Node.js 五套契约测试，包括房主创建、连接码校验、客户端加入、成员显示、排名、退出和失败状态（模拟 IPC）；既有四套测试不回归。
新增 Rust 离线测试：邀请码、MQTT 帧协议和三节点 MockOverlay + 真实本机 UDP 成员互访。此环境缺少 Rust/Windows 工具链及 Chromium 可执行文件，未执行 Rust 编译、真实 Wintun 或视觉渲染，未进行公网/双 CGNAT 联机验证。

建议在 Windows 项目根目录执行：
```powershell
cargo test -p mesh-ipc --locked
cargo test -p mesh-agent --lib room:: --locked
cargo check -p meshlink-ui --locked
Get-ChildItem apps/meshlink-ui/tests/*.test.js | ForEach-Object { node $_.FullName; if ($LASTEXITCODE -ne 0) { throw "UI test failed" } }
```
完成上述构建后，至少使用三台设备测试同 LAN、跨运营商 IPv6 和纯 IPv4 CGNAT。记录实际路径、虚拟 IP、成员互访和房主退出。
