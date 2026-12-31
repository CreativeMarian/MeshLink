# MeshLink 托管中继（Cloudflare Workers）

用于房主与成员的 IPv4/IPv6 UDP 直连全部失败时。无需家用公网 IPv4、VPS 或修改机场订阅。房主仍负责 Noise 握手、虚拟 IP 分配、成员管理和 LAN 转发；中继只转发加密房间帧。Cloudflare 不代替游戏服务端。中继走 HTTPS 443 WebSocket，Windows 客户端先尝试直连，失败后尝试系统 HTTP 代理/自动代理。直连恢复时原路径管理器自动切回。

## 部署方式 A：本机 Wrangler（推荐，用户控制账号）

1. 使用真正的 Cloudflare 账号登录终端，进入仓库 `server/managed-relay` 目录。
2. 执行 `npx wrangler login`，在浏览器完成授权，然后 `npx wrangler deploy`。配置包含 SQLite-backed Durable Object 首次迁移。
3. Wrangler 会显示真实的 Worker URL，比如 `https://meshlink-relay.<你的子域>.workers.dev`。访问该 URL 加 `/health` 时应返回 `{"service":"MeshLink relay","protocol":"MLR1-WSS","version":1}`。
4. MeshLink 创建房间 → 智能连接 → 备用公网中继，选择自定义中继，填写同一 URL 的 `wss://` origin，不要加 `/health` 或房间路径。软件记住地址，客户端只需要八位随机连接码。

## 部署方式 B：Cloudflare Workers Builds（GitHub）

在 Cloudflare Dashboard 的 Workers & Pages 中创建应用，导入 `CreativeMarian/MeshLink`，授权时仅允许该仓库。设置 Worker 名称 `meshlink-relay`，生产分支为包含本目录的 `codex/m1-3b-path-manager-prep`，Root directory `server/managed-relay`，Build command 留空（或 `node protocol.test.mjs`），Deploy command `npx wrangler deploy`。关闭不需要的其他分支预览部署。部署完成后按上面的第 3、4 步操作。不要把 Cloudflare API Token 提交进入仓库，也不要在未确认套餐/额度时开通付费计划。

### 排查 `root directory not found`

如果构建详情仍显示 `main`，即使设置中的生产分支已经改为 `codex/m1-3b-path-manager-prep`，也应先确认这是新分支触发的构建，而不是旧 `main` 构建的重试。`main` 不包含 `server/managed-relay` 时，克隆阶段就会失败。保存生产分支设置后，通过该分支的新提交触发构建；在部署详情中检查分支标签和提交 SHA。新构建应使用包含 `server/managed-relay/wrangler.toml` 的提交。若新构建没有自动出现，检查 GitHub 集成和构建监视路径是否包含 `server/managed-relay/**`。不要为了修复构建而把实验客户端代码直接合并进 `main`。

## 验收

- `node protocol.test.mjs` 验证地址、帧边界、源 ID 重写与隔离所需的协议字段。
- Windows CI 运行 loopback Node WebSocket fixture 与完整 MeshLink Room 测试：人为禁用 IPv4/IPv6 UDP，验证两个用户经中继加入、双向 IP 数据包、恢复 UDP 后自动切回直连且 IP 不变。实际 Cloudflare HTTPS/TLS、不同运营商、代理和真实桥接 VM 必须在部署后追加验证。
- 本地模拟真实 Durable Object：`npm install --no-save --no-package-lock miniflare@5.20261217.1`，再执行 `node worker.integration.test.mjs`（仅测试，不需 Cloudflare 登录）。
- 公网服务部署后运行 `node check-live.mjs https://实际部署域名`（Node 22+），实测 TLS、WebSocket 双向转发、心跳和跨房间隔离。`/health` 只证明服务版本，不证明房间数据通道可用。实际跨网 Noise 握手和游戏数据是最终验收标准。
- 托管服务存在请求/消息及其他资源配额，并非无限带宽；高频或多人游戏必须实测延迟、吞吐和额度。若配额或区域网络可达性不适合游戏，可继续使用现有专用 TCP 中继或同协议自建 WSS 服务。没有验证过的公开中继地址不会被预填。当前测试客户端默认提供已通过 `check-live.mjs` 的 `wss://meshlink-relay.dx19920210.workers.dev`（2026-12-31）；可以选择自定义或关闭。此校验不代表两台实际 Windows 客户端、不同运营商和桥接虚拟机的游戏链路均已验证。

官方文档：<https://developers.cloudflare.com/durable-objects/best-practices/websockets/>、<https://developers.cloudflare.com/workers/ci-cd/builds/>。
