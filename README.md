# MeshLink

**让远程玩家通过八位连接码加入同一游戏局域网。**

MeshLink 是面向 Windows 玩家和房主的虚拟局域网工具。房主创建房间，好友直接加入，无需单独部署游戏服务器中介。支持 IPv6/IPv4 直连与备用加密中继。

[下载正式版 · GitHub Releases](https://github.com/CreativeMarian/MeshLink/releases) · [完整使用教程](docs/ai/ROOM_V2.md)

## 软件界面

以下截图为当前客户端 UI 的实际渲染（本地示例数据，不表示实测网络状态）。

截图由 Windows Edge 使用当前 UI 生成，随后附于此页。

## 快速开始

1. 房主和玩家安装同一版本；启动 MeshLink（首次创建网卡需要管理员权限）。
2. 游戏服务器在房主桥接虚拟机中时，选择「同网段 IPv4 桥接」，填房主真实网段及宿主 IP，保留「免配置转发（推荐）」。
3. 分享随机八位连接码，玩家直接输入后加入；IP 可自动分配或指定。
4. 游戏直接填写服务器真实 IP（例如 192.168.10.155）及游戏端口。虚拟机无需安装 MeshLink 或额外配置路由。

| 模式 | 适合环境 |
| --- | --- |
| 同网段 IPv4 桥接 | 真实 LAN 与桥接虚拟机，成员使用同网段 IP |
| 独立虚拟局域网 | 游戏运行于装有 MeshLink 的设备，支持房间内成员互通 |
| 真实 LAN 路由 | 访问单个实际服务器 IP 或指定 LAN，网段冲突时优先单 IP |

免配置转发支持客户端主动发起的 TCP、UDP、Ping，不需要逐端口配置；目标服务须监听并允许访问。原始成员 IP 或服务器主动回连需要回程路由。真实 LAN 二层广播不是此模式的能力。

## 功能

- 房主权威成员管理、IP 分配、32 人容量。
- IPv6/IPv4 直连、自动路径切换、端口映射、备用 Cloudflare WSS/TCP 中继。
- 启动及定时实测公共信令，按延迟排序。
- 自动识别代理/TUN，保护默认路由和物理网卡；不修改代理软件设置。
- 连接日志、虚拟机通信验证、诊断及离线使用教程。

## 架构

```text
玩家 A ── 加密直连 / 备用中继 ──┐
玩家 B ── 加密直连 / 备用中继 ──┼── 房主 MeshLink ── 原生 LAN 连接 ── 游戏虚拟机
玩家 C ── 加密直连 / 备用中继 ──┘
         公共 MQTT/STUN：仅信令及地址发现
```

房主始终运行游戏服务并负责房间数据；备用中继不管理 IP 或房间，不解密游戏数据。默认免配置模式不会启用物理网卡 IPv4 转发。双 CGNAT 无法直连时需要双方都可访问的中继。

## 开发与构建

- `apps/meshlink-ui/`：Windows 客户端 UI
- `crates/`：Rust 房间、加密通道、虚拟网卡及 LAN 网关
- `server/managed-relay/`：托管 WSS 数据中继
- `scripts/`：Windows 打包及验证
- `docs/ai/ROOM_V2.md`：当前使用说明与限制

Windows x64：`powershell -File scripts/build-windows.ps1 -RoomOnly -Installer`（Rust MSVC、VS C++ BuildTools、NSIS；无 NSIS 请省略 -Installer）。

发布前使用 Windows CI 检查真实网络栈、Wintun、多人房间、UI 和安装包。真实不同运营商、虚拟机和代理环境仍需现场验收。旧 Controller/N2N 代码仅保留兼容路线，不属于当前客户端入口。

## License

Private Project
