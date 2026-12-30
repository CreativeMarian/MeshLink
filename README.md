# MeshLink

> 私有点对点 Mesh 网络平台

MeshLink 是一个面向个人和小团队使用的安全 P2P Mesh 网络工具。

支持设备之间建立加密连接，并提供类似局域网的虚拟网络环境。


## Room v2（v0.2.0）

房主创建房间并分配虚拟 IP，最多 32 人通过邀请码/链接加入。开发分支新增 8 位数字房间码、自定义私有网段、客户端指定 IP、桥接虚拟机游戏服务器映射；详见下方使用文档（未发布至 v0.2.0）。公共 MQTT/STUN 仅供信令和地址发现；IPv6/IPv4 实际路径探测，选路、重连和房间内 IP 转发由用户设备完成。不同运营商 CGNAT 下直连并非必然成功。

Windows x64 正式版本：[GitHub Releases](https://github.com/CreativeMarian/MeshLink/releases)。解压便携包后运行 `MeshLink.exe`，或者使用安装包，首次使用网卡可能需要管理员权限。

Windows 安装包从源码本地构建：`powershell -File scripts/build-windows.ps1 -RoomOnly -Installer`（需要 Rust MSVC、VS C++ BuildTools、NSIS；无 NSIS 请省略 -Installer）。见 [ROOM_V2.md](docs/ai/ROOM_V2.md)。首次使用 Wintun 虚拟网卡若遇到权限错误，请退出后以管理员身份启动 MeshLink。

## 当前功能

- ✅ DirectLink P2P 直连
- ✅ NAT 穿透
- ✅ STUN 候选交换
- ✅ Noise IK 加密通信
- ✅ Controller 身份管理
- ✅ 6 位连接码
- ✅ 好友系统
- ✅ 最近连接记录
- ✅ Wintun 虚拟网络接口
- ✅ Overlay 虚拟 IP


## 项目架构


    Controller
         |
         |
    MeshAgent A <====> MeshAgent B

       P2P Encrypted Tunnel

              |
       Virtual Network


## 安全设计

- X25519 密钥交换
- Noise IK 加密协议
- 防重放保护
- Device Identity
- 会话隔离


## 项目结构


    apps/
        用户界面

    crates/
        Rust 核心模块

    server/
        Controller 服务

    schemas/
        协议定义

    docs/
        项目文档


## 开发状态

当前版本：

v0.2.0（Room v2）


已完成：

- P2P 基础连接
- 加密传输
- Controller
- 好友系统
- 最近连接
- 生命周期管理


开发计划：

- N2N + Supernode
- Path Manager
- 自动线路切换
- 文件传输
- 远程桌面
- Relay 服务


## AI 协作开发

本项目采用：

- 豆包 AI 编程开发
- ChatGPT 架构审核


AI 开发文档：

    docs/ai/


开发流程：

1. AI 阅读项目状态
2. 完成功能开发
3. 更新项目文档
4. Git 提交
5. 代码审核


## 项目定位

MeshLink 当前用于：

- 个人设备连接
- 好友之间组网
- 私有网络访问


## License

Private Project
