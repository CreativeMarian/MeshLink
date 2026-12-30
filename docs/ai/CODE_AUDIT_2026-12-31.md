# MeshLink 代码审查（2026-12-31）

基线：`da454c19eeef3aa1acd10041fdad1de7d88d4c50`。范围：全 Rust workspace、前端契约、房间信令/IPAM/路径管理/虚拟网卡/真实 LAN 路由、IPC，以及旧 Controller 的静态重点检查。并非所有分支都能在本地运行。

## 修复

- 房间退出保留关闭态直到线程退出，拒绝并行启动；保留失败和网卡清理诊断。退出后清除旧成员和 IP。
- 成员离开或超时时及时回收路由；客户端按有效成员列表同步已安装路由，保留房主和服务器别名。校验成员身份、唯一性和 IP 归属。
- 已获 IP 但未完成加入也有绝对超时，断线重连不无限等待；虚拟网卡 RX 退出转为可见错误。
- 隔离底层 UDP 与房间/真实 LAN 路由，移除失效 STUN 映射，拒绝 v6-only socket 不能使用的 IPv4-mapped IPv6 候选。
- 同网段模式先验证 /32 路由再启动转发；写入接口属性前再核实 GUID 和 IP。独立的已有 uplink guard 仍保留。
- Windows 系统命名 Mutex 由专属线程取得、持有、释放，避免创建线程结束或跨线程销毁时意外放锁；别名大小写规范化，兼容旧默认名称。
- Wintun RX 等待事件以 Arc 保持到 worker 实际退出；线程创建失败不 panic；异常超时不提前释放 session/adapter/DLL。只删除本会话跟踪的路由，路由删除失败保留诊断，避免用失效 LUID 操作。
- IPC 按请求 ID 匹配响应，拒绝迟到的旧响应；UI IPC 等待移出主线程；管道零字节写入退出而非死循环。
- 旧 Go Controller 事件订阅取消幂等化，避免与 Publish 并发时 send on closed channel。
- Windows CI 扩展至 all-targets 编译及更多基础库单测。

## 本地验证和限制

- Windows GNU 目标全 workspace/all-targets 编译及 Clippy correctness/suspicious 检查；原有非阻塞警告仍存在。
- Linux 原生可运行的 circuit-breaker、config-manager、controller-client、metrics、overlay-router、transport-api 库测试：52 通过、0 失败；依赖 Windows DPAPI 的 directlink 等只能由 Windows CI 运行。
- Node 前端房间契约与 JS 语法检查通过。
- 新增/扩展成员离开、未完成加入超时、底层 UDP 隔离、跨线程 Mutex、IPC 延迟响应、Go 并发取消回归。Windows 用例待 CI 实机运行；当前本地没有真正 Go 编译器，Go 测试待执行。
- 不保证双 CGNAT 无公共 IPv6 的直连成功（公共信令不负责转发数据）；真实 Wi-Fi + v2rayN TUN、虚拟机/LaTale 数据面和异常进程终止后的物理网络恢复需用户实机验证。此变更不创建正式 Release。
