# 公共 STUN 自动发现与 CGNAT 直连模式

后续多人房间、公共 MQTT 信令和 IPv6 新路径见 [Room v2](ROOM_V2.md)；本文主要描述既有双端模式。

本开发分支实现的是公共 STUN 地址目录、客户端实测排序与现有双端房间的候选交换；没有将当前 Controller 协议替换为通用公共信令协议，也没有把 Agent 单对端数据面改成多人房间。

## 正式客户端默认行为

1. 启动 Agent 的 DirectLink UDP socket，同时进行 Controller 注册和公共 STUN 更新。
2. HTTPS 获取上游每小时更新的 UDP IPv4 列表：
   https://github.com/pradt2/always-online-stun （`valid_ipv4s.txt`）。
   列表不可达时使用上次本机成功的排名缓存，以及内置 STUN 域名 DNS 结果。
3. 每轮选取最多 24 个去重端点（保留上次排名前 8 和内置地址，其余从新目录按小时轮换抽样）。
4. 在**同一个真实打洞 UDP socket** 并发进行 Binding 探测，时间预算 1200ms。只接受有效、事务及来源匹配的响应，以实际测得 RTT 升序排列；本机测试结果才是可用依据。RTT 不是游戏端到端延迟，不代表所有公网服务均已测试。
5. 将成功排名前 8 写入 Agent 持久目录 `public_stun_cache.json`，全失败时保留上次成功缓存；启动及开房/加入时重新实测，避免使用已失效 NAT 映射。
6. 软件运行且空闲时每小时更新；有活动房间则延后到空闲，不切换活动数据路径。诊断页显示实际排名及本机 RTT。
7. 上传物理/虚拟 host 候选及最多四个去重 srflx；总数不超过 Controller 现有 16 个上限。房主和加入者均主动 UDP 探测，打洞引擎共享时间窗口并发检查候选，不让不可达私网地址阻塞公网候选。
8. 正式 Windows Agent 禁用自动 N2N 数据中继，强制 N2N 命令也会返回 DATA_RELAY_DISABLED。公共 STUN 和既有 Controller 仅辅助发现、身份、候选交换与房间管理。

## 显式覆盖（开发/诊断）

- `MESHLINK_STUN=host:port,host:port` 使用指定列表并禁用在线名单自动更新；设置为空字符串则禁用 STUN。库/Mock 测试默认不访问公共目录。
- `MESHLINK_ALLOW_DATA_RELAY=1` 是显式兼容旧版 N2N 的开发/诊断选项，正式版默认关闭。
- 现有 `MESHLINK_CONTROLLER_URL` 仍用于信令服务。不同的独立 Controller 拥有不同会话数据，**不能按延迟把同一房间的参与者分别切换到不同 Controller**。后续公共信令服务池需要统一协议、房间服务标识与房主发出的邀请链接；不能把普通 STUN 服务当作信令服务。
- 当前 DirectLink 实现只支持 IPv4。公网 IPv6、多人房间星形转发、完全用户托管房间控制面均为后续明确工作；双端 CGNAT 的映射/过滤行为会影响直连成功率，无数据中继时不保证所有网络均可联通。

## 验证

已运行 Node.js 的 boot heartbeat、quick code、recent connections 与 UI error 四套契约测试（含新增 STUN 诊断和排序显示断言），均通过。
新增 Rust 离线测试：目录过滤与去重、轮换上限、缓存保留、真实本地 UDP 快慢/无响应排序及候选清理、不可达 host 不阻塞 srflx。当前执行环境未安装 Rust/Windows 工具链，未编译或执行 Rust 用例，未进行真实跨运营商双机测试。
