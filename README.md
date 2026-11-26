# candy-runtime

`candy-runtime` 是 Candy 的平台运行、系统集成和交付仓库。Linux 与 OpenWrt 的
client/server 都在这里，以平台和角色分目录；私有线路协议、传输、认证、
FEC、BBR 和 DNS/路由决策实现只存在于 `candy-core`。

```text
linux/
  client/      Linux client 入口、配置和 systemd 交付
  server/      Linux server 入口、安装器和容器交付
  common/      Linux/OpenWrt 可复用的 netd 等平台适配
openwrt/
  client/      client 的 UCI、procd、LuCI 和包测试
  server/      server 的 UCI、procd 和包测试
shared/
  contracts/   Runtime/Core 的公开稳定合同
packaging/     跨目录的构建与发布编排
```

## 依赖方向

```text
platform role -> runtime adapters -> stable Core process API -> private Core
```

Core 不得依赖本仓库。Runtime 不复制 feature bit、FEC 激活条件、协议状态机
或拥塞控制参数。LuCI 只读 Runtime 发布的原子状态文件，不直接扫描 Core 目录。

## 版本

Runtime 使用根目录 `VERSION`；Linux/OpenWrt client/server 共用 Runtime SemVer。
OpenWrt `PKG_RELEASE` 及其他平台 revision 是独立的包管理元数据。Core 版本、
wire 版本和 Core API 版本与 Runtime 版本不要求相等。

Runtime 发布必须记录 Runtime 版本/revision、Core commit/版本/API、wire 版本、
目标平台/架构和产物 SHA-256。Core 独立更新使用
[Core Process API v1](shared/contracts/core-process-api-v1.md)，Runtime 不加载 Rust dylib，
也不获取或编译 Core 源码。

OpenWrt client 的集中发布由 `release-openwrt-client` 手动 workflow 执行。
它固定从 `main` 构建、校验 Runtime 版本与包 revision，然后将两个
APK、`BUILD-INFO`、`SHA256SUMS` 和 `runtime-release-metadata.json`
上传到 `reTsubasa/candy-release` 的 `runtime-v<version>-r<revision>`
draft Release，然后发送 `candy-artifact-ready` 事件。中央发布 Action 负责验证、
发布 Release 并更新签名稳定版目录；Runtime 源仓库不直接修改目录。

## 普通代理线路

客户端和服务端都需要安装支持所选线路的 Candy Core。用户侧只需选择 UDP 或 TCP；UDP 模式内部默认使用 QUIC。

| 配置值 | 客户端 | Linux 普通代理服务端 |
| --- | --- | --- |
| `udp` | 使用加密 UDP 传输（内部默认 QUIC） | 在配置端口监听 UDP |
| `tcp` | 使用加密 TCP 传输 | 在配置端口监听 TCP |

证书或 Candy 身份认证失败会导致连接被拒绝。TCP 线路支持通过可靠流转发 UDP，因此丢包可能影响同一线路上的其他会话。已有部署中的 `quic` 和 `auto` 值仍由 Runtime/Core 兼容处理，但不再作为新配置选项显示。历史 `auto` 会并行建立并完成认证的 UDP/TCP 连接，优先采用先就绪的线路，并保留另一条已认证线路用于确认不可达后的新会话切换。
Core 默认启用受保护的短握手随机 padding；Runtime 不暴露额外的伪装参数，也不会把第三方 SNI 当作第三方服务身份。

在 OpenWrt LuCI 的「节点」页面为每个节点选择线路，或在对应的 UCI `config node` 中设置 `option carrier 'udp'` 或 `option carrier 'tcp'`。已有配置中的 `quic`/`auto` 会继续生效，但不会出现在新建选项中。

应用时 Runtime 使用已启用的 Core 校验整份配置。Core 版本决定可用的线路、节点数量及功能组合。校验不通过时现有代理继续服务。涉及 `tcp` 或历史 `auto` 的已通过校验配置会重启普通代理。新进程未通过就绪检查时，Runtime 会尝试启动上一份配置。

Linux 普通客户端在 `[transport]` 中配置 `carrier = "udp"` 或 `carrier = "tcp"`。省略 `udp_mode` 时，Core 会在 UDP 模式内部选择 QUIC 数据报，在 TCP 模式使用流式转发。已有配置中的 `quic`/`auto` 仍按兼容规则处理。Linux 普通服务端同样在 `[transport]` 中配置 `carrier`，由 `listen` 指定服务端口。部署示例见 [Linux 客户端配置](linux/client/packaging/client.example.toml) 和 [Linux 服务端说明](linux/server/README.md)。

## 当前迁移状态

- OpenWrt client 已迁入 `openwrt/client`。
- Linux/OpenWrt role 入口均为 Process API v1 薄启动器；协议实现不在本仓库。
- `candy-netd` 和 `candy-cloud-enroll` 是 Runtime 原生 Rust 边界，均与 Core crate 完全解耦。
- Linux 使用 `candy bootstrap FILE`，Linux Server 使用 `candy-server bootstrap FILE`。FILE 是 Cloud 生成的短时、单次 Bootstrap 文件，包含 Cloud 地址和一次性授权；设备会保存可恢复的安装实例与密钥，成功后自动删除文件。
- 节点加入不再接受裸加入码、Cloud 地址或交互式手工凭据输入；OpenWrt 通过 LuCI 的“导入并加入”上传同一文件。失败只保留待注册状态，不改变现有 Candy 网络状态。
- OpenWrt server 目录已保留，不伪装成已实现；它将复用同一 Core process API。
- Core 作为独立签名制品安装和更新；Runtime 构建不检出、链接或复制 Core 源码。
