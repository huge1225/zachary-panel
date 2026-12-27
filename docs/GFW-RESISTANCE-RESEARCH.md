# 抗 GFW 隧道研究报告（2026-12）

> 目标：评估把 Zachary Panel 的 `native` 自研加密隧道直接用于国内 ↔ 国外翻墙的可行性，并给出“自研抗审查隧道”的可行设计路线。

## 1. 结论摘要

1. **现有 `native` 隧道不适合直接作为过墙通道**：TLS 1.2+、固定 SNI（`nexus-tunnel.internal`）、自签证书 pinning、自定义 57B 认证头、无流量整形。对被动 DPI、主动探测、TLS-in-TLS 检测都不设防。
2. **不要把精力花在“自研 TLS 栈/自研密码算法”上**：现代检测针对的是*握手指纹 + 流量形态 + 主动探测*，不是密码算法本身；自研 TLS 实现的 ClientHello、NewSessionTicket 时机、record 切分都会成为新指纹（2025 年 Aparecium 已用 Go/OpenSSL 栈差异区分 ShadowTLS/REALITY）。
3. **现实可用的路线是“借壳”**：把过墙那一段交给经过验证的方案（VLESS+REALITY+XTLS Vision、Hysteria2+obfs、NaiveProxy、sing-box AnyTLS），**自研留在控制面**：面板计费、规则调度、IP/入口池轮换、DNS 容灾、订阅分发。
4. 如果一定要有“自研协议”的品牌与可控性：建议做 **REALITY 风格借壳 + 自研认证/调度层**（见第 5 节设计草案），复用 `cipher/tls + utls`，不碰密码学原语；且数据面与 `native` 多跳分离——**过墙段用借壳，境内/境外节点内部段继续用现有 `native` TLS**。

## 2. GFW 当前主要检测能力（公开研究）

| 能力 | 说明 | 对现有 native 隧道的影响 |
|---|---|---|
| SNI 检查 / 阻断 | TLS ClientHello 明文 SNI，命中黑名单即 RST/丢弃 | 固定 SNI 可直接被规则命中；改成真实站点 SNI 才可能过 |
| 主动探测 | 主动连接 IP:443 做 TLS 握手，检查证书/HTTP 响应/重放 ClientHello | 自签证书 + 非 HTTP 响应 = 立即标记并封 IP |
| TLS 指纹（JA3/JA4） | 比对 ClientHello 是否匹配浏览器 | Go `crypto/tls` 的默认 ClientHello 与 Chrome 不同，可区分 |
| TLS-in-TLS 检测 | 识别“TLS 里再包一层 TLS”的 record 长度/时序特征 | 代理流量套 TLS 后二次封装是典型特征（XTLS Vision 就是针对它做的） |
| 全加密流量识别 | 熵/包长/方向等统计特征识别 Shadowsocks 类全随机流（IETF 121 报告） | 纯自定义加密/随机流不可靠 |
| QUIC SNI 阻断 | 自 2024-04 起按域名阻断 QUIC，部分网络额外限速 UDP | Hysteria2/TUIC 不能裸奔，需要 obfs + 端口策略 |
| IP 封禁 | 流量达到阈值或探针命中后封 IP:端口 | 单 IP 固定入口必然被封，需要入口池/轮换 |

参考：gfw.report（USENIX Security 2024/2025）、USENIX Security 2025 QUIC  censoring 论文、IETF 121 “How the GFW detects and blocks fully encrypted traffic”、2025-05 Aparecium 对 REALITY/ShadowTLS 的栈指纹测试。

## 3. 现有 `native` 隧道逐项评估

| 维度 | 现状（代码位置） | 结论 |
|---|---|---|
| 传输加密 | TLS 1.2+（Go crypto/tls），ECDSA P-256 自签证书 pinning（`security/tunnelcert.go`） | 加密强度够，但证书自签、可被主动探测识别 |
| SNI | 固定 `protocol.TunnelServerName = "nexus-tunnel.internal"`（`pkg/protocol`） | ❌ 完全暴露 |
| 客户端指纹 | 默认 Go TLS ClientHello | ❌ 与浏览器 JA3/JA4 不符 |
| 认证 | 57B 头：时间戳+nonce+mode+HMAC-SHA256（`security/tunnel_auth.go`），±60s + replay cache | ✅ 抗未授权使用，但不抗主动探测（探测者先 TLS 握手就暴露证书） |
| 探针回落 | 无；未认证连接直接断开 | ❌ 主动探测立即可辨 |
| 流量形态 | 无 padding、无时序整形；Mux 单长连接；Bonding 多连接并行同 IP | ❌ TLS-in-TLS / 流量分类易命中 |
| 多跳 | 每跳 TLS + HMAC，证书逐跳 pin | 只适合不经过审查的内网/专线段 |
| 轮换 | 无（DNS 容灾是入口切换，非 IP 池） | ❌ 单 IP 易封死 |

## 4. 可选方案对比

| 方案 | 抗主动探测 | 抗 TLS 指纹 | 抗流量分析 | 需要域名/证书 | 落地难度 | 适配面板 |
|---|---|---|---|---|---|---|
| **VLESS + REALITY + XTLS Vision**（Xray-core） | 强（未认证转发到真实目标站） | 强（uTLS Chrome） | 较强（Vision） | 不需要 | 中（集成/子进程） | 高（可做 engine driver + stats 计费） |
| **Hysteria2**（QUIC + salamander） | 中 | n/a | 中（UDP QoS 会限速） | 需要证书 | 中 | 中（UDP 转发规则可承接） |
| **NaiveProxy** | 较强 | 强（Chromium 网络栈） | 中 | 需要域名证书 | 中 | 低（HTTP CONNECT 不匹配现有规则模型） |
| **ShadowTLS v3 / AnyTLS** | 中 | 中偏强 | 弱-中 | 需真实站点 | 中 | 中 |
| **自研全随机流**（SS-2022 式） | 中 | n/a | 弱（全加密识别） | 不需要 | 低 | 高 |
| **自研 TLS 借壳**（REALITY-lite） | 强（如果实现正确） | 强（用 uTLS） | 中 | 不需要 | 高（需复刻握手状态机） | 高 |
| 现有 native TLS | 无 | 弱 | 弱 | 不需要 | — | 已实现但不可过墙 |

## 5. 自研抗审查隧道设计草案：`NTLS`（Nexus TLS Borrow）

### 5.1 原则
- **不发明密码学**：全部使用标准原语（Go `crypto/tls`、`crypto/ecdh` X25519、`crypto/hmac` HMAC-SHA256、`golang.org/x/crypto` AEAD/HKDF）。
- **过墙段与内网段分离**：过墙段 = 借壳 TLS + 代理协议；节点之间（不过墙）继续用 `native` 多跳/聚合。
- **可观测可轮换**：入口 IP/端口池、失败率与探测命中检测、自动切换。

### 5.2 握手层（借壳，不自研 TLS 栈）
采用 REALITY 已验证机制（参考 XTLS/REALITY 与 Xray-core 实现）：
- 客户端使用 **uTLS**（Chrome/Edge 指纹）发 ClientHello，SNI 为真实目标站（如 `www.microsoft.com`，需 TLS1.3 + H2 + 无跨域跳转 + 非 CDN 大站）。
- ClientHello 的 32 字节 `session_id` 写入认证密文：`X25519(server_pub)` 加密 `{version, timestamp, short_id}`。
- 服务端收到后先连接 target 并把 ClientHello 转发；`session_id` 有效则接管并完成 TLS（证书来自 target 真实链），无效/过期则**透明转发整个会话到 target**，探测者看到的是真实网站。
- 注意：Go `crypto/tls` 的 `ServerHello`/`NewSessionTicket` 时序与 OpenSSL 不同，需要对握手细节做“栈特征对齐”；这是该方案最大工程量，也是不建议从零手写的原因——可直接复用 Xray-core REALITY 的成熟实现。

### 5.3 认证与防重放（自研部分，可控）
- `short_id` 作为用户/租户标识；timestamp ±30s；服务端全局 nonce 缓存（内存 + 可选落盘）防重放。
- 认证失败一律按“未知访客”处理：转发到 target/诱饵站，绝不回自定义错误。
- 首次连接校验：客户端校验服务端握手版本/SNI/曲线组与预期一致，否则静默回退诱饵站（与 REALITY 相同）。

### 5.4 数据面
- 认证后的流跑 **VLESS-like 头 + 目标地址 + 原始数据**（不做内层 TLS，避免 TLS-in-TLS；外层 TLS 已提供机密性）。
- 分块与 padding：记录长度对齐 Chrome 记录（~16384B 分片，末块随机 padding）、空闲心跳抖动；避免固定包长指纹。
- 不启用 Bonding（多连接并行同 IP 是明显特征）；Mux 仅在大量短连接时启用，并限制单连接速率与并发特征。
- 若要“自研加密”标记：可在 TLS 之上加一层 AEAD（ChaCha20-Poly1305/XChaCha20）用于流内帧认证，但它不改善抗审查，只是纵深防御；性能测试显示 TLS 单跳已有 ~900 MB/s，增加一层 AEAD 会再降 20-40%。

### 5.5 运维对抗
- 入口：多 IP/多运营商轮换（面板已有多入口及 DNS failover，可扩展为 IP 池健康检查 + 自动切换）。
- 探测检测：统计异常短连接、握手后立即关闭、非 uTLS 指纹连接比例；命中后自动摘除入口。
- 端口：443 优先，非标端口降低优先级；QUIC 只做备选。
- 用户可见行为：订阅链接不暴露真实 IP；出口 IP 与入口 IP 分离（面板 multi-hop 出口池正好可用于内网段）。

## 6. 落地路线（针对 zachary-panel）

**Phase 0（已完成的研究/评估）**：本报告；现有 `native` 隧道不做修改，定位为“内网/专线段加密”。

**Phase 1（建议 1–2 周，低风险）**
- 在 `internal/agent/engine` 增加 `xray` engine driver（学现有 `gost` driver：子进程托管 + 配置生成 + 健康检查），让“加密隧道”的传输方式支持 **VLESS+REALITY+Vision**。
- 配置模型新增 `Tunnel.Transport = "reality"`、`RealityTarget`、`ShortId`；入口/出口节点自动生成 X25519 密钥对。
- 流量统计：通过 Xray Stats API/gRPC 拉取 per-user/per-inbound 计数，回写现有 `traffic_report` 计费链路（或先按节点 nftables 计数）。

**Phase 2（2–4 周）**
- 入口 IP 池 + 探针检测自动摘除；`IngressFailoverGroup` 扩展为 IP 级健康检查。
- 端到端验证：中国境内真实网络测试（探测、封 SNI、测速、连续 24h 稳定性）。
- 前端：隧道创建向导支持 REALITY 模板（自动选 target、生成 short_id、QR 分享）。

**Phase 3（可选，长期）**
- 若要做“完全自研”：fork Xray-core 的 REALITY 握手实现为 `ntls` 库，自研认证/调度/流量整形层；不建议自己实现 TLS 状态机与密码学。
- 结合 VLESS Encryption 新思路做对照实验（随机流 + 流量整形），但需先有成熟度验证。

## 7. 风险提示
- 任何“自研协议”在对抗 GFW 时都可能被针对性研究；需要灰度发布、快速轮换和降级方案。
- 不要用自签证书 + 固定 SNI 直接暴露在公网 443（现有 native 隧道现状），最容易被探针识别。
- 使用前先确认所在地区法律法规要求（此处仅作技术研究，不构成合规意见）。

## 8. 参考资料
- gfw.report：USENIX Security 2025 论文（区域化审查、QUIC SNI 阻断，2024-04 起）
- IETF 121：How the Great Firewall of China Detects and Blocks Fully Encrypted Traffic
- XTLS/REALITY 官方文档与 Xray-core `reality` transport 文档
- Hushnet：REALITY Protocol: Borrowed TLS Handshakes Explained（2026-11 更新，含 Aparecium 指纹研究摘要）
- net4people/bbs #526：TLS/QUIC 不再可靠、VLESS Encryption 讨论（2025-09）
