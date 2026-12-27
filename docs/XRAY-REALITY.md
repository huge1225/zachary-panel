# Xray 引擎：VLESS + REALITY 抗审查传输

`EngineXray`（`engine: "xray"`）把 Xray-core 的 **VLESS + REALITY + Vision** 接进 Zachary Panel 的隧道模型，
用于**跨境/过墙段**的加密隧道；它与现有 `native` 自研加密隧道并存，互不影响。

## 前提

- 节点主机需在 `PATH` 中有 `xray` 二进制（Xray-core ≥ 26.12；`xray version` 验证）。
  - 下载：<https://github.com/XTLS/Xray-core/releases>（`Xray-linux-64.zip` 解压后把 `xray` 放入 `/usr/local/bin` 并 `chmod +x`）。
  - Agent 的 `SupportedEngines` 会自动上报 `xray`；未安装时面板不会显示该引擎。
- 不需要域名或证书：REALITY 借用 `reality_target` 站点的真实 TLS 1.3 握手与证书。
- 出口节点必须能访问目标站点的 443 端口（用于未认证流量的透明回落）。

## 面板配置步骤

1. **节点管理**：节点安装 `xray`，重启 agent，确认上报引擎含 `xray`。
2. **隧道管理 → 新增隧道**：
   - 类型：`加密隧道 (encrypt)`
   - 转发引擎：`xray（VLESS + REALITY 抗审查）`
   - 传输协议：`REALITY（借壳 TLS 1.3，抗 GFW）`
   - **REALITY 伪装目标站点域名**：如 `www.microsoft.com`（要求：TLS 1.3、支持 HTTP/2、同域无跳转、非 Cloudflare 大站）
   - 出口：只能配置 **1 个出口节点**（暂时不支持多出口池）
   - 中间跳点：支持（每跳都是 REALITY server + client）
   - 不要开启 Mux / Bonding / PROXY Protocol（REALITY 不支持，保存会被拒绝）
3. **转发规则**：选择该隧道创建规则；协议选 `tcp`；目标地址只能填 **1 个**（暂时限制）。
4. 规则保存后主控编译出 2 条 spec（egress + ingress），自动派生 X25519 密钥对 / shortId / VLESS UUID
   （由规则 `tunnel_secret` 确定性派生，无需配置密钥），节点分别生成并拉起 `xray` 子进程。

## 流量与计费

每个 xray 子进程在 `127.0.0.1:<随机端口>` 开 Stats API；Agent 每 3 秒调用
`xray api statsquery -pattern "inbound>>>in>>>traffic" -reset` 采集上下行字节，回写原有 rule 流量上报链路
（与 native/gost 计费口径一致）。进程异常退出时由 driver 自动拉起（与 gost driver 相同）。

## 当前限制（Phase 1）

- 仅支持 `tcp`（UDP 暂不支持）
- 仅支持单出口、单目标地址（REALITY 多出口池/多后端负载均衡下一阶段支持）
- 不支持 Mux / Bonding / PROXY Protocol / SNI 共享端口路由 / ACL 黑白名单（这些规则会回退到 native 引擎）
- escrow：REALITY 私钥由 `tunnel_secret` 派生，同一规则的所有节点一致；轮换规则密钥即可轮换 REALITY 凭据

## 测试

```bash
# 需要 PATH 中有 xray，且能访问 www.microsoft.com:443
go test ./internal/agent/engine/ -run 'TestXray|TestBuildXray' -v
go test ./internal/master/service/ -run Reality -v
go test ./internal/master/api/ -run TestValidateRealityLine -v
```

`TestXrayRealityEndToEnd` 会真实拉起 egress/ingress 两个 xray 进程并验证端到端回显 + 流量计数；CI 环境无 xray 二进制时自动跳过。
