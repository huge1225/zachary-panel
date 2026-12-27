package protocol

import "time"

// EngineType defines the forwarding engine driver selectable from the panel.
type EngineType string

const (
	EngineNative   EngineType = "native"   // 内置纯 Go 转发与自研加密隧道底座
	EngineGost     EngineType = "gost"     // GOST v3 引擎驱动
	EngineRealm    EngineType = "realm"    // Realm 高性能直转引擎驱动
	EngineNftables EngineType = "nftables" // Linux 内核态 nftables 零拷贝驱动
	EngineXray     EngineType = "xray"     // Xray-core 引擎驱动 (VLESS + REALITY 抗审查传输)
)

// RuleRole indicates how a node participates in a forwarding rule.
type RuleRole string

const (
	RoleRelay   RuleRole = "relay"   // 单端直转
	RoleIngress RuleRole = "ingress" // 隧道/专线入口封装
	RoleEgress  RuleRole = "egress"  // 隧道/专线出口解包
)

// RoleHop returns the deterministic RuleRole for the idx-th intermediate relay hop (0-indexed) in a multi-hop chain.
func RoleHop(idx int) RuleRole {
	return RuleRole("hop_" + itoaSmall(idx))
}

func itoaSmall(n int) string {
	if n == 0 {
		return "0"
	}
	neg := false
	if n < 0 {
		neg = true
		n = -n
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}

// ParseHopRole parses "hop_<idx>" (0 <= idx <= 7) and reports whether r is a valid intermediate hop role.
func ParseHopRole(r RuleRole) (int, bool) {
	s := string(r)
	if len(s) < 5 || len(s) > 6 || s[:4] != "hop_" {
		return -1, false
	}
	n := 0
	for i := 4; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return -1, false
		}
		n = n*10 + int(s[i]-'0')
	}
	if n < 0 || n > 7 {
		return -1, false
	}
	return n, true
}

// IsHopRole reports whether r is a valid intermediate multi-hop relay role ("hop_0".."hop_7").
func IsHopRole(r RuleRole) bool {
	_, ok := ParseHopRole(r)
	return ok
}

// IsTunnelRole reports whether r participates in an encrypted tunnel leg (Ingress, Hop, or Egress).
func IsTunnelRole(r RuleRole) bool {
	return r == RoleIngress || r == RoleEgress || IsHopRole(r)
}

// IsTunnelServerRole reports whether r accepts incoming encrypted tunnel connections (Hop or Egress).
func IsTunnelServerRole(r RuleRole) bool {
	return r == RoleEgress || IsHopRole(r)
}

// IsTunnelClientRole reports whether r dials upstream encrypted tunnel connections (Ingress or Hop).
func IsTunnelClientRole(r RuleRole) bool {
	return r == RoleIngress || IsHopRole(r)
}

// MessageType represents the WebSocket message type between Master and Agent.
type MessageType string

const (
	MsgAgentRegister  MessageType = "agent.register"  // Agent -> Master: 握手注册与上报支持的引擎
	MsgAgentHeartbeat MessageType = "agent.heartbeat" // Agent -> Master: 系统状态与监控心跳
	MsgTrafficReport  MessageType = "agent.traffic"   // Agent -> Master: 规则增量流量上报
	MsgProbeResult    MessageType = "agent.probe_res" // Agent -> Master: 延迟/连通性探测结果
	MsgRuleStatusAck  MessageType = "agent.rule_ack"  // Agent -> Master: 规则下发执行结果回执

	MsgSyncAllRules MessageType = "master.sync_all" // Master -> Agent: 全量同步转发规则
	MsgApplyRule    MessageType = "master.apply"    // Master -> Agent: 新增或热更新单条规则
	MsgRemoveRule   MessageType = "master.remove"   // Master -> Agent: 停止并移除单条规则
	MsgProbeTask    MessageType = "master.probe"    // Master -> Agent: 触发目标/出口端到端探测
	MsgUpgradeAgent MessageType = "master.upgrade"  // Master -> Agent: 远程平滑自升级指令
)

// Envelope wraps all Master <-> Agent messages with anti-replay Nonce and HMAC-SHA256 Signature.
type Envelope struct {
	Type      MessageType `json:"type"`
	RequestID string      `json:"request_id,omitempty"`
	Timestamp int64       `json:"timestamp"`
	Nonce     string      `json:"nonce,omitempty"`
	Signature string      `json:"signature,omitempty"`
	Payload   any         `json:"payload"`
}

// TunnelServerName is the fixed TLS server name (SAN) of every egress tunnel certificate.
// Ingress nodes verify the egress certificate against the pinned PEM distributed by Master using this name.
const TunnelServerName = "nexus-tunnel.internal"

// AgentRegisterPayload is sent upon WebSocket connection initialization.
type AgentRegisterPayload struct {
	NodeID           uint64       `json:"node_id"`
	AgentVersion     string       `json:"agent_version"`
	OS               string       `json:"os"`
	Arch             string       `json:"arch"`
	SupportedEngines []EngineType `json:"supported_engines"`
	TunnelCertPEM    string       `json:"tunnel_cert_pem,omitempty"` // 本节点作为出口时使用的隧道 TLS 证书 (公钥部分)
}

// AgentHeartbeatPayload reports live node probe metrics (CPU, Memory, Disk, Load, Network, Connections) to the Master.
type AgentHeartbeatPayload struct {
	NodeID           uint64       `json:"node_id"`
	AgentVersion     string       `json:"agent_version,omitempty"`
	CPUCores         int          `json:"cpu_cores"`
	CPUUsagePercent  float64      `json:"cpu_usage_percent"`
	Load1            float64      `json:"load_1"`
	Load5            float64      `json:"load_5"`
	Load15           float64      `json:"load_15"`
	MemUsedBytes     uint64       `json:"mem_used_bytes"`
	MemTotalBytes    uint64       `json:"mem_total_bytes"`
	MemUsagePercent  float64      `json:"mem_usage_percent"`
	DiskUsedBytes    uint64       `json:"disk_used_bytes"`
	DiskTotalBytes   uint64       `json:"disk_total_bytes"`
	DiskUsagePercent float64      `json:"disk_usage_percent"`
	NetRxBytesPerS   uint64       `json:"net_rx_bytes_per_s"`
	NetTxBytesPerS   uint64       `json:"net_tx_bytes_per_s"`
	ActiveRules      int          `json:"active_rules"`
	ActiveConns      int64        `json:"active_conns"`
	SupportedEngines []EngineType `json:"supported_engines"`
	UptimeSeconds    int64        `json:"uptime_seconds"`
}

// TargetEndpoint represents an upstream destination and its weight/priority/certificate.
type TargetEndpoint struct {
	Address string `json:"address"`            // IP:Port or Domain:Port
	Weight  int    `json:"weight,omitempty"`   // 权重 (默认 100，用于加权带宽聚合)
	Backup  bool   `json:"backup,omitempty"`   // 是否为主备模式下的备用节点
	CertPEM string `json:"cert_pem,omitempty"` // 多出口聚合时该下一跳/出口节点的独立固定 TLS 证书
	NodeID  uint64 `json:"node_id,omitempty"`  // 对应节点 ID（可选元数据）
}

// TunnelConfig holds parameters for encrypted/dedicated tunnel transport between Ingress, Hop, and Egress.
type TunnelConfig struct {
	Transport     string `json:"transport"`                // "raw" | "tls" | "ws" | "wss" | "quic" | "custom" (底层统一走经校验的 TLS 加密)
	SecretKey     string `json:"secret_key,omitempty"`     // 隧道握手机密令牌或预共享密钥
	SNI           string `json:"sni,omitempty"`            // TLS 伪装域名
	WSPath        string `json:"ws_path,omitempty"`        // WebSocket 路径
	EnableMux     bool   `json:"enable_mux,omitempty"`     // 常驻连接池多路复用，消除新建连接握手延迟
	EnableBonding bool   `json:"enable_bonding,omitempty"` // 单连接多通道条带化带宽聚合
	BondLinks     int    `json:"bond_links,omitempty"`     // 条带化并发通道数 (2..8，默认 4)
	ProxyProto    int    `json:"proxy_proto,omitempty"`    // 0: 关闭, 1: v1, 2: v2
	CertPEM       string `json:"cert_pem,omitempty"`       // 默认下一跳/出口节点隧道证书
	// REALITY (抗审查传输, xray 引擎) 参数
	RealityTarget     string `json:"reality_target,omitempty"`      // 伪装目标站点域名 (SNI)
	RealityPrivateKey string `json:"reality_private_key,omitempty"` // X25519 私钥 (base64url, 服务角色使用)
	RealityPublicKey  string `json:"reality_public_key,omitempty"`  // X25519 公钥 (base64url, 客户端角色使用)
	RealityShortID    string `json:"reality_short_id,omitempty"`    // REALITY shortId (hex)
	RealityUserID     string `json:"reality_user_id,omitempty"`     // VLESS 用户 UUID
}

// RuleSpec describes a single runtime rule dispatched to an Agent (Relay, Ingress, Hop, or Egress).
type RuleSpec struct {
	RuleID         uint64           `json:"rule_id"`
	UserID         uint64           `json:"user_id"`
	Name           string           `json:"name"`
	Role           RuleRole         `json:"role"`                    // relay | ingress | hop_0..hop_7 | egress
	Engine         EngineType       `json:"engine"`                  // native | gost | realm | nftables
	Protocol       string           `json:"protocol"`                // tcp | udp | both
	ListenHost     string           `json:"listen_host"`             // 默认 0.0.0.0 或内网绑定 IP
	ListenPort     int              `json:"listen_port"`             // 本地监听端口
	LoadBalance    string           `json:"load_balance"`            // round_robin | weighted | least_rtt | random | failover
	Targets        []TargetEndpoint `json:"targets"`                 // 转发目标列表 (Ingress/Hop 角色下为下一跳或出口节点的隧道地址池)
	Tunnel         *TunnelConfig    `json:"tunnel,omitempty"`        // 隧道参数
	SpeedLimitMbps int              `json:"speed_limit_mbps"`        // 单规则/用户带宽上限 (Mbps, 0 表示不限速)
	AccessMode     string           `json:"access_mode,omitempty"`   // "off" | "allow" | "deny"
	AccessCIDRs    string           `json:"access_cidrs,omitempty"`  // 逗号分隔的 IP 或 CIDR 列表
	OutboundIP     string           `json:"outbound_ip,omitempty"`   // 指定出站绑定的本机源 IP
	ProxyProto     int              `json:"proxy_proto,omitempty"`   // 0: 关闭, 1: PROXY v1, 2: PROXY v2
	MatchDomains   string           `json:"match_domains,omitempty"` // SNI / HTTP Host 共享端口路由域名列表 (逗号分隔，支持 *.example.com)
	MaxConns       int              `json:"max_conns"`               // 最大并发连接数限制
	UpdatedAt      time.Time        `json:"updated_at"`
}

// SyncAllRulesPayload pushes the complete desired state of rules to an Agent.
type SyncAllRulesPayload struct {
	Rules        []RuleSpec `json:"rules"`
	ForceRestart bool       `json:"force_restart,omitempty"`
}

// RemoveRulePayload instructs an Agent to stop and delete a rule.
type RemoveRulePayload struct {
	RuleID uint64   `json:"rule_id"`
	Role   RuleRole `json:"role"`
}

// RuleTrafficDelta reports incremental byte usage for a single rule over the reporting window.
type RuleTrafficDelta struct {
	RuleID      uint64     `json:"rule_id"`
	Role        RuleRole   `json:"role"`
	Engine      EngineType `json:"engine"`
	UploadBytes int64      `json:"upload_bytes"`
	DownBytes   int64      `json:"down_bytes"`
	ActiveConns int64      `json:"active_conns"`
}

// TrafficReportPayload batches rule traffic deltas from an Agent.
type TrafficReportPayload struct {
	NodeID    uint64             `json:"node_id"`
	Timestamp int64              `json:"timestamp"`
	Deltas    []RuleTrafficDelta `json:"deltas"`
}

// RuleStatusAckPayload confirms whether a rule was successfully applied by the Agent's engine.
type RuleStatusAckPayload struct {
	RuleID  uint64     `json:"rule_id"`
	Role    RuleRole   `json:"role"`
	Engine  EngineType `json:"engine"`
	Success bool       `json:"success"`
	Error   string     `json:"error,omitempty"`
}

// ProbeTaskPayload requests the Agent to test TCP latency to targets.
type ProbeTaskPayload struct {
	RuleID  uint64   `json:"rule_id"`
	Targets []string `json:"targets"`
}

// ProbeResultPayload returns latency measurements in milliseconds (-1 if unreachable).
type ProbeResultPayload struct {
	NodeID    uint64         `json:"node_id"`
	RuleID    uint64         `json:"rule_id"`
	Latencies map[string]int `json:"latencies"`
}

// UpgradeAgentPayload instructs an Agent to verify and upgrade its binary from the Master release URL.
type UpgradeAgentPayload struct {
	TargetVersion string            `json:"target_version"`
	BaseURL       string            `json:"base_url"`
	SHA256ByArch  map[string]string `json:"sha256_by_arch,omitempty"`
}
