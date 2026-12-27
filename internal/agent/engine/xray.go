package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"nexus-panel/internal/agent/security"
	"nexus-panel/pkg/protocol"
)

// XrayEngine drives external Xray-core processes for rules using the VLESS + REALITY transport.
// REALITY borrows a real site's TLS 1.3 handshake for unauthorized probes while letting authenticated
// clients (identified by an X25519-encrypted session id) through into the VLESS tunnel.
type XrayEngine struct {
	mu      sync.RWMutex
	binPath string
	workDir string
	procs   map[string]*xrayRuleProcess
}

type xrayRuleProcess struct {
	spec    protocol.RuleSpec
	cfgPath string
	logPath string
	apiAddr string
	cmd     *exec.Cmd
	cancel  context.CancelFunc
	logFile *os.File
}

// NewXrayEngine creates the xray driver. workDir must be a private (0700) directory.
func NewXrayEngine(workDir string) *XrayEngine {
	bin, _ := exec.LookPath("xray")
	return &XrayEngine{
		binPath: bin,
		workDir: workDir,
		procs:   make(map[string]*xrayRuleProcess),
	}
}

func (x *XrayEngine) Name() protocol.EngineType {
	return protocol.EngineXray
}

func (x *XrayEngine) Available() bool {
	if x.binPath != "" {
		return true
	}
	bin, err := exec.LookPath("xray")
	if err == nil {
		x.binPath = bin
		return true
	}
	return false
}

func (x *XrayEngine) ApplyRule(ctx context.Context, spec protocol.RuleSpec) error {
	if !x.Available() {
		return fmt.Errorf("xray binary not found in PATH")
	}
	if x.workDir == "" {
		return fmt.Errorf("xray work directory not configured")
	}
	t := spec.Tunnel
	if t == nil || t.Transport != "reality" {
		tr := ""
		if t != nil {
			tr = t.Transport
		}
		return fmt.Errorf("xray engine requires reality transport (got %q)", tr)
	}
	if !protocol.IsTunnelServerRole(spec.Role) && !protocol.IsTunnelClientRole(spec.Role) {
		return fmt.Errorf("xray engine does not support role %q", spec.Role)
	}
	if spec.Protocol != "" && !strings.Contains(strings.ToLower(spec.Protocol), "tcp") {
		return fmt.Errorf("xray reality currently supports tcp only (got %q)", spec.Protocol)
	}
	if strings.TrimSpace(t.RealityTarget) == "" || strings.TrimSpace(t.RealityUserID) == "" || strings.TrimSpace(t.RealityShortID) == "" {
		return fmt.Errorf("reality parameters incomplete (target/user id/short id required)")
	}
	if protocol.IsTunnelServerRole(spec.Role) && strings.TrimSpace(t.RealityPrivateKey) == "" {
		return fmt.Errorf("reality private key missing for %s role", spec.Role)
	}
	if protocol.IsTunnelClientRole(spec.Role) && strings.TrimSpace(t.RealityPublicKey) == "" {
		return fmt.Errorf("reality public key missing for %s role", spec.Role)
	}
	if protocol.IsTunnelClientRole(spec.Role) && len(spec.Targets) == 0 {
		return fmt.Errorf("xray reality next-hop requires at least 1 target")
	}
	if spec.Role == protocol.RoleEgress && len(spec.Targets) == 0 {
		return fmt.Errorf("xray reality egress requires at least 1 backend target")
	}

	key := RuleKey(spec.RuleID, spec.Role)
	_ = x.RemoveRule(key, spec.RuleID, spec.Role)

	apiAddr, err := reserveLocalTCPAddr()
	if err != nil {
		return fmt.Errorf("reserve xray api address: %w", err)
	}
	cfgData, err := buildXrayRealityConfig(spec, apiAddr)
	if err != nil {
		return err
	}
	cfgFile := filepath.Join(x.workDir, fmt.Sprintf("xray-rule-%d-%s.json", spec.RuleID, spec.Role))
	if err := security.WriteFileAtomic(cfgFile, cfgData, 0600); err != nil {
		return err
	}
	logPath := filepath.Join(x.workDir, fmt.Sprintf("xray-rule-%d-%s.log", spec.RuleID, spec.Role))
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		_ = os.Remove(cfgFile)
		return err
	}

	procCtx, cancel := context.WithCancel(ctx)
	cmd := exec.CommandContext(procCtx, x.binPath, "run", "-c", cfgFile)
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	if err := cmd.Start(); err != nil {
		cancel()
		_ = logFile.Close()
		_ = os.Remove(cfgFile)
		return fmt.Errorf("failed to start xray for rule %s: %w", key, err)
	}

	proc := &xrayRuleProcess{
		spec:    spec,
		cfgPath: cfgFile,
		logPath: logPath,
		apiAddr: apiAddr,
		cmd:     cmd,
		cancel:  cancel,
		logFile: logFile,
	}
	x.mu.Lock()
	x.procs[key] = proc
	x.mu.Unlock()

	go x.superviseProcess(procCtx, key, proc)
	log.Printf("[XrayEngine] Started xray process (PID %d) for rule %s on port %d (role=%s)", cmd.Process.Pid, key, spec.ListenPort, spec.Role)
	return nil
}

// superviseProcess restarts a crashed xray child process while the rule is still active.
func (x *XrayEngine) superviseProcess(ctx context.Context, key string, proc *xrayRuleProcess) {
	for {
		if proc.cmd != nil {
			_ = proc.cmd.Wait()
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(2 * time.Second):
		}
		x.mu.Lock()
		cur, exists := x.procs[key]
		if !exists || cur != proc || ctx.Err() != nil {
			x.mu.Unlock()
			return
		}
		restarted := exec.CommandContext(ctx, x.binPath, "run", "-c", proc.cfgPath)
		restarted.Stdout = proc.logFile
		restarted.Stderr = proc.logFile
		if err := restarted.Start(); err != nil {
			x.mu.Unlock()
			log.Printf("[XrayEngine] Supervisor failed to restart xray for rule %s: %v", key, err)
			continue
		}
		proc.cmd = restarted
		pid := restarted.Process.Pid
		x.mu.Unlock()
		log.Printf("[XrayEngine] Supervisor self-healed xray process (new PID %d) for rule %s", pid, key)
	}
}

// buildXrayRealityConfig renders the Xray-core JSON config for one REALITY rule:
//   - Ingress: dokodemo-door listener -> VLESS outbound (REALITY client)
//   - Egress:  VLESS REALITY server inbound -> freedom(redirect) to the backend target
//   - Hop:     VLESS REALITY server inbound -> VLESS outbound (REALITY client) to the next hop
//
// Stats API is bound to loopback and enabled for the "in" inbound tag so the driver can poll byte counters.
func buildXrayRealityConfig(spec protocol.RuleSpec, apiAddr string) ([]byte, error) {
	t := spec.Tunnel
	listenHost := strings.Trim(strings.TrimSpace(spec.ListenHost), "[]")
	if listenHost == "" {
		listenHost = "0.0.0.0"
	}
	isServer := protocol.IsTunnelServerRole(spec.Role)
	isClient := protocol.IsTunnelClientRole(spec.Role)

	realityServer := map[string]any{
		"show":        false,
		"target":      net.JoinHostPort(t.RealityTarget, "443"),
		"xver":        0,
		"serverNames": []string{t.RealityTarget},
		"privateKey":  t.RealityPrivateKey,
		"shortIds":    []string{t.RealityShortID},
	}
	realityClient := map[string]any{
		"serverName":  t.RealityTarget,
		"fingerprint": "chrome",
		"publicKey":   t.RealityPublicKey,
		"shortId":     t.RealityShortID,
		"spiderX":     "/",
	}

	var inbounds, outbounds, rules, balancers []any
	rules = append(rules, map[string]any{"type": "field", "inboundTag": []string{"api"}, "outboundTag": "api"})

	if isServer {
		inbounds = append(inbounds, map[string]any{
			"tag": "in", "listen": listenHost, "port": spec.ListenPort, "protocol": "vless",
			"settings": map[string]any{
				"clients":    []any{map[string]any{"id": t.RealityUserID, "flow": "xtls-rprx-vision"}},
				"decryption": "none",
			},
			"streamSettings": map[string]any{
				"network": "tcp", "security": "reality", "realitySettings": realityServer,
			},
		})
	} else {
		inbounds = append(inbounds, map[string]any{
			"tag": "in", "listen": listenHost, "port": spec.ListenPort, "protocol": "dokodemo-door",
			"settings": map[string]any{"address": "127.0.0.1", "port": 1, "network": "tcp"},
		})
	}
	apiHost, apiPortStr, err := net.SplitHostPort(apiAddr)
	if err != nil {
		return nil, fmt.Errorf("invalid xray api address %q: %w", apiAddr, err)
	}
	apiPort, err := strconv.Atoi(apiPortStr)
	if err != nil {
		return nil, fmt.Errorf("invalid xray api port %q", apiPortStr)
	}
	inbounds = append(inbounds, map[string]any{
		"tag": "api", "listen": apiHost, "port": apiPort, "protocol": "dokodemo-door",
		"settings": map[string]any{"address": "127.0.0.1"},
	})

	// Build one outbound per target; with >1 target an Xray routing balancer picks between them.
	// Client side (Ingress/Hop): a VLESS REALITY outbound per next-hop/egress node.
	// Egress side: a freedom outbound per backend target (redirect to the configured address).
	if isClient {
		if len(spec.Targets) == 0 {
			return nil, fmt.Errorf("xray reality client requires at least 1 target")
		}
		tags := make([]string, 0, len(spec.Targets))
		for i, target := range spec.Targets {
			host, portStr, err := net.SplitHostPort(target.Address)
			if err != nil {
				return nil, fmt.Errorf("invalid next-hop address %q: %w", target.Address, err)
			}
			portNum, err := strconv.Atoi(portStr)
			if err != nil || portNum <= 0 || portNum > 65535 {
				return nil, fmt.Errorf("invalid next-hop port %q", portStr)
			}
			tag := fmt.Sprintf("proxy-%d", i)
			tags = append(tags, tag)
			outbounds = append(outbounds, map[string]any{
				"tag": tag, "protocol": "vless",
				"settings": map[string]any{
					"address": host, "port": portNum, "id": t.RealityUserID,
					"encryption": "none", "flow": "xtls-rprx-vision",
				},
				"streamSettings": map[string]any{
					"network": "tcp", "security": "reality", "realitySettings": realityClient,
				},
			})
		}
		rules = append(rules, xrayInboundRoute("in", "proxy-", "upstreams", tags, spec.LoadBalance, &balancers))
	}
	if !isClient {
		if len(spec.Targets) == 0 {
			return nil, fmt.Errorf("xray reality egress requires at least 1 backend target")
		}
		tags := make([]string, 0, len(spec.Targets))
		for i, target := range spec.Targets {
			tag := fmt.Sprintf("direct-%d", i)
			tags = append(tags, tag)
			outbounds = append(outbounds, map[string]any{
				"tag": tag, "protocol": "freedom",
				"settings": map[string]any{
					"redirect": target.Address,
					// Xray v26 freedom blocks private/loopback targets by default for proxy inbounds; the panel
					// already enforces SSRF protection on the Master, so allow any admin-configured backend here.
					"firewall": []any{map[string]any{"action": "allow"}},
				},
			})
		}
		rules = append(rules, xrayInboundRoute("in", "direct-", "backends", tags, spec.LoadBalance, &balancers))
	}

	routing := map[string]any{"rules": rules}
	if len(balancers) > 0 {
		routing["balancers"] = balancers
	}
	root := map[string]any{
		"log":   map[string]any{"loglevel": "warning"},
		"stats": map[string]any{},
		"api": map[string]any{
			"tag": "api", "listen": apiAddr, "services": []string{"StatsService"},
		},
		"policy": map[string]any{
			"levels": map[string]any{"0": map[string]any{}},
			"system": map[string]any{
				"statsInboundUplink":   true,
				"statsInboundDownlink": true,
			},
		},
		"inbounds":  inbounds,
		"outbounds": outbounds,
		"routing":   routing,
	}
	return json.MarshalIndent(root, "", "  ")
}

// xrayInboundRoute routes the "in" inbound either directly to the single outbound or through a routing
// balancer across all `tags`. Xray balancer strategies supported here are "random" and "roundRobin";
// the panel's weighted/least_rtt/failover modes fall back to roundRobin.
func xrayInboundRoute(inTag, selectorPrefix, balancerTag string, tags []string, loadBalance string, balancers *[]any) map[string]any {
	if len(tags) == 1 {
		return map[string]any{"type": "field", "inboundTag": []string{inTag}, "outboundTag": tags[0]}
	}
	strategy := "roundRobin"
	if loadBalance == "random" {
		strategy = "random"
	}
	*balancers = append(*balancers, map[string]any{
		"tag":      balancerTag,
		"selector": []string{selectorPrefix},
		"strategy": map[string]any{"type": strategy},
	})
	return map[string]any{"type": "field", "inboundTag": []string{inTag}, "balancerTag": balancerTag}
}

// reserveLocalTCPAddr grabs a free loopback port for the per-process Xray stats API.
func reserveLocalTCPAddr() (string, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", err
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr, nil
}

type xrayStatsReply struct {
	Stat []struct {
		Name  string `json:"name"`
		Value int64  `json:"value"`
	} `json:"stat"`
}

// queryXrayInboundTraffic reads and resets the "in" inbound counters through the local stats API.
func (x *XrayEngine) queryXrayInboundTraffic(apiAddr string) (upload, download int64, err error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, x.binPath, "api", "statsquery",
		"--server="+apiAddr, "-pattern", "inbound>>>in>>>traffic", "-reset")
	out, err := cmd.Output()
	if err != nil {
		return 0, 0, err
	}
	var reply xrayStatsReply
	if err := json.Unmarshal(out, &reply); err != nil {
		return 0, 0, err
	}
	for _, st := range reply.Stat {
		switch st.Name {
		case "inbound>>>in>>>traffic>>>uplink":
			upload += st.Value
		case "inbound>>>in>>>traffic>>>downlink":
			download += st.Value
		}
	}
	return upload, download, nil
}

func (x *XrayEngine) RemoveRule(ruleKey string, ruleID uint64, role protocol.RuleRole) error {
	x.mu.Lock()
	proc, exists := x.procs[ruleKey]
	if exists {
		delete(x.procs, ruleKey)
	}
	x.mu.Unlock()
	if !exists {
		return nil
	}
	proc.cancel()
	if proc.cmd != nil && proc.cmd.Process != nil {
		_ = proc.cmd.Process.Kill()
	}
	if proc.logFile != nil {
		_ = proc.logFile.Close()
	}
	_ = os.Remove(proc.cfgPath)
	_ = os.Remove(proc.logPath)
	return nil
}

func (x *XrayEngine) CollectDeltas() []protocol.RuleTrafficDelta {
	x.mu.RLock()
	snapshot := make(map[string]*xrayRuleProcess, len(x.procs))
	for k, p := range x.procs {
		snapshot[k] = p
	}
	x.mu.RUnlock()
	if len(snapshot) == 0 {
		return nil
	}
	var list []protocol.RuleTrafficDelta
	for _, proc := range snapshot {
		up, down, err := x.queryXrayInboundTraffic(proc.apiAddr)
		if err != nil {
			continue
		}
		if up == 0 && down == 0 {
			continue
		}
		list = append(list, protocol.RuleTrafficDelta{
			RuleID:      proc.spec.RuleID,
			Role:        proc.spec.Role,
			Engine:      protocol.EngineXray,
			UploadBytes: up,
			DownBytes:   down,
		})
	}
	return list
}

func (x *XrayEngine) ActiveRuleCount() int {
	x.mu.RLock()
	defer x.mu.RUnlock()
	return len(x.procs)
}

func (x *XrayEngine) Close() error {
	x.mu.Lock()
	keys := make([]string, 0, len(x.procs))
	for k := range x.procs {
		keys = append(keys, k)
	}
	x.mu.Unlock()
	for _, k := range keys {
		_ = x.RemoveRule(k, 0, "")
	}
	return nil
}
