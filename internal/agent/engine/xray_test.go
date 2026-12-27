package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os/exec"
	"strings"
	"testing"
	"time"

	"nexus-panel/internal/agent/security"
	"nexus-panel/pkg/protocol"
)

func xrayTestTunnel() *protocol.TunnelConfig {
	rp, _ := protocol.DeriveRealityParams("0123456789abcdef0123456789abcdef")
	return &protocol.TunnelConfig{
		Transport:         "reality",
		SecretKey:         "0123456789abcdef0123456789abcdef",
		RealityTarget:     "www.microsoft.com",
		RealityPrivateKey: rp.PrivateKey,
		RealityPublicKey:  rp.PublicKey,
		RealityShortID:    rp.ShortID,
		RealityUserID:     rp.UserID,
	}
}

func TestBuildXrayRealityConfigIngress(t *testing.T) {
	tun := xrayTestTunnel()
	spec := protocol.RuleSpec{
		RuleID: 11, Role: protocol.RoleIngress, Protocol: "tcp",
		ListenHost: "0.0.0.0", ListenPort: 24443,
		Targets: []protocol.TargetEndpoint{{Address: "203.0.113.9:8443"}},
		Tunnel:  tun,
	}
	raw, err := buildXrayRealityConfig(spec, "127.0.0.1:25000")
	if err != nil {
		t.Fatalf("buildXrayRealityConfig: %v", err)
	}
	var cfg map[string]any
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatalf("invalid json: %v", err)
	}
	in := cfg["inbounds"].([]any)[0].(map[string]any)
	if in["protocol"] != "dokodemo-door" || in["tag"] != "in" {
		t.Fatalf("ingress inbound = %+v", in)
	}
	out := cfg["outbounds"].([]any)[0].(map[string]any)
	if out["protocol"] != "vless" {
		t.Fatalf("outbound protocol = %v", out["protocol"])
	}
	settings := out["settings"].(map[string]any)
	if settings["address"] != "203.0.113.9" || settings["id"] != tun.RealityUserID || settings["flow"] != "xtls-rprx-vision" {
		t.Fatalf("unexpected vless settings: %+v", settings)
	}
	if _, hasVnext := settings["vnext"]; hasVnext {
		t.Fatal("xray v26 flat vless settings required; vnext must not be present")
	}
	rs := out["streamSettings"].(map[string]any)["realitySettings"].(map[string]any)
	if rs["publicKey"] != tun.RealityPublicKey || rs["shortId"] != tun.RealityShortID ||
		rs["serverName"] != "www.microsoft.com" || rs["fingerprint"] != "chrome" {
		t.Fatalf("unexpected client realitySettings: %+v", rs)
	}
	if cfg["stats"] == nil || cfg["api"] == nil {
		t.Fatal("stats/api must be enabled for traffic accounting")
	}
	sys := cfg["policy"].(map[string]any)["system"].(map[string]any)
	if sys["statsInboundUplink"] != true || sys["statsInboundDownlink"] != true {
		t.Fatalf("policy.system stats flags missing: %+v", sys)
	}
}

func TestBuildXrayRealityConfigEgress(t *testing.T) {
	tun := xrayTestTunnel()
	spec := protocol.RuleSpec{
		RuleID: 12, Role: protocol.RoleEgress, Protocol: "tcp",
		ListenHost: "0.0.0.0", ListenPort: 24444,
		Targets: []protocol.TargetEndpoint{{Address: "198.51.100.7:443"}},
		Tunnel:  tun,
	}
	raw, err := buildXrayRealityConfig(spec, "127.0.0.1:25001")
	if err != nil {
		t.Fatalf("buildXrayRealityConfig: %v", err)
	}
	var cfg map[string]any
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatalf("invalid json: %v", err)
	}
	in := cfg["inbounds"].([]any)[0].(map[string]any)
	if in["protocol"] != "vless" {
		t.Fatalf("egress inbound protocol = %v", in["protocol"])
	}
	inSettings := in["settings"].(map[string]any)
	client := inSettings["clients"].([]any)[0].(map[string]any)
	if client["id"] != tun.RealityUserID || client["flow"] != "xtls-rprx-vision" {
		t.Fatalf("unexpected egress client: %+v", client)
	}
	if inSettings["decryption"] != "none" {
		t.Fatalf("decryption = %v", inSettings["decryption"])
	}
	rs := in["streamSettings"].(map[string]any)["realitySettings"].(map[string]any)
	if rs["target"] != "www.microsoft.com:443" || rs["privateKey"] != tun.RealityPrivateKey {
		t.Fatalf("unexpected server realitySettings: %+v", rs)
	}
	names := rs["serverNames"].([]any)
	if len(names) != 1 || names[0] != "www.microsoft.com" {
		t.Fatalf("serverNames = %+v", names)
	}
	shortIDs := rs["shortIds"].([]any)
	if len(shortIDs) != 1 || shortIDs[0] != tun.RealityShortID {
		t.Fatalf("shortIds = %+v", shortIDs)
	}
	out := cfg["outbounds"].([]any)[0].(map[string]any)
	os := out["settings"].(map[string]any)
	if out["protocol"] != "freedom" || os["redirect"] != "198.51.100.7:443" {
		t.Fatalf("unexpected freedom outbound: %+v", out)
	}
}

func TestBuildXrayRealityConfigMultiTarget(t *testing.T) {
	// Egress with two backend targets -> two freedom outbounds + routing balancer "backends".
	eg := protocol.RuleSpec{
		RuleID: 13, Role: protocol.RoleEgress, Protocol: "tcp", ListenHost: "0.0.0.0", ListenPort: 24445,
		Targets:     []protocol.TargetEndpoint{{Address: "198.51.100.7:443"}, {Address: "198.51.100.8:443"}},
		LoadBalance: "random", Tunnel: xrayTestTunnel(),
	}
	raw, err := buildXrayRealityConfig(eg, "127.0.0.1:25002")
	if err != nil {
		t.Fatalf("build egress multi: %v", err)
	}
	var cfg struct {
		Outbounds []struct {
			Tag      string `json:"tag"`
			Protocol string `json:"protocol"`
			Settings struct {
				Redirect string `json:"redirect"`
			} `json:"settings"`
		} `json:"outbounds"`
		Routing struct {
			Rules []struct {
				InboundTag  []string `json:"inboundTag"`
				OutboundTag string   `json:"outboundTag"`
				BalancerTag string   `json:"balancerTag"`
			} `json:"rules"`
			Balancers []struct {
				Tag      string   `json:"tag"`
				Selector []string `json:"selector"`
				Strategy struct {
					Type string `json:"type"`
				} `json:"strategy"`
			} `json:"balancers"`
		} `json:"routing"`
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatalf("invalid json: %v", err)
	}
	if len(cfg.Outbounds) != 2 || cfg.Outbounds[0].Tag != "direct-0" || cfg.Outbounds[1].Tag != "direct-1" ||
		cfg.Outbounds[0].Settings.Redirect != "198.51.100.7:443" || cfg.Outbounds[1].Settings.Redirect != "198.51.100.8:443" {
		t.Fatalf("unexpected multi egress outbounds: %+v", cfg.Outbounds)
	}
	if len(cfg.Routing.Balancers) != 1 || cfg.Routing.Balancers[0].Tag != "backends" ||
		len(cfg.Routing.Balancers[0].Selector) != 1 || cfg.Routing.Balancers[0].Selector[0] != "direct-" ||
		cfg.Routing.Balancers[0].Strategy.Type != "random" {
		t.Fatalf("unexpected egress balancer: %+v", cfg.Routing.Balancers)
	}
	hasBalancerRule := false
	for _, r := range cfg.Routing.Rules {
		if len(r.InboundTag) == 1 && r.InboundTag[0] == "in" && r.BalancerTag == "backends" {
			hasBalancerRule = true
		}
	}
	if !hasBalancerRule {
		t.Fatalf("missing in->backends balancer rule: %+v", cfg.Routing.Rules)
	}

	// Ingress with two next-hop egress nodes -> two vless outbounds + routing balancer "upstreams".
	in := protocol.RuleSpec{
		RuleID: 13, Role: protocol.RoleIngress, Protocol: "tcp", ListenHost: "0.0.0.0", ListenPort: 24446,
		Targets:     []protocol.TargetEndpoint{{Address: "203.0.113.9:8443"}, {Address: "203.0.113.10:8443"}},
		LoadBalance: "round_robin", Tunnel: xrayTestTunnel(),
	}
	rawIn, err := buildXrayRealityConfig(in, "127.0.0.1:25003")
	if err != nil {
		t.Fatalf("build ingress multi: %v", err)
	}
	var cfgIn struct {
		Outbounds []struct {
			Tag      string `json:"tag"`
			Settings struct {
				Port int `json:"port"`
			} `json:"settings"`
		} `json:"outbounds"`
		Routing struct {
			Balancers []struct {
				Tag      string   `json:"tag"`
				Selector []string `json:"selector"`
			} `json:"balancers"`
		} `json:"routing"`
	}
	if err := json.Unmarshal(rawIn, &cfgIn); err != nil {
		t.Fatalf("invalid json: %v", err)
	}
	if len(cfgIn.Outbounds) != 2 || cfgIn.Outbounds[0].Tag != "proxy-0" || cfgIn.Outbounds[1].Tag != "proxy-1" {
		t.Fatalf("unexpected multi ingress outbounds: %+v", cfgIn.Outbounds)
	}
	if len(cfgIn.Routing.Balancers) != 1 || cfgIn.Routing.Balancers[0].Tag != "upstreams" ||
		len(cfgIn.Routing.Balancers[0].Selector) != 1 || cfgIn.Routing.Balancers[0].Selector[0] != "proxy-" {
		t.Fatalf("unexpected ingress balancer: %+v", cfgIn.Routing.Balancers)
	}
}

func TestXrayApplyRuleValidation(t *testing.T) {
	eng := NewXrayEngine(t.TempDir())
	if !eng.Available() {
		t.Skip("xray binary not in PATH")
	}
	base := protocol.RuleSpec{RuleID: 21, Role: protocol.RoleIngress, Protocol: "tcp", ListenPort: 24500, ListenHost: "127.0.0.1",
		Targets: []protocol.TargetEndpoint{{Address: "127.0.0.1:24501"}}, Tunnel: xrayTestTunnel()}

	cases := []struct {
		name   string
		mutate func(*protocol.RuleSpec)
		want   string
	}{
		{"wrong transport", func(s *protocol.RuleSpec) { s.Tunnel.Transport = "tls" }, "reality"},
		{"missing target site", func(s *protocol.RuleSpec) { s.Tunnel.RealityTarget = "" }, "incomplete"},
		{"missing public key", func(s *protocol.RuleSpec) { s.Tunnel.RealityPublicKey = "" }, "public key"},
		{"udp unsupported", func(s *protocol.RuleSpec) { s.Protocol = "udp" }, "tcp"},
		{"no next-hop", func(s *protocol.RuleSpec) {
			s.Targets = nil
		}, "at least 1 target"},
		{"unsupported role", func(s *protocol.RuleSpec) { s.Role = protocol.RoleRelay }, "role"},
	}
	for _, tc := range cases {
		spec := base
		tun := *base.Tunnel
		spec.Tunnel = &tun
		tc.mutate(&spec)
		err := eng.ApplyRule(context.Background(), spec)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("%s: err = %v, want substring %q", tc.name, err, tc.want)
		}
	}

	// egress with private key missing must fail too
	eg := base
	eg.Role = protocol.RoleEgress
	egTun := *base.Tunnel
	egTun.RealityPrivateKey = ""
	eg.Tunnel = &egTun
	if err := eng.ApplyRule(context.Background(), eg); err == nil || !strings.Contains(err.Error(), "private key") {
		t.Fatalf("egress missing private key: err=%v", err)
	}
}

// TestXrayRealityEndToEnd launches real egress/ingress xray processes and verifies the REALITY
// tunnel carries TCP end-to-end and that byte counters are harvested from the local Stats API.
// Requires the xray binary and outbound HTTPS access to the REALITY camouflage target, so it is
// skipped automatically when xray is not installed (e.g. in CI).
func TestXrayRealityEndToEnd(t *testing.T) {
	if _, err := exec.LookPath("xray"); err != nil {
		t.Skip("xray binary not in PATH; skipping reality end-to-end test")
	}
	// Two local echo backends that tag responses with "a:" / "b:".
	startEcho := func(prefix string) string {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ln.Close() })
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go func(conn net.Conn) {
					defer conn.Close()
					buf := make([]byte, 4096)
					for {
						n, err := conn.Read(buf)
						if n > 0 {
							_, _ = conn.Write(append([]byte(prefix), buf[:n]...))
						}
						if err != nil {
							return
						}
					}
				}(c)
			}
		}()
		return ln.Addr().String()
	}
	backendA, backendB := startEcho("a:"), startEcho("b:")

	egress1 := NewXrayEngine(t.TempDir())
	egress2 := NewXrayEngine(t.TempDir())
	ingress := NewXrayEngine(t.TempDir())
	defer egress1.Close()
	defer egress2.Close()
	defer ingress.Close()
	ctx := context.Background()
	tun := xrayTestTunnel()

	// Two egress nodes, each with a single backend; ingress load-balances across both egress nodes.
	eg1Port, eg2Port, inPort := pickFreeTestPort(t), pickFreeTestPort(t), pickFreeTestPort(t)
	if err := egress1.ApplyRule(ctx, protocol.RuleSpec{
		RuleID: 31, Role: protocol.RoleEgress, Protocol: "tcp", ListenHost: "127.0.0.1", ListenPort: eg1Port,
		Targets: []protocol.TargetEndpoint{{Address: backendA}}, Tunnel: tun,
	}); err != nil {
		t.Fatalf("apply egress1: %v", err)
	}
	if err := egress2.ApplyRule(ctx, protocol.RuleSpec{
		RuleID: 31, Role: protocol.RoleEgress, Protocol: "tcp", ListenHost: "127.0.0.1", ListenPort: eg2Port,
		Targets: []protocol.TargetEndpoint{{Address: backendB}}, Tunnel: tun,
	}); err != nil {
		t.Fatalf("apply egress2: %v", err)
	}
	if err := ingress.ApplyRule(ctx, protocol.RuleSpec{
		RuleID: 31, Role: protocol.RoleIngress, Protocol: "tcp", ListenHost: "127.0.0.1", ListenPort: inPort,
		Targets: []protocol.TargetEndpoint{
			{Address: fmt.Sprintf("127.0.0.1:%d", eg1Port)},
			{Address: fmt.Sprintf("127.0.0.1:%d", eg2Port)},
		},
		LoadBalance: "round_robin", Tunnel: tun,
	}); err != nil {
		t.Fatalf("apply ingress: %v", err)
	}

	payload := "reality-e2e-echo"
	deadline := time.Now().Add(25 * time.Second)
	seen := map[string]bool{}
	okCount := 0
	for okCount < 4 {
		c, dErr := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", inPort), 2*time.Second)
		if dErr == nil {
			_ = c.SetDeadline(time.Now().Add(4 * time.Second))
			_, _ = c.Write([]byte(payload))
			buf := make([]byte, 64)
			n, rErr := c.Read(buf)
			_ = c.Close()
			if rErr == nil && n > 2 && string(buf[2:n]) == payload {
				seen[string(buf[:2])] = true
				okCount++
				continue
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("reality tunnel did not answer via both egress nodes in time (seen=%v, ok=%d)", seen, okCount)
		}
		time.Sleep(300 * time.Millisecond)
	}
	if !seen["a:"] || !seen["b:"] {
		t.Fatalf("expected round-robin across both egress nodes, got prefixes %v", seen)
	}

	// Stats API counters on ingress and at least one egress must be > 0.
	var up, down int64
	for i := 0; i < 30 && up == 0; i++ {
		time.Sleep(150 * time.Millisecond)
		up, down = sumXrayDeltas(ingress.CollectDeltas())
	}
	if up == 0 || down == 0 {
		t.Fatalf("expected ingress byte counters > 0, got up=%d down=%d", up, down)
	}
	var egUp int64
	for i := 0; i < 30 && egUp == 0; i++ {
		time.Sleep(150 * time.Millisecond)
		a, _ := sumXrayDeltas(egress1.CollectDeltas())
		b, _ := sumXrayDeltas(egress2.CollectDeltas())
		egUp = a + b
	}
	if egUp == 0 {
		t.Fatal("expected egress byte counters > 0")
	}
}

func sumXrayDeltas(list []protocol.RuleTrafficDelta) (up, down int64) {
	for _, d := range list {
		if d.Engine == protocol.EngineXray {
			up += d.UploadBytes
			down += d.DownBytes
		}
	}
	return up, down
}

func TestManagerKeepsXrayEngineForRealityRules(t *testing.T) {
	if _, err := exec.LookPath("xray"); err != nil {
		t.Skip("xray binary not in PATH")
	}
	pol := security.DefaultPolicy
	pol.AllowPrivateTargets = true
	mgr, err := NewManager(t.TempDir(), pol)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer mgr.Close()
	supported := false
	for _, e := range mgr.SupportedEngines() {
		if e == protocol.EngineXray {
			supported = true
		}
	}
	if !supported {
		t.Fatal("xray engine not reported as supported when binary exists")
	}
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoLn.Close()
	port := pickFreeTestPort(t)
	spec := protocol.RuleSpec{
		RuleID: 41, Role: protocol.RoleEgress, Protocol: "tcp", ListenHost: "127.0.0.1", ListenPort: port,
		Targets: []protocol.TargetEndpoint{{Address: echoLn.Addr().String()}},
		Tunnel:  xrayTestTunnel(), Engine: protocol.EngineXray,
	}
	if err := mgr.ApplyRule(context.Background(), spec); err != nil {
		t.Fatalf("manager ApplyRule xray reality: %v", err)
	}
	if got := mgr.BoundEngine(41, protocol.RoleEgress); got != protocol.EngineXray {
		t.Fatalf("bound engine = %q, want xray (rule must not be downgraded to native)", got)
	}
}
