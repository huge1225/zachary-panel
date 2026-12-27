package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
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
		{"multi next-hop", func(s *protocol.RuleSpec) {
			s.Targets = append(s.Targets, protocol.TargetEndpoint{Address: "127.0.0.1:24502"})
		}, "exactly 1 target"},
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
	// Local echo backend
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	egress := NewXrayEngine(t.TempDir())
	ingress := NewXrayEngine(t.TempDir())
	defer egress.Close()
	defer ingress.Close()
	ctx := context.Background()

	egPort := pickFreeTestPort(t)
	inPort := pickFreeTestPort(t)
	tun := xrayTestTunnel()
	if err := egress.ApplyRule(ctx, protocol.RuleSpec{
		RuleID: 31, Role: protocol.RoleEgress, Protocol: "tcp", ListenHost: "127.0.0.1", ListenPort: egPort,
		Targets: []protocol.TargetEndpoint{{Address: echoLn.Addr().String()}}, Tunnel: tun,
	}); err != nil {
		t.Fatalf("apply egress: %v", err)
	}
	if err := ingress.ApplyRule(ctx, protocol.RuleSpec{
		RuleID: 31, Role: protocol.RoleIngress, Protocol: "tcp", ListenHost: "127.0.0.1", ListenPort: inPort,
		Targets: []protocol.TargetEndpoint{{Address: fmt.Sprintf("127.0.0.1:%d", egPort)}}, Tunnel: tun,
	}); err != nil {
		t.Fatalf("apply ingress: %v", err)
	}

	payload := []byte("reality-e2e-echo-payload")
	var got []byte
	deadline := time.Now().Add(25 * time.Second)
	for {
		c, dErr := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", inPort), 2*time.Second)
		if dErr == nil {
			_ = c.SetDeadline(time.Now().Add(3 * time.Second))
			_, _ = c.Write(payload)
			buf := make([]byte, len(payload))
			n, rErr := io.ReadFull(c, buf)
			_ = c.Close()
			if rErr == nil && n == len(payload) {
				got = buf
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("reality tunnel did not echo in time (last dial err=%v)", dErr)
		}
		time.Sleep(250 * time.Millisecond)
	}
	if string(got) != string(payload) {
		t.Fatalf("echo mismatch: %q", got)
	}

	// Stats API requires the process to have observed the bytes; poll briefly.
	var up, down int64
	for i := 0; i < 20 && up == 0; i++ {
		time.Sleep(150 * time.Millisecond)
		up, down = sumXrayDeltas(ingress.CollectDeltas())
	}
	if up == 0 || down == 0 {
		t.Fatalf("expected ingress byte counters > 0, got up=%d down=%d", up, down)
	}
	// Egress must report traffic as well.
	var egUp int64
	for i := 0; i < 20 && egUp == 0; i++ {
		time.Sleep(150 * time.Millisecond)
		egUp, _ = sumXrayDeltas(egress.CollectDeltas())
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
