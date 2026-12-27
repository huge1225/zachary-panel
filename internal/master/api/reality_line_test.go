package api

import (
	"path/filepath"
	"strings"
	"testing"

	"nexus-panel/internal/master/hub"
	"nexus-panel/internal/master/model"
	"nexus-panel/internal/master/service"
	"nexus-panel/pkg/protocol"
)

func TestValidateRealityLine(t *testing.T) {
	t.Setenv("NEXUS_ADMIN_EMAIL", "admin@reality.test")
	t.Setenv("NEXUS_ADMIN_PASSWORD", "realitytest123")
	db, err := model.InitDB("sqlite", filepath.Join(t.TempDir(), "reality.db"))
	if err != nil {
		t.Fatalf("InitDB: %v", err)
	}
	agentHub := hub.NewAgentHub(db)
	orch := service.NewOrchestrator(db, agentHub)
	srv := NewServer(db, agentHub, orch)

	mkNode := func(name, ip string) model.Node {
		n := model.Node{
			Name: name, ServerIP: ip, ConnectIP: ip, PublicHost: ip,
			PortRange: "25000-25050", SecretToken: strings.Repeat("f", 32),
		}
		if err := db.Create(&n).Error; err != nil {
			t.Fatalf("create node: %v", err)
		}
		return n
	}
	inNode := mkNode("reality-in", "203.0.113.41")
	egNode := mkNode("reality-eg", "203.0.113.42")

	mkLine := func(transport string, engine protocol.EngineType, target string) *model.TunnelLine {
		return &model.TunnelLine{
			Name: "reality-line", Type: "encrypt", IngressNodeID: inNode.ID,
			EgressNodeID: egNode.ID, Transport: transport, RealityTarget: target,
			Engine: engine, LoadBalance: "round_robin", BillingMode: "two_way",
			RateMultiplier: 1, MaxPortCount: 50, Enabled: true,
		}
	}

	// Valid config normalizes the camouflage target (scheme/case/trailing slash stripped).
	line := mkLine("reality", protocol.EngineXray, "https://WWW.Microsoft.com/")
	if err := srv.validateAndNormalizeLine(line); err != nil {
		t.Fatalf("valid reality line rejected: %v", err)
	}
	if line.RealityTarget != "www.microsoft.com" {
		t.Fatalf("RealityTarget = %q, want www.microsoft.com", line.RealityTarget)
	}

	// Engine must be xray for the reality transport.
	bad := mkLine("reality", protocol.EngineNative, "www.microsoft.com")
	if err := srv.validateAndNormalizeLine(bad); err == nil || !strings.Contains(err.Error(), "xray") {
		t.Fatalf("reality with native engine: err=%v", err)
	}

	// xray engine requires the reality transport.
	bad = mkLine("tls", protocol.EngineXray, "")
	if err := srv.validateAndNormalizeLine(bad); err == nil || !strings.Contains(err.Error(), "reality") {
		t.Fatalf("xray engine with tls transport: err=%v", err)
	}

	// REALITY cannot be combined with Mux/Bonding or PROXY Protocol.
	bad = mkLine("reality", protocol.EngineXray, "www.microsoft.com")
	bad.EnableMux = true
	if err := srv.validateAndNormalizeLine(bad); err == nil || !strings.Contains(err.Error(), "Mux") {
		t.Fatalf("reality + mux: err=%v", err)
	}
	bad = mkLine("reality", protocol.EngineXray, "www.microsoft.com")
	bad.ProxyProtocol = 2
	if err := srv.validateAndNormalizeLine(bad); err == nil || !strings.Contains(err.Error(), "PROXY") {
		t.Fatalf("reality + proxy protocol: err=%v", err)
	}

	// Target site must be a plausible domain.
	bad = mkLine("reality", protocol.EngineXray, "")
	if err := srv.validateAndNormalizeLine(bad); err == nil || !strings.Contains(err.Error(), "域名") {
		t.Fatalf("empty reality target: err=%v", err)
	}
	bad = mkLine("reality", protocol.EngineXray, "not a host/path")
	if err := srv.validateAndNormalizeLine(bad); err == nil {
		t.Fatalf("invalid reality target accepted")
	}

	// xray engine is not valid for direct tunnels.
	bad = mkLine("tls", protocol.EngineXray, "")
	bad.Type = "direct"
	if err := srv.validateAndNormalizeLine(bad); err == nil {
		t.Fatalf("xray on direct tunnel accepted")
	}
}
