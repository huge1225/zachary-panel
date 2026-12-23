package service

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gorm.io/gorm"

	"nexus-panel/internal/master/hub"
	"nexus-panel/internal/master/model"
	"nexus-panel/pkg/protocol"
)

func newServiceTestDB(t *testing.T) *gorm.DB {
	t.Helper()
	t.Setenv("NEXUS_ADMIN_EMAIL", "admin@svc.test")
	t.Setenv("NEXUS_ADMIN_PASSWORD", "admintest123")
	db, err := model.InitDB("sqlite", filepath.Join(t.TempDir(), "service_test.db"))
	if err != nil {
		t.Fatalf("InitDB: %v", err)
	}
	return db
}

func TestPickFreePort(t *testing.T) {
	occupied := map[int]bool{21000: true}
	port, err := PickFreePort(21000, 21002, occupied)
	if err != nil || port != 21001 {
		t.Fatalf("PickFreePort = %d, %v; want 21001", port, err)
	}
	if !occupied[21001] {
		t.Fatal("PickFreePort must mark the picked port as occupied")
	}
	occupied[21002] = true
	if _, err := PickFreePort(21000, 21002, occupied); err == nil {
		t.Fatal("expected error when range is exhausted")
	}
}

func TestParseClockHHMM(t *testing.T) {
	cases := []struct {
		in   string
		want int
		ok   bool
	}{
		{"00:00", 0, true},
		{"23:59", 23*60 + 59, true},
		{"24:00", 1440, true},
		{"24:01", 0, false},
		{"23:60", 0, false},
		{"7", 0, false},
		{"ab:cd", 0, false},
	}
	for _, c := range cases {
		got, err := ParseClockHHMM(c.in)
		if c.ok && (err != nil || got != c.want) {
			t.Fatalf("ParseClockHHMM(%q) = %d, %v; want %d", c.in, got, err, c.want)
		}
		if !c.ok && err == nil {
			t.Fatalf("ParseClockHHMM(%q) should fail", c.in)
		}
	}
}

func TestInOffPeakWindow(t *testing.T) {
	at := func(h, m int) time.Time { return time.Date(2026, 1, 2, h, m, 0, 0, time.UTC) }
	cases := []struct {
		start, end string
		t          time.Time
		want       bool
	}{
		{"01:00", "08:00", at(3, 0), true},
		{"01:00", "08:00", at(9, 0), false},
		{"01:00", "08:00", at(1, 0), true},
		{"01:00", "08:00", at(8, 0), false},
		{"23:00", "07:00", at(23, 30), true}, // cross-midnight, before midnight
		{"23:00", "07:00", at(2, 0), true},   // cross-midnight, after midnight
		{"23:00", "07:00", at(7, 0), false},  // end boundary is exclusive
		{"23:00", "07:00", at(12, 0), false},
		{"01:00", "01:00", at(15, 30), true}, // degenerate equal bounds = always on
	}
	for _, c := range cases {
		if got := InOffPeakWindow(c.start, c.end, c.t); got != c.want {
			t.Fatalf("InOffPeakWindow(%q, %q, %s) = %v; want %v", c.start, c.end, c.t.Format("15:04"), got, c.want)
		}
	}
}

func TestComputeOffPeakFactor(t *testing.T) {
	loc := time.FixedZone("CST", 8*3600)
	cfg := &model.SystemConfig{
		OffPeakEnabled: true, OffPeakStart: "23:00", OffPeakEnd: "07:00",
		OffPeakMultiplier: 0.5, OffPeakTimezone: "Asia/Shanghai",
	}
	inWindow := time.Date(2026, 1, 2, 2, 30, 0, 0, loc)
	outWindow := time.Date(2026, 1, 2, 12, 0, 0, 0, loc)

	if f := ComputeOffPeakFactor(cfg, nil, inWindow); f != 0.5 {
		t.Fatalf("in-window factor = %v, want 0.5", f)
	}
	if f := ComputeOffPeakFactor(cfg, nil, outWindow); f != 1.0 {
		t.Fatalf("out-of-window factor = %v, want 1.0", f)
	}
	line := &model.TunnelLine{OffPeakMultiplier: 0.25}
	if f := ComputeOffPeakFactor(cfg, line, inWindow); f != 0.25 {
		t.Fatalf("line override factor = %v, want 0.25", f)
	}
	disabled := &model.SystemConfig{OffPeakEnabled: false}
	if f := ComputeOffPeakFactor(disabled, nil, inWindow); f != 1.0 {
		t.Fatalf("disabled factor = %v, want 1.0", f)
	}
	if f := ComputeOffPeakFactor(nil, nil, inWindow); f != 1.0 {
		t.Fatalf("nil config factor = %v, want 1.0", f)
	}
}

func TestEffectiveEngineForLine(t *testing.T) {
	user := &model.User{Role: "user", SpeedMbps: 100}
	admin := &model.User{Role: "admin", SpeedMbps: 100}

	if e := EffectiveEngine(&model.ForwardRule{Engine: protocol.EngineNftables, MatchDomains: "a.example.com"}, user); e != protocol.EngineNative {
		t.Fatalf("SNI shared-port rule must use native, got %s", e)
	}
	if e := EffectiveEngine(&model.ForwardRule{Engine: protocol.EngineRealm, AccessMode: "deny", AccessCIDRs: "10.0.0.0/8"}, user); e != protocol.EngineNative {
		t.Fatalf("CIDR ACL rule must use native, got %s", e)
	}
	if e := EffectiveEngine(&model.ForwardRule{Engine: protocol.EngineGost}, user); e != protocol.EngineNative {
		t.Fatalf("non-admin speed-limited gost rule must fall back to native, got %s", e)
	}
	if e := EffectiveEngine(&model.ForwardRule{Engine: protocol.EngineGost}, admin); e != protocol.EngineGost {
		t.Fatalf("admin gost rule should stay gost, got %s", e)
	}
	if e := EffectiveEngine(&model.ForwardRule{Engine: protocol.EngineNftables, ProxyProtocol: 2}, user); e != protocol.EngineNative {
		t.Fatalf("nftables + PROXY protocol must use native, got %s", e)
	}
	tunnel := &model.TunnelLine{Type: "encrypt", EnableMux: true}
	if e := EffectiveEngineForLine(&model.ForwardRule{Engine: protocol.EngineGost, Mode: "tunnel"}, admin, tunnel); e != protocol.EngineNative {
		t.Fatalf("mux tunnel must use native, got %s", e)
	}
	plainTunnel := &model.TunnelLine{Type: "encrypt"}
	if e := EffectiveEngineForLine(&model.ForwardRule{Engine: protocol.EngineGost, Mode: "tunnel"}, admin, plainTunnel); e != protocol.EngineGost {
		t.Fatalf("plain admin gost tunnel should stay gost, got %s", e)
	}
}

func TestCompileRuleGraphDirect(t *testing.T) {
	db := newServiceTestDB(t)
	o := NewOrchestrator(db, hub.NewAgentHub(db))

	node := model.Node{
		Name: "direct-node", ServerIP: "203.0.113.10", ConnectIP: "203.0.113.10",
		PublicHost: "203.0.113.10", PortRange: "22000-22100", SecretToken: strings.Repeat("a", 32),
	}
	if err := db.Create(&node).Error; err != nil {
		t.Fatalf("create node: %v", err)
	}
	user := model.User{Email: "rule-owner@svc.test", PasswordHash: "x", Role: "user", Status: "active", SpeedMbps: 50, MaxRules: 10}
	if err := db.Create(&user).Error; err != nil {
		t.Fatalf("create user: %v", err)
	}
	targets, _ := json.Marshal([]protocol.TargetEndpoint{{Address: "198.51.100.20:443"}})
	rule := model.ForwardRule{
		UserID: user.ID, Name: "direct-rule", Mode: "direct", IngressNodeID: node.ID,
		Engine: protocol.EngineNative, Protocol: "tcp", ListenPort: 22001,
		TargetsJSON: string(targets), LoadBalance: "round_robin", Enabled: true,
	}
	if err := db.Create(&rule).Error; err != nil {
		t.Fatalf("create rule: %v", err)
	}

	specs, err := o.CompileRuleGraph(&rule)
	if err != nil {
		t.Fatalf("CompileRuleGraph: %v", err)
	}
	if len(specs) != 1 {
		t.Fatalf("got %d specs, want 1", len(specs))
	}
	spec := specs[0]
	if spec.NodeID != node.ID {
		t.Fatalf("node id = %d, want %d", spec.NodeID, node.ID)
	}
	if spec.Spec.Role != protocol.RoleRelay {
		t.Fatalf("role = %q, want relay", spec.Spec.Role)
	}
	if spec.Spec.ListenPort != 22001 || spec.Spec.Engine != protocol.EngineNative {
		t.Fatalf("unexpected spec: port=%d engine=%s", spec.Spec.ListenPort, spec.Spec.Engine)
	}
	if spec.Spec.SpeedLimitMbps != 50 {
		t.Fatalf("speed limit = %d, want inherited 50", spec.Spec.SpeedLimitMbps)
	}
	if len(spec.Spec.Targets) != 1 || spec.Spec.Targets[0].Address != "198.51.100.20:443" {
		t.Fatalf("unexpected targets: %+v", spec.Spec.Targets)
	}
}
