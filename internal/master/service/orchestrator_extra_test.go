package service

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"nexus-panel/internal/master/hub"
	"nexus-panel/internal/master/model"
	"nexus-panel/pkg/protocol"
)

func TestCompileRuleGraphMultiHopTunnel(t *testing.T) {
	db := newServiceTestDB(t)
	o := NewOrchestrator(db, hub.NewAgentHub(db))

	mkNode := func(name, ip, portRange string) model.Node {
		n := model.Node{
			Name: name, ServerIP: ip, ConnectIP: ip, PublicHost: ip,
			PortRange: portRange, SecretToken: strings.Repeat("a", 32),
		}
		if err := db.Create(&n).Error; err != nil {
			t.Fatalf("create node %s: %v", name, err)
		}
		return n
	}
	ingress := mkNode("ingress", "203.0.113.1", "23000-23050")
	hop0 := mkNode("hop0", "203.0.113.2", "23100-23150")
	hop1 := mkNode("hop1", "203.0.113.3", "23200-23250")
	egress := mkNode("egress", "203.0.113.4", "23300-23350")

	user := model.User{Email: "multi-owner@svc.test", PasswordHash: "x", Role: "user", Status: "active", SpeedMbps: 100, MaxRules: 10}
	if err := db.Create(&user).Error; err != nil {
		t.Fatalf("create user: %v", err)
	}

	line := model.TunnelLine{
		Name: "multi-hop-line", Type: "encrypt", IngressNodeID: ingress.ID,
		HopNodeIDs:    fmt.Sprintf("%d,%d", hop0.ID, hop1.ID),
		EgressNodeID:  egress.ID,
		EgressNodeIDs: fmt.Sprintf("%d:100", egress.ID),
		Transport:     "tls", LoadBalance: "round_robin", BillingMode: "two_way",
		RateMultiplier: 1.0, MaxPortCount: 50, Enabled: true,
	}
	if err := db.Create(&line).Error; err != nil {
		t.Fatalf("create line: %v", err)
	}

	targets, _ := json.Marshal([]protocol.TargetEndpoint{{Address: "198.51.100.20:443"}})
	rule := model.ForwardRule{
		UserID: user.ID, Name: "multi-hop-rule", Mode: "tunnel", IngressNodeID: ingress.ID,
		TunnelLineID: line.ID, Engine: protocol.EngineNative, Protocol: "tcp",
		ListenPort: 23001, TargetsJSON: string(targets), LoadBalance: "round_robin", Enabled: true,
	}
	if err := db.Create(&rule).Error; err != nil {
		t.Fatalf("create rule: %v", err)
	}

	specs, err := o.CompileRuleGraph(&rule)
	if err != nil {
		t.Fatalf("CompileRuleGraph: %v", err)
	}
	if len(specs) != 4 {
		t.Fatalf("got %d specs, want 4 (egress, hop_1, hop_0, ingress)", len(specs))
	}
	wantNodes := []uint64{egress.ID, hop1.ID, hop0.ID, ingress.ID}
	wantRoles := []protocol.RuleRole{protocol.RoleEgress, protocol.RoleHop(1), protocol.RoleHop(0), protocol.RoleIngress}
	for i := range wantNodes {
		if specs[i].NodeID != wantNodes[i] || specs[i].Spec.Role != wantRoles[i] {
			t.Fatalf("spec[%d] = node %d role %s; want node %d role %s", i, specs[i].NodeID, specs[i].Spec.Role, wantNodes[i], wantRoles[i])
		}
	}

	// Every spec got a distinct listen port inside its own node range.
	ranges := map[uint64][2]int{
		egress.ID: {23300, 23350}, hop1.ID: {23200, 23250},
		hop0.ID: {23100, 23150}, ingress.ID: {23000, 23050},
	}
	for _, s := range specs {
		r := ranges[s.NodeID]
		if s.Spec.ListenPort < r[0] || s.Spec.ListenPort > r[1] {
			t.Fatalf("node %d port %d out of range %d-%d", s.NodeID, s.Spec.ListenPort, r[0], r[1])
		}
		if s.Spec.Tunnel == nil || s.Spec.Tunnel.SecretKey == "" {
			t.Fatalf("node %d spec missing tunnel config", s.NodeID)
		}
	}
	if specs[0].Spec.ListenPort != rule.RelayPort || specs[0].NodeID != rule.RelayNodeID {
		t.Fatalf("relay port/node mismatch: spec=%d/%d rule=%d/%d", specs[0].Spec.ListenPort, specs[0].NodeID, rule.RelayPort, rule.RelayNodeID)
	}
	if rule.TunnelSecret == "" {
		t.Fatal("tunnel secret was not generated")
	}

	// Egress keeps the real targets.
	if len(specs[0].Spec.Targets) != 1 || specs[0].Spec.Targets[0].Address != "198.51.100.20:443" {
		t.Fatalf("egress targets wrong: %+v", specs[0].Spec.Targets)
	}

	// Chain check: hop_1 -> egress port, hop_0 -> hop_1 port, ingress -> hop_0 port.
	if addr := specs[1].Spec.Targets[0].Address; !strings.HasSuffix(addr, fmt.Sprintf(":%d", specs[0].Spec.ListenPort)) {
		t.Fatalf("hop_1 target %q does not point at egress port %d", addr, specs[0].Spec.ListenPort)
	}
	if addr := specs[2].Spec.Targets[0].Address; !strings.HasSuffix(addr, fmt.Sprintf(":%d", specs[1].Spec.ListenPort)) {
		t.Fatalf("hop_0 target %q does not point at hop_1 port %d", addr, specs[1].Spec.ListenPort)
	}
	if addr := specs[3].Spec.Targets[0].Address; !strings.HasSuffix(addr, fmt.Sprintf(":%d", specs[2].Spec.ListenPort)) {
		t.Fatalf("ingress target %q does not point at hop_0 port %d", addr, specs[2].Spec.ListenPort)
	}
}

func TestCompileRuleGraphMultiHopCycleRejectedAtTunnelValidation(t *testing.T) {
	// ParseHopNodeIDs must reject duplicate hop ids; guard at model parsing layer.
	if ids, err := model.ParseHopNodeIDs("1,1"); err == nil {
		t.Fatalf("expected duplicate hop ids to be rejected, got %v", ids)
	}
}

func TestCompileRuleGraphFailsWhenAllEgressQuotaExhausted(t *testing.T) {
	db := newServiceTestDB(t)
	o := NewOrchestrator(db, hub.NewAgentHub(db))

	ingress := model.Node{Name: "inq", ServerIP: "203.0.113.11", ConnectIP: "203.0.113.11", PublicHost: "203.0.113.11", PortRange: "23400-23450", SecretToken: strings.Repeat("b", 32)}
	egress := model.Node{Name: "egq", ServerIP: "203.0.113.12", ConnectIP: "203.0.113.12", PublicHost: "203.0.113.12", PortRange: "23500-23550", SecretToken: strings.Repeat("c", 32), QuotaBytes: 100, UsedBytes: 100}
	if err := db.Create(&ingress).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&egress).Error; err != nil {
		t.Fatal(err)
	}
	user := model.User{Email: "quota-owner@svc.test", PasswordHash: "x", Role: "user", Status: "active", MaxRules: 10}
	if err := db.Create(&user).Error; err != nil {
		t.Fatal(err)
	}
	line := model.TunnelLine{
		Name: "quota-line", Type: "encrypt", IngressNodeID: ingress.ID,
		EgressNodeID: egress.ID, EgressNodeIDs: fmt.Sprintf("%d:100", egress.ID),
		Transport: "tls", Enabled: true,
	}
	if err := db.Create(&line).Error; err != nil {
		t.Fatal(err)
	}
	targets, _ := json.Marshal([]protocol.TargetEndpoint{{Address: "198.51.100.30:80"}})
	rule := model.ForwardRule{
		UserID: user.ID, Name: "quota-rule", Mode: "tunnel", IngressNodeID: ingress.ID,
		TunnelLineID: line.ID, Engine: protocol.EngineNative, Protocol: "tcp",
		ListenPort: 23401, TargetsJSON: string(targets), Enabled: true,
	}
	if err := db.Create(&rule).Error; err != nil {
		t.Fatal(err)
	}
	if _, err := o.CompileRuleGraph(&rule); err == nil || !strings.Contains(err.Error(), "quota") {
		t.Fatalf("expected quota error, got %v", err)
	}
}

func TestAllocateIngressPortForRuleSharedDomains(t *testing.T) {
	db := newServiceTestDB(t)
	o := NewOrchestrator(db, hub.NewAgentHub(db))

	node := model.Node{Name: "sni-node", ServerIP: "203.0.113.21", ConnectIP: "203.0.113.21", PublicHost: "203.0.113.21", PortRange: "23600-23650", SecretToken: strings.Repeat("d", 32)}
	if err := db.Create(&node).Error; err != nil {
		t.Fatal(err)
	}

	mkRule := func(name string, port int, domains string) model.ForwardRule {
		r := model.ForwardRule{
			UserID: 1, Name: name, Mode: "direct", IngressNodeID: node.ID,
			Engine: protocol.EngineNative, Protocol: "tcp", ListenPort: port,
			TargetsJSON: `[{"address":"198.51.100.40:443"}]`, MatchDomains: domains, Enabled: true,
		}
		if err := db.Create(&r).Error; err != nil {
			t.Fatalf("create rule %s: %v", name, err)
		}
		return r
	}

	mkRule("sni-a", 23601, "app.example.com")

	// A second, non-overlapping domain may share the same port.
	port, normalized, err := o.AllocateIngressPortForRule(node.ID, 23601, "other.example.com", 0)
	if err != nil {
		t.Fatalf("allocate shared port: %v", err)
	}
	if port != 23601 || normalized != "other.example.com" {
		t.Fatalf("got port=%d domains=%q", port, normalized)
	}

	// Same domain again conflicts.
	if _, _, err := o.AllocateIngressPortForRule(node.ID, 23601, "app.example.com", 0); err == nil {
		t.Fatal("duplicate domain must conflict on the shared port")
	}
	// Wildcard covering an existing domain also conflicts.
	if _, _, err := o.AllocateIngressPortForRule(node.ID, 23601, "*.example.com", 0); err == nil {
		t.Fatal("wildcard overlapping an existing domain must conflict")
	}

	// A rule with an exclusive (non-SNI) assignment blocks sharing the port with another rule.
	mkRule("exclusive", 23602, "")
	if _, _, err := o.AllocateIngressPortForRule(node.ID, 23602, "sni2.example.com", 0); err == nil {
		t.Fatal("port occupied by an exclusive rule must reject shared-domain requests")
	}
}
