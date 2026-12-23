package protocol

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

const testSecret = "0123456789abcdef0123456789abcdef"

func TestSignAndVerifyEnvelope(t *testing.T) {
	env, err := SignEnvelope(MsgAgentHeartbeat, map[string]any{"node_id": 7, "cpu": 12.5}, testSecret)
	if err != nil {
		t.Fatalf("SignEnvelope: %v", err)
	}
	raw, err := json.Marshal(env)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}

	guard := NewReplayGuard()
	parsed, payload, err := VerifyEnvelope(raw, testSecret, guard)
	if err != nil {
		t.Fatalf("VerifyEnvelope(valid): %v", err)
	}
	if parsed.Type != MsgAgentHeartbeat {
		t.Fatalf("type = %q, want %q", parsed.Type, MsgAgentHeartbeat)
	}
	if !strings.Contains(string(payload), `"node_id":7`) {
		t.Fatalf("payload missing node_id: %s", payload)
	}

	// Same envelope replayed must be rejected by the replay guard.
	if _, _, err := VerifyEnvelope(raw, testSecret, guard); err == nil || !strings.Contains(err.Error(), "replay") {
		t.Fatalf("replay not rejected: %v", err)
	}

	// Tampered payload must fail the HMAC check.
	tampered := strings.Replace(string(raw), `"node_id":7`, `"node_id":8`, 1)
	if tampered == string(raw) {
		t.Fatal("test setup: tamper replacement did not apply")
	}
	if _, _, err := VerifyEnvelope([]byte(tampered), testSecret, NewReplayGuard()); err == nil || !strings.Contains(err.Error(), "HMAC") {
		t.Fatalf("tampered envelope not rejected: %v", err)
	}

	// Wrong secret must fail.
	if _, _, err := VerifyEnvelope(raw, strings.Repeat("x", 32), NewReplayGuard()); err == nil || !strings.Contains(err.Error(), "HMAC") {
		t.Fatalf("wrong-secret envelope not rejected: %v", err)
	}
}

func TestVerifyEnvelopeRejectsStaleTimestamp(t *testing.T) {
	ts := time.Now().Add(-2 * time.Minute).Unix()
	nonce := GenerateNonce()
	payload := json.RawMessage(`{"node_id":1}`)
	raw, _ := json.Marshal(struct {
		Type      MessageType     `json:"type"`
		Timestamp int64           `json:"timestamp"`
		Nonce     string          `json:"nonce"`
		Signature string          `json:"signature"`
		Payload   json.RawMessage `json:"payload"`
	}{
		Type:      MsgAgentHeartbeat,
		Timestamp: ts,
		Nonce:     nonce,
		Signature: computeHMAC(MsgAgentHeartbeat, ts, nonce, payload, testSecret),
		Payload:   payload,
	})
	if _, _, err := VerifyEnvelope(raw, testSecret, NewReplayGuard()); err == nil || !strings.Contains(err.Error(), "timestamp") {
		t.Fatalf("stale envelope not rejected: %v", err)
	}
}

func TestVerifyEnvelopeRejectsMissingSecurityFields(t *testing.T) {
	raw := []byte(`{"type":"agent.heartbeat","timestamp":` + jsonInt(time.Now().Unix()) + `,"payload":{}}`)
	if _, _, err := VerifyEnvelope(raw, testSecret, nil); err == nil {
		t.Fatal("envelope without nonce/signature must be rejected")
	}
}

func TestHandshakeAuth(t *testing.T) {
	ts := time.Now().Unix()
	nonce := GenerateNonce()
	sig := ComputeHandshakeAuth(42, ts, nonce, testSecret)

	if err := VerifyHandshakeAuth(42, ts, nonce, sig, testSecret); err != nil {
		t.Fatalf("valid handshake rejected: %v", err)
	}
	if err := VerifyHandshakeAuth(43, ts, nonce, sig, testSecret); err == nil {
		t.Fatal("handshake for different node id must be rejected")
	}
	if err := VerifyHandshakeAuth(42, ts-3600, nonce, sig, testSecret); err == nil {
		t.Fatal("expired handshake must be rejected")
	}
	if err := VerifyHandshakeAuth(42, ts, "short", sig, testSecret); err == nil {
		t.Fatal("too-short nonce must be rejected")
	}
	if err := VerifyHandshakeAuth(42, ts, nonce, sig, strings.Repeat("y", 32)); err == nil {
		t.Fatal("handshake with wrong secret must be rejected")
	}
}

func TestReplayGuardDedupesNonces(t *testing.T) {
	g := NewReplayGuard()
	now := time.Now().Unix()
	if !g.Accept("nonce-a", now) {
		t.Fatal("first Accept should succeed")
	}
	if g.Accept("nonce-a", now) {
		t.Fatal("duplicate nonce must be rejected")
	}
	if !g.Accept("nonce-b", now) {
		t.Fatal("distinct nonce should succeed")
	}
}

func TestRoleHelpers(t *testing.T) {
	for i := 0; i < 8; i++ {
		r := RoleHop(i)
		idx, ok := ParseHopRole(r)
		if !ok || idx != i {
			t.Fatalf("ParseHopRole(%q) = %d, %v", r, idx, ok)
		}
		if !IsTunnelRole(r) {
			t.Fatalf("%q should be a tunnel role", r)
		}
	}
	if _, ok := ParseHopRole("hop_8"); ok {
		t.Fatal("hop_8 out of range must be invalid")
	}
	if IsTunnelRole(RoleRelay) {
		t.Fatal("relay is not a tunnel role")
	}
	if !IsTunnelServerRole(RoleEgress) || !IsTunnelClientRole(RoleIngress) {
		t.Fatal("tunnel role classification wrong")
	}
}

func jsonInt(v int64) string {
	b, _ := json.Marshal(v)
	return string(b)
}
