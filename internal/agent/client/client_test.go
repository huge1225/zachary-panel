package client

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"nexus-panel/internal/agent/engine"
	"nexus-panel/pkg/protocol"
)

// TestConnectAndServeSignsHandshakeAndRegister checks the AgentClient end of the control-channel protocol:
// the HTTP upgrade headers carry a valid HMAC handshake signature, and the first WebSocket frame is a signed
// agent.register envelope accepted by the Master's verification path.
func TestConnectAndServeSignsHandshakeAndRegister(t *testing.T) {
	const (
		nodeID = uint64(7)
		token  = "clienttest0123456789abcdef01234567"
	)

	var handshakeOK, registerOK atomic.Bool
	done := make(chan struct{}, 1)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, _ := strconv.ParseUint(r.Header.Get("X-Node-ID"), 10, 64)
		ts, _ := strconv.ParseInt(r.Header.Get("X-Auth-Timestamp"), 10, 64)
		nonce := r.Header.Get("X-Auth-Nonce")
		sig := r.Header.Get("X-Auth-Signature")
		if err := protocol.VerifyHandshakeAuth(id, ts, nonce, sig, token); err != nil {
			t.Errorf("handshake verification failed: %v", err)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		handshakeOK.Store(true)

		up := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
		conn, err := up.Upgrade(w, r, nil)
		if err != nil {
			t.Errorf("upgrade: %v", err)
			return
		}
		defer conn.Close()
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))

		_, raw, err := conn.ReadMessage()
		if err != nil {
			t.Errorf("read register: %v", err)
			return
		}
		env, payload, err := protocol.VerifyEnvelope(raw, token, protocol.NewReplayGuard())
		if err != nil {
			t.Errorf("register envelope verification failed: %v", err)
			return
		}
		if env.Type != protocol.MsgAgentRegister {
			t.Errorf("first frame type = %q, want %q", env.Type, protocol.MsgAgentRegister)
			return
		}
		var reg protocol.AgentRegisterPayload
		if err := json.Unmarshal(payload, &reg); err != nil || reg.NodeID != nodeID || reg.AgentVersion == "" {
			t.Errorf("bad register payload: %s (err=%v)", payload, err)
			return
		}
		registerOK.Store(true)

		// Keep the socket alive briefly so the client's read loop is stable, then cut it.
		time.Sleep(150 * time.Millisecond)
		_ = conn.WriteMessage(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""))
		done <- struct{}{}
	}))
	defer srv.Close()

	mgr, err := engine.NewManager(t.TempDir())
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http")
	c := NewAgentClient(Config{
		MasterURL: wsURL, NodeID: nodeID, SecretToken: token,
		ReportInterval: time.Hour,
	}, mgr)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = c.connectAndServe(ctx)

	<-done
	if !handshakeOK.Load() {
		t.Fatal("server never verified a valid handshake signature")
	}
	if !registerOK.Load() {
		t.Fatal("server never verified a signed agent.register frame")
	}
}
