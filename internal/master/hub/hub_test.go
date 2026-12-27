package hub

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"

	"nexus-panel/internal/master/model"
	"nexus-panel/pkg/protocol"
)

const hubTestToken = "hubtest0123456789abcdef0123456789abcdef"

func newHubTestEnv(t *testing.T) (*AgentHub, *model.Node, *httptest.Server) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	db, err := model.InitDB("sqlite", filepath.Join(t.TempDir(), "hub_test.db"))
	if err != nil {
		t.Fatalf("InitDB: %v", err)
	}
	node := &model.Node{
		Name: "hub-test-node", ServerIP: "127.0.0.1", ConnectIP: "127.0.0.1",
		PublicHost: "127.0.0.1", PortRange: "21000-21100", SecretToken: hubTestToken,
	}
	if err := db.Create(node).Error; err != nil {
		t.Fatalf("create node: %v", err)
	}
	h := NewAgentHub(db)
	router := gin.New()
	router.GET("/ws", h.HandleAgentWS)
	srv := httptest.NewServer(router)
	t.Cleanup(srv.Close)
	// Close the SQLite pool explicitly before t.TempDir cleanup so WAL files cannot be recreated
	// mid-RemoveAll (which surfaces as a flaky "directory not empty" cleanup error in CI).
	t.Cleanup(func() {
		time.Sleep(50 * time.Millisecond)
		if sqlDB, err := db.DB(); err == nil {
			_ = sqlDB.Close()
		}
	})
	return h, node, srv
}

func wsURL(srv *httptest.Server) string {
	return "ws" + strings.TrimPrefix(srv.URL, "http") + "/ws"
}

func handshakeHeaders(nodeID uint64, token string) http.Header {
	ts := time.Now().Unix()
	nonce := protocol.GenerateNonce()
	hdr := http.Header{}
	hdr.Set("X-Node-ID", fmt.Sprintf("%d", nodeID))
	hdr.Set("X-Auth-Timestamp", fmt.Sprintf("%d", ts))
	hdr.Set("X-Auth-Nonce", nonce)
	hdr.Set("X-Auth-Signature", protocol.ComputeHandshakeAuth(nodeID, ts, nonce, token))
	return hdr
}

func TestHandleAgentWSRejectsMissingOrForgedHandshake(t *testing.T) {
	_, node, srv := newHubTestEnv(t)

	// No auth headers at all -> 401.
	_, resp, err := websocket.DefaultDialer.Dial(wsURL(srv), nil)
	if err == nil {
		t.Fatal("dial without headers should fail")
	}
	if resp == nil || resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %+v", resp)
	}

	// Correct node id but signature computed with a different token -> 401.
	_, resp, err = websocket.DefaultDialer.Dial(wsURL(srv), handshakeHeaders(node.ID, strings.Repeat("z", 32)))
	if err == nil {
		t.Fatal("dial with wrong token should fail")
	}
	if resp == nil || resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for bad signature, got %+v", resp)
	}
}

func TestHandleAgentWSValidHandshakeRegistersNode(t *testing.T) {
	h, node, srv := newHubTestEnv(t)
	srv.Config.WriteTimeout = 5 * time.Second

	online := make(chan uint64, 1)
	h.SetCallbacks(nil, func(id uint64) { online <- id })

	conn, resp, err := websocket.DefaultDialer.Dial(wsURL(srv), handshakeHeaders(node.ID, hubTestToken))
	if err != nil {
		t.Fatalf("valid handshake failed: %v (resp=%+v)", err, resp)
	}
	defer conn.Close()

	reg, err := protocol.SignEnvelope(protocol.MsgAgentRegister, protocol.AgentRegisterPayload{
		NodeID:           node.ID,
		AgentVersion:     "1.2.3-test",
		OS:               "linux",
		Arch:             "amd64",
		SupportedEngines: []protocol.EngineType{protocol.EngineNative},
	}, hubTestToken)
	if err != nil {
		t.Fatalf("sign register: %v", err)
	}
	raw, _ := json.Marshal(reg)
	if err := conn.WriteMessage(websocket.TextMessage, raw); err != nil {
		t.Fatalf("send register: %v", err)
	}

	deadline := time.Now().Add(3 * time.Second)
	for {
		if slicesContains(h.OnlineNodeIDs(), node.ID) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("node %d did not come online; sessions=%v", node.ID, h.OnlineNodeIDs())
		}
		time.Sleep(20 * time.Millisecond)
	}

	select {
	case id := <-online:
		if id != node.ID {
			t.Fatalf("onNodeOnline id = %d, want %d", id, node.ID)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("onNodeOnline callback was not invoked")
	}

	var stored model.Node
	if err := h.db.First(&stored, node.ID).Error; err != nil {
		t.Fatalf("reload node: %v", err)
	}
	if stored.Status != "online" {
		t.Fatalf("status = %q, want online", stored.Status)
	}
	if stored.AgentVersion != "1.2.3-test" {
		t.Fatalf("agent_version = %q", stored.AgentVersion)
	}
	if stored.SupportedEngines != "native" {
		t.Fatalf("supported_engines = %q", stored.SupportedEngines)
	}
}

func TestHandleAgentWSRejectsReplayedHandshakeNonce(t *testing.T) {
	_, node, srv := newHubTestEnv(t)
	headers := handshakeHeaders(node.ID, hubTestToken)

	conn, resp, err := websocket.DefaultDialer.Dial(wsURL(srv), headers)
	if err != nil {
		t.Fatalf("first handshake failed: %v (resp=%+v)", err, resp)
	}
	// Send the required register frame so the session is established, then keep it open.
	reg, _ := protocol.SignEnvelope(protocol.MsgAgentRegister, protocol.AgentRegisterPayload{NodeID: node.ID}, hubTestToken)
	raw, _ := json.Marshal(reg)
	_ = conn.WriteMessage(websocket.TextMessage, raw)
	defer conn.Close()
	time.Sleep(100 * time.Millisecond)

	// Reusing the exact same nonce/timestamp/signature must be rejected at upgrade time.
	_, resp2, err2 := websocket.DefaultDialer.Dial(wsURL(srv), headers)
	if err2 == nil {
		t.Fatal("replayed handshake should be rejected")
	}
	if resp2 == nil || resp2.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for replayed handshake, got %+v", resp2)
	}
}

func slicesContains(s []uint64, v uint64) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}
