package engine

import (
	"context"
	"fmt"
	"io"
	"net"
	"testing"
	"time"

	"nexus-panel/internal/agent/security"
	"nexus-panel/pkg/protocol"
)

// startStreamServer accepts connections and blasts `total` bytes of deterministic payload to each client,
// then closes. Used to measure download throughput through a forwarding chain.
func startStreamServer(tb testing.TB, total int64) string {
	tb.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() { _ = ln.Close() })
	go func() {
		buf := make([]byte, 64*1024)
		for i := range buf {
			buf[i] = byte(i)
		}
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				remaining := total
				for remaining > 0 {
					n := int64(len(buf))
					if n > remaining {
						n = remaining
					}
					if _, err := conn.Write(buf[:n]); err != nil {
						return
					}
					remaining -= n
				}
				if tc, ok := conn.(*net.TCPConn); ok {
					_ = tc.CloseWrite()
				}
			}(c)
		}
	}()
	return ln.Addr().String()
}

func drainDownload(b *testing.B, addr string, total int64) {
	b.Helper()
	c, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		b.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(30 * time.Second))
	n, err := io.Copy(io.Discard, c)
	if err != nil {
		b.Fatal(err)
	}
	if n != total {
		b.Fatalf("got %d bytes, want %d", n, total)
	}
}

const benchBytes = 8 << 20 // 8 MiB per iteration

func benchFreePort(tb testing.TB) int {
	tb.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		tb.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func newBenchRelay(b *testing.B, target string) string {
	b.Helper()
	eng := NewNativeEngine(testPolicy, nil)
	b.Cleanup(func() { _ = eng.Close() })
	port := benchFreePort(b)
	if err := eng.ApplyRule(context.Background(), protocol.RuleSpec{
		RuleID: 900, Role: protocol.RoleRelay, Engine: protocol.EngineNative, Protocol: "tcp",
		ListenHost: "127.0.0.1", ListenPort: port,
		Targets: []protocol.TargetEndpoint{{Address: target}},
	}); err != nil {
		b.Fatal(err)
	}
	return fmt.Sprintf("127.0.0.1:%d", port)
}

func newBenchTunnel(b *testing.B, target string, configure func(tc *protocol.TunnelConfig)) string {
	b.Helper()
	cert, err := security.LoadOrCreateTunnelCert(b.TempDir())
	if err != nil {
		b.Fatal(err)
	}
	egress := NewNativeEngine(testPolicy, cert)
	ingress := NewNativeEngine(testPolicy, nil)
	b.Cleanup(func() { egress.Close(); ingress.Close() })

	const secret = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	egPort, inPort := benchFreePort(b), benchFreePort(b)

	egTunnel := &protocol.TunnelConfig{Transport: "tls", SecretKey: secret}
	inTunnel := &protocol.TunnelConfig{Transport: "tls", SecretKey: secret, CertPEM: cert.CertPEM}
	if configure != nil {
		configure(egTunnel)
		configure(inTunnel)
		inTunnel.CertPEM = cert.CertPEM
	}
	ctx := context.Background()
	if err := egress.ApplyRule(ctx, protocol.RuleSpec{
		RuleID: 901, Role: protocol.RoleEgress, Engine: protocol.EngineNative, Protocol: "tcp",
		ListenHost: "127.0.0.1", ListenPort: egPort,
		Targets: []protocol.TargetEndpoint{{Address: target}},
		Tunnel:  egTunnel,
	}); err != nil {
		b.Fatal(err)
	}
	if err := ingress.ApplyRule(ctx, protocol.RuleSpec{
		RuleID: 901, Role: protocol.RoleIngress, Engine: protocol.EngineNative, Protocol: "tcp",
		ListenHost: "127.0.0.1", ListenPort: inPort,
		Targets: []protocol.TargetEndpoint{{Address: fmt.Sprintf("127.0.0.1:%d", egPort)}},
		Tunnel:  inTunnel,
	}); err != nil {
		b.Fatal(err)
	}
	return fmt.Sprintf("127.0.0.1:%d", inPort)
}

// BenchmarkNativeRelayDirect is the plain-TCP baseline (no encryption).
func BenchmarkNativeRelayDirect(b *testing.B) {
	addr := newBenchRelay(b, startStreamServer(b, benchBytes))
	b.SetBytes(benchBytes)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		drainDownload(b, addr, benchBytes)
	}
}

// BenchmarkNativeTunnelTLS is a single-hop TLS tunnel (ECDSA P-256 pinned cert, TLS 1.2+, HMAC-SHA256 auth header).
func BenchmarkNativeTunnelTLS(b *testing.B) {
	addr := newBenchTunnel(b, startStreamServer(b, benchBytes), nil)
	b.SetBytes(benchBytes)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		drainDownload(b, addr, benchBytes)
	}
}

// BenchmarkNativeTunnelTLSMux is the same single-hop tunnel over the persistent multiplexed trunk pool.
func BenchmarkNativeTunnelTLSMux(b *testing.B) {
	addr := newBenchTunnel(b, startStreamServer(b, benchBytes), func(tc *protocol.TunnelConfig) {
		tc.EnableMux = true
	})
	b.SetBytes(benchBytes)
	b.ReportAllocs()
	b.ResetTimer()
	// Warm the trunk once so the measurement reflects established-pool throughput.
	drainDownload(b, addr, benchBytes)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		drainDownload(b, addr, benchBytes)
	}
}

// BenchmarkNativeTunnelTLSBond4 is a single stream striped over 4 parallel TLS links.
func BenchmarkNativeTunnelTLSBond4(b *testing.B) {
	addr := newBenchTunnel(b, startStreamServer(b, benchBytes), func(tc *protocol.TunnelConfig) {
		tc.EnableBonding = true
		tc.BondLinks = 4
	})
	b.SetBytes(benchBytes)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		drainDownload(b, addr, benchBytes)
	}
}
