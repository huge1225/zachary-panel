package protocol

import (
	"crypto/ecdh"
	"encoding/base64"
	"regexp"
	"testing"
)

func TestDeriveRealityParams(t *testing.T) {
	const secret = "0123456789abcdef0123456789abcdef"
	a, err := DeriveRealityParams(secret)
	if err != nil {
		t.Fatalf("DeriveRealityParams: %v", err)
	}
	b, err := DeriveRealityParams(secret)
	if err != nil {
		t.Fatalf("DeriveRealityParams(again): %v", err)
	}
	if a != b {
		t.Fatalf("derivation not deterministic: %+v vs %+v", a, b)
	}
	// Private key must be a valid X25519 key whose public half matches PublicKey.
	privRaw, err := base64.RawURLEncoding.DecodeString(a.PrivateKey)
	if err != nil || len(privRaw) != 32 {
		t.Fatalf("private key not 32-byte base64url: %v len=%d", err, len(privRaw))
	}
	priv, err := ecdh.X25519().NewPrivateKey(privRaw)
	if err != nil {
		t.Fatalf("invalid x25519 private key: %v", err)
	}
	pubWant := base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes())
	if a.PublicKey != pubWant {
		t.Fatalf("public key mismatch: %s vs %s", a.PublicKey, pubWant)
	}
	v4 := regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	if !v4.MatchString(a.UserID) {
		t.Fatalf("user id is not a v4 UUID: %s", a.UserID)
	}
	if len(a.ShortID) != 16 {
		t.Fatalf("short id length = %d, want 16 hex chars", len(a.ShortID))
	}
	if _, err := DeriveRealityParams(""); err == nil {
		t.Fatal("empty secret must fail")
	}
}
