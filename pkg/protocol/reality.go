package protocol

import (
	"crypto/ecdh"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
)

// RealityParams holds deterministic REALITY credentials derived from a rule's tunnel secret.
// Both Master (which stamps them into RuleSpecs) and Agents (which render xray configs) can
// derive identical values, so no extra database columns are needed for per-rule keys.
type RealityParams struct {
	PrivateKey string // X25519 private key, base64url without padding
	PublicKey  string // X25519 public key, base64url without padding
	ShortID    string // 8-byte hex short id
	UserID     string // VLESS user UUID
}

func derive32(secret, label string) []byte {
	h := sha256.Sum256([]byte("nexus-reality:" + label + ":" + secret))
	return h[:]
}

// DeriveRealityParams deterministically derives X25519 key pair, shortId and VLESS UUID from a tunnel secret.
func DeriveRealityParams(secret string) (RealityParams, error) {
	if secret == "" {
		return RealityParams{}, fmt.Errorf("tunnel secret is empty")
	}
	privBytes := derive32(secret, "x25519")
	// X25519 clamps internally; NewPrivateKey accepts any 32-byte slice.
	priv, err := ecdh.X25519().NewPrivateKey(privBytes)
	if err != nil {
		return RealityParams{}, err
	}
	pubB := priv.PublicKey().Bytes()
	short := hex.EncodeToString(derive32(secret, "shortid")[:8])
	u := derive32(secret, "uuid")[:16]
	u[6] = (u[6] & 0x0f) | 0x40 // version 4
	u[8] = (u[8] & 0x3f) | 0x80 // RFC 4122 variant
	uuid := fmt.Sprintf("%x-%x-%x-%x-%x", u[0:4], u[4:6], u[6:8], u[8:10], u[10:16])
	return RealityParams{
		PrivateKey: base64.RawURLEncoding.EncodeToString(privBytes),
		PublicKey:  base64.RawURLEncoding.EncodeToString(pubB),
		ShortID:    short,
		UserID:     uuid,
	}, nil
}
