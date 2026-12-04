package crypto

import (
	"strings"
	"testing"
)

func TestEncryptDecryptAESGCM(t *testing.T) {
	key, ephemeral, err := ResolveKey("")
	if err != nil || !ephemeral || len(key) != 32 {
		t.Fatalf("unexpected ResolveKey result: len=%d eph=%v err=%v", len(key), ephemeral, err)
	}

	secret := "JBSWY3DPEHPK3PXP"
	enc, err := EncryptString(key, secret)
	if err != nil {
		t.Fatalf("EncryptString failed: %v", err)
	}
	if enc == secret || enc == "" {
		t.Fatalf("expected encrypted output, got %q", enc)
	}
	dec, err := DecryptString(key, enc)
	if err != nil {
		t.Fatalf("DecryptString failed: %v", err)
	}
	if dec != secret {
		t.Fatalf("expected %q, got %q", secret, dec)
	}
}

func TestGenerateAPIKey(t *testing.T) {
	full, prefix, hash, err := GenerateAPIKey()
	if err != nil {
		t.Fatalf("GenerateAPIKey failed: %v", err)
	}
	if !strings.HasPrefix(full, "tc_") || !strings.HasPrefix(full, prefix) {
		t.Fatalf("unexpected api key format: full=%q prefix=%q", full, prefix)
	}
	if hash != HashSHA256Hex(full) {
		t.Fatalf("hash mismatch")
	}
}
