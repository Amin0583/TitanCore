package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// ResolveKey derives a 32-byte AES-256 key from raw config input or generates an ephemeral dev key.
// The returned boolean is true when an ephemeral key was generated (not suitable for production).
func ResolveKey(raw string) ([]byte, bool, error) {
	if raw == "" {
		k := make([]byte, 32)
		if _, err := io.ReadFull(rand.Reader, k); err != nil {
			return nil, true, err
		}
		return k, true, nil
	}
	if b, err := hex.DecodeString(raw); err == nil && len(b) == 32 {
		return b, false, nil
	}
	if b, err := base64.StdEncoding.DecodeString(raw); err == nil && len(b) == 32 {
		return b, false, nil
	}
	if b, err := base64.RawURLEncoding.DecodeString(raw); err == nil && len(b) == 32 {
		return b, false, nil
	}
	if len(raw) < 16 {
		return nil, true, errors.New("master key must be at least 16 chars or 32-byte hex/base64")
	}
	sum := sha256.Sum256([]byte(raw))
	return sum[:], len(raw) < 32, nil
}

// EncryptString encrypts plaintext with AES-256-GCM and encodes nonce+ciphertext as base64url.
func EncryptString(key []byte, plaintext string) (string, error) {
	if plaintext == "" {
		return "", nil
	}
	if len(key) != 32 {
		return "", errors.New("encryption key must be 32 bytes")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	sealed := gcm.Seal(nonce, nonce, []byte(plaintext), nil)
	return base64.RawURLEncoding.EncodeToString(sealed), nil
}

// DecryptString decrypts a base64url AES-256-GCM payload.
func DecryptString(key []byte, encoded string) (string, error) {
	if encoded == "" {
		return "", nil
	}
	if len(key) != 32 {
		return "", errors.New("decryption key must be 32 bytes")
	}
	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	ns := gcm.NonceSize()
	if len(raw) < ns {
		return "", errors.New("ciphertext too short")
	}
	plain, err := gcm.Open(nil, raw[:ns], raw[ns:], nil)
	if err != nil {
		return "", err
	}
	return string(plain), nil
}

// HashSHA256Hex returns the lowercase SHA-256 hex digest of an input string.
func HashSHA256Hex(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

// GenerateAPIKey generates a scoped API key with `tc_` prefix, short lookup prefix, and SHA-256 hash.
func GenerateAPIKey() (fullKey, prefix, hash string, err error) {
	buf := make([]byte, 24)
	if _, err = io.ReadFull(rand.Reader, buf); err != nil {
		return "", "", "", err
	}
	token := hex.EncodeToString(buf)
	fullKey = "tc_" + token
	prefix = fullKey[:11]
	hash = HashSHA256Hex(fullKey)
	return fullKey, prefix, hash, nil
}

// WriteSecretFile writes sensitive key material with strict 0600 permissions.
func WriteSecretFile(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("mkdir %s: %w", dir, err)
	}
	return os.WriteFile(path, data, 0o600)
}
