package auth

import (
	"context"
	"crypto/rand"
	"errors"
	"io"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/titancore/titancore/internal/cache"
)

var (
	ErrInvalidToken = errors.New("invalid or expired token")
	ErrTokenRevoked = errors.New("token has been revoked")
)

// Claims defines the signed JWT payload for TitanCore admin sessions.
type Claims struct {
	AdminID    string `json:"aid"`
	Username   string `json:"usr"`
	IsSuper    bool   `json:"sup"`
	MFAPending bool   `json:"mfa_pending,omitempty"`
	jwt.RegisteredClaims
}

// JWTManager signs, verifies, and revokes JWT tokens.
type JWTManager struct {
	secret    []byte
	ephemeral bool
	cache     cache.Store
	ttl       time.Duration
}

// NewJWTManager creates a JWT manager; if rawSecret is empty/short, generates an ephemeral key and flags it.
func NewJWTManager(rawSecret string, cacheStore cache.Store, ttl time.Duration) (*JWTManager, error) {
	ephemeral := false
	var sec []byte
	if len(rawSecret) >= 32 {
		sec = []byte(rawSecret)
	} else {
		ephemeral = true
		sec = make([]byte, 32)
		if _, err := io.ReadFull(rand.Reader, sec); err != nil {
			return nil, err
		}
	}
	if ttl <= 0 {
		ttl = 12 * time.Hour
	}
	return &JWTManager{
		secret:    sec,
		ephemeral: ephemeral,
		cache:     cacheStore,
		ttl:       ttl,
	}, nil
}

// IsEphemeral reports whether a temporary dev JWT secret is in use.
func (m *JWTManager) IsEphemeral() bool { return m.ephemeral }

// IssueSession issues a full authenticated admin JWT.
func (m *JWTManager) IssueSession(adminID uuid.UUID, username string, isSuper bool) (string, time.Time, error) {
	now := time.Now().UTC()
	exp := now.Add(m.ttl)
	claims := Claims{
		AdminID:  adminID.String(),
		Username: username,
		IsSuper:  isSuper,
		RegisteredClaims: jwt.RegisteredClaims{
			ID:        uuid.NewString(),
			Subject:   adminID.String(),
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(exp),
			Issuer:    "titancore",
		},
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	signed, err := tok.SignedString(m.secret)
	return signed, exp, err
}

// IssueMFAPending issues a short-lived (5m) token valid only for completing TOTP 2FA.
func (m *JWTManager) IssueMFAPending(adminID uuid.UUID, username string, isSuper bool) (string, error) {
	now := time.Now().UTC()
	claims := Claims{
		AdminID:    adminID.String(),
		Username:   username,
		IsSuper:    isSuper,
		MFAPending: true,
		RegisteredClaims: jwt.RegisteredClaims{
			ID:        uuid.NewString(),
			Subject:   adminID.String(),
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(5 * time.Minute)),
			Issuer:    "titancore",
		},
	}
	return jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(m.secret)
}

// Verify parses and validates a JWT signature, expiry, and revocation status.
func (m *JWTManager) Verify(ctx context.Context, raw string) (*Claims, error) {
	tok, err := jwt.ParseWithClaims(raw, &Claims{}, func(t *jwt.Token) (any, error) {
		if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, ErrInvalidToken
		}
		return m.secret, nil
	})
	if err != nil || !tok.Valid {
		return nil, ErrInvalidToken
	}
	claims, ok := tok.Claims.(*Claims)
	if !ok {
		return nil, ErrInvalidToken
	}
	if m.cache != nil && claims.ID != "" {
		if _, err := m.cache.Get(ctx, "jwt:revoked:"+claims.ID); err == nil {
			return nil, ErrTokenRevoked
		}
	}
	return claims, nil
}

// Revoke marks a token's JTI as revoked in the cache until its expiration time.
func (m *JWTManager) Revoke(ctx context.Context, claims *Claims) error {
	if m.cache == nil || claims == nil || claims.ID == "" {
		return nil
	}
	ttl := m.ttl
	if claims.ExpiresAt != nil {
		if rem := time.Until(claims.ExpiresAt.Time); rem > 0 {
			ttl = rem
		}
	}
	return m.cache.Set(ctx, "jwt:revoked:"+claims.ID, "1", ttl)
}
