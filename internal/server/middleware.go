package server

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"strings"

	"github.com/google/uuid"
	"github.com/titancore/titancore/internal/auth"
	"github.com/titancore/titancore/internal/crypto"
	"github.com/titancore/titancore/internal/db"
	"github.com/titancore/titancore/internal/rbac"
)

type ctxKey string

const (
	ctxAdminKey ctxKey = "auth_admin"
	ctxPermsKey ctxKey = "auth_perms"
	ctxClaimKey ctxKey = "auth_claims"
)

func actorFromContext(ctx context.Context) (*db.Admin, []string, *auth.Claims) {
	a, _ := ctx.Value(ctxAdminKey).(*db.Admin)
	p, _ := ctx.Value(ctxPermsKey).([]string)
	c, _ := ctx.Value(ctxClaimKey).(*auth.Claims)
	return a, p, c
}

// securityHeadersMiddleware applies baseline HTTP hardening headers.
func securityHeadersMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
		next.ServeHTTP(w, r)
	})
}

// secretPanelPathMiddleware hides the admin panel and API behind a configurable secret path.
// Requests outside the configured prefix return 404 Not Found (except /healthz, /sub/, ACME, and static assets).
func (s *Server) secretPanelPathMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		if p == "/healthz" ||
			strings.HasPrefix(p, "/internal/v1/portal/") ||
			strings.HasPrefix(p, "/.well-known/acme-challenge/") ||
			(s.portalProxy != nil && strings.HasPrefix(p, "/sub/")) ||
			(s.webDir != "" && (strings.HasPrefix(p, "/assets/") || p == "/icon.svg" || p == "/manifest.webmanifest" || p == "/favicon.ico")) {
			next.ServeHTTP(w, r)
			return
		}
		sec := s.auth.CurrentSecuritySettings(r.Context())
		prefix := sec.PanelPath
		if prefix == "" || prefix == "/" {
			next.ServeHTTP(w, r)
			return
		}
		if p == prefix || strings.HasPrefix(p, prefix+"/") {
			trimmed := strings.TrimPrefix(p, prefix)
			if trimmed == "" {
				trimmed = "/"
			}
			r2 := r.Clone(r.Context())
			r2.URL.Path = trimmed
			r2.URL.RawPath = ""
			next.ServeHTTP(w, r2)
			return
		}
		http.NotFound(w, r)
	})
}

// requireAuth authenticates either a Bearer JWT or a scoped `tc_...` X-API-Key.
func (s *Server) requireAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		var admin *db.Admin
		var claims *auth.Claims

		authHeader := strings.TrimSpace(r.Header.Get("Authorization"))
		apiKeyHeader := strings.TrimSpace(r.Header.Get("X-API-Key"))
		if authHeader == "" && strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
			if qTok := strings.TrimSpace(r.URL.Query().Get("token")); qTok != "" {
				authHeader = "Bearer " + qTok
			}
		}

		if strings.HasPrefix(strings.ToLower(authHeader), "bearer ") {
			token := strings.TrimSpace(authHeader[7:])
			if strings.HasPrefix(token, "tc_") {
				apiKeyHeader = token
			} else {
				c, err := s.auth.JWT().Verify(ctx, token)
				if err != nil || c.MFAPending {
					writeError(w, http.StatusUnauthorized, "invalid or expired session token")
					return
				}
				id, err := uuid.Parse(c.AdminID)
				if err != nil {
					writeError(w, http.StatusUnauthorized, "invalid session subject")
					return
				}
				a, err := s.store.GetAdminByID(ctx, id)
				if err != nil || !a.IsActive {
					writeError(w, http.StatusUnauthorized, "account disabled or not found")
					return
				}
				admin = a
				claims = c
			}
		}

		if admin == nil && apiKeyHeader != "" {
			hash := crypto.HashSHA256Hex(apiKeyHeader)
			ak, err := s.store.GetAPIKeyByHash(ctx, hash)
			if err != nil || ak.RevokedAt != nil {
				writeError(w, http.StatusUnauthorized, "invalid or revoked API key")
				return
			}
			if ak.ExpiresAt != nil && ak.ExpiresAt.Before(nowUTC()) {
				writeError(w, http.StatusUnauthorized, "API key expired")
				return
			}
			a, err := s.store.GetAdminByID(ctx, ak.AdminID)
			if err != nil || !a.IsActive {
				writeError(w, http.StatusUnauthorized, "API key owner inactive")
				return
			}
			_ = s.store.TouchAPIKey(ctx, ak.ID)
			admin = a
		}

		if admin == nil {
			writeError(w, http.StatusUnauthorized, "authentication required")
			return
		}

		perms := s.auth.EffectivePermissions(ctx, admin)
		ctx = context.WithValue(ctx, ctxAdminKey, admin)
		ctx = context.WithValue(ctx, ctxPermsKey, perms)
		ctx = context.WithValue(ctx, ctxClaimKey, claims)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func (s *Server) requirePermission(perm string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			actor, perms, _ := actorFromContext(r.Context())
			if actor == nil {
				writeError(w, http.StatusUnauthorized, "authentication required")
				return
			}
			if !actor.IsSuper && !rbac.HasPermission(perms, perm) {
				writeError(w, http.StatusForbidden, "missing permission: "+perm)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

func (s *Server) requireSuperAdmin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		actor, _, _ := actorFromContext(r.Context())
		if actor == nil || !actor.IsSuper {
			writeError(w, http.StatusForbidden, "super admin access required")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func clientIP(r *http.Request) string {
	if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
		if parts := strings.Split(xff, ","); len(parts) > 0 {
			return strings.TrimSpace(parts[0])
		}
	}
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err == nil && host != "" {
		return host
	}
	return r.RemoteAddr
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func decodeJSON(r *http.Request, dst any) error {
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 1<<20))
	return dec.Decode(dst)
}
