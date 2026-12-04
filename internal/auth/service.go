package auth

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"log"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/titancore/titancore/internal/cache"
	"github.com/titancore/titancore/internal/config"
	"github.com/titancore/titancore/internal/crypto"
	"github.com/titancore/titancore/internal/db"
)

var (
	ErrInvalidCredentials = errors.New("invalid username or password")
	ErrAccountDisabled    = errors.New("account is disabled")
	ErrLockedOut          = errors.New("too many failed login attempts")
	ErrInvalidMFACode     = errors.New("invalid 2FA verification code")
)

// AllPermissions defines the full Phase 1+ RBAC permission catalog from SPEC.md §8.1.
var AllPermissions = []string{
	"menu.dashboard",
	"menu.users",
	"menu.nodes",
	"menu.routing",
	"menu.logs",
	"menu.admins",
	"menu.wallet",
	"menu.settings",
	"menu.api_keys",
	"users.create",
	"users.edit",
	"users.delete",
	"users.view_config",
	"users.reset_usage",
	"users.toggle_status",
	"users.fair_usage",
	"users.unlimited_quota",
	"users.unlimited_time",
	"admins.manage",
	"roles.manage",
	"settings.manage",
	"audit.view",
}

// Service coordinates authentication, MFA, passkeys, API keys, and initial system bootstrap.
type Service struct {
	store              db.Store
	cache              cache.Store
	cfg                config.Config
	masterKey          []byte
	masterKeyEphemeral bool
	jwt                *JWTManager
	brute              *BruteForceGuard
	passkeys           *PasskeyManager

	secMu    sync.RWMutex
	secCache *SecuritySettings
}

// NewService constructs the Auth service and initializes JWT, brute-force, and WebAuthn helpers.
func NewService(ctx context.Context, store db.Store, cacheStore cache.Store, cfg config.Config) (*Service, error) {
	masterKey, mkEph, err := crypto.ResolveKey(cfg.MasterKeyRaw)
	if err != nil {
		return nil, err
	}
	jwtMgr, err := NewJWTManager(cfg.JWTSecret, cacheStore, 12*time.Hour)
	if err != nil {
		return nil, err
	}
	pm, err := NewPasskeyManager(cfg.WebAuthnRPID, cfg.WebAuthnOrigins, store, cacheStore)
	if err != nil {
		return nil, err
	}
	svc := &Service{
		store:              store,
		cache:              cacheStore,
		cfg:                cfg,
		masterKey:          masterKey,
		masterKeyEphemeral: mkEph,
		jwt:                jwtMgr,
		brute:              NewBruteForceGuard(cacheStore, cfg.BruteMaxAttempts, time.Duration(cfg.BruteLockMinutes)*time.Minute),
		passkeys:           pm,
	}
	sec := LoadSecuritySettings(ctx, store, cfg)
	svc.secCache = &sec
	return svc, nil
}

// Bootstrap seeds default system roles and an initial Super Admin when the database is empty.
func (s *Service) Bootstrap(ctx context.Context) error {
	superRole, err := s.ensureRole(ctx, "Super Admin", "Full unrestricted platform access", AllPermissions, true)
	if err != nil {
		return err
	}
	_, _ = s.ensureRole(ctx, "Technical Manager", "Manage nodes, routing, and users", []string{
		"menu.dashboard", "menu.users", "menu.nodes", "menu.routing", "menu.logs",
		"users.create", "users.edit", "users.delete", "users.view_config", "users.reset_usage", "users.toggle_status", "audit.view",
	}, true)
	_, _ = s.ensureRole(ctx, "Reseller", "Create and manage tenant VPN users within guardrails", []string{
		"menu.dashboard", "menu.users", "menu.wallet", "menu.api_keys",
		"users.create", "users.edit", "users.view_config", "users.toggle_status",
	}, true)
	_, _ = s.ensureRole(ctx, "Support", "Inspect users, devices, and logs", []string{
		"menu.dashboard", "menu.users", "menu.logs", "users.view_config", "users.toggle_status",
	}, true)
	_, _ = s.ensureRole(ctx, "Read-Only Auditor", "View dashboard and audit logs only", []string{
		"menu.dashboard", "menu.logs", "audit.view",
	}, true)

	count, err := s.store.CountAdmins(ctx)
	if err != nil {
		return err
	}
	if count > 0 {
		return nil
	}

	initUser := s.cfg.InitUser
	if initUser == "" {
		initUser = "admin"
	}
	initPass := s.cfg.InitPass
	generated := false
	if initPass == "" {
		if s.cfg.DevInMemory {
			initPass = "admin"
		} else {
			buf := make([]byte, 12)
			_, _ = rand.Read(buf)
			initPass = "Tc!" + hex.EncodeToString(buf)
			generated = true
		}
	}
	var hash string
	if s.cfg.DevInMemory {
		hash, err = hashPasswordArgon2id(initPass)
	} else {
		hash, err = HashPassword(initPass)
	}
	if err != nil {
		return err
	}
	admin := &db.Admin{
		Username:     initUser,
		PasswordHash: hash,
		RoleID:       superRole.ID,
		IsSuper:      true,
		IsActive:     true,
	}
	if err := s.store.CreateAdmin(ctx, admin); err != nil {
		return err
	}
	if generated {
		log.Printf("[bootstrap] Created initial Super Admin %q with generated password: %s", initUser, initPass)
	} else {
		log.Printf("[bootstrap] Created initial Super Admin %q", initUser)
	}
	return nil
}

func (s *Service) ensureRole(ctx context.Context, name, desc string, perms []string, isSystem bool) (*db.Role, error) {
	if existing, err := s.store.GetRoleByName(ctx, name); err == nil {
		return existing, nil
	}
	r := &db.Role{
		Name:        name,
		Description: desc,
		Permissions: perms,
		IsSystem:    isSystem,
	}
	if err := s.store.CreateRole(ctx, r); err != nil {
		return nil, err
	}
	return r, nil
}

// LoginResult is returned on password login. If MFARequired is true, MFAToken must be exchanged at /mfa/totp.
type LoginResult struct {
	Token       string    `json:"token,omitempty"`
	ExpiresAt   time.Time `json:"expires_at,omitempty"`
	MFARequired bool      `json:"mfa_required"`
	MFAToken    string    `json:"mfa_token,omitempty"`
	Admin       *db.Admin `json:"admin,omitempty"`
	Permissions []string  `json:"permissions,omitempty"`
}

// Login authenticates username/password with IP brute-force protection.
func (s *Service) Login(ctx context.Context, username, password, clientIP string) (*LoginResult, time.Duration, error) {
	sec := s.CurrentSecuritySettings(ctx)
	if sec.BruteForceEnabled {
		if blocked, rem := s.brute.IsBlocked(ctx, clientIP); blocked {
			return nil, rem, ErrLockedOut
		}
	}

	admin, err := s.store.GetAdminByUsername(ctx, username)
	if err != nil {
		if sec.BruteForceEnabled {
			if locked, _, rem := s.brute.RecordFailure(ctx, clientIP); locked {
				return nil, rem, ErrLockedOut
			}
		}
		return nil, 0, ErrInvalidCredentials
	}
	ok, err := VerifyPassword(password, admin.PasswordHash)
	if err != nil || !ok {
		if sec.BruteForceEnabled {
			if locked, _, rem := s.brute.RecordFailure(ctx, clientIP); locked {
				return nil, rem, ErrLockedOut
			}
		}
		return nil, 0, ErrInvalidCredentials
	}
	if !admin.IsActive {
		return nil, 0, ErrAccountDisabled
	}

	if sec.BruteForceEnabled {
		s.brute.Reset(ctx, clientIP)
	}

	if admin.TOTPEnabled {
		mfaToken, err := s.jwt.IssueMFAPending(admin.ID, admin.Username, admin.IsSuper)
		if err != nil {
			return nil, 0, err
		}
		return &LoginResult{
			MFARequired: true,
			MFAToken:    mfaToken,
		}, 0, nil
	}

	return s.issueFullLogin(ctx, admin)
}

// CompleteTOTPLogin verifies a 6-digit TOTP code against a pending MFA token.
func (s *Service) CompleteTOTPLogin(ctx context.Context, mfaToken, code, clientIP string) (*LoginResult, time.Duration, error) {
	sec := s.CurrentSecuritySettings(ctx)
	if sec.BruteForceEnabled {
		if blocked, rem := s.brute.IsBlocked(ctx, clientIP); blocked {
			return nil, rem, ErrLockedOut
		}
	}
	claims, err := s.jwt.Verify(ctx, mfaToken)
	if err != nil || !claims.MFAPending {
		return nil, 0, ErrInvalidToken
	}
	adminID, err := uuid.Parse(claims.AdminID)
	if err != nil {
		return nil, 0, ErrInvalidToken
	}
	admin, err := s.store.GetAdminByID(ctx, adminID)
	if err != nil || !admin.IsActive {
		return nil, 0, ErrAccountDisabled
	}
	if !VerifyTOTPCode(s.masterKey, admin.TOTPSecretEnc, code) {
		if sec.BruteForceEnabled {
			if locked, _, rem := s.brute.RecordFailure(ctx, clientIP); locked {
				return nil, rem, ErrLockedOut
			}
		}
		return nil, 0, ErrInvalidMFACode
	}
	if sec.BruteForceEnabled {
		s.brute.Reset(ctx, clientIP)
	}
	_ = s.jwt.Revoke(ctx, claims)
	return s.issueFullLogin(ctx, admin)
}

func (s *Service) issueFullLogin(ctx context.Context, admin *db.Admin) (*LoginResult, time.Duration, error) {
	tok, exp, err := s.jwt.IssueSession(admin.ID, admin.Username, admin.IsSuper)
	if err != nil {
		return nil, 0, err
	}
	perms := s.EffectivePermissions(ctx, admin)
	return &LoginResult{
		Token:       tok,
		ExpiresAt:   exp,
		MFARequired: false,
		Admin:       admin,
		Permissions: perms,
	}, 0, nil
}

// EffectivePermissions resolves permissions for an admin (Super Admin always gets AllPermissions).
func (s *Service) EffectivePermissions(ctx context.Context, admin *db.Admin) []string {
	if admin == nil {
		return nil
	}
	if admin.IsSuper {
		return append([]string(nil), AllPermissions...)
	}
	role, err := s.store.GetRoleByID(ctx, admin.RoleID)
	if err != nil {
		return nil
	}
	return role.Permissions
}

// BeginTOTPSetup generates a new TOTP secret and temporarily stores it encrypted in cache until confirmed.
func (s *Service) BeginTOTPSetup(ctx context.Context, admin *db.Admin) (*TOTPSetup, error) {
	setup, err := GenerateTOTP(admin.Username)
	if err != nil {
		return nil, err
	}
	enc, err := EncryptTOTPSecret(s.masterKey, setup.Secret)
	if err != nil {
		return nil, err
	}
	if err := s.cache.Set(ctx, "totp:pending:"+admin.ID.String(), enc, 10*time.Minute); err != nil {
		return nil, err
	}
	return setup, nil
}

// EnableTOTP verifies the confirmation code against the pending encrypted TOTP secret and enables 2FA.
func (s *Service) EnableTOTP(ctx context.Context, admin *db.Admin, code string) error {
	enc, err := s.cache.Get(ctx, "totp:pending:"+admin.ID.String())
	if err != nil {
		return errors.New("no pending TOTP setup; please regenerate QR code")
	}
	if !VerifyTOTPCode(s.masterKey, enc, code) {
		return ErrInvalidMFACode
	}
	admin.TOTPSecretEnc = enc
	admin.TOTPEnabled = true
	if err := s.store.UpdateAdmin(ctx, admin); err != nil {
		return err
	}
	_ = s.cache.Del(ctx, "totp:pending:"+admin.ID.String())
	return nil
}

// DisableTOTP verifies the admin's current password or TOTP code before disabling 2FA.
func (s *Service) DisableTOTP(ctx context.Context, admin *db.Admin, password, code string) error {
	okPass, _ := VerifyPassword(password, admin.PasswordHash)
	okCode := VerifyTOTPCode(s.masterKey, admin.TOTPSecretEnc, code)
	if !okPass && !okCode {
		return ErrInvalidCredentials
	}
	admin.TOTPSecretEnc = ""
	admin.TOTPEnabled = false
	return s.store.UpdateAdmin(ctx, admin)
}

// JWT exposes the JWT manager for middleware verification and logout revocation.
func (s *Service) JWT() *JWTManager { return s.jwt }

// Passkeys exposes the WebAuthn Passkey manager.
func (s *Service) Passkeys() *PasskeyManager { return s.passkeys }

// MasterKey returns the resolved 32-byte AES-256 encryption key.
func (s *Service) MasterKey() []byte { return s.masterKey }

// IssueSessionForAdmin issues a full session token (used after WebAuthn Passkey login).
func (s *Service) IssueSessionForAdmin(ctx context.Context, admin *db.Admin) (*LoginResult, error) {
	res, _, err := s.issueFullLogin(ctx, admin)
	return res, err
}

// CurrentSecuritySettings returns cached runtime security settings.
func (s *Service) CurrentSecuritySettings(ctx context.Context) SecuritySettings {
	s.secMu.RLock()
	if s.secCache != nil {
		cp := *s.secCache
		s.secMu.RUnlock()
		return cp
	}
	s.secMu.RUnlock()
	sec := LoadSecuritySettings(ctx, s.store, s.cfg)
	s.secMu.Lock()
	s.secCache = &sec
	s.secMu.Unlock()
	return sec
}

// UpdateSecuritySettings updates persisted settings and refreshes runtime brute-force and panel path state.
func (s *Service) UpdateSecuritySettings(ctx context.Context, sec SecuritySettings) (SecuritySettings, error) {
	saved, err := SaveSecuritySettings(ctx, s.store, sec)
	if err != nil {
		return saved, err
	}
	s.secMu.Lock()
	s.secCache = &saved
	s.brute = NewBruteForceGuard(s.cache, saved.BruteMaxAttempts, time.Duration(saved.BruteLockMinutes)*time.Minute)
	s.secMu.Unlock()
	return saved, nil
}
