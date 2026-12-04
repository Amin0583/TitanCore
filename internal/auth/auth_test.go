package auth

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/pquerna/otp/totp"
	"github.com/titancore/titancore/internal/cache"
	"github.com/titancore/titancore/internal/config"
	"github.com/titancore/titancore/internal/db"
)

func newTestAuthService(t *testing.T) (*Service, db.Store, cache.Store) {
	t.Helper()
	ctx := context.Background()
	mr := miniredis.RunT(t)
	cs, err := cache.NewRedisStore(ctx, mr.Addr(), "")
	if err != nil {
		t.Fatalf("NewRedisStore failed: %v", err)
	}
	t.Cleanup(func() { _ = cs.Close() })

	ds := db.NewMemoryStore()
	cfg := config.Config{
		PanelPath:        "/",
		PublicURL:        "http://localhost:5173",
		WebAuthnRPID:     "localhost",
		WebAuthnOrigins:  []string{"http://localhost:5173"},
		InitUser:         "admin",
		InitPass:         "StrongPass!2026",
		BruteMaxAttempts: 3,
		BruteLockMinutes: 5,
	}
	svc, err := NewService(ctx, ds, cs, cfg)
	if err != nil {
		t.Fatalf("NewService failed: %v", err)
	}
	if err := svc.Bootstrap(ctx); err != nil {
		t.Fatalf("Bootstrap failed: %v", err)
	}
	return svc, ds, cs
}

func TestArgon2idHashAndVerify(t *testing.T) {
	h, err := HashPassword("TitanCore#2026")
	if err != nil {
		t.Fatalf("HashPassword failed: %v", err)
	}
	ok, err := VerifyPassword("TitanCore#2026", h)
	if err != nil || !ok {
		t.Fatalf("expected valid password verification, ok=%v err=%v", ok, err)
	}
	ok, err = VerifyPassword("wrong", h)
	if err != nil || ok {
		t.Fatalf("expected false for wrong password")
	}
}

func TestLoginBruteForceAndTOTPFlow(t *testing.T) {
	ctx := context.Background()
	svc, ds, _ := newTestAuthService(t)

	// 3 failed logins lock out the IP
	for i := 0; i < 2; i++ {
		_, _, err := svc.Login(ctx, "admin", "badpass", "10.0.0.5")
		if !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("attempt %d: expected ErrInvalidCredentials, got %v", i, err)
		}
	}
	_, rem, err := svc.Login(ctx, "admin", "badpass", "10.0.0.5")
	if !errors.Is(err, ErrLockedOut) || rem <= 0 {
		t.Fatalf("expected ErrLockedOut on 3rd attempt, got %v rem=%v", err, rem)
	}

	// Clean IP succeeds
	res, _, err := svc.Login(ctx, "admin", "StrongPass!2026", "10.0.0.9")
	if err != nil || res.Token == "" || res.MFARequired {
		t.Fatalf("expected clean login without MFA, got res=%+v err=%v", res, err)
	}

	// Enable TOTP 2FA on admin
	admin, err := ds.GetAdminByUsername(ctx, "admin")
	if err != nil {
		t.Fatalf("GetAdminByUsername failed: %v", err)
	}
	setup, err := svc.BeginTOTPSetup(ctx, admin)
	if err != nil || setup.Secret == "" {
		t.Fatalf("BeginTOTPSetup failed: %v", err)
	}
	code, err := totp.GenerateCode(setup.Secret, time.Now())
	if err != nil {
		t.Fatalf("totp.GenerateCode failed: %v", err)
	}
	if err := svc.EnableTOTP(ctx, admin, code); err != nil {
		t.Fatalf("EnableTOTP failed: %v", err)
	}

	// Now login requires MFA step
	mfaRes, _, err := svc.Login(ctx, "admin", "StrongPass!2026", "10.0.0.9")
	if err != nil || !mfaRes.MFARequired || mfaRes.MFAToken == "" {
		t.Fatalf("expected MFARequired=true, got %+v err=%v", mfaRes, err)
	}

	finalRes, _, err := svc.CompleteTOTPLogin(ctx, mfaRes.MFAToken, code, "10.0.0.9")
	if err != nil || finalRes.Token == "" {
		t.Fatalf("CompleteTOTPLogin failed: %v", err)
	}

	// Security posture increases after enabling 2FA and secret panel path
	postureBefore, err := svc.EvaluatePosture(ctx, admin)
	if err != nil {
		t.Fatalf("EvaluatePosture failed: %v", err)
	}
	_, err = svc.UpdateSecuritySettings(ctx, SecuritySettings{
		PanelPath:         "/tc-9x4k2m",
		BruteForceEnabled: true,
		BruteMaxAttempts:  5,
		BruteLockMinutes:  15,
		PublicURL:         "https://panel.example.com",
	})
	if err != nil {
		t.Fatalf("UpdateSecuritySettings failed: %v", err)
	}
	postureAfter, err := svc.EvaluatePosture(ctx, admin)
	if err != nil {
		t.Fatalf("EvaluatePosture after failed: %v", err)
	}
	if postureAfter.Score <= postureBefore.Score {
		t.Fatalf("expected posture score to improve (%d -> %d)", postureBefore.Score, postureAfter.Score)
	}

	// Revoking JWT prevents reuse
	claims, err := svc.JWT().Verify(ctx, finalRes.Token)
	if err != nil {
		t.Fatalf("JWT verify failed: %v", err)
	}
	if err := svc.JWT().Revoke(ctx, claims); err != nil {
		t.Fatalf("JWT revoke failed: %v", err)
	}
	if _, err := svc.JWT().Verify(ctx, finalRes.Token); !errors.Is(err, ErrTokenRevoked) {
		t.Fatalf("expected ErrTokenRevoked, got %v", err)
	}
}

func TestDevInMemoryDefaultAdminAdmin(t *testing.T) {
	ctx := context.Background()
	ds := db.NewMemoryStore()
	cs := cache.NewMemoryStore()
	svc, err := NewService(ctx, ds, cs, config.Config{DevInMemory: true, PanelPath: "/"})
	if err != nil {
		t.Fatalf("NewService failed: %v", err)
	}
	if err := svc.Bootstrap(ctx); err != nil {
		t.Fatalf("Bootstrap failed: %v", err)
	}
	res, _, err := svc.Login(ctx, "admin", "admin", "127.0.0.1")
	if err != nil || res.Token == "" {
		t.Fatalf("expected admin/admin login in DevInMemory mode, got err=%v", err)
	}
}
