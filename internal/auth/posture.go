package auth

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/titancore/titancore/internal/config"
	"github.com/titancore/titancore/internal/db"
)

const SecuritySettingsKey = "security_settings"

// SecuritySettings represents runtime-editable panel hardening settings.
type SecuritySettings struct {
	PanelPath          string `json:"panel_path"`
	BruteForceEnabled  bool   `json:"brute_force_enabled"`
	BruteMaxAttempts   int    `json:"brute_max_attempts"`
	BruteLockMinutes   int    `json:"brute_lock_minutes"`
	PublicURL          string `json:"public_url"`
	Require2FAForSuper bool   `json:"require_2fa_for_super"`
}

// PostureCheck represents one actionable item in the Security Posture Card.
type PostureCheck struct {
	ID       string `json:"id"`
	Title    string `json:"title"`
	Passed   bool   `json:"passed"`
	Severity string `json:"severity"` // high, medium, low
	FixHint  string `json:"fix_hint,omitempty"`
	FixAction string `json:"fix_action,omitempty"`
}

// PostureReport summarizes the overall panel security score and checks.
type PostureReport struct {
	Score           int              `json:"score"`
	StorageMode     string           `json:"storage_mode"`
	CacheMode       string           `json:"cache_mode"`
	Settings        SecuritySettings `json:"settings"`
	Checks          []PostureCheck   `json:"checks"`
}

// LoadSecuritySettings returns persisted security settings merged with boot config defaults.
func LoadSecuritySettings(ctx context.Context, store db.Store, cfg config.Config) SecuritySettings {
	sec := SecuritySettings{
		PanelPath:         cfg.PanelPath,
		BruteForceEnabled: true,
		BruteMaxAttempts:  cfg.BruteMaxAttempts,
		BruteLockMinutes:  cfg.BruteLockMinutes,
		PublicURL:         cfg.PublicURL,
	}
	raw, err := store.GetSetting(ctx, SecuritySettingsKey)
	if err == nil && len(raw) > 0 {
		var saved SecuritySettings
		if json.Unmarshal(raw, &saved) == nil {
			if saved.PanelPath != "" {
				sec.PanelPath = config.NormalizePanelPath(saved.PanelPath)
			}
			if saved.BruteMaxAttempts > 0 {
				sec.BruteMaxAttempts = saved.BruteMaxAttempts
			}
			if saved.BruteLockMinutes > 0 {
				sec.BruteLockMinutes = saved.BruteLockMinutes
			}
			if saved.PublicURL != "" {
				sec.PublicURL = strings.TrimRight(saved.PublicURL, "/")
			}
			sec.BruteForceEnabled = saved.BruteForceEnabled
			sec.Require2FAForSuper = saved.Require2FAForSuper
		}
	}
	return sec
}

// SaveSecuritySettings persists updated security settings.
func SaveSecuritySettings(ctx context.Context, store db.Store, sec SecuritySettings) (SecuritySettings, error) {
	sec.PanelPath = config.NormalizePanelPath(sec.PanelPath)
	if sec.BruteMaxAttempts <= 0 {
		sec.BruteMaxAttempts = 5
	}
	if sec.BruteLockMinutes <= 0 {
		sec.BruteLockMinutes = 15
	}
	sec.PublicURL = strings.TrimRight(strings.TrimSpace(sec.PublicURL), "/")
	raw, err := json.Marshal(sec)
	if err != nil {
		return sec, err
	}
	return sec, store.SetSetting(ctx, SecuritySettingsKey, raw)
}

// EvaluatePosture computes the 0-100 Security Posture score and remediation checks.
func (s *Service) EvaluatePosture(ctx context.Context, currentAdmin *db.Admin) (*PostureReport, error) {
	sec := s.CurrentSecuritySettings(ctx)
	var passkeys []db.AdminPasskey
	if currentAdmin != nil {
		passkeys, _ = s.store.ListPasskeysByAdmin(ctx, currentAdmin.ID)
	}

	hasSecretPath := sec.PanelPath != "/" && sec.PanelPath != "/admin" && sec.PanelPath != "/panel"
	has2FA := currentAdmin != nil && (currentAdmin.TOTPEnabled || len(passkeys) > 0)
	hasHTTPS := strings.HasPrefix(strings.ToLower(sec.PublicURL), "https://")
	strongKeys := !s.masterKeyEphemeral && !s.jwt.IsEphemeral()
	bruteOK := sec.BruteForceEnabled && sec.BruteMaxAttempts <= 10

	checks := []PostureCheck{
		{
			ID:        "secret_panel_path",
			Title:     "Custom Secret Panel Path",
			Passed:    hasSecretPath,
			Severity:  "high",
			FixHint:   "Set a non-guessable panel path (e.g., /tc-7x9k2m) to hide login from scanners.",
			FixAction: "randomize_panel_path",
		},
		{
			ID:        "admin_2fa",
			Title:     "Multi-Factor Authentication (TOTP or Passkey)",
			Passed:    has2FA,
			Severity:  "high",
			FixHint:   "Enable TOTP Authenticator 2FA or register a hardware/biometric Passkey.",
			FixAction: "enable_totp",
		},
		{
			ID:        "https_origin",
			Title:     "HTTPS Public Origin Configured",
			Passed:    hasHTTPS,
			Severity:  "high",
			FixHint:   "Serve the panel behind TLS/HTTPS (required for Passkeys and encrypted sessions).",
			FixAction: "configure_https",
		},
		{
			ID:       "strong_crypto_keys",
			Title:    "Persistent 256-bit Master & JWT Keys",
			Passed:   strongKeys,
			Severity: "medium",
			FixHint:  "Provide 32-byte TITANCORE_MASTER_KEY and TITANCORE_JWT_SECRET in environment.",
		},
		{
			ID:        "brute_force_guard",
			Title:     "Login IP Brute-Force Protection",
			Passed:    bruteOK,
			Severity:  "medium",
			FixHint:   "Keep IP lockout enabled with <= 10 max failed attempts.",
			FixAction: "enable_brute_force",
		},
	}

	weights := map[string]int{
		"secret_panel_path":  25,
		"admin_2fa":          25,
		"https_origin":       20,
		"strong_crypto_keys": 15,
		"brute_force_guard":  15,
	}
	score := 0
	for _, c := range checks {
		if c.Passed {
			score += weights[c.ID]
		}
	}

	return &PostureReport{
		Score:       score,
		StorageMode: s.store.Mode(),
		CacheMode:   s.cache.Mode(),
		Settings:    sec,
		Checks:      checks,
	}, nil
}
