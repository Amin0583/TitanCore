package config

import (
	"os"
	"strconv"
	"strings"
)

// Config holds runtime configuration for titancore-api.
type Config struct {
	Addr             string
	GRPCAddr         string
	DevInMemory      bool
	StateFile        string
	WebDir           string
	PortalURL        string
	HostIP           string
	PostgresDSN      string
	RedisAddr        string
	RedisPass        string
	MasterKeyRaw     string
	JWTSecret        string
	PortalSecret     string
	PanelPath        string
	PublicURL        string
	WebAuthnRPID     string
	WebAuthnOrigins  []string
	InitUser         string
	InitPass         string
	BruteMaxAttempts int
	BruteLockMinutes int
}

// Load reads configuration from environment variables with safe development defaults.
func Load() Config {
	panelPath := NormalizePanelPath(getEnv("TITANCORE_PANEL_PATH", "/"))
	originsRaw := getEnv("TITANCORE_WEBAUTHN_ORIGINS", "http://localhost:5173,http://localhost:8080")
	var origins []string
	for _, o := range strings.Split(originsRaw, ",") {
		if t := strings.TrimSpace(o); t != "" {
			origins = append(origins, t)
		}
	}

	return Config{
		Addr:             getEnv("TITANCORE_ADDR", ":8080"),
		GRPCAddr:         getEnv("TITANCORE_GRPC_ADDR", ":9443"),
		DevInMemory:      getBool("TITANCORE_DEV_INMEMORY", false),
		StateFile:        strings.TrimSpace(os.Getenv("TITANCORE_STATE_FILE")),
		WebDir:           strings.TrimSpace(os.Getenv("TITANCORE_WEB_DIR")),
		PortalURL:        strings.TrimRight(strings.TrimSpace(os.Getenv("TITANCORE_PORTAL_URL")), "/"),
		HostIP:           strings.TrimSpace(os.Getenv("TITANCORE_HOST_IP")),
		PostgresDSN:      strings.TrimSpace(os.Getenv("TITANCORE_DSN")),
		RedisAddr:        strings.TrimSpace(os.Getenv("TITANCORE_REDIS_ADDR")),
		RedisPass:        os.Getenv("TITANCORE_REDIS_PASS"),
		MasterKeyRaw:     strings.TrimSpace(os.Getenv("TITANCORE_MASTER_KEY")),
		JWTSecret:        strings.TrimSpace(os.Getenv("TITANCORE_JWT_SECRET")),
		PortalSecret:     strings.TrimSpace(os.Getenv("TITANCORE_PORTAL_SECRET")),
		PanelPath:        panelPath,
		PublicURL:        strings.TrimRight(getEnv("TITANCORE_PUBLIC_URL", "http://localhost:5173"), "/"),
		WebAuthnRPID:     getEnv("TITANCORE_WEBAUTHN_RPID", "localhost"),
		WebAuthnOrigins:  origins,
		InitUser:         getEnv("TITANCORE_INIT_USER", "admin"),
		InitPass:         os.Getenv("TITANCORE_INIT_PASS"),
		BruteMaxAttempts: getInt("TITANCORE_BRUTE_MAX_ATTEMPTS", 5),
		BruteLockMinutes: getInt("TITANCORE_BRUTE_LOCK_MINUTES", 15),
	}
}

// NormalizePanelPath ensures panel path starts with "/" and has no trailing slash (except "/").
func NormalizePanelPath(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "/" {
		return "/"
	}
	if !strings.HasPrefix(trimmed, "/") {
		trimmed = "/" + trimmed
	}
	trimmed = strings.TrimRight(trimmed, "/")
	if trimmed == "" {
		return "/"
	}
	return trimmed
}

func getEnv(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func getBool(key string, fallback bool) bool {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return fallback
	}
	return b
}

func getInt(key string, fallback int) int {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	n, err := strconv.Atoi(v)
	if err != nil || n <= 0 {
		return fallback
	}
	return n
}
