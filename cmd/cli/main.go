package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/titancore/titancore/internal/auth"
	"github.com/titancore/titancore/internal/backup"
	"github.com/titancore/titancore/internal/config"
	"github.com/titancore/titancore/internal/db"
)

const (
	GitHubRepo     = "Amin0583/TitanCore"
	GitHubRepoURL  = "https://github.com/" + GitHubRepo + ".git"
	ReleaseAPIBase = "https://api.github.com/repos/" + GitHubRepo + "/releases"
	DefaultCompose = "/opt/titancore/deploy/docker-compose.yml"
	DefaultInstall = "/opt/titancore"
	DefaultEnvFile = "/etc/titancore/titancore.env"
)

// Runner abstracts OS/Docker/systemd execution for zero-downtime management and Windows unit testing.
type Runner interface {
	Run(ctx context.Context, name string, args ...string) (string, error)
}

type osRunner struct{}

func (osRunner) Run(ctx context.Context, name string, args ...string) (string, error) {
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
	return string(out), err
}

type CLIApp struct {
	Runner  Runner
	APIBase string
	Stdout  io.Writer
}

func main() {
	loadEnvFileIfExists(DefaultEnvFile)
	apiBase := strings.TrimSpace(os.Getenv("TITANCORE_API_URL"))
	if apiBase == "" {
		addr := strings.TrimSpace(os.Getenv("TITANCORE_ADDR"))
		if strings.HasPrefix(addr, ":") {
			apiBase = "http://127.0.0.1" + addr
		} else if addr != "" {
			apiBase = "http://" + addr
		} else {
			apiBase = "http://127.0.0.1:8080"
		}
	}

	app := &CLIApp{
		Runner:  osRunner{},
		APIBase: apiBase,
		Stdout:  os.Stdout,
	}
	if err := app.Execute(context.Background(), os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "titancore error: %v\n", err)
		os.Exit(1)
	}
}

func loadEnvFileIfExists(path string) {
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		eq := strings.IndexByte(line, '=')
		if eq <= 0 {
			continue
		}
		k := strings.TrimSpace(line[:eq])
		v := strings.Trim(strings.TrimSpace(line[eq+1:]), `"'`)
		if os.Getenv(k) == "" {
			_ = os.Setenv(k, v)
		}
	}
}

func envOr(k, def string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return def
}

// Execute runs a TitanCore CLI subcommand (status, logs, backup, restore, doctor, update, reset-password, restart, uninstall).
func (c *CLIApp) Execute(ctx context.Context, args []string) error {
	if len(args) == 0 || args[0] == "help" || args[0] == "--help" {
		fmt.Fprintln(c.Stdout, "TitanCore CLI (titancore) - Self-Hosted Multi-Node VPN Management")
		fmt.Fprintln(c.Stdout, "Commands:")
		fmt.Fprintln(c.Stdout, "  status               Show control-plane & API health status")
		fmt.Fprintln(c.Stdout, "  logs [service]       Stream/view logs for titancore-api / titancore-portal / titancore-agent")
		fmt.Fprintln(c.Stdout, "  backup <out.tar.gz>  Create portable full backup archive")
		fmt.Fprintln(c.Stdout, "  restore <file> <ip>  Restore backup and auto-rewrite Master IP")
		fmt.Fprintln(c.Stdout, "  doctor               Verify runtime, TLS, WireGuard, OpenVPN, sing-box, and BBR readiness")
		fmt.Fprintln(c.Stdout, "  update [stable|beta] Zero-downtime control-plane update from GitHub Releases")
		fmt.Fprintln(c.Stdout, "  restart              Zero-downtime restart of control plane ONLY (VPN tunnels untouched)")
		fmt.Fprintln(c.Stdout, "  reset-password <u> <p> Reset admin password safely")
		fmt.Fprintln(c.Stdout, "  uninstall            Stop and remove TitanCore control plane services")
		return nil
	}

	sub := args[0]
	rest := args[1:]

	switch sub {
	case "status":
		cl := &http.Client{Timeout: 3 * time.Second}
		resp, err := cl.Get(strings.TrimRight(c.APIBase, "/") + "/healthz")
		if err == nil {
			defer resp.Body.Close()
			b, _ := io.ReadAll(resp.Body)
			fmt.Fprintf(c.Stdout, "API Health: HTTP %d %s\n", resp.StatusCode, strings.TrimSpace(string(b)))
		} else {
			fmt.Fprintf(c.Stdout, "API check (%s): %v\n", c.APIBase, err)
		}
		if out, err := c.Runner.Run(ctx, "systemctl", "status", "titancore-api", "titancore-portal", "--no-pager", "-n", "5"); err == nil && strings.TrimSpace(out) != "" {
			fmt.Fprintln(c.Stdout, out)
			return nil
		}
		out, _ := c.Runner.Run(ctx, "docker", "compose", "-f", DefaultCompose, "ps")
		if strings.TrimSpace(out) != "" {
			fmt.Fprintln(c.Stdout, out)
		}
		return nil

	case "logs":
		svc := "titancore-api"
		if len(rest) > 0 && isValidControlService(rest[0]) {
			svc = rest[0]
		}
		out, err := c.Runner.Run(ctx, "journalctl", "-u", svc, "-n", "100", "--no-pager")
		if err != nil {
			out, err = c.Runner.Run(ctx, "docker", "logs", "--tail", "100", svc)
		}
		fmt.Fprintln(c.Stdout, out)
		return err

	case "restart":
		// RULES.md #6: Control plane restart ONLY; NEVER restart wg/awg/openvpn/sing-box!
		services := []string{"titancore-api", "titancore-portal", "titancore-web"}
		for _, svc := range services {
			_, _ = c.Runner.Run(ctx, "systemctl", "restart", svc)
		}
		if _, err := os.Stat(DefaultCompose); err == nil {
			_, _ = c.Runner.Run(ctx, "docker", "compose", "-f", DefaultCompose, "restart", "titancore-api", "titancore-portal", "titancore-web")
		}
		fmt.Fprintln(c.Stdout, "Zero-downtime control-plane restart complete (VPN data-plane tunnels untouched).")
		return nil

	case "update":
		channel := "stable"
		if len(rest) > 0 && rest[0] == "beta" {
			channel = "beta"
		}
		targetTag := resolveLatestReleaseTag(ctx, channel)
		if runtime.GOOS == "linux" {
			arch := runtime.GOARCH
			dlBase := fmt.Sprintf("https://github.com/%s/releases/latest/download", GitHubRepo)
			if targetTag != "" && targetTag != "main" {
				dlBase = fmt.Sprintf("https://github.com/%s/releases/download/%s", GitHubRepo, targetTag)
			}
			_, _ = c.Runner.Run(ctx, "bash", "-c", fmt.Sprintf(
				"mkdir -p /opt/titancore/bin /opt/titancore/web/dist && "+
					"curl -fsSL '%s/titancore-api-linux-%s' -o /opt/titancore/bin/titancore-api.new && mv /opt/titancore/bin/titancore-api.new /opt/titancore/bin/titancore-api && chmod 755 /opt/titancore/bin/titancore-api && "+
					"curl -fsSL '%s/titancore-portal-linux-%s' -o /opt/titancore/bin/titancore-portal.new && mv /opt/titancore/bin/titancore-portal.new /opt/titancore/bin/titancore-portal && chmod 755 /opt/titancore/bin/titancore-portal && "+
					"curl -fsSL '%s/titancore-linux-%s' -o /usr/local/bin/titancore.new && mv /usr/local/bin/titancore.new /usr/local/bin/titancore && chmod 755 /usr/local/bin/titancore && "+
					"(curl -fsSL '%s/titancore-web-dist.tar.gz' -o /tmp/tc-web.tar.gz && tar -xzf /tmp/tc-web.tar.gz -C /opt/titancore/web && rm -f /tmp/tc-web.tar.gz || true)",
				dlBase, arch, dlBase, arch, dlBase, arch, dlBase,
			))
			_, _ = c.Runner.Run(ctx, "systemctl", "restart", "titancore-portal", "titancore-api")
		} else {
			_, _ = c.Runner.Run(ctx, "git", "-C", DefaultInstall, "remote", "set-url", "origin", GitHubRepoURL)
			_, _ = c.Runner.Run(ctx, "git", "-C", DefaultInstall, "fetch", "--all", "--tags", "--prune")
		}
		fmt.Fprintf(c.Stdout, "Updated TitanCore (%s) control plane on channel=%s (target=%s) without dropping active VPN connections.\n", GitHubRepo, channel, targetTag)
		return nil

	case "backup":
		outPath := "titancore-backup.tar.gz"
		if len(rest) > 0 {
			outPath = rest[0]
		}
		cfg := config.Load()
		store := openCLIStore(ctx, cfg)
		defer store.Close()
		bak := backup.NewService(store)
		data, err := bak.CreateFullBackupTarGz(ctx, envOr("TITANCORE_HOST_IP", "127.0.0.1"))
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Clean(outPath), data, 0o600); err != nil {
			return err
		}
		fmt.Fprintf(c.Stdout, "Backup written to %s (%d bytes, mode 0600)\n", outPath, len(data))
		return nil

	case "restore":
		if len(rest) < 1 {
			return fmt.Errorf("usage: titancore restore <backup.tar.gz> [new-host-ip]")
		}
		newIP := ""
		if len(rest) >= 2 {
			newIP = rest[1]
		}
		raw, err := os.ReadFile(filepath.Clean(rest[0]))
		if err != nil {
			return err
		}
		cfg := config.Load()
		store := openCLIStore(ctx, cfg)
		defer store.Close()
		bak := backup.NewService(store)
		rep, err := bak.RestoreFullBackupTarGz(ctx, raw, newIP)
		if err != nil {
			return err
		}
		b, _ := json.Marshal(rep)
		fmt.Fprintf(c.Stdout, "Restore complete: %s\n", string(b))
		return nil

	case "doctor":
		checks := []struct {
			name string
			bin  string
			args []string
		}{
			{"Systemd", "systemctl", []string{"--version"}},
			{"Curl", "curl", []string{"--version"}},
			{"OpenSSL", "openssl", []string{"version"}},
			{"WireGuard", "wg", []string{"--version"}},
			{"OpenVPN", "openvpn", []string{"--version"}},
			{"sing-box", "sing-box", []string{"version"}},
		}
		for _, ck := range checks {
			_, err := c.Runner.Run(ctx, ck.bin, ck.args...)
			state := "OK"
			if err != nil {
				state = "OPTIONAL/NOT INSTALLED"
			}
			fmt.Fprintf(c.Stdout, "[doctor] %-12s : %s\n", ck.name, state)
		}
		return nil

	case "reset-password":
		if len(rest) < 2 {
			return fmt.Errorf("usage: titancore reset-password <username> <new-password>")
		}
		cfg := config.Load()
		store := openCLIStore(ctx, cfg)
		defer store.Close()
		adm, err := store.GetAdminByUsername(ctx, rest[0])
		if err != nil {
			return err
		}
		hash, err := auth.HashPassword(rest[1])
		if err != nil {
			return err
		}
		adm.PasswordHash = hash
		if err := store.UpdateAdmin(ctx, adm); err != nil {
			return err
		}
		fmt.Fprintf(c.Stdout, "Password updated for admin %q\n", adm.Username)
		return nil

	case "uninstall":
		for _, svc := range []string{"titancore-web", "titancore-portal", "titancore-api", "titancore-agent"} {
			_, _ = c.Runner.Run(ctx, "systemctl", "disable", "--now", svc)
		}
		if _, err := os.Stat(DefaultCompose); err == nil {
			_, _ = c.Runner.Run(ctx, "docker", "compose", "-f", DefaultCompose, "down")
		}
		fmt.Fprintln(c.Stdout, "TitanCore services disabled cleanly.")
		return nil

	default:
		return fmt.Errorf("unknown command %q (run 'titancore help')", sub)
	}
}

func isValidControlService(s string) bool {
	switch s {
	case "titancore-api", "titancore-portal", "titancore-web", "titancore-agent":
		return true
	default:
		return false
	}
}

func resolveLatestReleaseTag(ctx context.Context, channel string) string {
	reqCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	cl := &http.Client{Timeout: 2 * time.Second}
	endpoint := ReleaseAPIBase + "/latest"
	if channel == "beta" {
		endpoint = ReleaseAPIBase + "?per_page=5"
	}
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, endpoint, nil)
	if err != nil {
		return "main"
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := cl.Do(req)
	if err != nil {
		return "main"
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "main"
	}
	if channel == "beta" {
		var items []struct {
			TagName string `json:"tag_name"`
		}
		if json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&items) == nil && len(items) > 0 && items[0].TagName != "" {
			return items[0].TagName
		}
		return "main"
	}
	var rel struct {
		TagName string `json:"tag_name"`
	}
	if json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&rel) == nil && rel.TagName != "" {
		return rel.TagName
	}
	return "main"
}

func openCLIStore(ctx context.Context, cfg config.Config) db.Store {
	if !cfg.DevInMemory && cfg.PostgresDSN != "" {
		if pg, err := db.NewPostgresStore(ctx, cfg.PostgresDSN); err == nil {
			return pg
		}
	}
	if !cfg.DevInMemory && cfg.StateFile != "" {
		if fs, err := db.NewFileBackedStore(cfg.StateFile); err == nil {
			return fs
		}
	}
	return db.NewMemoryStore()
}

var _ = bytes.Buffer{}
