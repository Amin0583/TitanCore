package main

import (
	"bytes"
	"context"
	"path/filepath"
	"strings"
	"testing"
)

type mockCLIRunner struct {
	calls [][]string
}

func (m *mockCLIRunner) Run(_ context.Context, name string, args ...string) (string, error) {
	m.calls = append(m.calls, append([]string{name}, args...))
	return "ok", nil
}

func TestCLIZeroDowntimeRestartAndBackup(t *testing.T) {
	ctx := context.Background()
	runner := &mockCLIRunner{}
	var out bytes.Buffer
	app := &CLIApp{Runner: runner, APIBase: "http://127.0.0.1:0", Stdout: &out}

	// Verify restart NEVER restarts wg/awg/openvpn/sing-box (RULES.md #6)
	if err := app.Execute(ctx, []string{"restart"}); err != nil {
		t.Fatalf("restart failed: %v", err)
	}
	for _, call := range runner.calls {
		joined := strings.Join(call, " ")
		for _, forbidden := range []string{"wg-quick", "awg-quick", "openvpn", "sing-box"} {
			if strings.Contains(joined, forbidden) {
				t.Fatalf("zero-downtime restart MUST NOT touch VPN daemon %s (got: %s)", forbidden, joined)
			}
		}
	}
	if !strings.Contains(out.String(), "VPN data-plane tunnels untouched") {
		t.Fatalf("expected zero-downtime confirmation message")
	}

	// Verify backup + doctor commands work cleanly on Windows
	out.Reset()
	bakPath := filepath.Join(t.TempDir(), "test.tar.gz")
	if err := app.Execute(ctx, []string{"backup", bakPath}); err != nil {
		t.Fatalf("backup failed: %v", err)
	}
	if !strings.Contains(out.String(), "Backup written to") {
		t.Fatalf("unexpected backup output: %s", out.String())
	}

	out.Reset()
	if err := app.Execute(ctx, []string{"doctor"}); err != nil {
		t.Fatalf("doctor failed: %v", err)
	}
	if !strings.Contains(out.String(), "[doctor]") {
		t.Fatalf("expected doctor output")
	}

	out.Reset()
	if err := app.Execute(ctx, []string{"update", "stable"}); err != nil {
		t.Fatalf("update failed: %v", err)
	}
	if !strings.Contains(out.String(), GitHubRepo) {
		t.Fatalf("expected update output to reference %s, got: %s", GitHubRepo, out.String())
	}
}
