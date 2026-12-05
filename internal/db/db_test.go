package db

import (
	"context"
	"errors"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/titancore/titancore/migrations"
)

func TestMigrationsEmbedded(t *testing.T) {
	raw1, err := fs.ReadFile(migrations.FS, "0001_phase1_core.sql")
	if err != nil {
		t.Fatalf("failed to read embedded migration 0001: %v", err)
	}
	sqlText := string(raw1)
	for _, table := range []string{"roles", "admins", "admin_passkeys", "api_keys", "audit_logs", "system_settings"} {
		if !strings.Contains(sqlText, "CREATE TABLE IF NOT EXISTS "+table) {
			t.Fatalf("migration 0001 missing table %s", table)
		}
	}

	raw2, err := fs.ReadFile(migrations.FS, "0002_phase2_nodes.sql")
	if err != nil {
		t.Fatalf("failed to read embedded migration 0002: %v", err)
	}
	for _, table := range []string{"nodes", "node_user_slots"} {
		if !strings.Contains(string(raw2), "CREATE TABLE IF NOT EXISTS "+table) {
			t.Fatalf("migration 0002 missing table %s", table)
		}
	}

	raw3, err := fs.ReadFile(migrations.FS, "0003_phase3_routing.sql")
	if err != nil {
		t.Fatalf("failed to read embedded migration 0003: %v", err)
	}
	for _, table := range []string{"outbounds", "outbound_pools", "node_routes", "address_lists", "routing_rules"} {
		if !strings.Contains(string(raw3), "CREATE TABLE IF NOT EXISTS "+table) {
			t.Fatalf("migration 0003 missing table %s", table)
		}
	}

	raw4, err := fs.ReadFile(migrations.FS, "0004_phase4_users.sql")
	if err != nil {
		t.Fatalf("failed to read embedded migration 0004: %v", err)
	}
	for _, table := range []string{"users", "user_node_bindings", "user_devices", "user_usage_samples"} {
		if !strings.Contains(string(raw4), "CREATE TABLE IF NOT EXISTS "+table) {
			t.Fatalf("migration 0004 missing table %s", table)
		}
	}

	raw5, err := fs.ReadFile(migrations.FS, "0005_phase6_tunnels.sql")
	if err != nil {
		t.Fatalf("failed to read embedded migration 0005: %v", err)
	}
	if !strings.Contains(string(raw5), "CREATE TABLE IF NOT EXISTS tunnels") {
		t.Fatalf("migration 0005 missing table tunnels")
	}

	raw6, err := fs.ReadFile(migrations.FS, "0006_phase7_wallet_observability.sql")
	if err != nil {
		t.Fatalf("failed to read embedded migration 0006: %v", err)
	}
	for _, table := range []string{"wallet_transactions", "announcements", "netwatch_rules", "connection_logs"} {
		if !strings.Contains(string(raw6), "CREATE TABLE IF NOT EXISTS "+table) {
			t.Fatalf("migration 0006 missing table %s", table)
		}
	}

	raw7, err := fs.ReadFile(migrations.FS, "0007_phase8_ssl_webhooks_ops.sql")
	if err != nil {
		t.Fatalf("failed to read embedded migration 0007: %v", err)
	}
	for _, table := range []string{"domains_ssl", "webhook_endpoints", "updater_runs"} {
		if !strings.Contains(string(raw7), "CREATE TABLE IF NOT EXISTS "+table) {
			t.Fatalf("migration 0007 missing table %s", table)
		}
	}
}

func TestMemoryStoreTenantIsolationAndCRUD(t *testing.T) {
	ctx := context.Background()
	s := NewMemoryStore()
	defer s.Close()

	role := &Role{Name: "Reseller", Permissions: []string{"menu.users", "users.create"}}
	if err := s.CreateRole(ctx, role); err != nil {
		t.Fatalf("CreateRole failed: %v", err)
	}
	if err := s.CreateRole(ctx, &Role{Name: "reseller"}); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected ErrConflict on duplicate role, got %v", err)
	}

	a1 := &Admin{Username: "ali", PasswordHash: "h1", RoleID: role.ID, IsActive: true}
	a2 := &Admin{Username: "sara", PasswordHash: "h2", RoleID: role.ID, IsActive: true}
	if err := s.CreateAdmin(ctx, a1); err != nil {
		t.Fatalf("CreateAdmin a1: %v", err)
	}
	if err := s.CreateAdmin(ctx, a2); err != nil {
		t.Fatalf("CreateAdmin a2: %v", err)
	}

	k1 := &APIKey{AdminID: a1.ID, Name: "k1", KeyPrefix: "tc_1234", KeyHash: uuid.NewString()}
	if err := s.CreateAPIKey(ctx, k1); err != nil {
		t.Fatalf("CreateAPIKey: %v", err)
	}
	// Cross-tenant query must return ErrNotFound (mapped to HTTP 404 per RULES.md #12)
	if _, err := s.GetAPIKeyByID(ctx, k1.ID, &a2.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound for cross-tenant API key access, got %v", err)
	}
	if err := s.RevokeAPIKey(ctx, k1.ID, &a2.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound for cross-tenant API key revoke, got %v", err)
	}
}

func TestFileBackedStorePersistence(t *testing.T) {
	ctx := context.Background()
	stateFile := filepath.Join(t.TempDir(), "state.gob")
	s1, err := NewFileBackedStore(stateFile)
	if err != nil {
		t.Fatalf("NewFileBackedStore open1: %v", err)
	}
	if s1.Mode() != "file" {
		t.Fatalf("expected file mode, got %s", s1.Mode())
	}
	role := &Role{Name: "Super Admin", Permissions: []string{"menu.users"}}
	_ = s1.CreateRole(ctx, role)
	adm := &Admin{Username: "persist_admin", PasswordHash: "argon2id_secret_hash", RoleID: role.ID, IsSuper: true, IsActive: true}
	if err := s1.CreateAdmin(ctx, adm); err != nil {
		t.Fatalf("CreateAdmin: %v", err)
	}
	if err := s1.Close(); err != nil {
		t.Fatalf("Close1: %v", err)
	}

	s2, err := NewFileBackedStore(stateFile)
	if err != nil {
		t.Fatalf("NewFileBackedStore open2: %v", err)
	}
	defer s2.Close()
	gotAdm, err := s2.GetAdminByUsername(ctx, "persist_admin")
	if err != nil || gotAdm.PasswordHash != "argon2id_secret_hash" {
		t.Fatalf("expected persisted admin + json:\"-\" PasswordHash, got %+v err=%v", gotAdm, err)
	}
}
