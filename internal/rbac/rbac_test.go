package rbac

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/titancore/titancore/internal/auth"
	"github.com/titancore/titancore/internal/cache"
	"github.com/titancore/titancore/internal/config"
	"github.com/titancore/titancore/internal/db"
)

func setupRBACTest(t *testing.T) (*Service, *auth.Service, db.Store) {
	t.Helper()
	ctx := context.Background()
	ds := db.NewMemoryStore()
	cs := cache.NewMemoryStore()
	authSvc, err := auth.NewService(ctx, ds, cs, config.Config{
		InitUser: "super",
		InitPass: "SuperPass!2026",
	})
	if err != nil {
		t.Fatalf("auth.NewService: %v", err)
	}
	if err := authSvc.Bootstrap(ctx); err != nil {
		t.Fatalf("Bootstrap: %v", err)
	}
	return NewService(ds), authSvc, ds
}

func TestReseller8WayGuardrailsAndTenantIsolation(t *testing.T) {
	ctx := context.Background()
	rbacSvc, _, ds := setupRBACTest(t)

	resellerRole, err := ds.GetRoleByName(ctx, "Reseller")
	if err != nil {
		t.Fatalf("GetRoleByName Reseller: %v", err)
	}

	ali, err := rbacSvc.CreateAdmin(ctx, AdminInput{
		Username:       "ali_reseller",
		Password:       "AliPass!2026",
		RoleID:         resellerRole.ID,
		QuotaGB:        100,
		MaxUsers:       50,
		UsernamePrefix: "ali_",
		BrandName:      "AliNet VPN",
		Guardrails: db.Guardrails{
			MinQuotaGB:      10,
			MaxQuotaGB:      100,
			MinDurationDays: 7,
			MaxDurationDays: 90,
			MinSpeedMbps:    5,
			MaxSpeedMbps:    50,
			MinDevices:      1,
			MaxDevices:      3,
		},
	})
	if err != nil {
		t.Fatalf("CreateAdmin ali: %v", err)
	}

	sara, err := rbacSvc.CreateAdmin(ctx, AdminInput{
		Username: "sara_reseller",
		Password: "SaraPass!2026",
		RoleID:   resellerRole.ID,
	})
	if err != nil {
		t.Fatalf("CreateAdmin sara: %v", err)
	}

	// Tenant isolation: ali trying to fetch sara must yield ErrNotFound (404)
	if _, err := rbacSvc.GetAdminForActor(ctx, ali, sara.ID); !errors.Is(err, db.ErrNotFound) {
		t.Fatalf("expected ErrNotFound for cross-tenant admin read, got %v", err)
	}

	// Guardrail checks
	validReq := UserPlanRequest{
		Username:       "ali_user1",
		QuotaGB:        50,
		DurationDays:   30,
		SpeedLimitMbps: 20,
		Devices:        2,
	}
	if err := ValidateResellerUserPlan(ali, resellerRole.Permissions, validReq); err != nil {
		t.Fatalf("expected valid plan to pass, got %v", err)
	}

	badPrefix := validReq
	badPrefix.Username = "user1"
	if err := ValidateResellerUserPlan(ali, resellerRole.Permissions, badPrefix); err == nil {
		t.Fatalf("expected error when username lacks prefix")
	}

	badQuota := validReq
	badQuota.QuotaGB = 150
	if err := ValidateResellerUserPlan(ali, resellerRole.Permissions, badQuota); err == nil {
		t.Fatalf("expected error when quota exceeds max guardrail")
	}

	unlimitedQuota := validReq
	unlimitedQuota.QuotaGB = 0
	if err := ValidateResellerUserPlan(ali, resellerRole.Permissions, unlimitedQuota); err == nil {
		t.Fatalf("expected error when role lacks users.unlimited_quota")
	}
}

func TestBulkAdminEditPreviewAndApply(t *testing.T) {
	ctx := context.Background()
	rbacSvc, _, ds := setupRBACTest(t)

	resellerRole, _ := ds.GetRoleByName(ctx, "Reseller")
	superAdmin, _ := ds.GetAdminByUsername(ctx, "super")

	a1, err := rbacSvc.CreateAdmin(ctx, AdminInput{
		Username:   "res1",
		Password:   "Pass123!45",
		RoleID:     resellerRole.ID,
		QuotaGB:    50,
		PricePerGB: 10,
	})
	if err != nil {
		t.Fatalf("CreateAdmin res1: %v", err)
	}

	req := BulkEditRequest{
		AdminIDs:         []uuid.UUID{a1.ID},
		QuotaOp:          "add",
		QuotaGB:          25,
		GrantPermissions: []string{"users.unlimited_quota"},
	}
	diffs, err := rbacSvc.PreviewBulkEdit(ctx, req)
	if err != nil {
		t.Fatalf("PreviewBulkEdit: %v", err)
	}
	if len(diffs) != 1 || diffs[0].After.QuotaBytes != 75*giB {
		t.Fatalf("unexpected diff preview: %+v", diffs)
	}
	if !HasPermission(diffs[0].After.Permissions, "users.unlimited_quota") {
		t.Fatalf("expected granted permission in diff preview")
	}

	if _, err := rbacSvc.ApplyBulkEdit(ctx, superAdmin, req); err != nil {
		t.Fatalf("ApplyBulkEdit: %v", err)
	}
	updated, err := ds.GetAdminByID(ctx, a1.ID)
	if err != nil || updated.QuotaBytes != 75*giB {
		t.Fatalf("expected updated quota 75 GiB, got %+v err=%v", updated, err)
	}
	if updated.RoleID == resellerRole.ID {
		t.Fatalf("expected cloned custom role so system Reseller role remains untouched")
	}
}
