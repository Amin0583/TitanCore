package wallet

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/google/uuid"
	"github.com/titancore/titancore/internal/db"
)

func setupWalletFixture(t *testing.T) (*db.MemoryStore, *Service, *db.Admin, *db.Admin) {
	t.Helper()
	ctx := context.Background()
	ds := db.NewMemoryStore()
	superRole := &db.Role{Name: "Super Admin", IsSystem: true}
	resRole := &db.Role{Name: "Reseller", IsSystem: true}
	_ = ds.CreateRole(ctx, superRole)
	_ = ds.CreateRole(ctx, resRole)

	super := &db.Admin{Username: "super", PasswordHash: "x", RoleID: superRole.ID, IsSuper: true, IsActive: true}
	reseller := &db.Admin{
		Username:             "ali",
		PasswordHash:         "y",
		RoleID:               resRole.ID,
		IsActive:             true,
		PricePerGB:           2.5,
		AllowNegativeBalance: true,
		DebtLimit:            10.0,
		BalanceAmount:        25.0,
	}
	_ = ds.CreateAdmin(ctx, super)
	_ = ds.CreateAdmin(ctx, reseller)
	svc := NewService(ds, nil)
	return ds, svc, super, reseller
}

func TestWalletDualAccountDebtCeilingAndPricing(t *testing.T) {
	ctx := context.Background()
	ds, svc, super, reseller := setupWalletFixture(t)
	defer ds.Close()

	// Buy 10 GiB at reseller's custom 2.5/GiB = 25.0 cost (balance 25 -> 0)
	tx, err := svc.PurchaseQuota(ctx, reseller, reseller.ID, 10, "buy 10g")
	if err != nil {
		t.Fatalf("PurchaseQuota failed: %v", err)
	}
	if tx.BalanceAfter != 0 || tx.QuotaAfter != 10*1024*1024*1024 {
		t.Fatalf("unexpected balances after 10G purchase: %+v", tx)
	}

	// Buy 4 GiB using debt ceiling (-10.0 allowed)
	tx2, err := svc.PurchaseQuota(ctx, reseller, reseller.ID, 4, "buy 4g on credit")
	if err != nil {
		t.Fatalf("PurchaseQuota on credit failed: %v", err)
	}
	if tx2.BalanceAfter != -10.0 {
		t.Fatalf("expected balance -10.0 at debt ceiling, got %.2f", tx2.BalanceAfter)
	}

	// Exceeding debt ceiling must fail without mutating balance or quota
	if _, err := svc.PurchaseQuota(ctx, reseller, reseller.ID, 1, "over debt limit"); !errors.Is(err, ErrInsufficientFunds) {
		t.Fatalf("expected ErrInsufficientFunds past debt ceiling, got %v", err)
	}

	// Non-super cannot approve top-up or make announcements
	reqTx, err := svc.RequestTopUp(ctx, reseller, 50, "TX-9988", "bank transfer")
	if err != nil {
		t.Fatalf("RequestTopUp failed: %v", err)
	}
	if _, err := svc.ReviewTopUp(ctx, reseller, reqTx.ID, true, "self"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("expected ErrForbidden for self-approval, got %v", err)
	}
	if err := svc.CreateAnnouncement(ctx, reseller, &db.Announcement{Title: "Hi", Body: "Test"}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("expected ErrForbidden for reseller announcement")
	}

	// Super Admin approves -> balance -10 + 50 = 40
	rev, err := svc.ReviewTopUp(ctx, super, reqTx.ID, true, "verified")
	if err != nil {
		t.Fatalf("ReviewTopUp failed: %v", err)
	}
	if rev.Status != "approved" || rev.BalanceAfter != 40.0 {
		t.Fatalf("expected approved balance 40.0, got %+v", rev)
	}
}

func TestWalletACIDConcurrencySafety(t *testing.T) {
	ctx := context.Background()
	ds, svc, super, reseller := setupWalletFixture(t)
	defer ds.Close()

	// 1. Concurrent TopUp Approval race: 20 goroutines trying to approve same request -> strictly 1 wins!
	reqTx, err := svc.RequestTopUp(ctx, reseller, 100, "TX-RACE", "race")
	if err != nil {
		t.Fatalf("RequestTopUp failed: %v", err)
	}
	var wins int32
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := svc.ReviewTopUp(ctx, super, reqTx.ID, true, "ok"); err == nil {
				atomic.AddInt32(&wins, 1)
			}
		}()
	}
	wg.Wait()
	if wins != 1 {
		t.Fatalf("expected strictly 1 top-up approval winner, got %d", wins)
	}
	afterApprove, _ := ds.GetAdminByID(ctx, reseller.ID)
	if afterApprove.BalanceAmount != 125.0 { // 25 + 100
		t.Fatalf("expected exact balance 125.0 after race, got %.4f", afterApprove.BalanceAmount)
	}

	// 2. Concurrent Quota Purchases draining balance + debt ceiling:
	// Total spendable = 125 + 10 debt = 135. Price = 2.5/GB -> max 54 purchases of 1 GB.
	var buyWins int32
	var wg2 sync.WaitGroup
	for i := 0; i < 80; i++ {
		wg2.Add(1)
		go func() {
			defer wg2.Done()
			if _, err := svc.PurchaseQuota(ctx, reseller, reseller.ID, 1, "concurrent"); err == nil {
				atomic.AddInt32(&buyWins, 1)
			}
		}()
	}
	wg2.Wait()
	if buyWins != 54 {
		t.Fatalf("expected strictly 54 concurrent 1GiB purchases, got %d", buyWins)
	}

	finalAdmin, _ := ds.GetAdminByID(ctx, reseller.ID)
	if finalAdmin.BalanceAmount < -10.0001 || finalAdmin.BalanceAmount > -9.9999 {
		t.Fatalf("expected exact balance -10.0 at ceiling, got %.4f", finalAdmin.BalanceAmount)
	}
	// Verify immutable ledger matches balance arithmetic
	ledger, _ := svc.ListLedger(ctx, super, db.WalletFilter{AdminID: &reseller.ID, Limit: 500})
	if len(ledger) != 55 { // 1 approved topup + 54 purchases
		t.Fatalf("expected 55 ledger entries, got %d", len(ledger))
	}
	_ = uuid.Nil
}
