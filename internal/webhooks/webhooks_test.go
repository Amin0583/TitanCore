package webhooks

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/google/uuid"
	"github.com/titancore/titancore/internal/db"
)

func TestWebhookSignedDeliveryAndTenantIsolation(t *testing.T) {
	ctx := context.Background()
	ds := db.NewMemoryStore()
	defer ds.Close()

	var gotSig, gotEvent string
	var gotBody []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotSig = r.Header.Get("X-TitanCore-Signature")
		gotEvent = r.Header.Get("X-TitanCore-Event")
		gotBody, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()

	role := &db.Role{Name: "Reseller"}
	_ = ds.CreateRole(ctx, role)
	a1 := &db.Admin{ID: uuid.New(), Username: "r1", PasswordHash: "x", RoleID: role.ID, IsActive: true}
	a2 := &db.Admin{ID: uuid.New(), Username: "r2", PasswordHash: "x", RoleID: role.ID, IsActive: true}
	_ = ds.CreateAdmin(ctx, a1)
	_ = ds.CreateAdmin(ctx, a2)

	svc := NewService(ds, []byte("0123456789abcdef0123456789abcdef"))
	svc.SetAllowLocalForTest(true)

	wh, err := svc.Create(ctx, a1, "Mirza Sales Bot", srv.URL, "super-secret", []string{"user.created"})
	if err != nil {
		t.Fatalf("Create webhook failed: %v", err)
	}

	// Tenant isolation: r2 cannot view/trigger r1's webhook
	if _, err := svc.TestDelivery(ctx, a2, wh.ID); err == nil {
		t.Fatalf("expected tenant isolation error for r2")
	}

	sent := svc.DispatchEvent(ctx, "user.created", &a1.ID, map[string]string{"username": "r1_ali"})
	if sent != 1 || gotEvent != "user.created" {
		t.Fatalf("expected 1 webhook dispatch, got sent=%d event=%s", sent, gotEvent)
	}
	mac := hmac.New(sha256.New, []byte("super-secret"))
	_, _ = mac.Write(gotBody)
	expectedSig := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	if gotSig != expectedSig {
		t.Fatalf("HMAC signature mismatch: got %s want %s", gotSig, expectedSig)
	}
}
