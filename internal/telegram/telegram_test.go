package telegram

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/titancore/titancore/internal/auth"
	"github.com/titancore/titancore/internal/cache"
	"github.com/titancore/titancore/internal/config"
	"github.com/titancore/titancore/internal/db"
	"github.com/titancore/titancore/internal/nodes"
	"github.com/titancore/titancore/internal/users"
	"github.com/titancore/titancore/internal/wallet"
)

func TestTelegramCommandsInlineReceiptAndProxyTransport(t *testing.T) {
	ctx := context.Background()
	ds := db.NewMemoryStore()
	defer ds.Close()
	cs := cache.NewMemoryStore()

	var botHits atomic.Int32
	tgMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		botHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer tgMock.Close()

	authSvc, _ := auth.NewService(ctx, ds, cs, config.Config{InitUser: "super", InitPass: "SuperPass!2026"})
	_ = authSvc.Bootstrap(ctx)
	super, _ := ds.GetAdminByUsername(ctx, "super")

	localAgent := nodes.NewAgentServer("local", t.TempDir(), nil)
	ca, _ := nodes.LoadOrCreateCA(ctx, ds, authSvc.MasterKey())
	hub, _ := nodes.NewHub(ds, ca, localAgent)

	usersSvc := users.NewService(ds, hub, authSvc, authSvc.MasterKey())
	walletSvc := wallet.NewService(ds, nil)

	n := &db.Node{Name: "DE-1", Host: "10.0.0.2", IsLocal: true, Status: "online"}
	_ = ds.CreateNode(ctx, n)
	_, err := usersSvc.CreateUser(ctx, super, users.UserInput{
		Username: "reza", QuotaGB: 10, DurationDays: 30,
		Bindings: []users.BindingInput{{NodeID: n.ID, IsPrimary: true, Protocols: []string{"wg"}}},
	})
	if err != nil {
		t.Fatalf("CreateUser failed: %v", err)
	}

	tg := NewService(ds, authSvc.MasterKey(), usersSvc, walletSvc)
	tg.SetAPIBaseForTest(tgMock.URL)
	if _, err := tg.SaveConfig(ctx, ConfigPatch{
		Enabled:          true,
		BotToken:         "123456:TEST_TOKEN",
		AllowedChatIDs:   []int64{998877},
		UseOutboundProxy: true,
		OutboundProxyURL: "socks5://127.0.0.1:10808",
		AlertReceipts:    true,
	}); err != nil {
		t.Fatalf("SaveConfig failed: %v", err)
	}
	if _, viaProxy := tg.BuildHTTPClient(ctx); !viaProxy {
		t.Fatalf("expected outbound proxy bypass enabled on HTTP client")
	}

	// Clear outbound proxy for local httptest delivery test
	_, _ = tg.SaveConfig(ctx, ConfigPatch{
		Enabled:          true,
		AllowedChatIDs:   []int64{998877},
		UseOutboundProxy: false,
		AlertReceipts:    true,
	})

	// /id, plain username lookup, /off, /on, /stats
	if rep, _ := tg.HandleUpdate(ctx, Update{Message: &struct {
		MessageID int64 `json:"message_id"`
		Chat      struct{ ID int64 `json:"id"` } `json:"chat"`
		Text      string `json:"text"`
	}{Chat: struct{ ID int64 `json:"id"` }{ID: 998877}, Text: "/id"}}); !strings.Contains(rep, "998877") {
		t.Fatalf("expected chat id in /id response, got %s", rep)
	}

	if rep, _ := tg.HandleUpdate(ctx, Update{Message: &struct {
		MessageID int64 `json:"message_id"`
		Chat      struct{ ID int64 `json:"id"` } `json:"chat"`
		Text      string `json:"text"`
	}{Chat: struct{ ID int64 `json:"id"` }{ID: 998877}, Text: "reza"}}); !strings.Contains(rep, "User: reza") {
		t.Fatalf("expected plain username lookup for reza, got %s", rep)
	}

	_, _ = tg.HandleUpdate(ctx, Update{Message: &struct {
		MessageID int64 `json:"message_id"`
		Chat      struct{ ID int64 `json:"id"` } `json:"chat"`
		Text      string `json:"text"`
	}{Chat: struct{ ID int64 `json:"id"` }{ID: 998877}, Text: "/off reza"}})
	uOff, _ := ds.GetUserByUsername(ctx, "reza")
	if uOff.Status != "disabled" {
		t.Fatalf("expected /off to disable reza, got %s", uOff.Status)
	}

	_, _ = tg.HandleUpdate(ctx, Update{Message: &struct {
		MessageID int64 `json:"message_id"`
		Chat      struct{ ID int64 `json:"id"` } `json:"chat"`
		Text      string `json:"text"`
	}{Chat: struct{ ID int64 `json:"id"` }{ID: 998877}, Text: "/on reza"}})
	uOn, _ := ds.GetUserByUsername(ctx, "reza")
	if uOn.Status != "active" {
		t.Fatalf("expected /on to enable reza, got %s", uOn.Status)
	}

	// Wallet receipt notification + inline Approve button callback
	resRole, _ := ds.GetRoleByName(ctx, "Reseller")
	reseller := &db.Admin{Username: "ali_tg", PasswordHash: "x", RoleID: resRole.ID, IsActive: true}
	_ = ds.CreateAdmin(ctx, reseller)
	reqTx, _ := walletSvc.RequestTopUp(ctx, reseller, 30, "TG-REF", "receipt")
	if tg.NotifyWalletReceipt(ctx, reqTx) != 1 {
		t.Fatalf("expected wallet receipt sent to chat 998877")
	}

	rawCb := `{"callback_query":{"id":"cb1","data":"approve_topup:` + reqTx.ID.String() + `","message":{"chat":{"id":998877}}}}`
	var upd Update
	_ = json.Unmarshal([]byte(rawCb), &upd)
	rep, _ := tg.HandleUpdate(ctx, upd)
	if !strings.Contains(rep, "Approved Top-Up 30.00") {
		t.Fatalf("expected approved callback reply, got %s", rep)
	}
	resAfter, _ := ds.GetAdminByID(ctx, reseller.ID)
	if resAfter.BalanceAmount != 30.0 {
		t.Fatalf("expected reseller balance 30.0 after inline Telegram approve, got %.2f", resAfter.BalanceAmount)
	}
	if botHits.Load() == 0 {
		t.Fatalf("expected HTTP calls to Telegram Bot API endpoint")
	}
}
