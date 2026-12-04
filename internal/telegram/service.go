package telegram

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/titancore/titancore/internal/crypto"
	"github.com/titancore/titancore/internal/db"
	"github.com/titancore/titancore/internal/users"
	"github.com/titancore/titancore/internal/wallet"
)

const settingsKeyTelegram = "telegram_settings"

// Config holds persisted Telegram Bot settings (bot token encrypted at rest).
type Config struct {
	Enabled          bool     `json:"enabled"`
	BotTokenEnc      string   `json:"bot_token_enc,omitempty"`
	HasToken         bool     `json:"has_token"`
	AllowedChatIDs   []int64  `json:"allowed_chat_ids"`
	UseOutboundProxy bool     `json:"use_outbound_proxy"`
	OutboundProxyURL string   `json:"outbound_proxy_url"`
	AlertNodeTunnel  bool     `json:"alert_node_tunnel"`
	AlertResources   bool     `json:"alert_resources"`
	AlertAudit       bool     `json:"alert_audit"`
	AlertReceipts    bool     `json:"alert_receipts"`
	DailySummaryHour int      `json:"daily_summary_hour"` // 0..23 UTC, -1=off
	ScheduledBackup  string   `json:"scheduled_backup"`   // off, daily, weekly
}

// ConfigPatch updates Telegram settings cleanly from API requests without exposing token.
type ConfigPatch struct {
	Enabled          bool    `json:"enabled"`
	BotToken         string  `json:"bot_token,omitempty"`
	AllowedChatIDs   []int64 `json:"allowed_chat_ids"`
	UseOutboundProxy bool    `json:"use_outbound_proxy"`
	OutboundProxyURL string  `json:"outbound_proxy_url"`
	AlertNodeTunnel  bool    `json:"alert_node_tunnel"`
	AlertResources   bool    `json:"alert_resources"`
	AlertAudit       bool    `json:"alert_audit"`
	AlertReceipts    bool    `json:"alert_receipts"`
	DailySummaryHour int     `json:"daily_summary_hour"`
	ScheduledBackup  string  `json:"scheduled_backup"`
}

// Update mirrors a Telegram Bot API Update payload (commands + inline button callbacks).
type Update struct {
	UpdateID int64 `json:"update_id"`
	Message  *struct {
		MessageID int64 `json:"message_id"`
		Chat      struct {
			ID int64 `json:"id"`
		} `json:"chat"`
		Text string `json:"text"`
	} `json:"message,omitempty"`
	CallbackQuery *struct {
		ID      string `json:"id"`
		Data    string `json:"data"`
		Message *struct {
			Chat struct {
				ID int64 `json:"id"`
			} `json:"chat"`
		} `json:"message,omitempty"`
	} `json:"callback_query,omitempty"`
}

// InlineButton represents a Telegram InlineKeyboardButton.
type InlineButton struct {
	Text         string `json:"text"`
	CallbackData string `json:"callback_data"`
}

// OutgoingMessage captures rendered bot replies/notifications (sent over Bot API or logged in memory).
type OutgoingMessage struct {
	ChatID    int64          `json:"chat_id"`
	Text      string         `json:"text"`
	Buttons   [][]InlineButton `json:"buttons,omitempty"`
	ViaProxy  bool           `json:"via_proxy"`
	SentAt    time.Time      `json:"sent_at"`
}

// Service drives the Telegram Management Bot, proxy bypass transport, and wallet/node alerts.
type Service struct {
	store     db.Store
	masterKey []byte
	users     *users.Service
	wallet    *wallet.Service
	apiBase   string

	mu      sync.Mutex
	sentLog []OutgoingMessage
}

func NewService(store db.Store, masterKey []byte, usersSvc *users.Service, walletSvc *wallet.Service) *Service {
	return &Service{
		store:     store,
		masterKey: masterKey,
		users:     usersSvc,
		wallet:    walletSvc,
		apiBase:   "https://api.telegram.org",
	}
}

func (s *Service) SetAPIBaseForTest(base string) { s.apiBase = strings.TrimRight(base, "/") }

func (s *Service) GetConfig(ctx context.Context) Config {
	cfg := Config{
		AlertNodeTunnel:  true,
		AlertResources:   true,
		AlertReceipts:    true,
		DailySummaryHour: 20,
		ScheduledBackup:  "daily",
		OutboundProxyURL: "socks5://127.0.0.1:10808",
	}
	raw, err := s.store.GetSetting(ctx, settingsKeyTelegram)
	if err == nil && len(raw) > 0 {
		var saved Config
		if json.Unmarshal(raw, &saved) == nil {
			cfg = saved
		}
	}
	cfg.HasToken = cfg.BotTokenEnc != ""
	cfg.BotTokenEnc = "" // never leak encrypted token in API responses
	return cfg
}

func (s *Service) getInternalConfig(ctx context.Context) Config {
	cfg := Config{OutboundProxyURL: "socks5://127.0.0.1:10808"}
	if raw, err := s.store.GetSetting(ctx, settingsKeyTelegram); err == nil && len(raw) > 0 {
		_ = json.Unmarshal(raw, &cfg)
	}
	return cfg
}

func (s *Service) SaveConfig(ctx context.Context, patch ConfigPatch) (Config, error) {
	cur := s.getInternalConfig(ctx)
	cur.Enabled = patch.Enabled
	if strings.TrimSpace(patch.BotToken) != "" {
		enc, err := crypto.EncryptString(s.masterKey, strings.TrimSpace(patch.BotToken))
		if err != nil {
			return Config{}, err
		}
		cur.BotTokenEnc = enc
	}
	cur.AllowedChatIDs = patch.AllowedChatIDs
	cur.UseOutboundProxy = patch.UseOutboundProxy
	if strings.TrimSpace(patch.OutboundProxyURL) != "" {
		cur.OutboundProxyURL = strings.TrimSpace(patch.OutboundProxyURL)
	}
	cur.AlertNodeTunnel = patch.AlertNodeTunnel
	cur.AlertResources = patch.AlertResources
	cur.AlertAudit = patch.AlertAudit
	cur.AlertReceipts = patch.AlertReceipts
	cur.DailySummaryHour = patch.DailySummaryHour
	if patch.ScheduledBackup != "" {
		cur.ScheduledBackup = patch.ScheduledBackup
	}
	raw, _ := json.Marshal(cur)
	if err := s.store.SetSetting(ctx, settingsKeyTelegram, raw); err != nil {
		return Config{}, err
	}
	return s.GetConfig(ctx), nil
}

// BuildHTTPClient returns an HTTP client honoring the outbound proxy bypass setting for filtered servers.
func (s *Service) BuildHTTPClient(ctx context.Context) (*http.Client, bool) {
	cfg := s.getInternalConfig(ctx)
	tr := &http.Transport{}
	viaProxy := false
	if cfg.UseOutboundProxy && strings.TrimSpace(cfg.OutboundProxyURL) != "" {
		if u, err := url.Parse(cfg.OutboundProxyURL); err == nil {
			tr.Proxy = http.ProxyURL(u)
			viaProxy = true
		}
	}
	return &http.Client{Timeout: 8 * time.Second, Transport: tr}, viaProxy
}

func (s *Service) isAllowedChat(cfg Config, chatID int64) bool {
	if len(cfg.AllowedChatIDs) == 0 {
		return false
	}
	for _, id := range cfg.AllowedChatIDs {
		if id == chatID {
			return true
		}
	}
	return false
}

// HandleUpdate processes Telegram commands (/start, /id, /user, /on, /off, /stats, /help, or plain username)
// and inline Approve/Reject wallet top-up callbacks.
func (s *Service) HandleUpdate(ctx context.Context, upd Update) (string, error) {
	cfg := s.getInternalConfig(ctx)

	if upd.CallbackQuery != nil {
		chatID := int64(0)
		if upd.CallbackQuery.Message != nil {
			chatID = upd.CallbackQuery.Message.Chat.ID
		}
		if !s.isAllowedChat(cfg, chatID) {
			return "Unauthorized chat_id", nil
		}
		reply := s.handleCallback(ctx, upd.CallbackQuery.Data)
		_ = s.SendMessage(ctx, chatID, reply, nil)
		return reply, nil
	}

	if upd.Message == nil {
		return "", nil
	}
	chatID := upd.Message.Chat.ID
	text := strings.TrimSpace(upd.Message.Text)
	if text == "/id" || text == "/start" {
		msg := fmt.Sprintf("TitanCore Bot Active\nYour Telegram Chat ID: %d\nUse /help for commands.", chatID)
		_ = s.SendMessage(ctx, chatID, msg, nil)
		return msg, nil
	}
	if !s.isAllowedChat(cfg, chatID) {
		msg := fmt.Sprintf("Access denied for chat_id %d. Add this ID in Settings -> Telegram Bot.", chatID)
		_ = s.SendMessage(ctx, chatID, msg, nil)
		return msg, nil
	}

	reply := s.routeCommand(ctx, text)
	_ = s.SendMessage(ctx, chatID, reply, nil)
	return reply, nil
}

func (s *Service) routeCommand(ctx context.Context, text string) string {
	fields := strings.Fields(text)
	if len(fields) == 0 {
		return ""
	}
	cmd := strings.ToLower(fields[0])
	switch cmd {
	case "/help":
		return strings.Join([]string{
			"TitanCore Management Commands:",
			"/id - Show your Chat ID",
			"/stats - Live cluster, user & online summary",
			"/user <name> (or plain <name>) - Inspect VPN user",
			"/on <name> - Enable VPN user",
			"/off <name> - Disable VPN user",
		}, "\n")
	case "/stats":
		return s.BuildDailySummaryText(ctx)
	case "/user":
		if len(fields) < 2 {
			return "Usage: /user <username>"
		}
		return s.lookupUserText(ctx, fields[1])
	case "/on":
		if len(fields) < 2 {
			return "Usage: /on <username>"
		}
		return s.toggleUser(ctx, fields[1], true)
	case "/off":
		if len(fields) < 2 {
			return "Usage: /off <username>"
		}
		return s.toggleUser(ctx, fields[1], false)
	default:
		if !strings.HasPrefix(cmd, "/") && len(fields) == 1 {
			return s.lookupUserText(ctx, fields[0])
		}
		return "Unknown command. Send /help for usage."
	}
}

func (s *Service) lookupUserText(ctx context.Context, username string) string {
	u, err := s.store.GetUserByUsername(ctx, username)
	if err != nil {
		return fmt.Sprintf("User %q not found.", username)
	}
	quota := "Unlimited"
	if u.QuotaBytes > 0 {
		quota = fmt.Sprintf("%.2f GiB", float64(u.QuotaBytes)/(1024*1024*1024))
	}
	used := fmt.Sprintf("%.2f GiB", float64(u.UsedBytes)/(1024*1024*1024))
	return fmt.Sprintf("User: %s\nStatus: %s (online=%v)\nUsage: %s / %s", u.Username, u.Status, u.IsOnline, used, quota)
}

func (s *Service) toggleUser(ctx context.Context, username string, enable bool) string {
	u, err := s.store.GetUserByUsername(ctx, username)
	if err != nil {
		return fmt.Sprintf("User %q not found.", username)
	}
	actor := s.firstSuperAdmin(ctx)
	if actor == nil || s.users == nil {
		return "User service unavailable."
	}
	updated, err := s.users.ToggleUserStatus(ctx, actor, u.ID, enable)
	if err != nil {
		return "Failed: " + err.Error()
	}
	return fmt.Sprintf("User %s is now %s.", updated.Username, updated.Status)
}

func (s *Service) handleCallback(ctx context.Context, data string) string {
	parts := strings.SplitN(data, ":", 2)
	if len(parts) != 2 {
		return "Invalid action"
	}
	txID, err := uuid.Parse(parts[1])
	if err != nil {
		return "Invalid transaction ID"
	}
	actor := s.firstSuperAdmin(ctx)
	if actor == nil || s.wallet == nil {
		return "Wallet service unavailable"
	}
	switch parts[0] {
	case "approve_topup":
		tx, err := s.wallet.ReviewTopUp(ctx, actor, txID, true, "Approved via Telegram Bot")
		if err != nil {
			return "Approve failed: " + err.Error()
		}
		return fmt.Sprintf("Approved Top-Up %.2f (new balance: %.2f)", tx.Amount, tx.BalanceAfter)
	case "reject_topup":
		tx, err := s.wallet.ReviewTopUp(ctx, actor, txID, false, "Rejected via Telegram Bot")
		if err != nil {
			return "Reject failed: " + err.Error()
		}
		return fmt.Sprintf("Rejected Top-Up %.2f", tx.Amount)
	default:
		return "Unknown callback action"
	}
}

func (s *Service) firstSuperAdmin(ctx context.Context) *db.Admin {
	admins, _ := s.store.ListAdmins(ctx)
	for i := range admins {
		if admins[i].IsSuper && admins[i].IsActive {
			return &admins[i]
		}
	}
	return nil
}

// NotifyWalletReceipt sends an inline Approve/Reject keyboard notification to authorized Telegram chats.
func (s *Service) NotifyWalletReceipt(ctx context.Context, tx *db.WalletTransaction) int {
	cfg := s.getInternalConfig(ctx)
	if !cfg.AlertReceipts {
		return 0
	}
	text := fmt.Sprintf("New Wallet Top-Up Request\nAdmin: %s\nAmount: %.2f\nTX Ref: %s\nNote: %s",
		tx.ActorUsername, tx.Amount, tx.TXRef, tx.Note)
	buttons := [][]InlineButton{{
		{Text: "Approve", CallbackData: "approve_topup:" + tx.ID.String()},
		{Text: "Reject", CallbackData: "reject_topup:" + tx.ID.String()},
	}}
	sent := 0
	for _, cid := range cfg.AllowedChatIDs {
		if err := s.SendMessage(ctx, cid, text, buttons); err == nil {
			sent++
		}
	}
	return sent
}

// BuildDailySummaryText compiles system statistics for `/stats` and scheduled daily summaries.
func (s *Service) BuildDailySummaryText(ctx context.Context) string {
	allUsers, _ := s.store.ListUsers(ctx, nil)
	allNodes, _ := s.store.ListNodes(ctx)
	onlineUsers, activeUsers := 0, 0
	var totalUsed int64
	for _, u := range allUsers {
		if u.Status == "active" {
			activeUsers++
		}
		if u.IsOnline {
			onlineUsers++
		}
		totalUsed += u.UsedBytes
	}
	onlineNodes := 0
	for _, n := range allNodes {
		if n.Status == "online" {
			onlineNodes++
		}
	}
	return fmt.Sprintf("TitanCore Stats\nUsers: %d active / %d total (%d online)\nNodes: %d online / %d total\nUsed Traffic: %.2f GiB",
		activeUsers, len(allUsers), onlineUsers, onlineNodes, len(allNodes), float64(totalUsed)/(1024*1024*1024))
}

// BroadcastAlert dispatches node/tunnel/resource alerts to all configured Telegram chats.
func (s *Service) BroadcastAlert(ctx context.Context, text string) int {
	cfg := s.getInternalConfig(ctx)
	if !cfg.Enabled {
		return 0
	}
	sent := 0
	for _, cid := range cfg.AllowedChatIDs {
		if err := s.SendMessage(ctx, cid, text, nil); err == nil {
			sent++
		}
	}
	return sent
}

func (s *Service) SendMessage(ctx context.Context, chatID int64, text string, buttons [][]InlineButton) error {
	cfg := s.getInternalConfig(ctx)
	client, viaProxy := s.BuildHTTPClient(ctx)

	msgRec := OutgoingMessage{
		ChatID:   chatID,
		Text:     text,
		Buttons:  buttons,
		ViaProxy: viaProxy,
		SentAt:   time.Now().UTC(),
	}
	s.mu.Lock()
	s.sentLog = append(s.sentLog, msgRec)
	if len(s.sentLog) > 100 {
		s.sentLog = s.sentLog[len(s.sentLog)-100:]
	}
	s.mu.Unlock()

	if cfg.BotTokenEnc == "" {
		return nil
	}
	token, err := crypto.DecryptString(s.masterKey, cfg.BotTokenEnc)
	if err != nil || token == "" {
		return err
	}
	payload := map[string]any{
		"chat_id": strconv.FormatInt(chatID, 10),
		"text":    text,
	}
	if len(buttons) > 0 {
		payload["reply_markup"] = map[string]any{"inline_keyboard": buttons}
	}
	body, _ := json.Marshal(payload)
	endpoint := fmt.Sprintf("%s/bot%s/sendMessage", s.apiBase, token)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	if resp.StatusCode >= 400 {
		return fmt.Errorf("telegram API returned HTTP %d", resp.StatusCode)
	}
	return nil
}

func (s *Service) SentMessages() []OutgoingMessage {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := make([]OutgoingMessage, len(s.sentLog))
	copy(cp, s.sentLog)
	return cp
}
