package webhooks

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/titancore/titancore/internal/crypto"
	"github.com/titancore/titancore/internal/db"
)

// All supported outgoing webhook events (SPEC.md §10).
var SupportedEvents = []string{
	"user.created",
	"user.expired",
	"user.quota_80",
	"user.quota_100",
	"node.down",
	"netwatch.trigger",
	"wallet.topup",
}

// Service manages tenant-scoped outgoing webhook subscriptions and HMAC-signed delivery.
type Service struct {
	store          db.Store
	masterKey      []byte
	httpClient     *http.Client
	allowLocalTest bool
}

func NewService(store db.Store, masterKey []byte) *Service {
	return &Service{
		store:      store,
		masterKey:  masterKey,
		httpClient: &http.Client{Timeout: 5 * time.Second},
	}
}

func (s *Service) SetAllowLocalForTest(allow bool) { s.allowLocalTest = allow }

func (s *Service) Create(ctx context.Context, actor *db.Admin, name, targetURL, secret string, events []string) (*db.WebhookEndpoint, error) {
	if actor == nil {
		return nil, errors.New("unauthorized")
	}
	if strings.TrimSpace(name) == "" || strings.TrimSpace(targetURL) == "" {
		return nil, errors.New("name and url are required")
	}
	if !s.allowLocalTest && !isSafeWebhookURL(targetURL) {
		return nil, errors.New("webhook URL must be public http/https")
	}
	secEnc := ""
	if secret != "" {
		var err error
		secEnc, err = crypto.EncryptString(s.masterKey, secret)
		if err != nil {
			return nil, err
		}
	}
	wh := &db.WebhookEndpoint{
		AdminID:   actor.ID,
		Name:      strings.TrimSpace(name),
		URL:       strings.TrimSpace(targetURL),
		SecretEnc: secEnc,
		Events:    events,
		IsEnabled: true,
	}
	if err := s.store.CreateWebhook(ctx, wh); err != nil {
		return nil, err
	}
	return wh, nil
}

// DispatchEvent signs and delivers an event payload to all enabled matching webhook subscribers.
func (s *Service) DispatchEvent(ctx context.Context, event string, tenantAdminID *uuid.UUID, payload any) int {
	list, err := s.store.ListWebhooks(ctx, tenantAdminID)
	if err != nil {
		return 0
	}
	sent := 0
	for i := range list {
		wh := list[i]
		if !wh.IsEnabled || !matchesEvent(wh.Events, event) {
			continue
		}
		if err := s.deliver(ctx, &wh, event, payload); err == nil {
			sent++
		}
	}
	return sent
}

func (s *Service) TestDelivery(ctx context.Context, actor *db.Admin, webhookID uuid.UUID) (*db.WebhookEndpoint, error) {
	var tenant *uuid.UUID
	if actor != nil && !actor.IsSuper {
		tenant = &actor.ID
	}
	wh, err := s.store.GetWebhookByID(ctx, webhookID, tenant)
	if err != nil {
		return nil, err
	}
	err = s.deliver(ctx, wh, "webhook.test", map[string]any{
		"message": "TitanCore webhook test delivery",
		"time":    time.Now().UTC().Format(time.RFC3339),
	})
	return wh, err
}

func (s *Service) deliver(ctx context.Context, wh *db.WebhookEndpoint, event string, payload any) error {
	if !s.allowLocalTest && !isSafeWebhookURL(wh.URL) {
		return errors.New("blocked non-public webhook URL")
	}
	envelope, _ := json.Marshal(map[string]any{
		"event":     event,
		"timestamp": time.Now().UTC().Format(time.RFC3339),
		"data":      payload,
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, wh.URL, bytes.NewReader(envelope))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-TitanCore-Event", event)
	if wh.SecretEnc != "" {
		if plainSec, err := crypto.DecryptString(s.masterKey, wh.SecretEnc); err == nil && plainSec != "" {
			mac := hmac.New(sha256.New, []byte(plainSec))
			_, _ = mac.Write(envelope)
			req.Header.Set("X-TitanCore-Signature", "sha256="+hex.EncodeToString(mac.Sum(nil)))
		}
	}
	now := time.Now().UTC()
	wh.LastDeliveredAt = &now
	resp, err := s.httpClient.Do(req)
	if err != nil {
		wh.LastStatusCode = 0
		wh.LastError = err.Error()
		_ = s.store.UpdateWebhook(ctx, wh)
		return err
	}
	_ = resp.Body.Close()
	wh.LastStatusCode = resp.StatusCode
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		wh.LastError = fmt.Sprintf("HTTP %d", resp.StatusCode)
		_ = s.store.UpdateWebhook(ctx, wh)
		return errors.New(wh.LastError)
	}
	wh.LastError = ""
	_ = s.store.UpdateWebhook(ctx, wh)
	return nil
}

func matchesEvent(sub []string, event string) bool {
	if len(sub) == 0 {
		return true
	}
	for _, s := range sub {
		if s == "*" || s == event {
			return true
		}
	}
	return false
}

func isSafeWebhookURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return false
	}
	host := u.Hostname()
	if host == "" || strings.EqualFold(host, "localhost") {
		return false
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() {
			return false
		}
	}
	return true
}
