package monitoring

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/titancore/titancore/internal/db"
	"github.com/titancore/titancore/internal/nodes"
	"github.com/titancore/titancore/internal/tunnels"
	"github.com/titancore/titancore/proto/agentpb"
)

// NetwatchProber abstracts Ping/TCP/HTTP network probes for deterministic testing.
type NetwatchProber interface {
	Probe(ctx context.Context, rule db.NetwatchRule) (latencyMS int, err error)
}

type defaultNetwatchProber struct {
	client *http.Client
}

func (p defaultNetwatchProber) Probe(ctx context.Context, rule db.NetwatchRule) (int, error) {
	timeout := time.Duration(rule.TimeoutMS) * time.Millisecond
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	t0 := time.Now()
	switch strings.ToLower(rule.ProbeType) {
	case "http", "https":
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, rule.ProbeTarget, nil)
		if err != nil {
			return 0, err
		}
		cl := p.client
		if cl == nil {
			cl = &http.Client{Timeout: timeout}
		}
		resp, err := cl.Do(req)
		if err != nil {
			return 0, err
		}
		_ = resp.Body.Close()
		if resp.StatusCode >= 400 {
			return int(time.Since(t0).Milliseconds()), fmt.Errorf("http status %d", resp.StatusCode)
		}
		return maxInt(1, int(time.Since(t0).Milliseconds())), nil

	case "tcp":
		target := rule.ProbeTarget
		if !strings.Contains(target, ":") {
			target = net.JoinHostPort(target, "443")
		}
		d := net.Dialer{Timeout: timeout}
		c, err := d.DialContext(ctx, "tcp", target)
		if err != nil {
			return 0, err
		}
		_ = c.Close()
		return maxInt(1, int(time.Since(t0).Milliseconds())), nil

	default: // "ping": fast TCP reachability probe on standard VPN/SSH control ports (22/443/80)
		host := rule.ProbeTarget
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		d := net.Dialer{Timeout: timeout}
		for _, port := range []string{"443", "22", "80"} {
			c, err := d.DialContext(ctx, "tcp", net.JoinHostPort(host, port))
			if err == nil {
				_ = c.Close()
				return maxInt(1, int(time.Since(t0).Milliseconds())), nil
			}
		}
		return 0, errors.New("host unreachable on ping probe ports")
	}
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

// NetwatchAlert captures triggered actions for in-memory inspection & Telegram integration.
type NetwatchAlert struct {
	RuleID    uuid.UUID `json:"rule_id"`
	RuleName  string    `json:"rule_name"`
	State     string    `json:"state"`
	Actions   []string  `json:"actions_executed"`
	Detail    string    `json:"detail"`
	Timestamp time.Time `json:"timestamp"`
}

// NetwatchEngine evaluates conditional Ping/TCP/HTTP rules and runs automated actions.
type NetwatchEngine struct {
	store          db.Store
	hub            *nodes.Hub
	tunnels        *tunnels.Service
	prober         NetwatchProber
	httpClient     *http.Client
	telegramHook   func(ctx context.Context, msg string)
	allowLocalHook bool

	mu     sync.Mutex
	alerts []NetwatchAlert
}

func NewNetwatchEngine(store db.Store, hub *nodes.Hub, tunSvc *tunnels.Service) *NetwatchEngine {
	return &NetwatchEngine{
		store:      store,
		hub:        hub,
		tunnels:    tunSvc,
		prober:     defaultNetwatchProber{},
		httpClient: &http.Client{Timeout: 4 * time.Second},
	}
}

func (e *NetwatchEngine) SetProber(p NetwatchProber)            { e.prober = p }
func (e *NetwatchEngine) SetAllowLocalWebhookForTest(allow bool) { e.allowLocalHook = allow }
func (e *NetwatchEngine) SetTelegramHook(fn func(ctx context.Context, msg string)) {
	e.telegramHook = fn
}

func (e *NetwatchEngine) RecentAlerts() []NetwatchAlert {
	e.mu.Lock()
	defer e.mu.Unlock()
	cp := make([]NetwatchAlert, len(e.alerts))
	copy(cp, e.alerts)
	return cp
}

// EvaluateAll runs every enabled NetwatchRule and triggers Failover / Restart / Telegram / Webhook actions on state transitions.
func (e *NetwatchEngine) EvaluateAll(ctx context.Context) ([]db.NetwatchRule, []NetwatchAlert, error) {
	rules, err := e.store.ListNetwatchRules(ctx)
	if err != nil {
		return nil, nil, err
	}
	var triggered []NetwatchAlert
	updated := make([]db.NetwatchRule, 0, len(rules))
	now := time.Now().UTC()

	for _, r := range rules {
		if !r.IsEnabled {
			updated = append(updated, r)
			continue
		}
		lat, probeErr := e.prober.Probe(ctx, r)
		r.LastCheckedAt = &now
		r.LastLatencyMS = lat

		if probeErr == nil {
			wasDown := r.LastState == "down"
			r.ConsecutiveFails = 0
			r.LastState = "up"
			r.LastError = ""
			_ = e.store.UpdateNetwatchRule(ctx, &r)
			if wasDown {
				alert := e.dispatchAlert(ctx, r, "recovered", []string{"telegram_alert"}, fmt.Sprintf("Netwatch recovered: %s (%dms)", r.Name, lat))
				triggered = append(triggered, alert)
			}
			updated = append(updated, r)
			continue
		}

		r.ConsecutiveFails++
		r.LastError = probeErr.Error()
		thresh := r.FailThreshold
		if thresh <= 0 {
			thresh = 3
		}
		wasAlreadyDown := r.LastState == "down"
		if r.ConsecutiveFails >= thresh {
			r.LastState = "down"
			if !wasAlreadyDown {
				execActions := e.executeDownActions(ctx, r, probeErr.Error())
				alert := e.dispatchAlert(ctx, r, "down", execActions, probeErr.Error())
				triggered = append(triggered, alert)
			}
		}
		_ = e.store.UpdateNetwatchRule(ctx, &r)
		updated = append(updated, r)
	}
	return updated, triggered, nil
}

func (e *NetwatchEngine) executeDownActions(ctx context.Context, r db.NetwatchRule, reason string) []string {
	var ran []string
	for _, act := range r.Actions {
		switch act {
		case "failover":
			if e.failoverTarget(ctx, r) {
				ran = append(ran, "failover")
			}
		case "restart_interface":
			if e.restartTargetInterface(ctx, r) {
				ran = append(ran, "restart_interface")
			}
		case "telegram_alert":
			msg := fmt.Sprintf("[Netwatch DOWN] %s (%s=%s): %s", r.Name, r.ProbeType, r.ProbeTarget, reason)
			if e.telegramHook != nil {
				e.telegramHook(ctx, msg)
			}
			ran = append(ran, "telegram_alert")
		case "webhook":
			if e.sendWebhook(ctx, r, reason) {
				ran = append(ran, "webhook")
			}
		}
	}
	return ran
}

func (e *NetwatchEngine) failoverTarget(ctx context.Context, r db.NetwatchRule) bool {
	if r.TargetType == "tunnel" {
		if tid, err := uuid.Parse(r.TargetID); err == nil {
			if tun, err := e.store.GetTunnelByID(ctx, tid); err == nil && tun.BackupTunnelID != nil {
				tun.IsActive = false
				tun.HealthStatus = "failed_over"
				_ = e.store.UpdateTunnel(ctx, tun)
				if routes, err := e.store.ListNodeRoutesReferencingTunnel(ctx, tid); err == nil {
					for _, nr := range routes {
						nr.TunnelID = tun.BackupTunnelID
						_ = e.store.UpsertNodeRoute(ctx, &nr)
					}
				}
				return true
			}
		}
	}
	if r.TargetType == "node" && r.BackupTargetID != "" {
		if nid, err := uuid.Parse(r.TargetID); err == nil {
			if bakID, err := uuid.Parse(r.BackupTargetID); err == nil {
				if nr, err := e.store.GetNodeRoute(ctx, nid); err == nil {
					nr.ExitType = "tunnel"
					nr.TunnelID = &bakID
					_ = e.store.UpsertNodeRoute(ctx, nr)
					return true
				}
			}
		}
	}
	return false
}

func (e *NetwatchEngine) restartTargetInterface(ctx context.Context, r db.NetwatchRule) bool {
	if e.hub == nil {
		return false
	}
	nid, err := uuid.Parse(r.TargetID)
	if err != nil {
		return false
	}
	n, err := e.store.GetNodeByID(ctx, nid)
	if err != nil {
		return false
	}
	cli, err := e.hub.ClientForNode(n)
	if err != nil {
		return false
	}
	resp, err := cli.ConfigureProtocol(ctx, &agentpb.ProtocolActionRequest{
		Protocol: "awg",
		Action:   "restart",
	})
	return err == nil && resp.OK
}

func (e *NetwatchEngine) sendWebhook(ctx context.Context, r db.NetwatchRule, reason string) bool {
	if strings.TrimSpace(r.WebhookURL) == "" {
		return false
	}
	if !e.allowLocalHook && !isSafePublicWebhookURL(r.WebhookURL) {
		return false
	}
	body, _ := json.Marshal(map[string]any{
		"event":        "netwatch.down",
		"rule_id":      r.ID.String(),
		"rule_name":    r.Name,
		"target_type":  r.TargetType,
		"target_id":    r.TargetID,
		"probe_target": r.ProbeTarget,
		"reason":       reason,
		"timestamp":    time.Now().UTC().Format(time.RFC3339),
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.WebhookURL, bytes.NewReader(body))
	if err != nil {
		return false
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := e.httpClient.Do(req)
	if err != nil {
		return false
	}
	_ = resp.Body.Close()
	return resp.StatusCode >= 200 && resp.StatusCode < 300
}

func isSafePublicWebhookURL(raw string) bool {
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

func (e *NetwatchEngine) dispatchAlert(ctx context.Context, r db.NetwatchRule, state string, actions []string, detail string) NetwatchAlert {
	alert := NetwatchAlert{
		RuleID:    r.ID,
		RuleName:  r.Name,
		State:     state,
		Actions:   actions,
		Detail:    detail,
		Timestamp: time.Now().UTC(),
	}
	e.mu.Lock()
	e.alerts = append(e.alerts, alert)
	if len(e.alerts) > 100 {
		e.alerts = e.alerts[len(e.alerts)-100:]
	}
	e.mu.Unlock()
	_ = e.store.InsertAuditLog(ctx, &db.AuditLog{
		ActorUsername: "netwatch",
		Action:        "netwatch." + state,
		TargetType:    "netwatch_rule",
		TargetID:      r.ID.String(),
		Details:       mustJSON(alert),
	})
	return alert
}

func mustJSON(v any) json.RawMessage {
	b, _ := json.Marshal(v)
	return b
}
