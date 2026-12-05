package users

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/titancore/titancore/internal/auth"
	"github.com/titancore/titancore/internal/crypto"
	"github.com/titancore/titancore/internal/db"
	"github.com/titancore/titancore/internal/nodes"
	"github.com/titancore/titancore/internal/protocols"
	"github.com/titancore/titancore/internal/rbac"
	"github.com/titancore/titancore/proto/agentpb"
)

const giB = int64(1024 * 1024 * 1024)
const trafficSettingsKey = "traffic_settings"

// Service coordinates user lifecycle, multi-node/protocol bindings, accounting, shaping, and reseller cascades.
type Service struct {
	store     db.Store
	hub       *nodes.Hub
	auth      *auth.Service
	masterKey []byte
}

func NewService(store db.Store, hub *nodes.Hub, authSvc *auth.Service, masterKey []byte) *Service {
	return &Service{store: store, hub: hub, auth: authSvc, masterKey: masterKey}
}

// BindingInput specifies one node + protocol list in the Create/Edit User matrix.
type BindingInput struct {
	NodeID    uuid.UUID `json:"node_id"`
	IsPrimary bool      `json:"is_primary"`
	Protocols []string  `json:"protocols"` // wg, awg, openvpn
}

// UserInput captures fields for creating or updating a VPN user.
type UserInput struct {
	Username            string          `json:"username"`
	OVPNPassword        string          `json:"ovpn_password,omitempty"`
	DownloadPassword    string          `json:"download_password,omitempty"`
	QuotaGB             float64         `json:"quota_gb"`
	DailyQuotaGB        float64         `json:"daily_quota_gb"`
	ResetCycle          string          `json:"reset_cycle"` // none, daily, monthly
	DurationDays        int             `json:"duration_days"`
	ConnLimit           int             `json:"conn_limit"`
	SpeedLimitMbps      int             `json:"speed_limit_mbps"`
	BurstLimitMbps      int             `json:"burst_limit_mbps"`
	BurstTimeSec        int             `json:"burst_time_sec"`
	FUPGB               float64         `json:"fup_gb"`
	FUPSpeedMbps        int             `json:"fup_speed_mbps"`
	FairUsageEnabled    bool            `json:"fair_usage_enabled"`
	DomesticFreeEnabled bool            `json:"domestic_free_enabled"`
	Schedule            db.UserSchedule `json:"schedule"`
	SelectedOutboundID  *uuid.UUID      `json:"selected_outbound_id,omitempty"`
	AutoSpillover       bool            `json:"auto_spillover"`
	Note                string          `json:"note"`
	Bindings            []BindingInput  `json:"bindings"`
}

// BulkResult summarizes batch operations with per-item success/failure reports.
type BulkResult struct {
	Succeeded []string          `json:"succeeded"`
	Failed    []BulkFailureItem `json:"failed"`
}

type BulkFailureItem struct {
	UserID string `json:"user_id"`
	Error  string `json:"error"`
}

func (s *Service) GetTrafficSettings(ctx context.Context) TrafficSettings {
	raw, err := s.store.GetSetting(ctx, trafficSettingsKey)
	if err != nil || len(raw) == 0 {
		return DefaultTrafficSettings()
	}
	ts := DefaultTrafficSettings()
	_ = json.Unmarshal(raw, &ts)
	return ts
}

func (s *Service) SaveTrafficSettings(ctx context.Context, ts TrafficSettings) (TrafficSettings, error) {
	if ts.DisconnectCooldownSec < 0 {
		ts.DisconnectCooldownSec = 0
	}
	raw, err := json.Marshal(ts)
	if err != nil {
		return ts, err
	}
	return ts, s.store.SetSetting(ctx, trafficSettingsKey, raw)
}

// CreateUser validates RBAC 8-way guardrails, checks reseller capacity, applies node Auto-Spillover,
// generates WG/AWG/OVPN credentials, persists user + bindings, and syncs peers to nodes.
func (s *Service) CreateUser(ctx context.Context, actor *db.Admin, in UserInput) (*db.User, error) {
	if actor == nil {
		return nil, errors.New("actor required")
	}
	username := strings.TrimSpace(in.Username)
	if username == "" {
		return nil, errors.New("username is required")
	}
	if in.ConnLimit <= 0 {
		in.ConnLimit = 1
	}
	if in.QuotaGB < 0 {
		in.QuotaGB = 0
	}
	if in.DailyQuotaGB < 0 {
		in.DailyQuotaGB = 0
	}
	if in.DurationDays < 0 {
		in.DurationDays = 0
	}
	if in.FUPGB < 0 {
		in.FUPGB = 0
	}
	if strings.TrimSpace(in.ResetCycle) == "" {
		in.ResetCycle = "none"
	}

	// Default to primary/local node when no explicit bindings are passed (3X-UI style single/default server behavior).
	if len(in.Bindings) == 0 {
		if allNodes, err := s.store.ListNodes(ctx); err == nil && len(allNodes) > 0 {
			picked := allNodes[0]
			for _, n := range allNodes {
				if n.IsLocal || n.Status == "online" {
					picked = n
					break
				}
			}
			in.Bindings = []BindingInput{{
				NodeID:    picked.ID,
				IsPrimary: true,
				Protocols: []string{"wg", "awg", "openvpn"},
			}}
		}
	}

	perms := s.auth.EffectivePermissions(ctx, actor)
	if !actor.IsSuper {
		if actor.MaxUsers > 0 {
			cnt, err := s.store.CountUsersByAdmin(ctx, actor.ID)
			if err != nil {
				return nil, err
			}
			if cnt >= actor.MaxUsers {
				return nil, fmt.Errorf("reseller max_users limit (%d) reached", actor.MaxUsers)
			}
		}
		if actor.QuotaBytes > 0 && actor.UsedBytes >= actor.QuotaBytes {
			return nil, errors.New("reseller quota is exhausted")
		}
	}

	resolvedBindings, err := s.resolveBindingsWithSpillover(ctx, in.Bindings, in.AutoSpillover)
	if err != nil {
		return nil, err
	}
	var reqNodes, reqProtos []string
	for _, b := range resolvedBindings {
		reqNodes = append(reqNodes, b.NodeID.String())
		reqProtos = append(reqProtos, b.Protocols...)
	}
	var reqOutbounds []string
	if in.SelectedOutboundID != nil {
		reqOutbounds = []string{in.SelectedOutboundID.String()}
	}

	if err := rbac.ValidateResellerUserPlan(actor, perms, rbac.UserPlanRequest{
		Username:       username,
		QuotaGB:        in.QuotaGB,
		DurationDays:   in.DurationDays,
		SpeedLimitMbps: in.SpeedLimitMbps,
		Devices:        in.ConnLimit,
		FairUsage:      in.FairUsageEnabled,
		NodeIDs:        reqNodes,
		Protocols:      reqProtos,
		OutboundIDs:    reqOutbounds,
	}); err != nil {
		return nil, err
	}

	ovpnPass := in.OVPNPassword
	if ovpnPass == "" {
		ovpnPass = GenerateClearPassword(10)
	}
	ovpnPassEnc, err := crypto.EncryptString(s.masterKey, ovpnPass)
	if err != nil {
		return nil, err
	}
	var dlPassEnc string
	if in.DownloadPassword != "" {
		if dlPassEnc, err = crypto.EncryptString(s.masterKey, in.DownloadPassword); err != nil {
			return nil, err
		}
	}

	var expiresAt *time.Time
	if in.DurationDays > 0 {
		// Valid through end-of-day UTC
		t := time.Now().UTC().Add(time.Duration(in.DurationDays) * 24 * time.Hour)
		eod := time.Date(t.Year(), t.Month(), t.Day(), 23, 59, 59, 0, time.UTC)
		expiresAt = &eod
	}

	u := &db.User{
		ID:                  uuid.New(),
		AdminID:             actor.ID,
		Username:            username,
		OVPNUsername:        username,
		OVPNPasswordEnc:     ovpnPassEnc,
		SubToken:            newSubToken(),
		DownloadPasswordEnc: dlPassEnc,
		Status:              "active",
		QuotaBytes:          int64(in.QuotaGB * float64(giB)),
		DailyQuotaBytes:     int64(in.DailyQuotaGB * float64(giB)),
		ResetCycle:          in.ResetCycle,
		ExpiresAt:           expiresAt,
		ConnLimit:           in.ConnLimit,
		SpeedLimitMbps:      in.SpeedLimitMbps,
		BurstLimitMbps:      in.BurstLimitMbps,
		BurstTimeSec:        in.BurstTimeSec,
		FUPBytes:            int64(in.FUPGB * float64(giB)),
		FUPSpeedMbps:        in.FUPSpeedMbps,
		FairUsageEnabled:    in.FairUsageEnabled,
		DomesticFreeEnabled: in.DomesticFreeEnabled,
		Schedule:            in.Schedule,
		SelectedOutboundID:  in.SelectedOutboundID,
		Note:                in.Note,
	}

	builtBindings, err := s.buildUserBindings(ctx, u.ID, resolvedBindings, nil)
	if err != nil {
		return nil, err
	}
	if err := s.store.CreateUser(ctx, u); err != nil {
		return nil, err
	}
	if err := s.store.ReplaceUserBindings(ctx, u.ID, builtBindings); err != nil {
		_ = s.store.DeleteUser(ctx, u.ID, nil)
		return nil, err
	}
	u.Bindings = builtBindings

	if err := s.syncAffectedNodes(ctx, builtBindings); err != nil {
		_ = s.store.DeleteUser(ctx, u.ID, nil)
		return nil, fmt.Errorf("sync to node failed (rolled back create): %w", err)
	}
	return u, nil
}

// UpdateUser updates user settings & bindings with automatic rollback if node synchronization fails.
func (s *Service) UpdateUser(ctx context.Context, actor *db.Admin, userID uuid.UUID, in UserInput) (*db.User, error) {
	var tenantID *uuid.UUID
	if actor != nil && !actor.IsSuper {
		tenantID = &actor.ID
	}
	oldUser, err := s.store.GetUserByID(ctx, userID, tenantID)
	if err != nil {
		return nil, err
	}
	oldBindings, err := s.store.ListUserBindings(ctx, userID)
	if err != nil {
		return nil, err
	}
	snapshotUser := *oldUser
	snapshotBindings := append([]db.UserNodeBinding(nil), oldBindings...)

	owner, err := s.store.GetAdminByID(ctx, oldUser.AdminID)
	if err != nil {
		return nil, err
	}
	if actor != nil && !actor.IsSuper {
		perms := s.auth.EffectivePermissions(ctx, actor)
		if err := rbac.ValidateResellerUserPlan(actor, perms, rbac.UserPlanRequest{
			Username:       oldUser.Username,
			QuotaGB:        in.QuotaGB,
			DurationDays:   in.DurationDays,
			SpeedLimitMbps: in.SpeedLimitMbps,
			Devices:        in.ConnLimit,
			FairUsage:      in.FairUsageEnabled,
		}); err != nil {
			return nil, err
		}
	}
	_ = owner

	updated := *oldUser
	updated.QuotaBytes = int64(in.QuotaGB * float64(giB))
	updated.DailyQuotaBytes = int64(in.DailyQuotaGB * float64(giB))
	if in.ResetCycle != "" {
		updated.ResetCycle = in.ResetCycle
	}
	if in.DurationDays > 0 {
		t := time.Now().UTC().Add(time.Duration(in.DurationDays) * 24 * time.Hour)
		eod := time.Date(t.Year(), t.Month(), t.Day(), 23, 59, 59, 0, time.UTC)
		updated.ExpiresAt = &eod
	} else if in.DurationDays == 0 && actor != nil && actor.IsSuper {
		updated.ExpiresAt = nil
	}
	if in.ConnLimit > 0 {
		updated.ConnLimit = in.ConnLimit
	}
	updated.SpeedLimitMbps = in.SpeedLimitMbps
	updated.BurstLimitMbps = in.BurstLimitMbps
	updated.BurstTimeSec = in.BurstTimeSec
	updated.FUPBytes = int64(in.FUPGB * float64(giB))
	updated.FUPSpeedMbps = in.FUPSpeedMbps
	updated.FairUsageEnabled = in.FairUsageEnabled
	updated.DomesticFreeEnabled = in.DomesticFreeEnabled
	updated.Schedule = in.Schedule
	updated.SelectedOutboundID = in.SelectedOutboundID
	updated.Note = in.Note

	if in.OVPNPassword != "" {
		enc, err := crypto.EncryptString(s.masterKey, in.OVPNPassword)
		if err != nil {
			return nil, err
		}
		updated.OVPNPasswordEnc = enc
	}
	if in.DownloadPassword != "" {
		enc, err := crypto.EncryptString(s.masterKey, in.DownloadPassword)
		if err != nil {
			return nil, err
		}
		updated.DownloadPasswordEnc = enc
	}

	newBindings := oldBindings
	if len(in.Bindings) > 0 {
		resolved, err := s.resolveBindingsWithSpillover(ctx, in.Bindings, in.AutoSpillover)
		if err != nil {
			return nil, err
		}
		newBindings, err = s.buildUserBindings(ctx, userID, resolved, oldBindings)
		if err != nil {
			return nil, err
		}
	}

	if err := s.store.UpdateUser(ctx, &updated); err != nil {
		return nil, err
	}
	if err := s.store.ReplaceUserBindings(ctx, userID, newBindings); err != nil {
		_ = s.store.UpdateUser(ctx, &snapshotUser)
		return nil, err
	}
	updated.Bindings = newBindings

	// Sync to both old and new bound nodes; rollback automatically if any node fails!
	affected := mergeUniqueBindings(oldBindings, newBindings)
	if err := s.syncAffectedNodes(ctx, affected); err != nil {
		_ = s.store.UpdateUser(ctx, &snapshotUser)
		_ = s.store.ReplaceUserBindings(ctx, userID, snapshotBindings)
		_ = s.syncAffectedNodes(ctx, affected)
		return nil, fmt.Errorf("edit failed on node sync (auto-rolled back): %w", err)
	}
	return &updated, nil
}

// ToggleUserStatus enables/disables a user, honoring Freeze Time on Manual Disable.
func (s *Service) ToggleUserStatus(ctx context.Context, actor *db.Admin, userID uuid.UUID, enable bool) (*db.User, error) {
	var tenantID *uuid.UUID
	if actor != nil && !actor.IsSuper {
		tenantID = &actor.ID
	}
	u, err := s.store.GetUserByID(ctx, userID, tenantID)
	if err != nil {
		return nil, err
	}
	ts := s.GetTrafficSettings(ctx)
	now := time.Now().UTC()

	if !enable {
		u.Status = "disabled"
		if ts.FreezeTimeOnDisable && u.ExpiresAt != nil && u.DisabledAt == nil {
			u.DisabledAt = &now
		}
	} else {
		if u.DisabledAt != nil {
			paused := int64(now.Sub(*u.DisabledAt).Seconds())
			if paused > 0 {
				u.PausedSeconds += paused
				if u.ExpiresAt != nil {
					ext := u.ExpiresAt.Add(time.Duration(paused) * time.Second)
					u.ExpiresAt = &ext
				}
			}
			u.DisabledAt = nil
		}
		u.Status = "active"
	}

	if err := s.store.UpdateUser(ctx, u); err != nil {
		return nil, err
	}
	_ = s.syncAffectedNodes(ctx, u.Bindings)
	return u, nil
}

// AtomicRevokeConfigAndSub regenerates WG/AWG keys across all nodes, OpenVPN password, and subscription token in one step.
func (s *Service) AtomicRevokeConfigAndSub(ctx context.Context, actor *db.Admin, userID uuid.UUID) (*db.User, error) {
	var tenantID *uuid.UUID
	if actor != nil && !actor.IsSuper {
		tenantID = &actor.ID
	}
	u, err := s.store.GetUserByID(ctx, userID, tenantID)
	if err != nil {
		return nil, err
	}
	ovpnEnc, err := crypto.EncryptString(s.masterKey, GenerateClearPassword(10))
	if err != nil {
		return nil, err
	}
	u.OVPNPasswordEnc = ovpnEnc
	u.SubToken = newSubToken()

	bindings, _ := s.store.ListUserBindings(ctx, u.ID)
	for i := range bindings {
		if priv, pub, err := protocols.GenerateWGKeyPair(); err == nil {
			if enc, err := crypto.EncryptString(s.masterKey, priv); err == nil {
				bindings[i].WGPrivateKeyEnc = enc
				bindings[i].WGPublicKey = pub
			}
		}
		if priv, pub, err := protocols.GenerateWGKeyPair(); err == nil {
			if enc, err := crypto.EncryptString(s.masterKey, priv); err == nil {
				bindings[i].AWGPrivateKeyEnc = enc
				bindings[i].AWGPublicKey = pub
			}
		}
	}
	if err := s.store.UpdateUser(ctx, u); err != nil {
		return nil, err
	}
	if err := s.store.ReplaceUserBindings(ctx, u.ID, bindings); err != nil {
		return nil, err
	}
	u.Bindings = bindings
	_ = s.syncAffectedNodes(ctx, bindings)
	return u, nil
}

// ResetUserUsage zeros the user's quota counters without refunding reseller used_bytes (SPEC.md §8.1).
func (s *Service) ResetUserUsage(ctx context.Context, actor *db.Admin, userID uuid.UUID) (*db.User, error) {
	var tenantID *uuid.UUID
	if actor != nil && !actor.IsSuper {
		tenantID = &actor.ID
	}
	u, err := s.store.GetUserByID(ctx, userID, tenantID)
	if err != nil {
		return nil, err
	}
	u.UsedBytes = 0
	u.DailyUsedBytes = 0
	if u.Status == "quota_exceeded" || u.Status == "daily_exceeded" {
		u.Status = "active"
	}
	if err := s.store.UpdateUser(ctx, u); err != nil {
		return nil, err
	}
	_ = s.syncAffectedNodes(ctx, u.Bindings)
	return u, nil
}

// DisconnectUser terminates active sessions via node agents and sets post-disconnect cooldown block.
func (s *Service) DisconnectUser(ctx context.Context, actor *db.Admin, userID uuid.UUID, cooldownSec int) (*db.User, error) {
	var tenantID *uuid.UUID
	if actor != nil && !actor.IsSuper {
		tenantID = &actor.ID
	}
	u, err := s.store.GetUserByID(ctx, userID, tenantID)
	if err != nil {
		return nil, err
	}
	if cooldownSec <= 0 {
		cooldownSec = s.GetTrafficSettings(ctx).DisconnectCooldownSec
	}
	if cooldownSec > 0 {
		until := time.Now().UTC().Add(time.Duration(cooldownSec) * time.Second)
		u.CooldownUntil = &until
		_ = s.store.UpdateUser(ctx, u)
	}
	_ = s.store.MarkUserDevicesOffline(ctx, u.ID)

	for _, b := range u.Bindings {
		if s.hub == nil {
			continue
		}
		n, err := s.store.GetNodeByID(ctx, b.NodeID)
		if err != nil {
			continue
		}
		if cli, err := s.hub.ClientForNode(n); err == nil {
			_, _ = cli.DisconnectUser(ctx, &agentpb.DisconnectUserRequest{
				NodeID:       n.ID.String(),
				Username:     u.Username,
				OVPNUsername: u.OVPNUsername,
				WGPublicKey:  b.WGPublicKey,
				AWGPublicKey: b.AWGPublicKey,
			})
		}
	}
	return u, nil
}

// BulkAction executes enable, disable, or delete across multiple users and returns per-item results.
func (s *Service) BulkAction(ctx context.Context, actor *db.Admin, action string, userIDs []uuid.UUID) BulkResult {
	var res BulkResult
	var tenantID *uuid.UUID
	if actor != nil && !actor.IsSuper {
		tenantID = &actor.ID
	}
	for _, id := range userIDs {
		var err error
		switch action {
		case "enable":
			_, err = s.ToggleUserStatus(ctx, actor, id, true)
		case "disable":
			_, err = s.ToggleUserStatus(ctx, actor, id, false)
		case "delete":
			u, gerr := s.store.GetUserByID(ctx, id, tenantID)
			if gerr != nil {
				err = gerr
			} else {
				err = s.store.DeleteUser(ctx, id, tenantID)
				if err == nil {
					_ = s.syncAffectedNodes(ctx, u.Bindings)
				}
			}
		default:
			err = fmt.Errorf("unsupported bulk action %q", action)
		}
		if err != nil {
			res.Failed = append(res.Failed, BulkFailureItem{UserID: id.String(), Error: err.Error()})
		} else {
			res.Succeeded = append(res.Succeeded, id.String())
		}
	}
	return res
}

// RecordUsageDelta applies Golden Hours + Domestic Free billing math, checks total/daily quotas,
// updates reseller quota, and triggers 100% reseller quota cascade suspension when exhausted.
func (s *Service) RecordUsageDelta(ctx context.Context, userID uuid.UUID, rxDelta, txDelta, domesticBytes int64, now time.Time) (*db.User, error) {
	u, err := s.store.GetUserByID(ctx, userID, nil)
	if err != nil {
		return nil, err
	}
	total := rxDelta + txDelta
	if total <= 0 {
		return u, nil
	}

	ts := s.GetTrafficSettings(ctx)
	billable, _ := ComputeBillableBytes(total, domesticBytes, u.DomesticFreeEnabled, ts.GoldenHours, now)

	u.UsedBytes += billable
	u.DailyUsedBytes += billable
	u.LifetimeUsedBytes += total

	if u.QuotaBytes > 0 && u.UsedBytes >= u.QuotaBytes {
		u.Status = "quota_exceeded"
	} else if u.DailyQuotaBytes > 0 && u.DailyUsedBytes >= u.DailyQuotaBytes {
		u.Status = "daily_exceeded"
	}
	if err := s.store.UpdateUser(ctx, u); err != nil {
		return nil, err
	}

	_ = s.store.InsertUsageSample(ctx, &db.UserUsageSample{
		UserID:        u.ID,
		BucketAt:      now.UTC(),
		RXBytes:       rxDelta,
		TXBytes:       txDelta,
		BillableBytes: billable,
	})

	// Deduct billable bytes from owner reseller and cascade-suspend at 100% quota
	owner, err := s.store.GetAdminByID(ctx, u.AdminID)
	if err == nil {
		owner.UsedBytes += billable
		owner.LifetimeUsedBytes += total
		_ = s.store.UpdateAdmin(ctx, owner)
		if !owner.IsSuper && owner.QuotaBytes > 0 && owner.UsedBytes >= owner.QuotaBytes {
			_ = s.CascadeSuspendResellerUsers(ctx, owner.ID)
		}
	}
	return u, nil
}

// CascadeSuspendResellerUsers suspends all active users of an exhausted reseller (100% quota).
func (s *Service) CascadeSuspendResellerUsers(ctx context.Context, resellerID uuid.UUID) error {
	list, err := s.store.ListUsers(ctx, &resellerID)
	if err != nil {
		return err
	}
	for i := range list {
		if list[i].Status == "active" {
			list[i].Status = "reseller_suspended"
			_ = s.store.UpdateUser(ctx, &list[i])
		}
	}
	return nil
}

// AutoResumeResellerUsers restores `reseller_suspended` users after reseller quota top-up.
func (s *Service) AutoResumeResellerUsers(ctx context.Context, resellerID uuid.UUID) (int, error) {
	owner, err := s.store.GetAdminByID(ctx, resellerID)
	if err != nil {
		return 0, err
	}
	if !owner.IsSuper && owner.QuotaBytes > 0 && owner.UsedBytes >= owner.QuotaBytes {
		return 0, nil
	}
	list, err := s.store.ListUsers(ctx, &resellerID)
	if err != nil {
		return 0, err
	}
	resumed := 0
	for i := range list {
		if list[i].Status == "reseller_suspended" {
			list[i].Status = "active"
			if err := s.store.UpdateUser(ctx, &list[i]); err == nil {
				resumed++
			}
		}
	}
	return resumed, nil
}

// EvaluateScheduleAndExpiry reconciles periodic/daily resets, expiry, and allowed schedules.
func (s *Service) EvaluateScheduleAndExpiry(ctx context.Context, now time.Time) error {
	all, err := s.store.ListUsers(ctx, nil)
	if err != nil {
		return err
	}
	for i := range all {
		u := &all[i]
		changed := false

		// Daily cap reset on UTC date change
		if u.DailyUsedBytes > 0 && u.LastDailyResetAt.Format("2006-01-02") != now.UTC().Format("2006-01-02") {
			u.DailyUsedBytes = 0
			u.LastDailyResetAt = now.UTC()
			if u.Status == "daily_exceeded" {
				u.Status = "active"
			}
			changed = true
		}

		// Expiry check
		if u.Status == "active" && u.ExpiresAt != nil && now.After(*u.ExpiresAt) {
			u.Status = "expired"
			changed = true
		}

		// Schedule check
		allowed := IsAllowedBySchedule(u.Schedule, now)
		if u.Status == "active" && !allowed {
			u.Status = "schedule_paused"
			changed = true
		} else if u.Status == "schedule_paused" && allowed {
			u.Status = "active"
			changed = true
		}

		if changed {
			_ = s.store.UpdateUser(ctx, u)
		}
	}
	return nil
}

func (s *Service) resolveBindingsWithSpillover(ctx context.Context, requested []BindingInput, autoSpillover bool) ([]BindingInput, error) {
	if len(requested) == 0 {
		return nil, errors.New("at least one node binding is required")
	}
	allNodes, err := s.store.ListNodes(ctx)
	if err != nil {
		return nil, err
	}
	nodeByID := make(map[uuid.UUID]db.Node, len(allNodes))
	for _, n := range allNodes {
		nodeByID[n.ID] = n
	}

	out := make([]BindingInput, 0, len(requested))
	seenNodes := make(map[uuid.UUID]bool)
	for _, req := range requested {
		n, ok := nodeByID[req.NodeID]
		if !ok {
			return nil, fmt.Errorf("node %s not found", req.NodeID)
		}
		targetNode := n
		if n.MaxUsers > 0 && n.AssignedUsers >= n.MaxUsers {
			if !autoSpillover && !n.AutoSpillover {
				return nil, fmt.Errorf("node %s is at max user capacity (%d)", n.Name, n.MaxUsers)
			}
			var candidates []db.Node
			for _, cand := range allNodes {
				if cand.ID == n.ID || seenNodes[cand.ID] {
					continue
				}
				if cand.AutoSpillover && (cand.MaxUsers == 0 || cand.AssignedUsers < cand.MaxUsers) {
					candidates = append(candidates, cand)
				}
			}
			if len(candidates) == 0 {
				return nil, fmt.Errorf("node %s full and no spillover nodes available", n.Name)
			}
			sort.Slice(candidates, func(i, j int) bool {
				return candidates[i].AssignedUsers < candidates[j].AssignedUsers
			})
			targetNode = candidates[0]
		}
		if !seenNodes[targetNode.ID] {
			seenNodes[targetNode.ID] = true
			req.NodeID = targetNode.ID
			out = append(out, req)
		}
	}
	return out, nil
}

func (s *Service) buildUserBindings(ctx context.Context, userID uuid.UUID, inputs []BindingInput, existing []db.UserNodeBinding) ([]db.UserNodeBinding, error) {
	oldByNode := make(map[uuid.UUID]db.UserNodeBinding, len(existing))
	for _, b := range existing {
		oldByNode[b.NodeID] = b
	}
	out := make([]db.UserNodeBinding, 0, len(inputs))
	for idx, in := range inputs {
		if prev, ok := oldByNode[in.NodeID]; ok {
			prev.IsPrimary = in.IsPrimary || (idx == 0 && len(inputs) == 1)
			prev.Protocols = in.Protocols
			out = append(out, prev)
			continue
		}
		nodeBindings, _ := s.store.ListBindingsByNode(ctx, in.NodeID)
		wgIP := nextTunnelIP(10, 8, nodeBindings, true)
		awgIP := nextTunnelIP(10, 77, nodeBindings, false)

		wgPriv, wgPub, err := protocols.GenerateWGKeyPair()
		if err != nil {
			return nil, err
		}
		wgEnc, err := crypto.EncryptString(s.masterKey, wgPriv)
		if err != nil {
			return nil, err
		}
		awgPriv, awgPub, err := protocols.GenerateWGKeyPair()
		if err != nil {
			return nil, err
		}
		awgEnc, err := crypto.EncryptString(s.masterKey, awgPriv)
		if err != nil {
			return nil, err
		}

		out = append(out, db.UserNodeBinding{
			ID:               uuid.New(),
			UserID:           userID,
			NodeID:           in.NodeID,
			IsPrimary:        in.IsPrimary || (idx == 0 && len(inputs) == 1),
			Protocols:        in.Protocols,
			WGPrivateKeyEnc:  wgEnc,
			WGPublicKey:      wgPub,
			WGIP:             wgIP,
			AWGPrivateKeyEnc: awgEnc,
			AWGPublicKey:     awgPub,
			AWGIP:            awgIP,
		})
	}
	return out, nil
}

func (s *Service) syncAffectedNodes(ctx context.Context, bindings []db.UserNodeBinding) error {
	if s.hub == nil {
		return nil
	}
	seen := make(map[uuid.UUID]bool)
	for _, b := range bindings {
		if seen[b.NodeID] {
			continue
		}
		seen[b.NodeID] = true
		node, err := s.store.GetNodeByID(ctx, b.NodeID)
		if err != nil {
			continue
		}
		nodeBindings, _ := s.store.ListBindingsByNode(ctx, b.NodeID)
		var specs []agentpb.UserPeerSpec
		for _, nb := range nodeBindings {
			u, err := s.store.GetUserByID(ctx, nb.UserID, nil)
			if err != nil {
				continue
			}
			rate, burst, bsec, _ := EffectiveSpeedLimits(*u)
			ovpnPW, _ := crypto.DecryptString(s.masterKey, u.OVPNPasswordEnc)
			specs = append(specs, agentpb.UserPeerSpec{
				UserID:       u.ID.String(),
				Username:     u.Username,
				Enabled:      u.Status == "active",
				Protocols:    nb.Protocols,
				WGPublicKey:  nb.WGPublicKey,
				WGIP:         nb.WGIP,
				AWGPublicKey: nb.AWGPublicKey,
				AWGIP:        nb.AWGIP,
				OVPNUsername: u.OVPNUsername,
				OVPNPassword: ovpnPW,
				RateMbps:     rate,
				BurstMbps:    burst,
				BurstTimeSec: bsec,
			})
		}
		client, err := s.hub.ClientForNode(node)
		if err != nil {
			return err
		}
		resp, err := client.SyncUserPeers(ctx, &agentpb.SyncUserPeersRequest{
			NodeID: node.ID.String(),
			Peers:  specs,
		})
		if err != nil {
			return err
		}
		if !resp.OK {
			return errors.New(resp.Message)
		}
	}
	return nil
}

func mergeUniqueBindings(a, b []db.UserNodeBinding) []db.UserNodeBinding {
	seen := make(map[uuid.UUID]bool)
	var out []db.UserNodeBinding
	for _, x := range append(append([]db.UserNodeBinding(nil), a...), b...) {
		if !seen[x.NodeID] {
			seen[x.NodeID] = true
			out = append(out, x)
		}
	}
	return out
}

func nextTunnelIP(a, b int, existing []db.UserNodeBinding, isWG bool) string {
	used := make(map[string]bool, len(existing))
	for _, x := range existing {
		if isWG && x.WGIP != "" {
			used[x.WGIP] = true
		} else if !isWG && x.AWGIP != "" {
			used[x.AWGIP] = true
		}
	}
	for host := 2; host <= 254; host++ {
		ip := fmt.Sprintf("%d.%d.0.%d", a, b, host)
		if !used[ip] {
			return ip
		}
	}
	return fmt.Sprintf("%d.%d.1.2", a, b)
}

// GenerateClearPassword generates a random non-ambiguous password (excluding 0/O/1/l/I per SPEC.md §3.3).
func GenerateClearPassword(length int) string {
	const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"
	out := make([]byte, length)
	for i := range out {
		n, _ := rand.Int(rand.Reader, big.NewInt(int64(len(alphabet))))
		out[i] = alphabet[n.Int64()]
	}
	return string(out)
}

func newSubToken() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
