package rbac

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/google/uuid"
	"github.com/titancore/titancore/internal/auth"
	"github.com/titancore/titancore/internal/db"
)

const giB = int64(1024 * 1024 * 1024)

var (
	ErrSystemRoleProtected = errors.New("system role cannot be deleted")
	ErrRoleInUse           = errors.New("role is assigned to existing admins")
	ErrSelfDelete          = errors.New("cannot delete your own account")
	ErrLastSuperAdmin      = errors.New("cannot remove or deactivate the last super admin")
)

// Service manages RBAC roles, admin/reseller accounts, white-label settings, and bulk admin operations.
type Service struct {
	store db.Store
}

// NewService constructs an RBAC service.
func NewService(store db.Store) *Service {
	return &Service{store: store}
}

// CreateRole validates and creates a custom RBAC role.
func (s *Service) CreateRole(ctx context.Context, name, description string, permissions []string) (*db.Role, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, errors.New("role name is required")
	}
	cleanPerms, err := ValidatePermissions(permissions)
	if err != nil {
		return nil, err
	}
	r := &db.Role{
		Name:        name,
		Description: strings.TrimSpace(description),
		Permissions: cleanPerms,
		IsSystem:    false,
	}
	if err := s.store.CreateRole(ctx, r); err != nil {
		return nil, err
	}
	return r, nil
}

// UpdateRole updates an existing role's name, description, and permissions.
func (s *Service) UpdateRole(ctx context.Context, id uuid.UUID, name, description string, permissions []string) (*db.Role, error) {
	r, err := s.store.GetRoleByID(ctx, id)
	if err != nil {
		return nil, err
	}
	if r.IsSystem && strings.EqualFold(r.Name, "Super Admin") {
		return nil, errors.New("Super Admin system role cannot be modified")
	}
	if name = strings.TrimSpace(name); name != "" && !r.IsSystem {
		r.Name = name
	}
	if description != "" {
		r.Description = strings.TrimSpace(description)
	}
	if permissions != nil {
		cleanPerms, err := ValidatePermissions(permissions)
		if err != nil {
			return nil, err
		}
		r.Permissions = cleanPerms
	}
	if err := s.store.UpdateRole(ctx, r); err != nil {
		return nil, err
	}
	return r, nil
}

// DeleteRole deletes a custom role if no admins are assigned to it.
func (s *Service) DeleteRole(ctx context.Context, id uuid.UUID) error {
	r, err := s.store.GetRoleByID(ctx, id)
	if err != nil {
		return err
	}
	if r.IsSystem {
		return ErrSystemRoleProtected
	}
	cnt, err := s.store.CountAdminsByRole(ctx, id)
	if err != nil {
		return err
	}
	if cnt > 0 {
		return ErrRoleInUse
	}
	return s.store.DeleteRole(ctx, id)
}

// ListRoles returns all RBAC roles.
func (s *Service) ListRoles(ctx context.Context) ([]db.Role, error) {
	return s.store.ListRoles(ctx)
}

// AdminInput defines fields for creating or updating an admin/reseller.
type AdminInput struct {
	Username             string        `json:"username"`
	Password             string        `json:"password,omitempty"`
	RoleID               uuid.UUID     `json:"role_id"`
	IsSuper              bool          `json:"is_super"`
	IsActive             *bool         `json:"is_active,omitempty"`
	TelegramChatID       string        `json:"telegram_chat_id"`
	QuotaGB              float64       `json:"quota_gb"`
	MaxUsers             int           `json:"max_users"`
	Guardrails           db.Guardrails `json:"guardrails"`
	AllowedNodes         []string      `json:"allowed_nodes"`
	AllowedProtocols     []string      `json:"allowed_protocols"`
	AllowedOutbounds     []string      `json:"allowed_outbounds"`
	UsernamePrefix       string        `json:"username_prefix"`
	BrandName            string        `json:"brand_name"`
	SupportText          string        `json:"support_text"`
	SupportURL           string        `json:"support_url"`
	CustomSubDomain      string        `json:"custom_sub_domain"`
	PricePerGB           float64       `json:"price_per_gb"`
	AllowNegativeBalance bool          `json:"allow_negative_balance"`
	DebtLimit            float64       `json:"debt_limit"`
}

// CreateAdmin validates guardrails, white-label prefix, and password, then persists a new admin/reseller.
func (s *Service) CreateAdmin(ctx context.Context, in AdminInput) (*db.Admin, error) {
	username := strings.TrimSpace(in.Username)
	if !usernameRe.MatchString(username) {
		return nil, errors.New("username must be 2-32 chars (letters, digits, ., _, -)")
	}
	if !prefixRe.MatchString(in.UsernamePrefix) {
		return nil, errors.New("username_prefix must be up to 16 chars of letters, digits, _, -")
	}
	if err := ValidateGuardrails(in.Guardrails); err != nil {
		return nil, err
	}
	if _, err := s.store.GetRoleByID(ctx, in.RoleID); err != nil {
		return nil, errors.New("invalid role_id")
	}
	hash, err := auth.HashPassword(in.Password)
	if err != nil {
		return nil, err
	}
	active := true
	if in.IsActive != nil {
		active = *in.IsActive
	}
	a := &db.Admin{
		Username:             username,
		PasswordHash:         hash,
		RoleID:               in.RoleID,
		IsSuper:              in.IsSuper,
		IsActive:             active,
		TelegramChatID:       strings.TrimSpace(in.TelegramChatID),
		QuotaBytes:           int64(in.QuotaGB * float64(giB)),
		MaxUsers:             in.MaxUsers,
		Guardrails:           in.Guardrails,
		AllowedNodes:         in.AllowedNodes,
		AllowedProtocols:     in.AllowedProtocols,
		AllowedOutbounds:     in.AllowedOutbounds,
		UsernamePrefix:       strings.TrimSpace(in.UsernamePrefix),
		BrandName:            strings.TrimSpace(in.BrandName),
		SupportText:          strings.TrimSpace(in.SupportText),
		SupportURL:           strings.TrimSpace(in.SupportURL),
		CustomSubDomain:      strings.TrimSpace(in.CustomSubDomain),
		PricePerGB:           in.PricePerGB,
		AllowNegativeBalance: in.AllowNegativeBalance,
		DebtLimit:            in.DebtLimit,
	}
	if err := s.store.CreateAdmin(ctx, a); err != nil {
		return nil, err
	}
	return a, nil
}

// GetAdminForActor enforces strict tenant isolation (returns ErrNotFound on cross-tenant access).
func (s *Service) GetAdminForActor(ctx context.Context, actor *db.Admin, targetID uuid.UUID) (*db.Admin, error) {
	if !CanAccessTenantResource(actor, targetID) {
		return nil, db.ErrNotFound
	}
	return s.store.GetAdminByID(ctx, targetID)
}

// ListAdminsForActor returns all admins for Super Admin, or only the caller's own record for resellers.
func (s *Service) ListAdminsForActor(ctx context.Context, actor *db.Admin) ([]db.Admin, error) {
	if actor == nil {
		return nil, db.ErrNotFound
	}
	if actor.IsSuper {
		return s.store.ListAdmins(ctx)
	}
	self, err := s.store.GetAdminByID(ctx, actor.ID)
	if err != nil {
		return nil, err
	}
	return []db.Admin{*self}, nil
}

// UpdateAdmin updates an admin/reseller profile, role, guardrails, and white-label settings.
func (s *Service) UpdateAdmin(ctx context.Context, actor *db.Admin, targetID uuid.UUID, in AdminInput) (*db.Admin, error) {
	existing, err := s.store.GetAdminByID(ctx, targetID)
	if err != nil {
		return nil, err
	}
	if !prefixRe.MatchString(in.UsernamePrefix) {
		return nil, errors.New("username_prefix must be up to 16 chars of letters, digits, _, -")
	}
	if err := ValidateGuardrails(in.Guardrails); err != nil {
		return nil, err
	}
	if in.RoleID != uuid.Nil {
		if _, err := s.store.GetRoleByID(ctx, in.RoleID); err != nil {
			return nil, errors.New("invalid role_id")
		}
		existing.RoleID = in.RoleID
	}
	if in.Password != "" {
		hash, err := auth.HashPassword(in.Password)
		if err != nil {
			return nil, err
		}
		existing.PasswordHash = hash
	}
	if in.IsActive != nil {
		if !*in.IsActive && existing.IsSuper {
			if err := s.ensureAnotherActiveSuper(ctx, existing.ID); err != nil {
				return nil, err
			}
		}
		existing.IsActive = *in.IsActive
	}
	if existing.ID != actor.ID {
		existing.IsSuper = in.IsSuper
	}
	existing.TelegramChatID = strings.TrimSpace(in.TelegramChatID)
	existing.QuotaBytes = int64(in.QuotaGB * float64(giB))
	existing.MaxUsers = in.MaxUsers
	existing.Guardrails = in.Guardrails
	existing.AllowedNodes = in.AllowedNodes
	existing.AllowedProtocols = in.AllowedProtocols
	existing.AllowedOutbounds = in.AllowedOutbounds
	existing.UsernamePrefix = strings.TrimSpace(in.UsernamePrefix)
	existing.BrandName = strings.TrimSpace(in.BrandName)
	existing.SupportText = strings.TrimSpace(in.SupportText)
	existing.SupportURL = strings.TrimSpace(in.SupportURL)
	existing.CustomSubDomain = strings.TrimSpace(in.CustomSubDomain)
	existing.PricePerGB = in.PricePerGB
	existing.AllowNegativeBalance = in.AllowNegativeBalance
	existing.DebtLimit = in.DebtLimit

	if err := s.store.UpdateAdmin(ctx, existing); err != nil {
		return nil, err
	}
	return existing, nil
}

// DeleteAdmin removes a non-self admin while protecting the last Super Admin.
func (s *Service) DeleteAdmin(ctx context.Context, actor *db.Admin, targetID uuid.UUID) error {
	if actor != nil && actor.ID == targetID {
		return ErrSelfDelete
	}
	target, err := s.store.GetAdminByID(ctx, targetID)
	if err != nil {
		return err
	}
	if target.IsSuper {
		if err := s.ensureAnotherActiveSuper(ctx, target.ID); err != nil {
			return err
		}
	}
	return s.store.DeleteAdmin(ctx, targetID)
}

func (s *Service) ensureAnotherActiveSuper(ctx context.Context, excludeID uuid.UUID) error {
	admins, err := s.store.ListAdmins(ctx)
	if err != nil {
		return err
	}
	for _, a := range admins {
		if a.ID != excludeID && a.IsSuper && a.IsActive {
			return nil
		}
	}
	return ErrLastSuperAdmin
}

// BulkEditRequest specifies batch adjustments across selected admins.
type BulkEditRequest struct {
	AdminIDs             []uuid.UUID `json:"admin_ids"`
	QuotaOp              string      `json:"quota_op"` // none, add, sub, set, unlimited
	QuotaGB              float64     `json:"quota_gb"`
	MaxUsers             *int        `json:"max_users,omitempty"`
	PricePerGB           *float64    `json:"price_per_gb,omitempty"`
	DebtLimit            *float64    `json:"debt_limit,omitempty"`
	AllowNegativeBalance *bool       `json:"allow_negative_balance,omitempty"`
	IsActive             *bool       `json:"is_active,omitempty"`
	RoleID               *uuid.UUID  `json:"role_id,omitempty"`
	GrantPermissions     []string    `json:"grant_permissions,omitempty"`
	RevokePermissions    []string    `json:"revoke_permissions,omitempty"`
}

// BulkAdminSnapshot captures before/after values for diff preview.
type BulkAdminSnapshot struct {
	QuotaBytes           int64    `json:"quota_bytes"`
	MaxUsers             int      `json:"max_users"`
	PricePerGB           float64  `json:"price_per_gb"`
	DebtLimit            float64  `json:"debt_limit"`
	AllowNegativeBalance bool     `json:"allow_negative_balance"`
	IsActive             bool     `json:"is_active"`
	RoleName             string   `json:"role_name"`
	Permissions          []string `json:"permissions"`
}

// BulkAdminDiff describes one admin's before & after state.
type BulkAdminDiff struct {
	AdminID  uuid.UUID         `json:"admin_id"`
	Username string            `json:"username"`
	Before   BulkAdminSnapshot `json:"before"`
	After    BulkAdminSnapshot `json:"after"`
}

// PreviewBulkEdit validates a batch edit request and calculates exact before/after diffs without mutating DB.
func (s *Service) PreviewBulkEdit(ctx context.Context, req BulkEditRequest) ([]BulkAdminDiff, error) {
	if len(req.AdminIDs) == 0 {
		return nil, errors.New("admin_ids must not be empty")
	}
	if _, err := ValidatePermissions(req.GrantPermissions); err != nil {
		return nil, err
	}
	if _, err := ValidatePermissions(req.RevokePermissions); err != nil {
		return nil, err
	}
	var overrideRole *db.Role
	if req.RoleID != nil && *req.RoleID != uuid.Nil {
		r, err := s.store.GetRoleByID(ctx, *req.RoleID)
		if err != nil {
			return nil, errors.New("invalid target role_id")
		}
		overrideRole = r
	}

	diffs := make([]BulkAdminDiff, 0, len(req.AdminIDs))
	for _, id := range req.AdminIDs {
		a, err := s.store.GetAdminByID(ctx, id)
		if err != nil {
			return nil, fmt.Errorf("admin %s not found: %w", id, err)
		}
		curRole, err := s.store.GetRoleByID(ctx, a.RoleID)
		if err != nil {
			return nil, err
		}

		before := BulkAdminSnapshot{
			QuotaBytes:           a.QuotaBytes,
			MaxUsers:             a.MaxUsers,
			PricePerGB:           a.PricePerGB,
			DebtLimit:            a.DebtLimit,
			AllowNegativeBalance: a.AllowNegativeBalance,
			IsActive:             a.IsActive,
			RoleName:             curRole.Name,
			Permissions:          append([]string(nil), curRole.Permissions...),
		}

		after := before
		after.Permissions = append([]string(nil), before.Permissions...)

		switch req.QuotaOp {
		case "", "none":
		case "unlimited":
			after.QuotaBytes = 0
		case "set":
			after.QuotaBytes = maxInt64(0, int64(req.QuotaGB*float64(giB)))
		case "add":
			after.QuotaBytes = maxInt64(0, before.QuotaBytes+int64(req.QuotaGB*float64(giB)))
		case "sub":
			after.QuotaBytes = maxInt64(0, before.QuotaBytes-int64(req.QuotaGB*float64(giB)))
		default:
			return nil, fmt.Errorf("unsupported quota_op %q", req.QuotaOp)
		}

		if req.MaxUsers != nil {
			after.MaxUsers = *req.MaxUsers
		}
		if req.PricePerGB != nil {
			after.PricePerGB = *req.PricePerGB
		}
		if req.DebtLimit != nil {
			after.DebtLimit = *req.DebtLimit
		}
		if req.AllowNegativeBalance != nil {
			after.AllowNegativeBalance = *req.AllowNegativeBalance
		}
		if req.IsActive != nil {
			after.IsActive = *req.IsActive
		}
		if overrideRole != nil {
			after.RoleName = overrideRole.Name
			after.Permissions = append([]string(nil), overrideRole.Permissions...)
		}
		if len(req.GrantPermissions) > 0 || len(req.RevokePermissions) > 0 {
			after.Permissions = applyPermDelta(after.Permissions, req.GrantPermissions, req.RevokePermissions)
		}

		diffs = append(diffs, BulkAdminDiff{
			AdminID:  a.ID,
			Username: a.Username,
			Before:   before,
			After:    after,
		})
	}
	return diffs, nil
}

// ApplyBulkEdit executes a validated bulk edit across all target admins.
func (s *Service) ApplyBulkEdit(ctx context.Context, actor *db.Admin, req BulkEditRequest) ([]BulkAdminDiff, error) {
	diffs, err := s.PreviewBulkEdit(ctx, req)
	if err != nil {
		return nil, err
	}
	for _, d := range diffs {
		a, err := s.store.GetAdminByID(ctx, d.AdminID)
		if err != nil {
			return nil, err
		}
		if req.IsActive != nil && !*req.IsActive && a.IsSuper {
			if err := s.ensureAnotherActiveSuper(ctx, a.ID); err != nil {
				return nil, err
			}
		}
		if req.RoleID != nil && *req.RoleID != uuid.Nil {
			a.RoleID = *req.RoleID
		}
		if len(req.GrantPermissions) > 0 || len(req.RevokePermissions) > 0 {
			role, err := s.store.GetRoleByID(ctx, a.RoleID)
			if err != nil {
				return nil, err
			}
			// Never mutate system roles directly during per-admin bulk edits; clone into a dedicated custom role.
			if role.IsSystem {
				customName := fmt.Sprintf("%s_custom_%s", a.Username, a.ID.String()[:6])
				if existing, err := s.store.GetRoleByName(ctx, customName); err == nil {
					existing.Permissions = d.After.Permissions
					if err := s.store.UpdateRole(ctx, existing); err != nil {
						return nil, err
					}
					a.RoleID = existing.ID
				} else {
					custom := &db.Role{
						Name:        customName,
						Description: "Auto-created from bulk admin permission edit",
						Permissions: d.After.Permissions,
						IsSystem:    false,
					}
					if err := s.store.CreateRole(ctx, custom); err != nil {
						return nil, err
					}
					a.RoleID = custom.ID
				}
			} else {
				role.Permissions = d.After.Permissions
				if err := s.store.UpdateRole(ctx, role); err != nil {
					return nil, err
				}
			}
		}
		a.QuotaBytes = d.After.QuotaBytes
		a.MaxUsers = d.After.MaxUsers
		a.PricePerGB = d.After.PricePerGB
		a.DebtLimit = d.After.DebtLimit
		a.AllowNegativeBalance = d.After.AllowNegativeBalance
		a.IsActive = d.After.IsActive
		if actor != nil && a.ID == actor.ID {
			a.IsActive = true
		}
		if err := s.store.UpdateAdmin(ctx, a); err != nil {
			return nil, err
		}
	}
	return diffs, nil
}

func applyPermDelta(base, grant, revoke []string) []string {
	set := make(map[string]struct{}, len(base))
	for _, p := range base {
		set[p] = struct{}{}
	}
	for _, g := range grant {
		set[g] = struct{}{}
	}
	for _, r := range revoke {
		delete(set, r)
	}
	out := make([]string, 0, len(set))
	for _, p := range auth.AllPermissions {
		if _, ok := set[p]; ok {
			out = append(out, p)
		}
	}
	return out
}

func maxInt64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}
