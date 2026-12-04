package rbac

import (
	"errors"
	"fmt"
	"strings"

	"github.com/titancore/titancore/internal/db"
)

// UserPlanRequest represents parameters checked against a reseller's 8-way guardrails.
type UserPlanRequest struct {
	Username       string
	QuotaGB        float64
	DurationDays   int
	SpeedLimitMbps int
	Devices        int
	FairUsage      bool
	NodeIDs        []string
	Protocols      []string
	OutboundIDs    []string
}

// ValidateGuardrails ensures min <= max and non-negative bounds for all 8 reseller guardrail fields.
func ValidateGuardrails(g db.Guardrails) error {
	if g.MinQuotaGB < 0 || g.MaxQuotaGB < 0 || (g.MaxQuotaGB > 0 && g.MinQuotaGB > g.MaxQuotaGB) {
		return errors.New("invalid quota guardrail bounds")
	}
	if g.MinDurationDays < 0 || g.MaxDurationDays < 0 || (g.MaxDurationDays > 0 && g.MinDurationDays > g.MaxDurationDays) {
		return errors.New("invalid duration guardrail bounds")
	}
	if g.MinSpeedMbps < 0 || g.MaxSpeedMbps < 0 || (g.MaxSpeedMbps > 0 && g.MinSpeedMbps > g.MaxSpeedMbps) {
		return errors.New("invalid speed guardrail bounds")
	}
	if g.MinDevices < 0 || g.MaxDevices < 0 || (g.MaxDevices > 0 && g.MinDevices > g.MaxDevices) {
		return errors.New("invalid devices guardrail bounds")
	}
	return nil
}

// ValidateResellerUserPlan enforces role permissions, username prefix, allowed scopes, and 8-way guardrails.
func ValidateResellerUserPlan(reseller *db.Admin, perms []string, req UserPlanRequest) error {
	if reseller == nil {
		return errors.New("reseller required")
	}
	if reseller.IsSuper {
		return nil
	}
	if reseller.UsernamePrefix != "" && !strings.HasPrefix(req.Username, reseller.UsernamePrefix) {
		return fmt.Errorf("username must start with prefix %q", reseller.UsernamePrefix)
	}

	g := reseller.Guardrails

	if req.QuotaGB == 0 {
		if !HasPermission(perms, "users.unlimited_quota") {
			return errors.New("role lacks users.unlimited_quota permission")
		}
	} else {
		if g.MinQuotaGB > 0 && req.QuotaGB < g.MinQuotaGB {
			return fmt.Errorf("quota %.2f GB is below minimum %.2f GB", req.QuotaGB, g.MinQuotaGB)
		}
		if g.MaxQuotaGB > 0 && req.QuotaGB > g.MaxQuotaGB {
			return fmt.Errorf("quota %.2f GB exceeds maximum %.2f GB", req.QuotaGB, g.MaxQuotaGB)
		}
	}

	if req.DurationDays == 0 {
		if !HasPermission(perms, "users.unlimited_time") {
			return errors.New("role lacks users.unlimited_time permission")
		}
	} else {
		if g.MinDurationDays > 0 && req.DurationDays < g.MinDurationDays {
			return fmt.Errorf("duration %d days is below minimum %d days", req.DurationDays, g.MinDurationDays)
		}
		if g.MaxDurationDays > 0 && req.DurationDays > g.MaxDurationDays {
			return fmt.Errorf("duration %d days exceeds maximum %d days", req.DurationDays, g.MaxDurationDays)
		}
	}

	if req.SpeedLimitMbps > 0 {
		if g.MinSpeedMbps > 0 && req.SpeedLimitMbps < g.MinSpeedMbps {
			return fmt.Errorf("speed %d Mbps is below minimum %d Mbps", req.SpeedLimitMbps, g.MinSpeedMbps)
		}
		if g.MaxSpeedMbps > 0 && req.SpeedLimitMbps > g.MaxSpeedMbps {
			return fmt.Errorf("speed %d Mbps exceeds maximum %d Mbps", req.SpeedLimitMbps, g.MaxSpeedMbps)
		}
	} else if g.MaxSpeedMbps > 0 {
		return fmt.Errorf("unlimited speed not allowed (max %d Mbps)", g.MaxSpeedMbps)
	}

	if req.Devices > 0 {
		if g.MinDevices > 0 && req.Devices < g.MinDevices {
			return fmt.Errorf("devices %d is below minimum %d", req.Devices, g.MinDevices)
		}
		if g.MaxDevices > 0 && req.Devices > g.MaxDevices {
			return fmt.Errorf("devices %d exceeds maximum %d", req.Devices, g.MaxDevices)
		}
	} else if g.MaxDevices > 0 {
		return fmt.Errorf("unlimited devices not allowed (max %d)", g.MaxDevices)
	}

	if req.FairUsage && !HasPermission(perms, "users.fair_usage") {
		return errors.New("role lacks users.fair_usage permission")
	}

	if err := checkSubset("node", req.NodeIDs, reseller.AllowedNodes); err != nil {
		return err
	}
	if err := checkSubset("protocol", req.Protocols, reseller.AllowedProtocols); err != nil {
		return err
	}
	if err := checkSubset("outbound", req.OutboundIDs, reseller.AllowedOutbounds); err != nil {
		return err
	}
	return nil
}

func checkSubset(kind string, requested, allowed []string) error {
	if len(allowed) == 0 {
		return nil
	}
	allowSet := make(map[string]struct{}, len(allowed))
	for _, a := range allowed {
		allowSet[a] = struct{}{}
	}
	for _, r := range requested {
		if _, ok := allowSet[r]; !ok {
			return fmt.Errorf("%s %q is not in reseller's allowed list", kind, r)
		}
	}
	return nil
}
