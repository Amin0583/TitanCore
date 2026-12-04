package rbac

import (
	"fmt"
	"regexp"

	"github.com/google/uuid"
	"github.com/titancore/titancore/internal/auth"
	"github.com/titancore/titancore/internal/db"
)

var validPermSet = func() map[string]struct{} {
	m := make(map[string]struct{}, len(auth.AllPermissions))
	for _, p := range auth.AllPermissions {
		m[p] = struct{}{}
	}
	return m
}()

var (
	usernameRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{1,31}$`)
	prefixRe   = regexp.MustCompile(`^[a-zA-Z0-9_-]{0,16}$`)
)

// ValidatePermissions checks that every permission string belongs to the official catalog and deduplicates it.
func ValidatePermissions(perms []string) ([]string, error) {
	seen := make(map[string]struct{}, len(perms))
	out := make([]string, 0, len(perms))
	for _, p := range perms {
		if _, ok := validPermSet[p]; !ok {
			return nil, fmt.Errorf("unknown permission: %q", p)
		}
		if _, dup := seen[p]; !dup {
			seen[p] = struct{}{}
			out = append(out, p)
		}
	}
	return out, nil
}

// HasPermission returns true when perms contains target.
func HasPermission(perms []string, target string) bool {
	for _, p := range perms {
		if p == target {
			return true
		}
	}
	return false
}

// CanAccessTenantResource enforces strict tenant isolation (RULES.md #12).
// Super Admins can access all tenants; non-super admins only their own owned records.
func CanAccessTenantResource(actor *db.Admin, ownerAdminID uuid.UUID) bool {
	if actor == nil {
		return false
	}
	if actor.IsSuper {
		return true
	}
	return actor.ID == ownerAdminID
}
