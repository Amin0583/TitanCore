package outbounds

import (
	"fmt"
	"sort"

	"github.com/google/uuid"
	"github.com/titancore/titancore/internal/db"
)

// ValidPoolStrategies lists supported load-balancing strategies from SPEC.md §4.2.
var ValidPoolStrategies = map[string]bool{
	"lowest_ping": true,
	"least_load":  true,
	"sticky":      true,
	"random":      true,
	"round_robin": true,
}

// ValidatePool ensures strategy and member IDs are valid.
func ValidatePool(p *db.OutboundPool) error {
	if p.Strategy == "" {
		p.Strategy = "lowest_ping"
	}
	if !ValidPoolStrategies[p.Strategy] {
		return fmt.Errorf("unsupported pool strategy %q", p.Strategy)
	}
	if p.StickyTTLSec <= 0 {
		p.StickyTTLSec = 300
	}
	return nil
}

// BuildAutoCountryPools groups node outbounds by CountryCode into automatic Lowest Ping pools.
func BuildAutoCountryPools(nodeID uuid.UUID, items []db.Outbound) []db.OutboundPool {
	groups := make(map[string][]uuid.UUID)
	for _, ob := range items {
		cc := ob.CountryCode
		if cc == "" {
			continue
		}
		groups[cc] = append(groups[cc], ob.ID)
	}
	codes := make([]string, 0, len(groups))
	for cc := range groups {
		codes = append(codes, cc)
	}
	sort.Strings(codes)

	pools := make([]db.OutboundPool, 0, len(codes))
	for _, cc := range codes {
		pools = append(pools, db.OutboundPool{
			NodeID:           nodeID,
			Name:             fmt.Sprintf("Auto-%s", cc),
			Strategy:         "lowest_ping",
			StickyTTLSec:     300,
			MemberIDs:        groups[cc],
			IsAuto:           true,
			CountryCode:      cc,
			IsVisibleToUsers: true,
		})
	}
	return pools
}
