package outbounds

import (
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/titancore/titancore/internal/db"
)

var (
	ErrChainCycle    = errors.New("outbound chaining cycle detected")
	ErrChainInUse    = errors.New("cannot delete outbound: other outbounds chain through it")
)

// ValidateOutboundChain detects self-loops and multi-hop cycles (e.g., A -> B -> C -> A).
func ValidateOutboundChain(all []db.Outbound, sourceID uuid.UUID, nextID *uuid.UUID) error {
	if nextID == nil || *nextID == uuid.Nil {
		return nil
	}
	if *nextID == sourceID {
		return ErrChainCycle
	}
	byID := make(map[uuid.UUID]db.Outbound, len(all))
	for _, ob := range all {
		byID[ob.ID] = ob
	}
	if _, ok := byID[*nextID]; !ok {
		return fmt.Errorf("chain target outbound %s not found on node", nextID.String())
	}

	visited := map[uuid.UUID]bool{sourceID: true}
	cur := *nextID
	for depth := 0; depth < len(all)+2; depth++ {
		if visited[cur] {
			return ErrChainCycle
		}
		visited[cur] = true
		ob, ok := byID[cur]
		if !ok || ob.ChainOutboundID == nil || *ob.ChainOutboundID == uuid.Nil {
			return nil
		}
		cur = *ob.ChainOutboundID
	}
	return ErrChainCycle
}

// CheckOutboundDeleteProtection prevents deleting an outbound while other outbounds chain through it.
func CheckOutboundDeleteProtection(all []db.Outbound, targetID uuid.UUID) error {
	for _, ob := range all {
		if ob.ChainOutboundID != nil && *ob.ChainOutboundID == targetID {
			return fmt.Errorf("%w (%s)", ErrChainInUse, ob.Name)
		}
	}
	return nil
}
