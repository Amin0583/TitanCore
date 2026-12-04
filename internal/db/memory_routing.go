package db

import (
	"context"
	"encoding/json"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
)

func (m *MemoryStore) CreateOutbound(_ context.Context, ob *Outbound) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.nodes[ob.NodeID]; !ok {
		return ErrNotFound
	}
	if ob.ID == uuid.Nil {
		ob.ID = uuid.New()
	}
	if len(ob.ConfigJSON) == 0 {
		ob.ConfigJSON = json.RawMessage(`{}`)
	}
	if ob.HealthStatus == "" {
		ob.HealthStatus = "unknown"
	}
	now := time.Now().UTC()
	ob.CreatedAt = now
	ob.UpdatedAt = now
	ob.HasCredentials = ob.CredentialsEnc != ""
	m.outbounds[ob.ID] = cloneOutbound(*ob)
	return nil
}

func (m *MemoryStore) GetOutboundByID(_ context.Context, id uuid.UUID) (*Outbound, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	ob, ok := m.outbounds[id]
	if !ok {
		return nil, ErrNotFound
	}
	cp := cloneOutbound(ob)
	return &cp, nil
}

func (m *MemoryStore) ListOutboundsByNode(_ context.Context, nodeID uuid.UUID) ([]Outbound, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]Outbound, 0)
	for _, ob := range m.outbounds {
		if ob.NodeID == nodeID {
			out = append(out, cloneOutbound(ob))
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].SortOrder != out[j].SortOrder {
			return out[i].SortOrder < out[j].SortOrder
		}
		return out[i].CreatedAt.Before(out[j].CreatedAt)
	})
	return out, nil
}

func (m *MemoryStore) UpdateOutbound(_ context.Context, ob *Outbound) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	existing, ok := m.outbounds[ob.ID]
	if !ok {
		return ErrNotFound
	}
	ob.CreatedAt = existing.CreatedAt
	ob.UpdatedAt = time.Now().UTC()
	ob.HasCredentials = ob.CredentialsEnc != ""
	m.outbounds[ob.ID] = cloneOutbound(*ob)
	return nil
}

func (m *MemoryStore) DeleteOutbound(_ context.Context, id uuid.UUID) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.outbounds[id]; !ok {
		return ErrNotFound
	}
	delete(m.outbounds, id)
	return nil
}

func (m *MemoryStore) CreateOutboundPool(_ context.Context, pool *OutboundPool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.nodes[pool.NodeID]; !ok {
		return ErrNotFound
	}
	if pool.ID == uuid.Nil {
		pool.ID = uuid.New()
	}
	now := time.Now().UTC()
	pool.CreatedAt = now
	pool.UpdatedAt = now
	m.pools[pool.ID] = clonePool(*pool)
	return nil
}

func (m *MemoryStore) GetOutboundPoolByID(_ context.Context, id uuid.UUID) (*OutboundPool, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	p, ok := m.pools[id]
	if !ok {
		return nil, ErrNotFound
	}
	cp := clonePool(p)
	return &cp, nil
}

func (m *MemoryStore) ListOutboundPoolsByNode(_ context.Context, nodeID uuid.UUID) ([]OutboundPool, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]OutboundPool, 0)
	for _, p := range m.pools {
		if p.NodeID == nodeID {
			out = append(out, clonePool(p))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out, nil
}

func (m *MemoryStore) UpdateOutboundPool(_ context.Context, pool *OutboundPool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	existing, ok := m.pools[pool.ID]
	if !ok {
		return ErrNotFound
	}
	pool.CreatedAt = existing.CreatedAt
	pool.UpdatedAt = time.Now().UTC()
	m.pools[pool.ID] = clonePool(*pool)
	return nil
}

func (m *MemoryStore) DeleteOutboundPool(_ context.Context, id uuid.UUID) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.pools[id]; !ok {
		return ErrNotFound
	}
	delete(m.pools, id)
	return nil
}

func (m *MemoryStore) GetNodeRoute(_ context.Context, nodeID uuid.UUID) (*NodeRoute, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	r, ok := m.nodeRoutes[nodeID]
	if !ok {
		if _, nodeExists := m.nodes[nodeID]; !nodeExists {
			return nil, ErrNotFound
		}
		return &NodeRoute{
			NodeID:         nodeID,
			ExitType:       "direct",
			IranDirect:     true,
			UDPViaOutbound: true,
		}, nil
	}
	cp := r
	cp.IranDirectWhitelist = append([]string(nil), r.IranDirectWhitelist...)
	cp.CustomJSONOverride = append(json.RawMessage(nil), r.CustomJSONOverride...)
	return &cp, nil
}

func (m *MemoryStore) UpsertNodeRoute(_ context.Context, route *NodeRoute) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.nodes[route.NodeID]; !ok {
		return ErrNotFound
	}
	route.UpdatedAt = time.Now().UTC()
	cp := *route
	cp.IranDirectWhitelist = append([]string(nil), route.IranDirectWhitelist...)
	cp.CustomJSONOverride = append(json.RawMessage(nil), route.CustomJSONOverride...)
	m.nodeRoutes[route.NodeID] = cp
	return nil
}

func (m *MemoryStore) CreateAddressList(_ context.Context, list *AddressList) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, existing := range m.addressLists {
		if strings.EqualFold(existing.Name, list.Name) {
			return ErrConflict
		}
	}
	if list.ID == uuid.Nil {
		list.ID = uuid.New()
	}
	now := time.Now().UTC()
	list.CreatedAt = now
	list.UpdatedAt = now
	cp := *list
	cp.Entries = append([]string(nil), list.Entries...)
	m.addressLists[list.ID] = cp
	return nil
}

func (m *MemoryStore) GetAddressListByID(_ context.Context, id uuid.UUID) (*AddressList, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	l, ok := m.addressLists[id]
	if !ok {
		return nil, ErrNotFound
	}
	cp := l
	cp.Entries = append([]string(nil), l.Entries...)
	return &cp, nil
}

func (m *MemoryStore) ListAddressLists(_ context.Context) ([]AddressList, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]AddressList, 0, len(m.addressLists))
	for _, l := range m.addressLists {
		cp := l
		cp.Entries = append([]string(nil), l.Entries...)
		out = append(out, cp)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func (m *MemoryStore) UpdateAddressList(_ context.Context, list *AddressList) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	existing, ok := m.addressLists[list.ID]
	if !ok {
		return ErrNotFound
	}
	for _, l := range m.addressLists {
		if l.ID != list.ID && strings.EqualFold(l.Name, list.Name) {
			return ErrConflict
		}
	}
	list.CreatedAt = existing.CreatedAt
	list.UpdatedAt = time.Now().UTC()
	cp := *list
	cp.Entries = append([]string(nil), list.Entries...)
	m.addressLists[list.ID] = cp
	return nil
}

func (m *MemoryStore) DeleteAddressList(_ context.Context, id uuid.UUID) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.addressLists[id]; !ok {
		return ErrNotFound
	}
	delete(m.addressLists, id)
	return nil
}

func (m *MemoryStore) CreateRoutingRule(_ context.Context, rule *RoutingRule) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if rule.ID == uuid.Nil {
		rule.ID = uuid.New()
	}
	now := time.Now().UTC()
	rule.CreatedAt = now
	rule.UpdatedAt = now
	m.routingRules[rule.ID] = *rule
	return nil
}

func (m *MemoryStore) GetRoutingRuleByID(_ context.Context, id uuid.UUID) (*RoutingRule, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	r, ok := m.routingRules[id]
	if !ok {
		return nil, ErrNotFound
	}
	cp := r
	return &cp, nil
}

func (m *MemoryStore) ListRoutingRules(_ context.Context, nodeID *uuid.UUID) ([]RoutingRule, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]RoutingRule, 0)
	for _, r := range m.routingRules {
		if nodeID != nil && r.NodeID != nil && *r.NodeID != *nodeID {
			continue
		}
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Priority != out[j].Priority {
			return out[i].Priority < out[j].Priority
		}
		return out[i].CreatedAt.Before(out[j].CreatedAt)
	})
	return out, nil
}

func (m *MemoryStore) UpdateRoutingRule(_ context.Context, rule *RoutingRule) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	existing, ok := m.routingRules[rule.ID]
	if !ok {
		return ErrNotFound
	}
	rule.CreatedAt = existing.CreatedAt
	rule.UpdatedAt = time.Now().UTC()
	m.routingRules[rule.ID] = *rule
	return nil
}

func (m *MemoryStore) DeleteRoutingRule(_ context.Context, id uuid.UUID) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.routingRules[id]; !ok {
		return ErrNotFound
	}
	delete(m.routingRules, id)
	return nil
}

func cloneOutbound(ob Outbound) Outbound {
	ob.ConfigJSON = append(json.RawMessage(nil), ob.ConfigJSON...)
	ob.HasCredentials = ob.CredentialsEnc != ""
	return ob
}

func clonePool(p OutboundPool) OutboundPool {
	p.MemberIDs = append([]uuid.UUID(nil), p.MemberIDs...)
	return p
}
