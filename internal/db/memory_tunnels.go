package db

import (
	"context"
	"encoding/json"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
)

func (m *MemoryStore) CreateTunnel(_ context.Context, tun *Tunnel) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, existing := range m.tunnels {
		if strings.EqualFold(existing.Name, tun.Name) {
			return ErrConflict
		}
	}
	if tun.ID == uuid.Nil {
		tun.ID = uuid.New()
	}
	if tun.Mode == "" {
		tun.Mode = "normal"
	}
	if tun.RotateInterval == "" {
		tun.RotateInterval = "none"
	}
	if tun.HealthStatus == "" {
		tun.HealthStatus = "unknown"
	}
	if tun.Stability24h == 0 {
		tun.Stability24h = 100
	}
	if len(tun.MethodConfig) == 0 {
		tun.MethodConfig = json.RawMessage(`{}`)
	}
	now := time.Now().UTC()
	tun.CreatedAt = now
	tun.UpdatedAt = now
	cp := *tun
	cp.MethodConfig = append(json.RawMessage(nil), tun.MethodConfig...)
	m.tunnels[tun.ID] = cp
	return nil
}

func (m *MemoryStore) GetTunnelByID(_ context.Context, id uuid.UUID) (*Tunnel, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	t, ok := m.tunnels[id]
	if !ok {
		return nil, ErrNotFound
	}
	cp := t
	cp.MethodConfig = append(json.RawMessage(nil), t.MethodConfig...)
	return &cp, nil
}

func (m *MemoryStore) ListTunnels(_ context.Context) ([]Tunnel, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]Tunnel, 0, len(m.tunnels))
	for _, t := range m.tunnels {
		cp := t
		cp.MethodConfig = append(json.RawMessage(nil), t.MethodConfig...)
		out = append(out, cp)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out, nil
}

func (m *MemoryStore) UpdateTunnel(_ context.Context, tun *Tunnel) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	existing, ok := m.tunnels[tun.ID]
	if !ok {
		return ErrNotFound
	}
	for _, t := range m.tunnels {
		if t.ID != tun.ID && strings.EqualFold(t.Name, tun.Name) {
			return ErrConflict
		}
	}
	tun.CreatedAt = existing.CreatedAt
	tun.UpdatedAt = time.Now().UTC()
	cp := *tun
	cp.MethodConfig = append(json.RawMessage(nil), tun.MethodConfig...)
	m.tunnels[tun.ID] = cp
	return nil
}

func (m *MemoryStore) DeleteTunnel(_ context.Context, id uuid.UUID) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.tunnels[id]; !ok {
		return ErrNotFound
	}
	delete(m.tunnels, id)
	return nil
}

func (m *MemoryStore) ListNodeRoutesReferencingTunnel(_ context.Context, tunnelID uuid.UUID) ([]NodeRoute, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []NodeRoute
	for _, nr := range m.nodeRoutes {
		if (nr.TunnelID != nil && *nr.TunnelID == tunnelID) || (nr.ExitType == "tunnel" && nr.DefaultTargetID != nil && *nr.DefaultTargetID == tunnelID) {
			out = append(out, nr)
		}
	}
	return out, nil
}
