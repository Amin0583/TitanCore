package db

import (
	"context"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
)

func (m *MemoryStore) CreateUser(_ context.Context, user *User) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, u := range m.users {
		if strings.EqualFold(u.Username, user.Username) || strings.EqualFold(u.OVPNUsername, user.OVPNUsername) {
			return ErrConflict
		}
	}
	if user.ID == uuid.Nil {
		user.ID = uuid.New()
	}
	if user.Status == "" {
		user.Status = "active"
	}
	if user.ResetCycle == "" {
		user.ResetCycle = "none"
	}
	now := time.Now().UTC()
	user.CreatedAt = now
	user.UpdatedAt = now
	if user.LastDailyResetAt.IsZero() {
		user.LastDailyResetAt = now
	}
	if user.LastPeriodicResetAt.IsZero() {
		user.LastPeriodicResetAt = now
	}
	m.users[user.ID] = cloneUser(*user)
	return nil
}

func (m *MemoryStore) GetUserByID(_ context.Context, id uuid.UUID, tenantAdminID *uuid.UUID) (*User, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	u, ok := m.users[id]
	if !ok {
		return nil, ErrNotFound
	}
	if tenantAdminID != nil && u.AdminID != *tenantAdminID {
		return nil, ErrNotFound
	}
	cp := m.hydrateUserLocked(u)
	return &cp, nil
}

func (m *MemoryStore) GetUserByUsername(_ context.Context, username string) (*User, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, u := range m.users {
		if strings.EqualFold(u.Username, username) || strings.EqualFold(u.OVPNUsername, username) {
			cp := m.hydrateUserLocked(u)
			return &cp, nil
		}
	}
	return nil, ErrNotFound
}

func (m *MemoryStore) GetUserBySubToken(_ context.Context, token string) (*User, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, u := range m.users {
		if u.SubToken == token {
			cp := m.hydrateUserLocked(u)
			return &cp, nil
		}
	}
	return nil, ErrNotFound
}

func (m *MemoryStore) ListUsers(_ context.Context, tenantAdminID *uuid.UUID) ([]User, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]User, 0)
	for _, u := range m.users {
		if tenantAdminID != nil && u.AdminID != *tenantAdminID {
			continue
		}
		out = append(out, m.hydrateUserLocked(u))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, nil
}

func (m *MemoryStore) CountUsersByAdmin(_ context.Context, adminID uuid.UUID) (int, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	n := 0
	for _, u := range m.users {
		if u.AdminID == adminID {
			n++
		}
	}
	return n, nil
}

func (m *MemoryStore) UpdateUser(_ context.Context, user *User) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	existing, ok := m.users[user.ID]
	if !ok {
		return ErrNotFound
	}
	for _, u := range m.users {
		if u.ID != user.ID && (strings.EqualFold(u.Username, user.Username) || strings.EqualFold(u.OVPNUsername, user.OVPNUsername)) {
			return ErrConflict
		}
	}
	user.CreatedAt = existing.CreatedAt
	user.UpdatedAt = time.Now().UTC()
	m.users[user.ID] = cloneUser(*user)
	return nil
}

func (m *MemoryStore) DeleteUser(_ context.Context, id uuid.UUID, tenantAdminID *uuid.UUID) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.users[id]
	if !ok {
		return ErrNotFound
	}
	if tenantAdminID != nil && u.AdminID != *tenantAdminID {
		return ErrNotFound
	}
	delete(m.users, id)
	for _, b := range m.userBindings[id] {
		if slots := m.nodeSlots[b.NodeID]; slots != nil {
			delete(slots, u.Username)
		}
	}
	delete(m.userBindings, id)
	delete(m.userDevices, id)
	return nil
}

func (m *MemoryStore) ReplaceUserBindings(_ context.Context, userID uuid.UUID, bindings []UserNodeBinding) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.users[userID]
	if !ok {
		return ErrNotFound
	}
	for _, old := range m.userBindings[userID] {
		if slots := m.nodeSlots[old.NodeID]; slots != nil {
			delete(slots, u.Username)
		}
	}
	cp := make([]UserNodeBinding, len(bindings))
	for i, b := range bindings {
		if b.ID == uuid.Nil {
			b.ID = uuid.New()
		}
		b.UserID = userID
		if b.CreatedAt.IsZero() {
			b.CreatedAt = time.Now().UTC()
		}
		b.Protocols = append([]string(nil), b.Protocols...)
		cp[i] = b
		if m.nodeSlots[b.NodeID] == nil {
			m.nodeSlots[b.NodeID] = make(map[string]struct{})
		}
		m.nodeSlots[b.NodeID][u.Username] = struct{}{}
	}
	m.userBindings[userID] = cp
	return nil
}

func (m *MemoryStore) ListUserBindings(_ context.Context, userID uuid.UUID) ([]UserNodeBinding, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	src := m.userBindings[userID]
	out := make([]UserNodeBinding, len(src))
	for i, b := range src {
		b.Protocols = append([]string(nil), b.Protocols...)
		out[i] = b
	}
	return out, nil
}

func (m *MemoryStore) ListBindingsByNode(_ context.Context, nodeID uuid.UUID) ([]UserNodeBinding, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []UserNodeBinding
	for _, list := range m.userBindings {
		for _, b := range list {
			if b.NodeID == nodeID {
				b.Protocols = append([]string(nil), b.Protocols...)
				out = append(out, b)
			}
		}
	}
	return out, nil
}

func (m *MemoryStore) UpsertUserDevice(_ context.Context, dev *UserDevice) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	list := m.userDevices[dev.UserID]
	for i := range list {
		if list[i].NodeID == dev.NodeID && list[i].Protocol == dev.Protocol && list[i].DeviceID == dev.DeviceID {
			dev.ID = list[i].ID
			list[i] = *dev
			m.userDevices[dev.UserID] = list
			return nil
		}
	}
	if dev.ID == uuid.Nil {
		dev.ID = uuid.New()
	}
	m.userDevices[dev.UserID] = append(list, *dev)
	return nil
}

func (m *MemoryStore) ListUserDevices(_ context.Context, userID uuid.UUID) ([]UserDevice, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	src := m.userDevices[userID]
	out := make([]UserDevice, len(src))
	copy(out, src)
	sort.Slice(out, func(i, j int) bool { return out[i].LastSeenAt.After(out[j].LastSeenAt) })
	return out, nil
}

func (m *MemoryStore) MarkUserDevicesOffline(_ context.Context, userID uuid.UUID) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	list := m.userDevices[userID]
	for i := range list {
		list[i].IsOnline = false
	}
	m.userDevices[userID] = list
	return nil
}

func (m *MemoryStore) InsertUsageSample(_ context.Context, sample *UserUsageSample) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.usageSeq++
	sample.ID = m.usageSeq
	if sample.BucketAt.IsZero() {
		sample.BucketAt = time.Now().UTC()
	}
	m.usageSamples = append(m.usageSamples, *sample)
	return nil
}

func (m *MemoryStore) ListUsageSamples(_ context.Context, userID uuid.UUID, since time.Time) ([]UserUsageSample, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []UserUsageSample
	for _, s := range m.usageSamples {
		if s.UserID == userID && !s.BucketAt.Before(since) {
			out = append(out, s)
		}
	}
	return out, nil
}

func (m *MemoryStore) hydrateUserLocked(u User) User {
	cp := cloneUser(u)
	for _, d := range m.userDevices[u.ID] {
		if d.IsOnline {
			cp.IsOnline = true
			break
		}
	}
	src := m.userBindings[u.ID]
	cp.Bindings = make([]UserNodeBinding, len(src))
	for i, b := range src {
		b.Protocols = append([]string(nil), b.Protocols...)
		cp.Bindings[i] = b
	}
	return cp
}

func cloneUser(u User) User {
	if u.Schedule.Days != nil {
		days := make(map[string]DaySchedule, len(u.Schedule.Days))
		for k, v := range u.Schedule.Days {
			days[k] = v
		}
		u.Schedule.Days = days
	}
	u.Bindings = nil
	return u
}
