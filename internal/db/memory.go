package db

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
)

// MemoryStore provides an ACID-like thread-safe in-memory Store for Windows local dev and tests.
type MemoryStore struct {
	mu       sync.RWMutex
	roles    map[uuid.UUID]Role
	admins   map[uuid.UUID]Admin
	passkeys map[uuid.UUID]AdminPasskey
	apiKeys  map[uuid.UUID]APIKey
	audits   []AuditLog
	auditSeq int64
	settings     map[string]json.RawMessage
	nodes        map[uuid.UUID]Node
	nodeSlots    map[uuid.UUID]map[string]struct{}
	outbounds    map[uuid.UUID]Outbound
	pools        map[uuid.UUID]OutboundPool
	nodeRoutes   map[uuid.UUID]NodeRoute
	addressLists map[uuid.UUID]AddressList
	routingRules map[uuid.UUID]RoutingRule
	users        map[uuid.UUID]User
	userBindings map[uuid.UUID][]UserNodeBinding
	userDevices  map[uuid.UUID][]UserDevice
	usageSamples []UserUsageSample
	usageSeq     int64
	tunnels      map[uuid.UUID]Tunnel
	walletTxs    map[uuid.UUID]WalletTransaction
	announcements map[uuid.UUID]Announcement
	netwatch      map[uuid.UUID]NetwatchRule
	connLogs      []ConnectionLog
	connSeq       int64
	domainsSSL    map[uuid.UUID]DomainSSL
	webhooks      map[uuid.UUID]WebhookEndpoint
	updaterRuns   []UpdaterRun

	statePath   string
	lastDigest  [32]byte
	stopPersist chan struct{}
	persistWG   sync.WaitGroup
}

// NewMemoryStore initializes an empty MemoryStore.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		roles:         make(map[uuid.UUID]Role),
		admins:        make(map[uuid.UUID]Admin),
		passkeys:      make(map[uuid.UUID]AdminPasskey),
		apiKeys:       make(map[uuid.UUID]APIKey),
		settings:      make(map[string]json.RawMessage),
		nodes:         make(map[uuid.UUID]Node),
		nodeSlots:     make(map[uuid.UUID]map[string]struct{}),
		outbounds:     make(map[uuid.UUID]Outbound),
		pools:         make(map[uuid.UUID]OutboundPool),
		nodeRoutes:    make(map[uuid.UUID]NodeRoute),
		addressLists:  make(map[uuid.UUID]AddressList),
		routingRules:  make(map[uuid.UUID]RoutingRule),
		users:         make(map[uuid.UUID]User),
		userBindings:  make(map[uuid.UUID][]UserNodeBinding),
		userDevices:   make(map[uuid.UUID][]UserDevice),
		tunnels:       make(map[uuid.UUID]Tunnel),
		walletTxs:     make(map[uuid.UUID]WalletTransaction),
		announcements: make(map[uuid.UUID]Announcement),
		netwatch:      make(map[uuid.UUID]NetwatchRule),
		domainsSSL:    make(map[uuid.UUID]DomainSSL),
		webhooks:      make(map[uuid.UUID]WebhookEndpoint),
	}
}

func (m *MemoryStore) Mode() string {
	if m.statePath != "" {
		return "file"
	}
	return "memory"
}

func (m *MemoryStore) Close() error {
	if m.statePath == "" {
		return nil
	}
	if m.stopPersist != nil {
		close(m.stopPersist)
		m.persistWG.Wait()
	}
	return m.FlushState()
}

func (m *MemoryStore) CreateRole(_ context.Context, role *Role) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, r := range m.roles {
		if strings.EqualFold(r.Name, role.Name) {
			return ErrConflict
		}
	}
	now := time.Now().UTC()
	if role.ID == uuid.Nil {
		role.ID = uuid.New()
	}
	role.CreatedAt = now
	role.UpdatedAt = now
	cp := cloneRole(*role)
	m.roles[cp.ID] = cp
	return nil
}

func (m *MemoryStore) GetRoleByID(_ context.Context, id uuid.UUID) (*Role, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	r, ok := m.roles[id]
	if !ok {
		return nil, ErrNotFound
	}
	cp := cloneRole(r)
	return &cp, nil
}

func (m *MemoryStore) GetRoleByName(_ context.Context, name string) (*Role, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, r := range m.roles {
		if strings.EqualFold(r.Name, name) {
			cp := cloneRole(r)
			return &cp, nil
		}
	}
	return nil, ErrNotFound
}

func (m *MemoryStore) ListRoles(_ context.Context) ([]Role, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]Role, 0, len(m.roles))
	for _, r := range m.roles {
		out = append(out, cloneRole(r))
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].IsSystem != out[j].IsSystem {
			return out[i].IsSystem
		}
		return out[i].Name < out[j].Name
	})
	return out, nil
}

func (m *MemoryStore) UpdateRole(_ context.Context, role *Role) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	existing, ok := m.roles[role.ID]
	if !ok {
		return ErrNotFound
	}
	for _, r := range m.roles {
		if r.ID != role.ID && strings.EqualFold(r.Name, role.Name) {
			return ErrConflict
		}
	}
	role.CreatedAt = existing.CreatedAt
	role.UpdatedAt = time.Now().UTC()
	m.roles[role.ID] = cloneRole(*role)
	return nil
}

func (m *MemoryStore) DeleteRole(_ context.Context, id uuid.UUID) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.roles[id]; !ok {
		return ErrNotFound
	}
	delete(m.roles, id)
	return nil
}

func (m *MemoryStore) CountAdminsByRole(_ context.Context, roleID uuid.UUID) (int, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	n := 0
	for _, a := range m.admins {
		if a.RoleID == roleID {
			n++
		}
	}
	return n, nil
}

func (m *MemoryStore) CreateAdmin(_ context.Context, admin *Admin) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, a := range m.admins {
		if strings.EqualFold(a.Username, admin.Username) {
			return ErrConflict
		}
	}
	role, ok := m.roles[admin.RoleID]
	if !ok {
		return ErrNotFound
	}
	now := time.Now().UTC()
	if admin.ID == uuid.Nil {
		admin.ID = uuid.New()
	}
	admin.RoleName = role.Name
	admin.CreatedAt = now
	admin.UpdatedAt = now
	m.admins[admin.ID] = cloneAdmin(*admin)
	return nil
}

func (m *MemoryStore) GetAdminByID(_ context.Context, id uuid.UUID) (*Admin, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	a, ok := m.admins[id]
	if !ok {
		return nil, ErrNotFound
	}
	cp := cloneAdmin(a)
	if r, rok := m.roles[cp.RoleID]; rok {
		cp.RoleName = r.Name
	}
	return &cp, nil
}

func (m *MemoryStore) GetAdminByUsername(_ context.Context, username string) (*Admin, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, a := range m.admins {
		if strings.EqualFold(a.Username, username) {
			cp := cloneAdmin(a)
			if r, rok := m.roles[cp.RoleID]; rok {
				cp.RoleName = r.Name
			}
			return &cp, nil
		}
	}
	return nil, ErrNotFound
}

func (m *MemoryStore) ListAdmins(_ context.Context) ([]Admin, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]Admin, 0, len(m.admins))
	for _, a := range m.admins {
		cp := cloneAdmin(a)
		if r, rok := m.roles[cp.RoleID]; rok {
			cp.RoleName = r.Name
		}
		out = append(out, cp)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].CreatedAt.Before(out[j].CreatedAt)
	})
	return out, nil
}

func (m *MemoryStore) CountAdmins(_ context.Context) (int, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.admins), nil
}

func (m *MemoryStore) UpdateAdmin(_ context.Context, admin *Admin) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	existing, ok := m.admins[admin.ID]
	if !ok {
		return ErrNotFound
	}
	for _, a := range m.admins {
		if a.ID != admin.ID && strings.EqualFold(a.Username, admin.Username) {
			return ErrConflict
		}
	}
	if r, rok := m.roles[admin.RoleID]; rok {
		admin.RoleName = r.Name
	}
	admin.CreatedAt = existing.CreatedAt
	admin.UpdatedAt = time.Now().UTC()
	m.admins[admin.ID] = cloneAdmin(*admin)
	return nil
}

func (m *MemoryStore) DeleteAdmin(_ context.Context, id uuid.UUID) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.admins[id]; !ok {
		return ErrNotFound
	}
	delete(m.admins, id)
	for k, pk := range m.passkeys {
		if pk.AdminID == id {
			delete(m.passkeys, k)
		}
	}
	for k, ak := range m.apiKeys {
		if ak.AdminID == id {
			delete(m.apiKeys, k)
		}
	}
	return nil
}

func (m *MemoryStore) CreatePasskey(_ context.Context, pk *AdminPasskey) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, existing := range m.passkeys {
		if bytes.Equal(existing.CredentialID, pk.CredentialID) {
			return ErrConflict
		}
	}
	if pk.ID == uuid.Nil {
		pk.ID = uuid.New()
	}
	pk.CreatedAt = time.Now().UTC()
	pk.CredentialIDB64 = base64.RawURLEncoding.EncodeToString(pk.CredentialID)
	m.passkeys[pk.ID] = clonePasskey(*pk)
	return nil
}

func (m *MemoryStore) ListPasskeysByAdmin(_ context.Context, adminID uuid.UUID) ([]AdminPasskey, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]AdminPasskey, 0)
	for _, pk := range m.passkeys {
		if pk.AdminID == adminID {
			out = append(out, clonePasskey(pk))
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].CreatedAt.Before(out[j].CreatedAt)
	})
	return out, nil
}

func (m *MemoryStore) GetPasskeyByCredentialID(_ context.Context, credID []byte) (*AdminPasskey, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, pk := range m.passkeys {
		if bytes.Equal(pk.CredentialID, credID) {
			cp := clonePasskey(pk)
			return &cp, nil
		}
	}
	return nil, ErrNotFound
}

func (m *MemoryStore) UpdatePasskeySignCount(_ context.Context, id uuid.UUID, signCount uint32) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	pk, ok := m.passkeys[id]
	if !ok {
		return ErrNotFound
	}
	now := time.Now().UTC()
	pk.SignCount = signCount
	pk.LastUsedAt = &now
	m.passkeys[id] = pk
	return nil
}

func (m *MemoryStore) DeletePasskey(_ context.Context, adminID, passkeyID uuid.UUID) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	pk, ok := m.passkeys[passkeyID]
	if !ok || pk.AdminID != adminID {
		return ErrNotFound
	}
	delete(m.passkeys, passkeyID)
	return nil
}

func (m *MemoryStore) CreateAPIKey(_ context.Context, key *APIKey) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if key.ID == uuid.Nil {
		key.ID = uuid.New()
	}
	key.CreatedAt = time.Now().UTC()
	m.apiKeys[key.ID] = *key
	return nil
}

func (m *MemoryStore) ListAPIKeys(_ context.Context, adminID *uuid.UUID) ([]APIKey, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]APIKey, 0)
	for _, k := range m.apiKeys {
		if adminID != nil && k.AdminID != *adminID {
			continue
		}
		out = append(out, k)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].CreatedAt.After(out[j].CreatedAt)
	})
	return out, nil
}

func (m *MemoryStore) GetAPIKeyByID(_ context.Context, id uuid.UUID, tenantAdminID *uuid.UUID) (*APIKey, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	k, ok := m.apiKeys[id]
	if !ok {
		return nil, ErrNotFound
	}
	if tenantAdminID != nil && k.AdminID != *tenantAdminID {
		return nil, ErrNotFound
	}
	cp := k
	return &cp, nil
}

func (m *MemoryStore) GetAPIKeyByHash(_ context.Context, keyHash string) (*APIKey, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, k := range m.apiKeys {
		if k.KeyHash == keyHash {
			cp := k
			return &cp, nil
		}
	}
	return nil, ErrNotFound
}

func (m *MemoryStore) RevokeAPIKey(_ context.Context, id uuid.UUID, tenantAdminID *uuid.UUID) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	k, ok := m.apiKeys[id]
	if !ok {
		return ErrNotFound
	}
	if tenantAdminID != nil && k.AdminID != *tenantAdminID {
		return ErrNotFound
	}
	now := time.Now().UTC()
	k.RevokedAt = &now
	m.apiKeys[id] = k
	return nil
}

func (m *MemoryStore) TouchAPIKey(_ context.Context, id uuid.UUID) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	k, ok := m.apiKeys[id]
	if !ok {
		return ErrNotFound
	}
	now := time.Now().UTC()
	k.LastUsedAt = &now
	m.apiKeys[id] = k
	return nil
}

func (m *MemoryStore) InsertAuditLog(_ context.Context, entry *AuditLog) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.auditSeq++
	entry.ID = m.auditSeq
	if entry.CreatedAt.IsZero() {
		entry.CreatedAt = time.Now().UTC()
	}
	if len(entry.Details) == 0 {
		entry.Details = json.RawMessage(`{}`)
	}
	m.audits = append(m.audits, *entry)
	return nil
}

func (m *MemoryStore) ListAuditLogs(_ context.Context, actorAdminID *uuid.UUID, limit int) ([]AuditLog, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if limit <= 0 {
		limit = 100
	}
	out := make([]AuditLog, 0)
	for i := len(m.audits) - 1; i >= 0; i-- {
		a := m.audits[i]
		if actorAdminID != nil && (a.ActorAdminID == nil || *a.ActorAdminID != *actorAdminID) {
			continue
		}
		out = append(out, a)
		if len(out) >= limit {
			break
		}
	}
	return out, nil
}

func (m *MemoryStore) GetSetting(_ context.Context, key string) (json.RawMessage, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	v, ok := m.settings[key]
	if !ok {
		return nil, ErrNotFound
	}
	cp := append(json.RawMessage(nil), v...)
	return cp, nil
}

func (m *MemoryStore) SetSetting(_ context.Context, key string, value json.RawMessage) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.settings[key] = append(json.RawMessage(nil), value...)
	return nil
}

func cloneRole(r Role) Role {
	r.Permissions = append([]string(nil), r.Permissions...)
	return r
}

func cloneAdmin(a Admin) Admin {
	a.AllowedNodes = append([]string(nil), a.AllowedNodes...)
	a.AllowedProtocols = append([]string(nil), a.AllowedProtocols...)
	a.AllowedOutbounds = append([]string(nil), a.AllowedOutbounds...)
	return a
}

func clonePasskey(p AdminPasskey) AdminPasskey {
	p.CredentialID = append([]byte(nil), p.CredentialID...)
	p.PublicKey = append([]byte(nil), p.PublicKey...)
	p.AAGUID = append([]byte(nil), p.AAGUID...)
	p.Transports = append([]string(nil), p.Transports...)
	return p
}

func cloneNode(n Node) Node {
	n.WGConfig = append(json.RawMessage(nil), n.WGConfig...)
	n.AWGConfig = append(json.RawMessage(nil), n.AWGConfig...)
	n.OVPNConfig = append(json.RawMessage(nil), n.OVPNConfig...)
	n.HasKeyBackup = n.EncryptedKeysBackup != ""
	return n
}

func (m *MemoryStore) CreateNode(_ context.Context, node *Node) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, n := range m.nodes {
		if strings.EqualFold(n.Name, node.Name) {
			return ErrConflict
		}
	}
	now := time.Now().UTC()
	if node.ID == uuid.Nil {
		node.ID = uuid.New()
	}
	if node.AgentPort <= 0 {
		node.AgentPort = 9443
	}
	if node.SSHPort <= 0 {
		node.SSHPort = 22
	}
	if node.Status == "" {
		node.Status = "pending"
	}
	if len(node.WGConfig) == 0 {
		node.WGConfig = json.RawMessage(`{}`)
	}
	if len(node.AWGConfig) == 0 {
		node.AWGConfig = json.RawMessage(`{}`)
	}
	if len(node.OVPNConfig) == 0 {
		node.OVPNConfig = json.RawMessage(`{}`)
	}
	node.HasKeyBackup = node.EncryptedKeysBackup != ""
	node.CreatedAt = now
	node.UpdatedAt = now
	m.nodes[node.ID] = cloneNode(*node)
	return nil
}

func (m *MemoryStore) GetNodeByID(_ context.Context, id uuid.UUID) (*Node, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	n, ok := m.nodes[id]
	if !ok {
		return nil, ErrNotFound
	}
	cp := cloneNode(n)
	cp.AssignedUsers = len(m.nodeSlots[id])
	return &cp, nil
}

func (m *MemoryStore) ListNodes(_ context.Context) ([]Node, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]Node, 0, len(m.nodes))
	for _, n := range m.nodes {
		cp := cloneNode(n)
		cp.AssignedUsers = len(m.nodeSlots[n.ID])
		out = append(out, cp)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].CreatedAt.Before(out[j].CreatedAt)
	})
	return out, nil
}

func (m *MemoryStore) UpdateNode(_ context.Context, node *Node) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	existing, ok := m.nodes[node.ID]
	if !ok {
		return ErrNotFound
	}
	for _, n := range m.nodes {
		if n.ID != node.ID && strings.EqualFold(n.Name, node.Name) {
			return ErrConflict
		}
	}
	node.CreatedAt = existing.CreatedAt
	node.UpdatedAt = time.Now().UTC()
	node.AssignedUsers = len(m.nodeSlots[node.ID])
	node.HasKeyBackup = node.EncryptedKeysBackup != ""
	m.nodes[node.ID] = cloneNode(*node)
	return nil
}

func (m *MemoryStore) DeleteNode(_ context.Context, id uuid.UUID) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.nodes[id]; !ok {
		return ErrNotFound
	}
	delete(m.nodes, id)
	delete(m.nodeSlots, id)
	return nil
}

func (m *MemoryStore) AssignUserSlot(_ context.Context, nodeID uuid.UUID, userRef string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	n, ok := m.nodes[nodeID]
	if !ok {
		return ErrNotFound
	}
	slots := m.nodeSlots[nodeID]
	if slots == nil {
		slots = make(map[string]struct{})
		m.nodeSlots[nodeID] = slots
	}
	slots[userRef] = struct{}{}
	n.AssignedUsers = len(slots)
	m.nodes[nodeID] = n
	return nil
}

func (m *MemoryStore) MigrateNodeUsers(_ context.Context, fromNodeID, toNodeID uuid.UUID) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	from, ok := m.nodes[fromNodeID]
	if !ok {
		return 0, ErrNotFound
	}
	to, ok := m.nodes[toNodeID]
	if !ok {
		return 0, ErrNotFound
	}
	srcSlots := m.nodeSlots[fromNodeID]
	if len(srcSlots) == 0 {
		return 0, nil
	}
	dstSlots := m.nodeSlots[toNodeID]
	if dstSlots == nil {
		dstSlots = make(map[string]struct{})
		m.nodeSlots[toNodeID] = dstSlots
	}
	moved := 0
	for u := range srcSlots {
		dstSlots[u] = struct{}{}
		moved++
	}
	delete(m.nodeSlots, fromNodeID)
	from.AssignedUsers = 0
	to.AssignedUsers = len(dstSlots)
	m.nodes[fromNodeID] = from
	m.nodes[toNodeID] = to
	return moved, nil
}
