package db

import (
	"bytes"
	"crypto/sha256"
	"encoding/gob"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/google/uuid"
)

type persistedMemorySnapshot struct {
	Roles         map[uuid.UUID]Role
	Admins        map[uuid.UUID]Admin
	Passkeys      map[uuid.UUID]AdminPasskey
	APIKeys       map[uuid.UUID]APIKey
	Audits        []AuditLog
	AuditSeq      int64
	Settings      map[string]json.RawMessage
	Nodes         map[uuid.UUID]Node
	NodeSlots     map[uuid.UUID][]string
	Outbounds     map[uuid.UUID]Outbound
	Pools         map[uuid.UUID]OutboundPool
	NodeRoutes    map[uuid.UUID]NodeRoute
	AddressLists  map[uuid.UUID]AddressList
	RoutingRules  map[uuid.UUID]RoutingRule
	Users         map[uuid.UUID]User
	UserBindings  map[uuid.UUID][]UserNodeBinding
	UserDevices   map[uuid.UUID][]UserDevice
	UsageSamples  []UserUsageSample
	UsageSeq      int64
	Tunnels       map[uuid.UUID]Tunnel
	WalletTxs     map[uuid.UUID]WalletTransaction
	Announcements map[uuid.UUID]Announcement
	Netwatch      map[uuid.UUID]NetwatchRule
	ConnLogs      []ConnectionLog
	ConnSeq       int64
	DomainsSSL    map[uuid.UUID]DomainSSL
	Webhooks      map[uuid.UUID]WebhookEndpoint
	UpdaterRuns   []UpdaterRun
}

// NewFileBackedStore loads an existing snapshot from statePath (if present) and atomically persists state changes.
func NewFileBackedStore(statePath string) (*MemoryStore, error) {
	m := NewMemoryStore()
	m.statePath = filepath.Clean(statePath)
	if err := os.MkdirAll(filepath.Dir(m.statePath), 0o700); err != nil {
		return nil, err
	}
	if raw, err := os.ReadFile(m.statePath); err == nil && len(raw) > 0 {
		var snap persistedMemorySnapshot
		if err := gob.NewDecoder(bytes.NewReader(raw)).Decode(&snap); err != nil {
			return nil, err
		}
		m.applySnapshot(&snap)
		m.lastDigest = sha256.Sum256(raw)
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}

	m.stopPersist = make(chan struct{})
	m.persistWG.Add(1)
	go func() {
		defer m.persistWG.Done()
		tk := time.NewTicker(1500 * time.Millisecond)
		defer tk.Stop()
		for {
			select {
			case <-m.stopPersist:
				return
			case <-tk.C:
				_ = m.FlushState()
			}
		}
	}()
	return m, nil
}

// FlushState atomically writes the Store state to disk when running in file-backed mode.
func (m *MemoryStore) FlushState() error {
	if m.statePath == "" {
		return nil
	}
	m.mu.RLock()
	snap := m.captureSnapshotLocked()
	var buf bytes.Buffer
	err := gob.NewEncoder(&buf).Encode(&snap)
	m.mu.RUnlock()
	if err != nil {
		return err
	}
	raw := buf.Bytes()
	digest := sha256.Sum256(raw)

	m.mu.Lock()
	if digest == m.lastDigest {
		m.mu.Unlock()
		return nil
	}
	tmp := m.statePath + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		m.mu.Unlock()
		return err
	}
	if err := os.Rename(tmp, m.statePath); err != nil {
		_ = os.Remove(tmp)
		m.mu.Unlock()
		return err
	}
	m.lastDigest = digest
	m.mu.Unlock()
	return nil
}

func (m *MemoryStore) captureSnapshotLocked() persistedMemorySnapshot {
	slots := make(map[uuid.UUID][]string, len(m.nodeSlots))
	for nid, set := range m.nodeSlots {
		arr := make([]string, 0, len(set))
		for k := range set {
			arr = append(arr, k)
		}
		slots[nid] = arr
	}
	return persistedMemorySnapshot{
		Roles:         m.roles,
		Admins:        m.admins,
		Passkeys:      m.passkeys,
		APIKeys:       m.apiKeys,
		Audits:        m.audits,
		AuditSeq:      m.auditSeq,
		Settings:      m.settings,
		Nodes:         m.nodes,
		NodeSlots:     slots,
		Outbounds:     m.outbounds,
		Pools:         m.pools,
		NodeRoutes:    m.nodeRoutes,
		AddressLists:  m.addressLists,
		RoutingRules:  m.routingRules,
		Users:         m.users,
		UserBindings:  m.userBindings,
		UserDevices:   m.userDevices,
		UsageSamples:  m.usageSamples,
		UsageSeq:      m.usageSeq,
		Tunnels:       m.tunnels,
		WalletTxs:     m.walletTxs,
		Announcements: m.announcements,
		Netwatch:      m.netwatch,
		ConnLogs:      m.connLogs,
		ConnSeq:       m.connSeq,
		DomainsSSL:    m.domainsSSL,
		Webhooks:      m.webhooks,
		UpdaterRuns:   m.updaterRuns,
	}
}

func (m *MemoryStore) applySnapshot(s *persistedMemorySnapshot) {
	if s.Roles != nil {
		m.roles = s.Roles
	}
	if s.Admins != nil {
		m.admins = s.Admins
	}
	if s.Passkeys != nil {
		m.passkeys = s.Passkeys
	}
	if s.APIKeys != nil {
		m.apiKeys = s.APIKeys
	}
	m.audits = s.Audits
	m.auditSeq = s.AuditSeq
	if s.Settings != nil {
		m.settings = s.Settings
	}
	if s.Nodes != nil {
		m.nodes = s.Nodes
	}
	for nid, arr := range s.NodeSlots {
		set := make(map[string]struct{}, len(arr))
		for _, v := range arr {
			set[v] = struct{}{}
		}
		m.nodeSlots[nid] = set
	}
	if s.Outbounds != nil {
		m.outbounds = s.Outbounds
	}
	if s.Pools != nil {
		m.pools = s.Pools
	}
	if s.NodeRoutes != nil {
		m.nodeRoutes = s.NodeRoutes
	}
	if s.AddressLists != nil {
		m.addressLists = s.AddressLists
	}
	if s.RoutingRules != nil {
		m.routingRules = s.RoutingRules
	}
	if s.Users != nil {
		m.users = s.Users
	}
	if s.UserBindings != nil {
		m.userBindings = s.UserBindings
	}
	if s.UserDevices != nil {
		m.userDevices = s.UserDevices
	}
	m.usageSamples = s.UsageSamples
	m.usageSeq = s.UsageSeq
	if s.Tunnels != nil {
		m.tunnels = s.Tunnels
	}
	if s.WalletTxs != nil {
		m.walletTxs = s.WalletTxs
	}
	if s.Announcements != nil {
		m.announcements = s.Announcements
	}
	if s.Netwatch != nil {
		m.netwatch = s.Netwatch
	}
	m.connLogs = s.ConnLogs
	m.connSeq = s.ConnSeq
	if s.DomainsSSL != nil {
		m.domainsSSL = s.DomainsSSL
	}
	if s.Webhooks != nil {
		m.webhooks = s.Webhooks
	}
	m.updaterRuns = s.UpdaterRuns
}
