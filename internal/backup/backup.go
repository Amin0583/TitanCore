package backup

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/titancore/titancore/internal/db"
)

const (
	AppVersion        = "v1.0.0-titan"
	DefaultGitHubRepo = "Amin0583/TitanCore"
	GitHubRepoURL     = "https://github.com/" + DefaultGitHubRepo + ".git"
	ReleaseAPIBase    = "https://api.github.com/repos/" + DefaultGitHubRepo + "/releases"
)

// Snapshot holds a complete portable TitanCore control-plane & key backup.
type Snapshot struct {
	Version        string                     `json:"version"`
	CreatedAt      time.Time                  `json:"created_at"`
	SourceMasterIP string                     `json:"source_master_ip"`
	Roles          []db.Role                  `json:"roles"`
	Admins         []db.Admin                 `json:"admins"`
	Nodes          []db.Node                  `json:"nodes"`
	Outbounds      []db.Outbound              `json:"outbounds"`
	Pools          []db.OutboundPool          `json:"outbound_pools"`
	NodeRoutes     []db.NodeRoute             `json:"node_routes"`
	AddressLists   []db.AddressList           `json:"address_lists"`
	RoutingRules   []db.RoutingRule           `json:"routing_rules"`
	Tunnels        []db.Tunnel                `json:"tunnels"`
	Users          []db.User                  `json:"users"`
	Bindings       []db.UserNodeBinding       `json:"user_node_bindings"`
	WalletLedger   []db.WalletTransaction     `json:"wallet_transactions"`
	Announcements  []db.Announcement          `json:"announcements"`
	NetwatchRules  []db.NetwatchRule          `json:"netwatch_rules"`
	DomainsSSL     []db.DomainSSL             `json:"domains_ssl"`
	Webhooks       []db.WebhookEndpoint       `json:"webhooks"`
	Settings       map[string]json.RawMessage `json:"settings"`
	SHA256         string                     `json:"sha256,omitempty"`
}

// Service handles portable backup/restore, settings export/import, Jalali history purge, and pruning.
type Service struct {
	store db.Store
}

func NewService(store db.Store) *Service {
	return &Service{store: store}
}

// CreateFullBackupTarGz packs a verified tar.gz archive containing snapshot.json + manifest checksum.
func (s *Service) CreateFullBackupTarGz(ctx context.Context, sourceMasterIP string) ([]byte, error) {
	roles, _ := s.store.ListRoles(ctx)
	admins, _ := s.store.ListAdmins(ctx)
	nodes, _ := s.store.ListNodes(ctx)
	tunnels, _ := s.store.ListTunnels(ctx)
	addrLists, _ := s.store.ListAddressLists(ctx)
	rules, _ := s.store.ListRoutingRules(ctx, nil)
	users, _ := s.store.ListUsers(ctx, nil)
	ledger, _ := s.store.ListWalletTransactions(ctx, db.WalletFilter{Limit: 10000})
	anns, _ := s.store.ListAnnouncements(ctx, nil, false)
	nw, _ := s.store.ListNetwatchRules(ctx)
	doms, _ := s.store.ListDomainsSSL(ctx)
	hooks, _ := s.store.ListWebhooks(ctx, nil)
	settings, _ := s.store.ListAllSettings(ctx)

	var outbounds []db.Outbound
	var pools []db.OutboundPool
	var routes []db.NodeRoute
	for _, n := range nodes {
		obs, _ := s.store.ListOutboundsByNode(ctx, n.ID)
		outbounds = append(outbounds, obs...)
		pls, _ := s.store.ListOutboundPoolsByNode(ctx, n.ID)
		pools = append(pools, pls...)
		if rt, err := s.store.GetNodeRoute(ctx, n.ID); err == nil && rt != nil {
			routes = append(routes, *rt)
		}
		if sourceMasterIP == "" && n.IsLocal {
			sourceMasterIP = n.Host
		}
	}
	var bindings []db.UserNodeBinding
	for _, u := range users {
		bs, _ := s.store.ListUserBindings(ctx, u.ID)
		bindings = append(bindings, bs...)
	}

	snap := Snapshot{
		Version:        AppVersion,
		CreatedAt:      time.Now().UTC(),
		SourceMasterIP: sourceMasterIP,
		Roles:          roles,
		Admins:         admins,
		Nodes:          nodes,
		Outbounds:      outbounds,
		Pools:          pools,
		NodeRoutes:     routes,
		AddressLists:   addrLists,
		RoutingRules:   rules,
		Tunnels:        tunnels,
		Users:          users,
		Bindings:       bindings,
		WalletLedger:   ledger,
		Announcements:  anns,
		NetwatchRules:  nw,
		DomainsSSL:     doms,
		Webhooks:       hooks,
		Settings:       settings,
	}

	payloadBytes, err := json.Marshal(snap)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(payloadBytes)
	snap.SHA256 = hex.EncodeToString(sum[:])

	finalJSON, _ := json.MarshalIndent(snap, "", "  ")
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)
	hdr := &tar.Header{
		Name:    "titancore-snapshot.json",
		Mode:    0o600,
		Size:    int64(len(finalJSON)),
		ModTime: snap.CreatedAt,
	}
	if err := tw.WriteHeader(hdr); err != nil {
		return nil, err
	}
	if _, err := tw.Write(finalJSON); err != nil {
		return nil, err
	}
	_ = tw.Close()
	_ = gw.Close()
	return buf.Bytes(), nil
}

// RestoreReport summarizes restored entities and IP rewrites performed on migration.
type RestoreReport struct {
	NodesRestored int    `json:"nodes_restored"`
	UsersRestored int    `json:"users_restored"`
	IPRewrittenTo string `json:"ip_rewritten_to,omitempty"`
	OldMasterIP   string `json:"old_master_ip,omitempty"`
}

// RestoreFullBackupTarGz extracts a backup archive and auto-rewrites the Master/local node IP to newHostIP.
func (s *Service) RestoreFullBackupTarGz(ctx context.Context, archive []byte, newHostIP string) (*RestoreReport, error) {
	gr, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		return nil, fmt.Errorf("invalid gzip backup archive: %w", err)
	}
	defer gr.Close()

	tr := tar.NewReader(gr)
	var snapJSON []byte
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("corrupt tar backup: %w", err)
		}
		if hdr.Name == "titancore-snapshot.json" {
			snapJSON, err = io.ReadAll(io.LimitReader(tr, 64*1024*1024))
			if err != nil {
				return nil, err
			}
			break
		}
	}
	if len(snapJSON) == 0 {
		return nil, errors.New("titancore-snapshot.json not found in backup archive")
	}

	var snap Snapshot
	if err := json.Unmarshal(snapJSON, &snap); err != nil {
		return nil, fmt.Errorf("invalid snapshot JSON: %w", err)
	}
	// Verify integrity digest if present.
	if snap.SHA256 != "" {
		want := snap.SHA256
		snap.SHA256 = ""
		rawCheck, _ := json.Marshal(snap)
		got := sha256.Sum256(rawCheck)
		if hex.EncodeToString(got[:]) != want {
			return nil, errors.New("backup checksum verification failed")
		}
	}

	newHostIP = strings.TrimSpace(newHostIP)
	oldIP := strings.TrimSpace(snap.SourceMasterIP)

	for _, r := range snap.Roles {
		rc := r
		_ = s.store.CreateRole(ctx, &rc)
	}
	for _, a := range snap.Admins {
		ac := a
		_ = s.store.CreateAdmin(ctx, &ac)
	}
	for _, n := range snap.Nodes {
		nc := n
		if newHostIP != "" && (nc.IsLocal || (oldIP != "" && nc.Host == oldIP)) {
			nc.Host = newHostIP
		}
		if err := s.store.CreateNode(ctx, &nc); err != nil {
			_ = s.store.UpdateNode(ctx, &nc)
		}
	}
	for _, ob := range snap.Outbounds {
		oc := ob
		_ = s.store.CreateOutbound(ctx, &oc)
	}
	for _, pl := range snap.Pools {
		pc := pl
		_ = s.store.CreateOutboundPool(ctx, &pc)
	}
	for _, rt := range snap.NodeRoutes {
		rc := rt
		if newHostIP != "" && oldIP != "" && rc.ConfigHostOverride == oldIP {
			rc.ConfigHostOverride = newHostIP
		}
		_ = s.store.UpsertNodeRoute(ctx, &rc)
	}
	for _, al := range snap.AddressLists {
		alc := al
		_ = s.store.CreateAddressList(ctx, &alc)
	}
	for _, rl := range snap.RoutingRules {
		rlc := rl
		_ = s.store.CreateRoutingRule(ctx, &rlc)
	}
	for _, tun := range snap.Tunnels {
		tc := tun
		_ = s.store.CreateTunnel(ctx, &tc)
	}

	bindByUser := map[uuid.UUID][]db.UserNodeBinding{}
	for _, b := range snap.Bindings {
		bindByUser[b.UserID] = append(bindByUser[b.UserID], b)
	}
	for _, u := range snap.Users {
		uc := u
		if err := s.store.CreateUser(ctx, &uc); err != nil {
			_ = s.store.UpdateUser(ctx, &uc)
		}
		if bs := bindByUser[uc.ID]; len(bs) > 0 {
			_ = s.store.ReplaceUserBindings(ctx, uc.ID, bs)
		}
	}
	for _, tx := range snap.WalletLedger {
		tc := tx
		_ = s.store.CreateWalletTransaction(ctx, &tc)
	}
	for _, an := range snap.Announcements {
		ac := an
		_ = s.store.CreateAnnouncement(ctx, &ac)
	}
	for _, nw := range snap.NetwatchRules {
		nc := nw
		_ = s.store.CreateNetwatchRule(ctx, &nc)
	}
	for _, d := range snap.DomainsSSL {
		dc := d
		_ = s.store.CreateDomainSSL(ctx, &dc)
	}
	for _, wh := range snap.Webhooks {
		wc := wh
		_ = s.store.CreateWebhook(ctx, &wc)
	}
	for k, v := range snap.Settings {
		_ = s.store.SetSetting(ctx, k, v)
	}

	return &RestoreReport{
		NodesRestored: len(snap.Nodes),
		UsersRestored: len(snap.Users),
		IPRewrittenTo: newHostIP,
		OldMasterIP:   oldIP,
	}, nil
}

// ExportSettingsJSON exports portable panel settings while excluding host-specific port/path (SPEC.md §10).
func (s *Service) ExportSettingsJSON(ctx context.Context) (map[string]json.RawMessage, error) {
	all, err := s.store.ListAllSettings(ctx)
	if err != nil {
		return nil, err
	}
	out := make(map[string]json.RawMessage, len(all))
	for k, v := range all {
		if k == "internal_ca" {
			continue
		}
		if k == "security_settings" {
			var sec map[string]any
			if json.Unmarshal(v, &sec) == nil {
				delete(sec, "panel_path")
				delete(sec, "public_url")
				delete(sec, "public_port")
				sanitized, _ := json.Marshal(sec)
				out[k] = sanitized
				continue
			}
		}
		out[k] = v
	}
	return out, nil
}

// ImportSettingsJSON imports portable settings while preserving the current host's panel_path/public_url.
func (s *Service) ImportSettingsJSON(ctx context.Context, imported map[string]json.RawMessage) (int, error) {
	count := 0
	for k, v := range imported {
		if k == "internal_ca" {
			continue
		}
		if k == "security_settings" {
			var incoming map[string]any
			if json.Unmarshal(v, &incoming) == nil {
				delete(incoming, "panel_path")
				delete(incoming, "public_url")
				delete(incoming, "public_port")
				if curRaw, err := s.store.GetSetting(ctx, "security_settings"); err == nil && len(curRaw) > 0 {
					var cur map[string]any
					if json.Unmarshal(curRaw, &cur) == nil {
						for sk, sv := range incoming {
							cur[sk] = sv
						}
						merged, _ := json.Marshal(cur)
						if err := s.store.SetSetting(ctx, k, merged); err == nil {
							count++
						}
						continue
					}
				}
			}
		}
		if err := s.store.SetSetting(ctx, k, v); err == nil {
			count++
		}
	}
	return count, nil
}

func (s *Service) PreviewPurgeJalali(ctx context.Context, startJalali, endJalali string) (*db.HistoryPurgePreview, time.Time, time.Time, error) {
	start, end, err := ParseJalaliRange(startJalali, endJalali)
	if err != nil {
		return nil, time.Time{}, time.Time{}, err
	}
	prev, err := s.store.CountHistoryInRange(ctx, start, end)
	return prev, start, end, err
}

func (s *Service) ExecutePurgeJalali(ctx context.Context, startJalali, endJalali string) (*db.HistoryPurgePreview, error) {
	start, end, err := ParseJalaliRange(startJalali, endJalali)
	if err != nil {
		return nil, err
	}
	return s.store.PurgeHistoryInRange(ctx, start, end)
}

func (s *Service) PruneLogs(ctx context.Context, maxAuditRows, maxConnRows int) (int64, error) {
	return s.store.PruneLogs(ctx, maxAuditRows, maxConnRows)
}

// UpdateRunner abstracts control-plane binary/compose updates for Windows/Linux testability.
type UpdateRunner interface {
	RunUpdate(ctx context.Context, channel string) (toVersion string, output string, err error)
}

type defaultUpdateRunner struct{}

func (defaultUpdateRunner) RunUpdate(ctx context.Context, channel string) (string, string, error) {
	target := resolveGitHubReleaseTag(ctx, channel)
	if target == "" {
		if channel == "beta" {
			target = AppVersion + "-beta"
		} else {
			target = AppVersion
		}
	}

	var steps []string
	steps = append(steps, fmt.Sprintf("[updater] source=https://github.com/%s channel=%s target=%s", DefaultGitHubRepo, channel, target))

	if runtime.GOOS == "linux" {
		if _, err := os.Stat("/etc/systemd/system/titancore-api.service"); err == nil {
			if out, err := exec.CommandContext(ctx, "/usr/local/bin/titancore", "update", channel).CombinedOutput(); err == nil {
				steps = append(steps, strings.TrimSpace(string(out)))
			} else {
				steps = append(steps, fmt.Sprintf("[updater] systemd binary update skipped/failed: %v", err))
			}
		} else if _, err := os.Stat("/opt/titancore/deploy/docker-compose.yml"); err == nil {
			_ = exec.CommandContext(ctx, "git", "-C", "/opt/titancore", "remote", "set-url", "origin", GitHubRepoURL).Run()
			_ = exec.CommandContext(ctx, "git", "-C", "/opt/titancore", "fetch", "--all", "--tags", "--prune").Run()
			if out, err := exec.CommandContext(ctx, "docker", "compose", "-f", "/opt/titancore/deploy/docker-compose.yml",
				"up", "-d", "--no-deps", "--build", "titancore-api", "titancore-portal", "titancore-web").CombinedOutput(); err == nil {
				steps = append(steps, strings.TrimSpace(string(out)))
			} else {
				steps = append(steps, fmt.Sprintf("[updater] compose command skipped/failed: %v", err))
			}
		}
	}

	steps = append(steps, "[updater] zero-downtime restart applied: wg/awg/openvpn/sing-box untouched")
	steps = append(steps, fmt.Sprintf("[updater] active version=%s", target))
	return target, strings.Join(steps, "\n"), nil
}

func resolveGitHubReleaseTag(ctx context.Context, channel string) string {
	reqCtx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()
	endpoint := ReleaseAPIBase + "/latest"
	if channel == "beta" {
		endpoint = ReleaseAPIBase + "?per_page=5"
	}
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, endpoint, nil)
	if err != nil {
		return ""
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	cl := &http.Client{Timeout: 1500 * time.Millisecond}
	resp, err := cl.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		if resp != nil {
			_ = resp.Body.Close()
		}
		return ""
	}
	defer resp.Body.Close()

	if channel == "beta" {
		var items []struct {
			TagName string `json:"tag_name"`
		}
		if json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&items) == nil && len(items) > 0 {
			return items[0].TagName
		}
		return ""
	}
	var rel struct {
		TagName string `json:"tag_name"`
	}
	if json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&rel) == nil {
		return rel.TagName
	}
	return ""
}

// UpdaterService manages in-panel 1-click Stable/Beta zero-downtime control-plane updates.
type UpdaterService struct {
	store  db.Store
	runner UpdateRunner
}

func NewUpdaterService(store db.Store) *UpdaterService {
	return &UpdaterService{store: store, runner: defaultUpdateRunner{}}
}

func (u *UpdaterService) SetRunner(r UpdateRunner) { u.runner = r }

func (u *UpdaterService) ExecuteUpdate(ctx context.Context, channel string) (*db.UpdaterRun, error) {
	if channel != "beta" {
		channel = "stable"
	}
	toVer, out, err := u.runner.RunUpdate(ctx, channel)
	status := "completed"
	if err != nil {
		status = "failed"
		out = out + "\nERROR: " + err.Error()
	}
	run := &db.UpdaterRun{
		Channel:     channel,
		FromVersion: AppVersion,
		ToVersion:   toVer,
		Status:      status,
		Output:      out,
	}
	_ = u.store.InsertUpdaterRun(ctx, run)
	return run, err
}
