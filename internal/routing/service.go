package routing

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/titancore/titancore/internal/crypto"
	"github.com/titancore/titancore/internal/db"
	"github.com/titancore/titancore/internal/nodes"
	"github.com/titancore/titancore/internal/outbounds"
	"github.com/titancore/titancore/proto/agentpb"
)

// Service orchestrates unified outbounds, pools, rules, address lists, Iran Direct, and sing-box generation.
type Service struct {
	store     db.Store
	hub       *nodes.Hub
	masterKey []byte
	prober    outbounds.Prober
}

// NewService creates a Routing & Outbound orchestration service.
func NewService(store db.Store, hub *nodes.Hub, masterKey []byte) *Service {
	return &Service{
		store:     store,
		hub:       hub,
		masterKey: masterKey,
		prober:    outbounds.TCPProber{Timeout: 3 * time.Second},
	}
}

// SetProber overrides the outbound prober (useful for deterministic unit tests).
func (s *Service) SetProber(p outbounds.Prober) { s.prober = p }

// SeedDefaultAddressLists populates standard MikroTik-style lists if none exist yet.
func (s *Service) SeedDefaultAddressLists(ctx context.Context) error {
	existing, err := s.store.ListAddressLists(ctx)
	if err != nil || len(existing) > 0 {
		return err
	}
	defaults := []db.AddressList{
		{Name: "AI-Platforms", Type: "domain", Entries: []string{"openai.com", "chatgpt.com", "claude.ai", "anthropic.com", "gemini.google.com"}},
		{Name: "Gaming-Servers", Type: "domain", Entries: []string{"steampowered.com", "riotgames.com", "epicgames.com", "ea.com"}},
		{Name: "Streaming", Type: "domain", Entries: []string{"youtube.com", "netflix.com", "twitch.tv", "spotify.com"}},
		{Name: "Iran-Banks", Type: "domain", Entries: []string{"shaparak.ir", "bmi.ir", "mellat.ir", "saman.ir"}},
		{Name: "Ads", Type: "domain", Entries: []string{"doubleclick.net", "googlesyndication.com", "ads.yahoo.com"}},
	}
	for i := range defaults {
		_ = s.store.CreateAddressList(ctx, &defaults[i])
	}
	return nil
}

// CreateOVPNOutbound sanitizes a pasted/uploaded `.ovpn`, encrypts optional credentials, and allocates isolated PBR.
func (s *Service) CreateOVPNOutbound(ctx context.Context, nodeID uuid.UUID, name, rawOVPN, username, password string, killSwitch bool) (*db.Outbound, error) {
	existing, err := s.store.ListOutboundsByNode(ctx, nodeID)
	if err != nil {
		return nil, err
	}
	alloc, err := outbounds.AllocatePBR("openvpn_client", existing)
	if err != nil {
		return nil, err
	}
	id := uuid.New()
	hasAuth := username != "" || password != ""
	parsed, iface, err := outbounds.SanitizeAndRewriteOVPN(rawOVPN, id.String(), hasAuth)
	if err != nil {
		return nil, err
	}
	parsed.Username = username
	parsed.KillSwitch = killSwitch

	var credEnc string
	if hasAuth {
		if credEnc, err = crypto.EncryptString(s.masterKey, username+"\n"+password); err != nil {
			return nil, err
		}
	}
	if name == "" {
		name = "OVPN-" + parsed.RemoteHost
	}
	cfgJSON, _ := json.Marshal(parsed)
	ob := &db.Outbound{
		ID:               id,
		NodeID:           nodeID,
		Name:             strings.TrimSpace(name),
		Type:             "openvpn_client",
		ConfigJSON:       cfgJSON,
		CredentialsEnc:   credEnc,
		IfaceName:        iface,
		TableID:          alloc.TableID,
		FWMark:           alloc.FWMark,
		IsVisibleToUsers: true,
		SortOrder:        len(existing) + 1,
	}
	if err := s.store.CreateOutbound(ctx, ob); err != nil {
		return nil, err
	}
	return ob, nil
}

// CreateWGOrAWGOutbound parses `.conf` or `wireguard://` / `amneziawg://` URI, enforces Table=off + FwMark, and allocates PBR.
func (s *Service) CreateWGOrAWGOutbound(ctx context.Context, nodeID uuid.UUID, name, rawConfOrURI string, killSwitch bool) (*db.Outbound, error) {
	existing, err := s.store.ListOutboundsByNode(ctx, nodeID)
	if err != nil {
		return nil, err
	}
	alloc, err := outbounds.AllocatePBR("wg_client", existing)
	if err != nil {
		return nil, err
	}
	id := uuid.New()
	parsed, iface, uriName, err := outbounds.ParseWGOrAWGClient(rawConfOrURI, id.String(), alloc.FWMark)
	if err != nil {
		return nil, err
	}
	parsed.KillSwitch = killSwitch
	if name == "" {
		if uriName != "" {
			name = uriName
		} else if parsed.IsAmnezia {
			name = "AWG-" + parsed.Endpoint
		} else {
			name = "WG-" + parsed.Endpoint
		}
	}
	obType := "wg_client"
	if parsed.IsAmnezia {
		obType = "awg_client"
	}
	cfgJSON, _ := json.Marshal(parsed)
	ob := &db.Outbound{
		ID:               id,
		NodeID:           nodeID,
		Name:             strings.TrimSpace(name),
		Type:             obType,
		ConfigJSON:       cfgJSON,
		IfaceName:        iface,
		TableID:          alloc.TableID,
		FWMark:           alloc.FWMark,
		IsVisibleToUsers: true,
		SortOrder:        len(existing) + 1,
	}
	if err := s.store.CreateOutbound(ctx, ob); err != nil {
		return nil, err
	}
	return ob, nil
}

// CreateProxyOutbound parses a single proxy URI (VLESS, VMess, Trojan, SS, Hy2, TUIC, SOCKS5, HTTP, WARP).
func (s *Service) CreateProxyOutbound(ctx context.Context, nodeID uuid.UUID, nameOverride, uri string, chainOutboundID *uuid.UUID) (*db.Outbound, error) {
	parsed, err := outbounds.ParseProxyURI(uri)
	if err != nil {
		return nil, err
	}
	existing, err := s.store.ListOutboundsByNode(ctx, nodeID)
	if err != nil {
		return nil, err
	}
	id := uuid.New()
	if chainOutboundID != nil {
		if err := outbounds.ValidateOutboundChain(existing, id, chainOutboundID); err != nil {
			return nil, err
		}
	}
	name := parsed.Name
	if strings.TrimSpace(nameOverride) != "" {
		name = strings.TrimSpace(nameOverride)
	}
	cfgJSON, _ := json.Marshal(parsed.Config)
	ob := &db.Outbound{
		ID:               id,
		NodeID:           nodeID,
		Name:             name,
		Type:             parsed.Type,
		ConfigJSON:       cfgJSON,
		ChainOutboundID:  chainOutboundID,
		CountryCode:      parsed.CountryCode,
		IsVisibleToUsers: true,
		SortOrder:        len(existing) + 1,
	}
	if err := s.store.CreateOutbound(ctx, ob); err != nil {
		return nil, err
	}
	return ob, nil
}

// ImportZipOutbounds safely extracts `.ovpn` and `.conf` files from a `.zip` archive and creates outbounds.
func (s *Service) ImportZipOutbounds(ctx context.Context, nodeID uuid.UUID, zipBytes []byte, ovpnUser, ovpnPass string, killSwitch bool) ([]db.Outbound, error) {
	files, err := outbounds.ExtractConfigsFromZip(zipBytes)
	if err != nil {
		return nil, err
	}
	var created []db.Outbound
	for _, f := range files {
		var ob *db.Outbound
		switch f.Ext {
		case ".ovpn":
			ob, err = s.CreateOVPNOutbound(ctx, nodeID, f.Name, f.Content, ovpnUser, ovpnPass, killSwitch)
		case ".conf":
			ob, err = s.CreateWGOrAWGOutbound(ctx, nodeID, f.Name, f.Content, killSwitch)
		}
		if err != nil {
			return created, fmt.Errorf("file %s%s: %w", f.Name, f.Ext, err)
		}
		created = append(created, *ob)
	}
	return created, nil
}

// ImportBulkSubscription imports a remote subscription URL (or raw base64/plain payload),
// deduplicates against existing outbounds, creates new entries, and runs parallel pings.
func (s *Service) ImportBulkSubscription(ctx context.Context, nodeID uuid.UUID, subURL, rawPayload string, runPing bool) ([]db.Outbound, int, error) {
	payload := rawPayload
	if strings.TrimSpace(payload) == "" && strings.TrimSpace(subURL) != "" {
		data, _, err := FetchURLWithOutboundFallback(ctx, subURL, "")
		if err != nil {
			return nil, 0, err
		}
		payload = string(data)
	}
	parsed, skipped, err := outbounds.ParseBulkSubscription(payload)
	if err != nil {
		return nil, skipped, err
	}
	existing, err := s.store.ListOutboundsByNode(ctx, nodeID)
	if err != nil {
		return nil, skipped, err
	}
	existingNames := make(map[string]bool, len(existing))
	for _, ex := range existing {
		existingNames[strings.ToLower(ex.Name)] = true
	}

	var added []db.Outbound
	for _, p := range parsed {
		if existingNames[strings.ToLower(p.Name)] {
			skipped++
			continue
		}
		cfgJSON, _ := json.Marshal(p.Config)
		ob := &db.Outbound{
			NodeID:           nodeID,
			Name:             p.Name,
			Type:             p.Type,
			ConfigJSON:       cfgJSON,
			CountryCode:      p.CountryCode,
			IsVisibleToUsers: true,
			SortOrder:        len(existing) + len(added) + 1,
		}
		if err := s.store.CreateOutbound(ctx, ob); err != nil {
			return added, skipped, err
		}
		added = append(added, *ob)
		existingNames[strings.ToLower(p.Name)] = true
	}
	if runPing && len(added) > 0 {
		_, sorted := outbounds.TestOutboundsParallel(ctx, added, s.prober)
		for i := range sorted {
			_ = s.store.UpdateOutbound(ctx, &sorted[i])
		}
		added = sorted
	}
	return added, skipped, nil
}

// SetOutboundChain updates an outbound's chain target after validating against loops/cycles.
func (s *Service) SetOutboundChain(ctx context.Context, outboundID uuid.UUID, chainTargetID *uuid.UUID) (*db.Outbound, error) {
	ob, err := s.store.GetOutboundByID(ctx, outboundID)
	if err != nil {
		return nil, err
	}
	all, err := s.store.ListOutboundsByNode(ctx, ob.NodeID)
	if err != nil {
		return nil, err
	}
	if err := outbounds.ValidateOutboundChain(all, ob.ID, chainTargetID); err != nil {
		return nil, err
	}
	ob.ChainOutboundID = chainTargetID
	if err := s.store.UpdateOutbound(ctx, ob); err != nil {
		return nil, err
	}
	return ob, nil
}

// DeleteOutbound enforces chain delete protection before deleting an outbound.
func (s *Service) DeleteOutbound(ctx context.Context, outboundID uuid.UUID) error {
	ob, err := s.store.GetOutboundByID(ctx, outboundID)
	if err != nil {
		return err
	}
	all, err := s.store.ListOutboundsByNode(ctx, ob.NodeID)
	if err != nil {
		return err
	}
	if err := outbounds.CheckOutboundDeleteProtection(all, ob.ID); err != nil {
		return err
	}
	return s.store.DeleteOutbound(ctx, outboundID)
}

// TestAllOutbounds probes all outbounds on a node in parallel and auto-sorts best-to-worst.
func (s *Service) TestAllOutbounds(ctx context.Context, nodeID uuid.UUID) ([]outbounds.ProbeResult, []db.Outbound, error) {
	items, err := s.store.ListOutboundsByNode(ctx, nodeID)
	if err != nil {
		return nil, nil, err
	}
	results, sorted := outbounds.TestOutboundsParallel(ctx, items, s.prober)
	for i := range sorted {
		_ = s.store.UpdateOutbound(ctx, &sorted[i])
	}
	return results, sorted, nil
}

// RemoveFailedOutbounds deletes all `down` outbounds on a node (respecting chain protection).
func (s *Service) RemoveFailedOutbounds(ctx context.Context, nodeID uuid.UUID) (int, error) {
	items, err := s.store.ListOutboundsByNode(ctx, nodeID)
	if err != nil {
		return 0, err
	}
	removed := 0
	for _, ob := range items {
		if ob.HealthStatus != "down" {
			continue
		}
		if err := s.DeleteOutbound(ctx, ob.ID); err == nil {
			removed++
		}
	}
	return removed, nil
}

// AutoGroupPoolsByCountry builds or updates automatic Lowest Ping pools grouped by country code.
func (s *Service) AutoGroupPoolsByCountry(ctx context.Context, nodeID uuid.UUID) ([]db.OutboundPool, error) {
	items, err := s.store.ListOutboundsByNode(ctx, nodeID)
	if err != nil {
		return nil, err
	}
	generated := outbounds.BuildAutoCountryPools(nodeID, items)
	existing, err := s.store.ListOutboundPoolsByNode(ctx, nodeID)
	if err != nil {
		return nil, err
	}
	existingByName := make(map[string]db.OutboundPool, len(existing))
	for _, e := range existing {
		if e.IsAuto {
			existingByName[e.Name] = e
		}
	}
	var out []db.OutboundPool
	for _, pl := range generated {
		if cur, ok := existingByName[pl.Name]; ok {
			cur.MemberIDs = pl.MemberIDs
			_ = s.store.UpdateOutboundPool(ctx, &cur)
			out = append(out, cur)
		} else {
			_ = s.store.CreateOutboundPool(ctx, &pl)
			out = append(out, pl)
		}
	}
	return out, nil
}

// BuildNodeSingBoxConfig compiles the complete sing-box configuration for a node.
func (s *Service) BuildNodeSingBoxConfig(ctx context.Context, nodeID uuid.UUID) (json.RawMessage, error) {
	route, err := s.store.GetNodeRoute(ctx, nodeID)
	if err != nil {
		return nil, err
	}
	obs, err := s.store.ListOutboundsByNode(ctx, nodeID)
	if err != nil {
		return nil, err
	}
	pools, err := s.store.ListOutboundPoolsByNode(ctx, nodeID)
	if err != nil {
		return nil, err
	}
	rules, err := s.store.ListRoutingRules(ctx, &nodeID)
	if err != nil {
		return nil, err
	}
	lists, err := s.store.ListAddressLists(ctx)
	if err != nil {
		return nil, err
	}
	return outbounds.GenerateSingBoxConfig(outbounds.SingBoxConfigInput{
		Route:        *route,
		Outbounds:    obs,
		Pools:        pools,
		Rules:        rules,
		AddressLists: lists,
	})
}

// ApplyNodeRouting pushes the compiled sing-box JSON and decrypted VPN-client outbound specs
// to the node's TitanAgent over mTLS gRPC.
func (s *Service) ApplyNodeRouting(ctx context.Context, nodeID uuid.UUID) (*agentpb.ApplyRoutingResponse, error) {
	node, err := s.store.GetNodeByID(ctx, nodeID)
	if err != nil {
		return nil, err
	}
	sbJSON, err := s.BuildNodeSingBoxConfig(ctx, nodeID)
	if err != nil {
		return nil, err
	}
	obs, err := s.store.ListOutboundsByNode(ctx, nodeID)
	if err != nil {
		return nil, err
	}

	var tunSpecs []agentpb.TunnelOutboundSpec
	for _, ob := range obs {
		if ob.Type != "openvpn_client" && ob.Type != "wg_client" && ob.Type != "awg_client" {
			continue
		}
		var authPlain string
		if ob.CredentialsEnc != "" {
			authPlain, _ = crypto.DecryptString(s.masterKey, ob.CredentialsEnc)
		}
		tunSpecs = append(tunSpecs, agentpb.TunnelOutboundSpec{
			OutboundID: ob.ID.String(),
			Type:       ob.Type,
			IfaceName:  ob.IfaceName,
			TableID:    ob.TableID,
			FWMark:     ob.FWMark,
			ConfigJSON: ob.ConfigJSON,
			AuthPlain:  authPlain,
		})
	}

	if s.hub == nil {
		return nil, errors.New("gRPC hub unavailable")
	}
	client, err := s.hub.ClientForNode(node)
	if err != nil {
		return nil, err
	}
	return client.ApplyRouting(ctx, &agentpb.ApplyRoutingRequest{
		NodeID:          node.ID.String(),
		SingBoxJSON:     sbJSON,
		TunnelOutbounds: tunSpecs,
	})
}

// BuildVisualMapForNode builds the React Flow Visual Routing Map for a node.
func (s *Service) BuildVisualMapForNode(ctx context.Context, nodeID uuid.UUID) (*VisualRoutingMap, error) {
	node, err := s.store.GetNodeByID(ctx, nodeID)
	if err != nil {
		return nil, err
	}
	route, err := s.store.GetNodeRoute(ctx, nodeID)
	if err != nil {
		return nil, err
	}
	obs, err := s.store.ListOutboundsByNode(ctx, nodeID)
	if err != nil {
		return nil, err
	}
	pools, err := s.store.ListOutboundPoolsByNode(ctx, nodeID)
	if err != nil {
		return nil, err
	}
	rules, err := s.store.ListRoutingRules(ctx, &nodeID)
	if err != nil {
		return nil, err
	}
	m := BuildVisualRoutingMap(*node, *route, obs, pools, rules)
	return &m, nil
}

// ResolveNodeClientHost returns ConfigHostOverride when set, otherwise the node's public Host.
func ResolveNodeClientHost(node db.Node, route db.NodeRoute) string {
	if strings.TrimSpace(route.ConfigHostOverride) != "" {
		return strings.TrimSpace(route.ConfigHostOverride)
	}
	return node.Host
}
