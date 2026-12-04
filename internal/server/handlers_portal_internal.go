package server

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/titancore/titancore/internal/crypto"
	"github.com/titancore/titancore/internal/db"
	"github.com/titancore/titancore/internal/portal"
	"github.com/titancore/titancore/internal/protocols"
	"github.com/titancore/titancore/internal/routing"
	"github.com/titancore/titancore/internal/users"
)

// requirePortalHMAC authenticates internal calls from titancore-portal without exposing DB credentials.
func (s *Server) requirePortalHMAC(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		if err != nil {
			writeError(w, http.StatusBadRequest, "failed to read body")
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		if err := portal.VerifyRequest(s.portalSecret, r, body, time.Now().UTC()); err != nil {
			writeError(w, http.StatusUnauthorized, err.Error())
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) handlePortalInternalSnapshot(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	token := chi.URLParam(r, "token")
	u, err := s.store.GetUserBySubToken(ctx, token)
	if err != nil {
		writeError(w, http.StatusNotFound, "subscription not found")
		return
	}

	ovpnPass, _ := crypto.DecryptString(s.auth.MasterKey(), u.OVPNPasswordEnc)
	owner, _ := s.store.GetAdminByID(ctx, u.AdminID)
	branding := portal.PortalBranding{
		BrandName:   "TITAN VPN",
		SupportText: "Contact Support",
	}
	if owner != nil {
		if owner.BrandName != "" {
			branding.BrandName = owner.BrandName
		}
		if owner.SupportText != "" {
			branding.SupportText = owner.SupportText
		}
		if owner.SupportURL != "" {
			branding.SupportURL = owner.SupportURL
		}
		if owner.CustomSubDomain != "" {
			branding.CustomSubDomain = owner.CustomSubDomain
		}
	}

	ts := s.users.GetTrafficSettings(ctx)
	golden := portal.PortalGoldenHours{
		Enabled:    ts.GoldenHours.Enabled,
		ActiveNow:  users.IsInGoldenHours(ts.GoldenHours, time.Now().UTC()),
		StartHHMM:  ts.GoldenHours.StartHHMM,
		EndHHMM:    ts.GoldenHours.EndHHMM,
		Multiplier: ts.GoldenHours.Multiplier,
	}

	nodeConfigs, portalOutbounds := s.buildPortalNodesAndOutbounds(ctx, u, ovpnPass)
	devs, _ := s.store.ListUserDevices(ctx, u.ID)
	pDevs := make([]portal.PortalDevice, 0, len(devs))
	for _, d := range devs {
		pDevs = append(pDevs, portal.PortalDevice{
			Protocol:   d.Protocol,
			ClientApp:  d.ClientApp,
			OS:         d.OS,
			PublicIP:   d.PublicIP,
			TunnelIP:   d.TunnelIP,
			ISP:        d.ISP,
			LastSeenAt: d.LastSeenAt,
			IsOnline:   d.IsOnline,
		})
	}

	samples, _ := s.store.ListUsageSamples(ctx, u.ID, time.Now().UTC().Add(-30*24*time.Hour))
	pSamples := make([]portal.PortalUsagePoint, 0, len(samples))
	for _, sm := range samples {
		pSamples = append(pSamples, portal.PortalUsagePoint{
			BucketAt:      sm.BucketAt,
			RXBytes:       sm.RXBytes,
			TXBytes:       sm.TXBytes,
			BillableBytes: sm.BillableBytes,
		})
	}

	var selOB string
	if u.SelectedOutboundID != nil {
		selOB = u.SelectedOutboundID.String()
	}

	writeJSON(w, http.StatusOK, portal.PortalSnapshot{
		User: portal.PortalUserInfo{
			Username:           u.Username,
			OVPNUsername:       u.OVPNUsername,
			OVPNPassword:       ovpnPass,
			SubToken:           u.SubToken,
			Status:             u.Status,
			QuotaBytes:         u.QuotaBytes,
			UsedBytes:          u.UsedBytes,
			DailyQuotaBytes:    u.DailyQuotaBytes,
			DailyUsedBytes:     u.DailyUsedBytes,
			ExpiresAt:          u.ExpiresAt,
			ConnLimit:          u.ConnLimit,
			IsOnline:           u.IsOnline,
			SelectedOutboundID: selOB,
		},
		Branding:          branding,
		GoldenHours:       golden,
		Nodes:             nodeConfigs,
		Outbounds:         portalOutbounds,
		Devices:           pDevs,
		UsageSamples:      pSamples,
		PasswordProtected: u.DownloadPasswordEnc != "",
		GeneratedAt:       time.Now().UTC(),
	})
}

func (s *Server) buildPortalNodesAndOutbounds(ctx context.Context, u *db.User, _ string) ([]portal.PortalNodeConfig, []portal.PortalOutbound) {
	bindings, _ := s.store.ListUserBindings(ctx, u.ID)
	var nodeConfigs []portal.PortalNodeConfig
	var portalObs []portal.PortalOutbound

	for _, b := range bindings {
		n, err := s.store.GetNodeByID(ctx, b.NodeID)
		if err != nil {
			continue
		}
		route, err := s.store.GetNodeRoute(ctx, b.NodeID)
		displayHost := n.Host
		if err == nil && route != nil {
			displayHost = routing.ResolveNodeClientHost(*n, *route)
		}

		wgCfg := protocols.DefaultWGConfig()
		_ = json.Unmarshal(n.WGConfig, &wgCfg)
		awgCfg := protocols.DefaultAWGConfig()
		_ = json.Unmarshal(n.AWGConfig, &awgCfg)
		ovpnCfg := protocols.DefaultOVPNConfig()
		_ = json.Unmarshal(n.OVPNConfig, &ovpnCfg)

		var keys protocols.KeyBackupBundle
		if n.EncryptedKeysBackup != "" {
			if plain, err := crypto.DecryptString(s.auth.MasterKey(), n.EncryptedKeysBackup); err == nil {
				_ = json.Unmarshal([]byte(plain), &keys)
			}
		}

		wgPriv, _ := crypto.DecryptString(s.auth.MasterKey(), b.WGPrivateKeyEnc)
		awgPriv, _ := crypto.DecryptString(s.auth.MasterKey(), b.AWGPrivateKeyEnc)

		var wgConfText, awgConfText, ovpnConfText, ovpnMkText string
		if wgPriv != "" {
			wgConfText = protocols.RenderWGClientConfig(wgCfg, displayHost, keys.WGPublicKey, wgPriv, b.WGIP+"/32")
		}
		if awgPriv != "" {
			awgConfText = protocols.RenderAWGClientConfig(awgCfg, displayHost, keys.AWGPublicKey, awgPriv, b.AWGIP+"/32")
		}
		ovpnConfText, _ = protocols.RenderOVPNClientConfig(ovpnCfg, displayHost, keys.OVPNCACert, keys.OVPNServerCrt, keys.OVPNServerKey, keys.OVPNTLSCrypt, true)
		ovpnMkText, _ = protocols.RenderOVPNClientConfig(ovpnCfg, displayHost, keys.OVPNCACert, keys.OVPNServerCrt, keys.OVPNServerKey, "", false)

		nodeConfigs = append(nodeConfigs, portal.PortalNodeConfig{
			NodeID:           n.ID.String(),
			NodeName:         n.Name,
			DisplayHost:      displayHost,
			IsPrimary:        b.IsPrimary,
			Protocols:        b.Protocols,
			WGConf:           wgConfText,
			AWGConf:          awgConfText,
			OVPNConf:         ovpnConfText,
			OVPNMikroTikConf: ovpnMkText,
			OVPNCACert:       keys.OVPNCACert,
			OVPNClientCert:   keys.OVPNServerCrt,
			OVPNClientKey:    keys.OVPNServerKey,
			WGServerPubKey:   keys.WGPublicKey,
			WGClientPrivKey:  wgPriv,
			WGAddress:        b.WGIP + "/32",
			WGPort:           wgCfg.Port,
			WGMTU:            wgCfg.MTU,
		})

		obs, _ := s.store.ListOutboundsByNode(ctx, n.ID)
		for _, ob := range obs {
			if !ob.IsVisibleToUsers {
				continue
			}
			portalObs = append(portalObs, portal.PortalOutbound{
				ID:           ob.ID.String(),
				NodeID:       n.ID.String(),
				Name:         ob.Name,
				Kind:         "outbound",
				CountryCode:  ob.CountryCode,
				HealthStatus: ob.HealthStatus,
				LatencyMS:    ob.LatencyMS,
				IsDefault:    ob.IsDefault,
				ProxyURI:     buildShareableProxyURI(ob, displayHost),
			})
		}
		pools, _ := s.store.ListOutboundPoolsByNode(ctx, n.ID)
		for _, pl := range pools {
			if !pl.IsVisibleToUsers {
				continue
			}
			portalObs = append(portalObs, portal.PortalOutbound{
				ID:          pl.ID.String(),
				NodeID:      n.ID.String(),
				Name:        pl.Name,
				Kind:        "pool",
				CountryCode: pl.CountryCode,
				IsDefault:   pl.IsDefault,
			})
		}
	}
	return nodeConfigs, portalObs
}

// handlePortalVerifyPassword enforces 5 fails -> 5m link lock and 12 fails -> 10m IP lock per SPEC.md §7.
func (s *Server) handlePortalVerifyPassword(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	token := chi.URLParam(r, "token")
	var req struct {
		Password string `json:"password"`
		ClientIP string `json:"client_ip"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	ip := req.ClientIP
	if ip == "" {
		ip = clientIP(r)
	}

	linkLockKey := "portal:lock:link:" + token
	ipLockKey := "portal:lock:ip:" + ip

	if _, err := s.cache.Get(ctx, ipLockKey); err == nil {
		w.Header().Set("Retry-After", "600")
		writeError(w, http.StatusTooManyRequests, "IP temporarily locked (10m) due to failed download password attempts")
		return
	}
	if _, err := s.cache.Get(ctx, linkLockKey); err == nil {
		w.Header().Set("Retry-After", "300")
		writeError(w, http.StatusTooManyRequests, "subscription link temporarily locked (5m) due to failed attempts")
		return
	}

	u, err := s.store.GetUserBySubToken(ctx, token)
	if err != nil {
		writeError(w, http.StatusNotFound, "subscription not found")
		return
	}
	if u.DownloadPasswordEnc == "" {
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
		return
	}
	expected, _ := crypto.DecryptString(s.auth.MasterKey(), u.DownloadPasswordEnc)
	if subtle.ConstantTimeCompare([]byte(req.Password), []byte(expected)) != 1 {
		linkFails, _ := s.cache.Incr(ctx, "portal:fail:link:"+token, 5*time.Minute)
		ipFails, _ := s.cache.Incr(ctx, "portal:fail:ip:"+ip, 10*time.Minute)
		if linkFails >= 5 {
			_ = s.cache.Set(ctx, linkLockKey, strconv.FormatInt(linkFails, 10), 5*time.Minute)
		}
		if ipFails >= 12 {
			_ = s.cache.Set(ctx, ipLockKey, strconv.FormatInt(ipFails, 10), 10*time.Minute)
		}
		writeError(w, http.StatusUnauthorized, "invalid download password")
		return
	}

	_ = s.cache.Del(ctx, "portal:fail:link:"+token, "portal:fail:ip:"+ip)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handlePortalSwitchOutbound(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	token := chi.URLParam(r, "token")
	u, err := s.store.GetUserBySubToken(ctx, token)
	if err != nil {
		writeError(w, http.StatusNotFound, "subscription not found")
		return
	}
	var req struct {
		OutboundID string `json:"outbound_id"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	if req.OutboundID == "" {
		u.SelectedOutboundID = nil
	} else {
		id, err := uuid.Parse(req.OutboundID)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid outbound_id")
			return
		}
		u.SelectedOutboundID = &id
	}
	if err := s.store.UpdateUser(ctx, u); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "selected_outbound_id": req.OutboundID})
}

func buildShareableProxyURI(ob db.Outbound, hostFallback string) string {
	var cfg map[string]any
	_ = json.Unmarshal(ob.ConfigJSON, &cfg)
	serverHost := hostFallback
	if s, ok := cfg["server"].(string); ok && s != "" {
		serverHost = s
	}
	port := 443
	if p, ok := cfg["server_port"].(float64); ok && p > 0 {
		port = int(p)
	}
	switch ob.Type {
	case "vless":
		return fmt.Sprintf("vless://%v@%s:%d?type=%v&security=%v#%s", cfg["uuid"], serverHost, port, cfg["network"], cfg["security"], ob.Name)
	case "trojan":
		return fmt.Sprintf("trojan://%v@%s:%d?sni=%v#%s", cfg["password"], serverHost, port, cfg["sni"], ob.Name)
	case "hysteria2":
		return fmt.Sprintf("hy2://%v@%s:%d?sni=%v#%s", cfg["password"], serverHost, port, cfg["sni"], ob.Name)
	default:
		return ""
	}
}
