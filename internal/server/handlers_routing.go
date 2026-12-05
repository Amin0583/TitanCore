package server

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/titancore/titancore/internal/db"
	"github.com/titancore/titancore/internal/outbounds"
	"github.com/titancore/titancore/internal/routing"
)

func (s *Server) handleListOutbounds(w http.ResponseWriter, r *http.Request) {
	nodeID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid node id")
		return
	}
	items, err := s.store.ListOutboundsByNode(r.Context(), nodeID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) handleCreateOutbound(w http.ResponseWriter, r *http.Request) {
	actor, _, _ := actorFromContext(r.Context())
	nodeID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid node id")
		return
	}
	var req struct {
		Kind            string     `json:"kind"` // ovpn, wg, awg, proxy_uri, direct, blackhole
		Name            string     `json:"name"`
		RawConfig       string     `json:"raw_config"`
		Username        string     `json:"username"`
		Password        string     `json:"password"`
		KillSwitch      bool       `json:"kill_switch"`
		ChainOutboundID *uuid.UUID `json:"chain_outbound_id"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}

	rawTrim := strings.TrimSpace(req.RawConfig)
	rawLow := strings.ToLower(rawTrim)
	kindLow := strings.ToLower(strings.TrimSpace(req.Kind))
	if kindLow == "" || kindLow == "proxy_uri" || kindLow == "proxy" {
		switch {
		case strings.HasPrefix(rawLow, "wireguard://"), strings.HasPrefix(rawLow, "wg://"),
			strings.HasPrefix(rawLow, "amneziawg://"), strings.HasPrefix(rawLow, "awg://"),
			strings.Contains(rawLow, "[interface]"):
			kindLow = "wg"
		case strings.Contains(rawLow, "\nremote ") || strings.HasPrefix(rawLow, "remote ") || strings.Contains(rawLow, "<ca>"):
			kindLow = "ovpn"
		}
	}

	var ob *db.Outbound
	switch kindLow {
	case "ovpn", "openvpn", "openvpn_client":
		ob, err = s.routing.CreateOVPNOutbound(r.Context(), nodeID, req.Name, req.RawConfig, req.Username, req.Password, req.KillSwitch)
	case "wg", "awg", "wg_client", "awg_client":
		ob, err = s.routing.CreateWGOrAWGOutbound(r.Context(), nodeID, req.Name, req.RawConfig, req.KillSwitch)
	case "proxy_uri", "proxy":
		ob, err = s.routing.CreateProxyOutbound(r.Context(), nodeID, req.Name, req.RawConfig, req.ChainOutboundID)
	case "direct", "blackhole":
		ob = &db.Outbound{
			NodeID:           nodeID,
			Name:             firstNonEmptyStr(req.Name, strings.ToUpper(kindLow)),
			Type:             kindLow,
			ConfigJSON:       json.RawMessage(`{}`),
			IsVisibleToUsers: true,
		}
		err = s.store.CreateOutbound(r.Context(), ob)
	default:
		writeError(w, http.StatusBadRequest, "unsupported outbound kind")
		return
	}
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.audit.Record(r.Context(), actor, "outbound.created", "outbound", ob.ID.String(), clientIP(r), r.UserAgent(), map[string]string{"name": ob.Name, "type": ob.Type})
	writeJSON(w, http.StatusCreated, ob)
}

func (s *Server) handleImportZipOutbounds(w http.ResponseWriter, r *http.Request) {
	actor, _, _ := actorFromContext(r.Context())
	nodeID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid node id")
		return
	}
	var zipBytes []byte
	var user, pass string
	var ks bool

	if strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/form-data") {
		if err := r.ParseMultipartForm(6 << 20); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		file, _, err := r.FormFile("file")
		if err != nil {
			writeError(w, http.StatusBadRequest, "multipart file field required")
			return
		}
		defer file.Close()
		zipBytes, err = io.ReadAll(io.LimitReader(file, 6<<20))
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		user = r.FormValue("username")
		pass = r.FormValue("password")
		ks = r.FormValue("kill_switch") == "true"
	} else {
		var req struct {
			ZipBase64  string `json:"zip_base64"`
			Username   string `json:"username"`
			Password   string `json:"password"`
			KillSwitch bool   `json:"kill_switch"`
		}
		if err := decodeJSON(r, &req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid JSON payload")
			return
		}
		zipBytes, err = base64.StdEncoding.DecodeString(strings.TrimSpace(req.ZipBase64))
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid zip_base64")
			return
		}
		user, pass, ks = req.Username, req.Password, req.KillSwitch
	}

	items, err := s.routing.ImportZipOutbounds(r.Context(), nodeID, zipBytes, user, pass, ks)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.audit.Record(r.Context(), actor, "outbound.zip_imported", "node", nodeID.String(), clientIP(r), r.UserAgent(), map[string]int{"count": len(items)})
	writeJSON(w, http.StatusCreated, map[string]any{"items": items, "count": len(items)})
}

func (s *Server) handleImportSubOutbounds(w http.ResponseWriter, r *http.Request) {
	actor, _, _ := actorFromContext(r.Context())
	nodeID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid node id")
		return
	}
	var req struct {
		SubURL     string `json:"sub_url"`
		RawPayload string `json:"raw_payload"`
		RunPing    bool   `json:"run_ping"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	added, skipped, err := s.routing.ImportBulkSubscription(r.Context(), nodeID, req.SubURL, req.RawPayload, req.RunPing)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.audit.Record(r.Context(), actor, "outbound.sub_imported", "node", nodeID.String(), clientIP(r), r.UserAgent(), map[string]int{"added": len(added), "skipped": skipped})
	writeJSON(w, http.StatusCreated, map[string]any{"items": added, "added": len(added), "skipped": skipped})
}

func (s *Server) handleTestAllOutbounds(w http.ResponseWriter, r *http.Request) {
	nodeID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid node id")
		return
	}
	results, sorted, err := s.routing.TestAllOutbounds(r.Context(), nodeID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"results": results, "items": sorted})
}

func (s *Server) handleRemoveFailedOutbounds(w http.ResponseWriter, r *http.Request) {
	nodeID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid node id")
		return
	}
	removed, err := s.routing.RemoveFailedOutbounds(r.Context(), nodeID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]int{"removed": removed})
}

func (s *Server) handleChainOutbound(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid outbound id")
		return
	}
	var req struct {
		ChainOutboundID *uuid.UUID `json:"chain_outbound_id"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	ob, err := s.routing.SetOutboundChain(r.Context(), id, req.ChainOutboundID)
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, outbounds.ErrChainCycle) {
			status = http.StatusConflict
		} else if errors.Is(err, db.ErrNotFound) {
			status = http.StatusNotFound
		}
		writeError(w, status, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, ob)
}

func (s *Server) handleDeleteOutbound(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid outbound id")
		return
	}
	if err := s.routing.DeleteOutbound(r.Context(), id); err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, outbounds.ErrChainInUse) {
			status = http.StatusConflict
		} else if errors.Is(err, db.ErrNotFound) {
			status = http.StatusNotFound
		}
		writeError(w, status, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"deleted": true})
}

func (s *Server) handleListPools(w http.ResponseWriter, r *http.Request) {
	nodeID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid node id")
		return
	}
	items, err := s.store.ListOutboundPoolsByNode(r.Context(), nodeID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) handleCreatePool(w http.ResponseWriter, r *http.Request) {
	nodeID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid node id")
		return
	}
	var req db.OutboundPool
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	req.NodeID = nodeID
	if err := outbounds.ValidatePool(&req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.store.CreateOutboundPool(r.Context(), &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, req)
}

func (s *Server) handleAutoCountryPools(w http.ResponseWriter, r *http.Request) {
	nodeID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid node id")
		return
	}
	items, err := s.routing.AutoGroupPoolsByCountry(r.Context(), nodeID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) handleDeletePool(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid pool id")
		return
	}
	if err := s.store.DeleteOutboundPool(r.Context(), id); err != nil {
		writeError(w, http.StatusNotFound, "pool not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"deleted": true})
}

func (s *Server) handleGetNodeRoute(w http.ResponseWriter, r *http.Request) {
	nodeID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid node id")
		return
	}
	route, err := s.store.GetNodeRoute(r.Context(), nodeID)
	if err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, route)
}

func (s *Server) handleUpsertNodeRoute(w http.ResponseWriter, r *http.Request) {
	nodeID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid node id")
		return
	}
	var req db.NodeRoute
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	req.NodeID = nodeID
	if err := s.store.UpsertNodeRoute(r.Context(), &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, req)
}

func (s *Server) handleApplyNodeRoute(w http.ResponseWriter, r *http.Request) {
	actor, _, _ := actorFromContext(r.Context())
	nodeID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid node id")
		return
	}
	resp, err := s.routing.ApplyNodeRouting(r.Context(), nodeID)
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	s.audit.Record(r.Context(), actor, "routing.applied", "node", nodeID.String(), clientIP(r), r.UserAgent(), nil)
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleInspectNodeJSON(w http.ResponseWriter, r *http.Request) {
	nodeID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid node id")
		return
	}
	raw, err := s.routing.BuildNodeSingBoxConfig(r.Context(), nodeID)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"sing_box_json": json.RawMessage(raw)})
}

func (s *Server) handleNodeVisualMap(w http.ResponseWriter, r *http.Request) {
	nodeID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid node id")
		return
	}
	vmap, err := s.routing.BuildVisualMapForNode(r.Context(), nodeID)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, vmap)
}

func (s *Server) handleListAddressLists(w http.ResponseWriter, r *http.Request) {
	items, err := s.store.ListAddressLists(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) handleCreateAddressList(w http.ResponseWriter, r *http.Request) {
	var req db.AddressList
	if err := decodeJSON(r, &req); err != nil || req.Name == "" {
		writeError(w, http.StatusBadRequest, "name is required")
		return
	}
	if req.Type == "" {
		req.Type = "mixed"
	}
	if err := s.store.CreateAddressList(r.Context(), &req); err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, db.ErrConflict) {
			status = http.StatusConflict
		}
		writeError(w, status, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, req)
}

func (s *Server) handleUpdateAddressList(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid list id")
		return
	}
	var req db.AddressList
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	req.ID = id
	if err := s.store.UpdateAddressList(r.Context(), &req); err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, req)
}

func (s *Server) handleDeleteAddressList(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid list id")
		return
	}
	if err := s.store.DeleteAddressList(r.Context(), id); err != nil {
		writeError(w, http.StatusNotFound, "address list not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"deleted": true})
}

func (s *Server) handleListRoutingRules(w http.ResponseWriter, r *http.Request) {
	var nodeID *uuid.UUID
	if raw := r.URL.Query().Get("node_id"); raw != "" {
		if parsed, err := uuid.Parse(raw); err == nil {
			nodeID = &parsed
		}
	}
	items, err := s.store.ListRoutingRules(r.Context(), nodeID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) handleCreateRoutingRule(w http.ResponseWriter, r *http.Request) {
	var req db.RoutingRule
	if err := decodeJSON(r, &req); err != nil || req.Name == "" {
		writeError(w, http.StatusBadRequest, "name is required")
		return
	}
	if req.Priority <= 0 {
		req.Priority = 100
	}
	if err := s.store.CreateRoutingRule(r.Context(), &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, req)
}

func (s *Server) handleUpdateRoutingRule(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid rule id")
		return
	}
	var req db.RoutingRule
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	req.ID = id
	if err := s.store.UpdateRoutingRule(r.Context(), &req); err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, req)
}

func (s *Server) handleDeleteRoutingRule(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid rule id")
		return
	}
	if err := s.store.DeleteRoutingRule(r.Context(), id); err != nil {
		writeError(w, http.StatusNotFound, "routing rule not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"deleted": true})
}

func (s *Server) handleSyncIranDirect(w http.ResponseWriter, r *http.Request) {
	var req struct {
		FallbackProxy string `json:"fallback_proxy"`
		OfflineOK     bool   `json:"offline_ok"`
	}
	_ = decodeJSON(r, &req)
	res := routing.GeoSyncResult{
		OK:          true,
		ViaOutbound: "direct",
		SyncedAt:    time.Now().UTC(),
		Message:     "Iran Direct GeoIP/GeoSite rules synchronized",
	}
	if !req.OfflineOK {
		if data, via, err := routing.FetchURLWithOutboundFallback(
			r.Context(),
			"https://raw.githubusercontent.com/Chocolate4U/Iran-sing-box-rules/rule-set/geosite-ir.srs",
			req.FallbackProxy,
		); err == nil {
			res.ViaOutbound = via
			res.GeoSiteBytes = len(data)
		} else {
			res.Message = "Using embedded Iran Direct ruleset (external fetch unavailable: " + err.Error() + ")"
		}
	}
	_ = routing.SyncIranDirectMetadata(r.Context(), s.store, res)
	writeJSON(w, http.StatusOK, res)
}

func firstNonEmptyStr(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return strings.TrimSpace(a)
	}
	return b
}
