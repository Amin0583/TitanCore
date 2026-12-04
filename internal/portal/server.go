package portal

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/skip2/go-qrcode"
)

// Server serves the isolated User Subscription Portal with ZERO DB access.
type Server struct {
	master *MasterClient
}

func NewServer(master *MasterClient) http.Handler {
	s := &Server{master: master}
	r := chi.NewRouter()

	r.Get("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		writePortalJSON(w, http.StatusOK, map[string]string{"status": "ok", "service": "titancore-portal"})
	})

	r.Get("/sub/{token}", s.handleSmartSub)
	r.Get("/sub/{token}/qr.svg", s.handleQRCode)
	r.Get("/sub/{token}/api/snapshot", s.handleSnapshotJSON)
	r.Post("/sub/{token}/api/outbound", s.handleSwitchOutbound)
	r.Post("/sub/{token}/api/download", s.handleDownload)

	return r
}

func (s *Server) handleSmartSub(w http.ResponseWriter, r *http.Request) {
	token := chi.URLParam(r, "token")
	snap, err := s.master.GetSnapshot(r.Context(), token)
	if err != nil {
		if IsNotFound(err) {
			http.NotFound(w, r)
			return
		}
		http.Error(w, "portal upstream unavailable", http.StatusBadGateway)
		return
	}

	format := DetectSubFormat(r.Header.Get("User-Agent"), r.URL.Query().Get("format"))
	if format == "browser" {
		renderPortalHTML(w, snap)
		return
	}

	pageURL := ""
	if r.Host != "" {
		scheme := "https"
		if strings.HasPrefix(r.Host, "127.0.0.1") || strings.HasPrefix(r.Host, "localhost") {
			scheme = "http"
		}
		pageURL = fmt.Sprintf("%s://%s/sub/%s", scheme, r.Host, token)
	}
	headers := BuildSubscriptionHeaders(*snap, pageURL)
	for k, vals := range headers {
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}

	switch format {
	case "clash":
		w.Header().Set("Content-Type", "text/yaml; charset=utf-8")
		_, _ = w.Write([]byte(RenderClashYAML(*snap)))
	case "singbox":
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_, _ = w.Write([]byte(RenderSingBoxJSON(*snap)))
	case "plain":
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte(RenderPlainSubscription(*snap)))
	default:
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte(RenderBase64Subscription(*snap)))
	}
}

func (s *Server) handleQRCode(w http.ResponseWriter, r *http.Request) {
	token := chi.URLParam(r, "token")
	scheme := "https"
	if strings.HasPrefix(r.Host, "127.0.0.1") || strings.HasPrefix(r.Host, "localhost") {
		scheme = "http"
	}
	target := fmt.Sprintf("%s://%s/sub/%s", scheme, r.Host, token)
	png, err := qrcode.Encode(target, qrcode.Medium, 256)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "image/png")
	_, _ = w.Write(png)
}

func (s *Server) handleSnapshotJSON(w http.ResponseWriter, r *http.Request) {
	token := chi.URLParam(r, "token")
	snap, err := s.master.GetSnapshot(r.Context(), token)
	if err != nil {
		writePortalErr(w, err)
		return
	}
	writePortalJSON(w, http.StatusOK, snap)
}

func (s *Server) handleSwitchOutbound(w http.ResponseWriter, r *http.Request) {
	token := chi.URLParam(r, "token")
	var req struct {
		OutboundID string `json:"outbound_id"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 1<<16)).Decode(&req); err != nil {
		writePortalJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	if err := s.master.SwitchOutbound(r.Context(), token, req.OutboundID); err != nil {
		writePortalErr(w, err)
		return
	}
	writePortalJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleDownload(w http.ResponseWriter, r *http.Request) {
	token := chi.URLParam(r, "token")
	var req struct {
		Kind     string `json:"kind"` // zip, nm-zip, mikrotik-wg, mikrotik-ovpn
		Password string `json:"password"`
		HideIP   bool   `json:"hide_ip"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 1<<16)).Decode(&req); err != nil {
		writePortalJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}

	snap, err := s.master.GetSnapshot(r.Context(), token)
	if err != nil {
		writePortalErr(w, err)
		return
	}
	if snap.PasswordProtected {
		if err := s.master.VerifyDownloadPassword(r.Context(), token, req.Password, extractIP(r)); err != nil {
			writePortalErr(w, err)
			return
		}
	}

	switch req.Kind {
	case "mikrotik-wg":
		if len(snap.Nodes) == 0 {
			writePortalJSON(w, http.StatusBadRequest, map[string]string{"error": "no node configs available"})
			return
		}
		rsc := RenderMikroTikWireGuardRSC(*snap, snap.Nodes[0])
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s-mikrotik-wg.rsc"`, snap.User.Username))
		_, _ = w.Write([]byte(rsc))

	case "mikrotik-ovpn":
		if len(snap.Nodes) == 0 {
			writePortalJSON(w, http.StatusBadRequest, map[string]string{"error": "no node configs available"})
			return
		}
		zipBytes, err := RenderMikroTikOpenVPNBundle(*snap, snap.Nodes[0])
		if err != nil {
			writePortalJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		w.Header().Set("Content-Type", "application/zip")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s-mikrotik-ovpn.zip"`, snap.User.Username))
		_, _ = w.Write(zipBytes)

	case "nm-zip":
		zipBytes, err := BuildLinuxNetworkManagerZip(*snap)
		if err != nil {
			writePortalJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		w.Header().Set("Content-Type", "application/zip")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s-networkmanager.zip"`, snap.User.Username))
		_, _ = w.Write(zipBytes)

	default:
		zipBytes, err := BuildConfigsZip(*snap, req.HideIP)
		if err != nil {
			writePortalJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		w.Header().Set("Content-Type", "application/zip")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s-configs.zip"`, snap.User.Username))
		_, _ = w.Write(zipBytes)
	}
}

func extractIP(r *http.Request) string {
	if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
		return strings.TrimSpace(strings.Split(xff, ",")[0])
	}
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err == nil && host != "" {
		return host
	}
	return r.RemoteAddr
}

func writePortalJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writePortalErr(w http.ResponseWriter, err error) {
	var he *HTTPError
	if errors.As(err, &he) {
		if he.RetryAfter != "" {
			w.Header().Set("Retry-After", he.RetryAfter)
		}
		writePortalJSON(w, he.Status, map[string]string{"error": he.Message})
		return
	}
	writePortalJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
}
