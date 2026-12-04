package routing

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"

	"github.com/titancore/titancore/internal/db"
)

// GeoSyncResult reports the outcome of syncing Iran Direct GeoIP/GeoSite databases.
type GeoSyncResult struct {
	OK          bool      `json:"ok"`
	ViaOutbound string    `json:"via_outbound,omitempty"`
	GeoIPBytes  int       `json:"geoip_bytes"`
	GeoSiteBytes int      `json:"geosite_bytes"`
	SyncedAt    time.Time `json:"synced_at"`
	Message     string    `json:"message"`
}

// FetchURLWithOutboundFallback attempts a direct HTTP GET and falls back to an optional proxy URL
// (such as sing-box's local mixed inbound 127.0.0.1:10809) on filtered servers.
func FetchURLWithOutboundFallback(ctx context.Context, targetURL, fallbackProxyURL string) ([]byte, string, error) {
	if data, err := httpGetLimited(ctx, targetURL, ""); err == nil {
		return data, "direct", nil
	} else if fallbackProxyURL == "" {
		return nil, "", err
	}
	data, err := httpGetLimited(ctx, targetURL, fallbackProxyURL)
	if err != nil {
		return nil, "", fmt.Errorf("direct and outbound fallback failed: %w", err)
	}
	return data, fallbackProxyURL, nil
}

func httpGetLimited(ctx context.Context, targetURL, proxyURL string) ([]byte, error) {
	tr := &http.Transport{}
	if proxyURL != "" {
		u, err := url.Parse(proxyURL)
		if err != nil {
			return nil, err
		}
		tr.Proxy = http.ProxyURL(u)
	}
	client := &http.Client{Transport: tr, Timeout: 12 * time.Second}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("http status %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 32<<20))
}

// SyncIranDirectMetadata persists updated Iran Direct Geo sync status in system_settings.
func SyncIranDirectMetadata(ctx context.Context, store db.Store, res GeoSyncResult) error {
	raw, err := json.Marshal(res)
	if err != nil {
		return err
	}
	return store.SetSetting(ctx, "iran_direct_geo_sync", raw)
}
