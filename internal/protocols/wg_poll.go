package protocols

import (
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl"
)

// WGPeerStat captures kernel WireGuard/AmneziaWG peer counters.
type WGPeerStat struct {
	PublicKey     string
	Endpoint      string
	ReceiveBytes  int64
	TransmitBytes int64
	LastHandshake time.Time
}

// WGPeerReader abstracts wgctrl Netlink reads for cross-platform Windows tests.
type WGPeerReader interface {
	ReadPeers(iface string) ([]WGPeerStat, error)
}

// NetlinkWGReader reads live WireGuard peer counters from Linux Netlink via wgctrl.
type NetlinkWGReader struct{}

func (NetlinkWGReader) ReadPeers(iface string) ([]WGPeerStat, error) {
	c, err := wgctrl.New()
	if err != nil {
		return nil, err
	}
	defer c.Close()
	dev, err := c.Device(iface)
	if err != nil {
		return nil, err
	}
	out := make([]WGPeerStat, 0, len(dev.Peers))
	for _, p := range dev.Peers {
		ep := ""
		if p.Endpoint != nil {
			ep = p.Endpoint.String()
		}
		out = append(out, WGPeerStat{
			PublicKey:     p.PublicKey.String(),
			Endpoint:      ep,
			ReceiveBytes:  p.ReceiveBytes,
			TransmitBytes: p.TransmitBytes,
			LastHandshake: p.LastHandshakeTime,
		})
	}
	return out, nil
}

type wgPeerState struct {
	rx           int64
	tx           int64
	lastActiveAt time.Time
}

// WGUsageTracker polls peer counters every 2 seconds and marks peers online ONLY on real byte delta within 45s.
type WGUsageTracker struct {
	mu    sync.Mutex
	peers map[string]wgPeerState
}

func NewWGUsageTracker() *WGUsageTracker {
	return &WGUsageTracker{peers: make(map[string]wgPeerState)}
}

// Sample computes (deltaRX, deltaTX, isOnline) for a WireGuard/AmneziaWG peer.
func (t *WGUsageTracker) Sample(stat WGPeerStat, now time.Time) (deltaRX, deltaTX int64, isOnline bool) {
	t.mu.Lock()
	defer t.mu.Unlock()

	prev, ok := t.peers[stat.PublicKey]
	if ok {
		if stat.ReceiveBytes >= prev.rx {
			deltaRX = stat.ReceiveBytes - prev.rx
		} else {
			deltaRX = stat.ReceiveBytes
		}
		if stat.TransmitBytes >= prev.tx {
			deltaTX = stat.TransmitBytes - prev.tx
		} else {
			deltaTX = stat.TransmitBytes
		}
	}

	lastActive := prev.lastActiveAt
	if deltaRX > 0 || deltaTX > 0 {
		lastActive = now
	}
	t.peers[stat.PublicKey] = wgPeerState{
		rx:           stat.ReceiveBytes,
		tx:           stat.TransmitBytes,
		lastActiveAt: lastActive,
	}
	isOnline = !lastActive.IsZero() && now.Sub(lastActive) <= ActiveOnlineWindow
	return deltaRX, deltaTX, isOnline
}
