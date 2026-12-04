package protocols

import (
	"testing"
	"time"
)

func TestOVPNStatus2And45sOnlineWindow(t *testing.T) {
	raw := `TITLE,OpenVPN 2.6.12
HEADER,CLIENT_LIST,Common Name,Real Address,Virtual Address,Virtual IPv6 Address,Bytes Received,Bytes Sent,Connected Since,Connected Since (time_t),Username,Client ID,Peer ID,Data Channel Cipher
CLIENT_LIST,ali_user,203.0.113.10:54321,10.9.0.2,,1024,4096,2026-11-29 12:00:00,1795953600,ali_user,7,0,AES-256-GCM
END
`
	rows := ParseOVPNStatus2(raw)
	if len(rows) != 1 || rows[0].CommonName != "ali_user" || rows[0].RXBytes != 1024 || rows[0].ClientID != "7" {
		t.Fatalf("unexpected parsed CLIENT_LIST: %+v", rows)
	}

	tracker := NewOVPNUsageTracker()
	t0 := time.Now()
	drx, dtx, online := tracker.Sample(rows[0], t0)
	if drx != 1024 || dtx != 4096 || !online {
		t.Fatalf("expected initial active traffic online=true, got rx=%d tx=%d online=%v", drx, dtx, online)
	}

	// 50 seconds later with 0 byte delta -> offline (45s real-traffic window)
	drx2, _, online2 := tracker.Sample(rows[0], t0.Add(50*time.Second))
	if drx2 != 0 || online2 {
		t.Fatalf("expected offline after 50s idle, got drx=%d online=%v", drx2, online2)
	}
}

func TestWGUsageTrackerIgnoresStaleHandshake(t *testing.T) {
	tracker := NewWGUsageTracker()
	t0 := time.Now()
	// Initial seed with 0 bytes -> offline
	_, _, on0 := tracker.Sample(WGPeerStat{PublicKey: "pk1", ReceiveBytes: 500, TransmitBytes: 500, LastHandshake: t0}, t0)
	if on0 {
		t.Fatalf("expected baseline sample with 0 delta to be offline")
	}
	// Real byte increase -> online
	drx, dtx, on1 := tracker.Sample(WGPeerStat{PublicKey: "pk1", ReceiveBytes: 1500, TransmitBytes: 2500}, t0.Add(2*time.Second))
	if drx != 1000 || dtx != 2000 || !on1 {
		t.Fatalf("expected delta 1000/2000 online=true, got %d/%d %v", drx, dtx, on1)
	}
	// 46 seconds later with no byte increase -> offline even if handshake existed
	_, _, on2 := tracker.Sample(WGPeerStat{PublicKey: "pk1", ReceiveBytes: 1500, TransmitBytes: 2500}, t0.Add(49*time.Second))
	if on2 {
		t.Fatalf("expected offline after >45s without byte delta")
	}
}
