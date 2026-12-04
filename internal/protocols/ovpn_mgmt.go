package protocols

import (
	"bufio"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ActiveOnlineWindow is the 45-second real-traffic threshold (SPEC.md §6, ARCHITECTURE.md §4.1).
const ActiveOnlineWindow = 45 * time.Second

// OVPNClientSession represents one connected OpenVPN client parsed from `status 2`.
type OVPNClientSession struct {
	CommonName string
	RealAddr   string
	VirtualIP  string
	RXBytes    int64
	TXBytes    int64
	SinceUnix  int64
	ClientID   string
}

// ParseOVPNStatus2 parses OpenVPN `status 2` output (`CLIENT_LIST,...` rows) cleanly adapted from references/openvpn.
func ParseOVPNStatus2(text string) []OVPNClientSession {
	var rows []OVPNClientSession
	for _, line := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		if !strings.HasPrefix(line, "CLIENT_LIST,") {
			continue
		}
		p := strings.Split(line, ",")
		if len(p) < 9 {
			continue
		}
		rx, err1 := strconv.ParseInt(strings.TrimSpace(p[5]), 10, 64)
		tx, err2 := strconv.ParseInt(strings.TrimSpace(p[6]), 10, 64)
		since, err3 := strconv.ParseInt(strings.TrimSpace(p[8]), 10, 64)
		if err1 != nil || err2 != nil || err3 != nil {
			continue
		}
		cid := "0"
		if len(p) > 10 && strings.TrimSpace(p[10]) != "" {
			cid = strings.TrimSpace(p[10])
		}
		rows = append(rows, OVPNClientSession{
			CommonName: strings.TrimSpace(p[1]),
			RealAddr:   strings.TrimSpace(p[2]),
			VirtualIP:  strings.TrimSpace(p[3]),
			RXBytes:    rx,
			TXBytes:    tx,
			SinceUnix:  since,
			ClientID:   cid,
		})
	}
	return rows
}

// QueryOVPNStatus2 connects to an OpenVPN Unix management socket, runs `status 2`, and parses sessions.
func QueryOVPNStatus2(sockPath string) ([]OVPNClientSession, error) {
	conn, err := net.DialTimeout("unix", sockPath, 2*time.Second)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

	if _, err := conn.Write([]byte("status 2\n")); err != nil {
		return nil, err
	}
	var b strings.Builder
	scanner := bufio.NewScanner(conn)
	scanner.Buffer(make([]byte, 4096), 2<<20)
	for scanner.Scan() {
		line := scanner.Text()
		b.WriteString(line)
		b.WriteByte('\n')
		if line == "END" {
			break
		}
	}
	_, _ = conn.Write([]byte("quit\n"))
	return ParseOVPNStatus2(b.String()), scanner.Err()
}

// KillOVPNClient disconnects an active OpenVPN client via its Unix management socket.
func KillOVPNClient(sockPath, commonName string) error {
	conn, err := net.DialTimeout("unix", sockPath, 2*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	_, err = fmt.Fprintf(conn, "kill %s\nquit\n", commonName)
	return err
}

type ovpnSessState struct {
	sessionKey   string
	lastRX       int64
	lastTX       int64
	lastActiveAt time.Time
}

// OVPNUsageTracker computes accurate deltas across reconnects and implements the 45s real-traffic online window.
type OVPNUsageTracker struct {
	mu    sync.Mutex
	state map[string]ovpnSessState
}

func NewOVPNUsageTracker() *OVPNUsageTracker {
	return &OVPNUsageTracker{state: make(map[string]ovpnSessState)}
}

// Sample ingests a fresh snapshot for one session and returns (deltaRX, deltaTX, isOnline).
func (t *OVPNUsageTracker) Sample(sess OVPNClientSession, now time.Time) (deltaRX, deltaTX int64, isOnline bool) {
	t.mu.Lock()
	defer t.mu.Unlock()

	id := sess.CommonName + "|" + sess.ClientID
	sKey := fmt.Sprintf("%s:%d", sess.ClientID, sess.SinceUnix)
	prev, ok := t.state[id]

	if ok && prev.sessionKey == sKey && sess.RXBytes >= prev.lastRX && sess.TXBytes >= prev.lastTX {
		deltaRX = sess.RXBytes - prev.lastRX
		deltaTX = sess.TXBytes - prev.lastTX
	} else {
		deltaRX = sess.RXBytes
		deltaTX = sess.TXBytes
	}

	lastActive := prev.lastActiveAt
	if !ok || deltaRX > 0 || deltaTX > 0 {
		if deltaRX > 0 || deltaTX > 0 {
			lastActive = now
		} else if !ok {
			// Initial connect without traffic yet is not considered active until bytes move
			lastActive = time.Time{}
		}
	}
	t.state[id] = ovpnSessState{
		sessionKey:   sKey,
		lastRX:       sess.RXBytes,
		lastTX:       sess.TXBytes,
		lastActiveAt: lastActive,
	}
	isOnline = !lastActive.IsZero() && now.Sub(lastActive) <= ActiveOnlineWindow
	return deltaRX, deltaTX, isOnline
}
