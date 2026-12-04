//go:build linux

package nodes

import (
	"bufio"
	"context"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/titancore/titancore/proto/agentpb"
)

var (
	linuxStatMu   sync.Mutex
	prevCPUTotal  uint64
	prevCPUIdle   uint64
	prevNetTime   time.Time
	prevNetRX     uint64
	prevNetTX     uint64
)

func collectHostResources(_ context.Context, nodeID string) *agentpb.ResourcesResponse {
	res := &agentpb.ResourcesResponse{NodeID: nodeID}
	res.CPUPercent = readLinuxCPUPercent()
	res.RAMTotalMB, res.RAMUsedMB, res.SwapTotalMB, res.SwapUsedMB = readLinuxMeminfo()
	res.Load1, res.Load5, res.Load15 = readLinuxLoadAvg()
	res.UptimeSeconds = readLinuxUptime()
	res.DiskTotalGB, res.DiskUsedGB = readLinuxDisk("/")
	res.RXBps, res.TXBps = readLinuxNetRates()
	return res
}

func readLinuxCPUPercent() float64 {
	raw, err := os.ReadFile("/proc/stat")
	if err != nil {
		return 0
	}
	first := strings.SplitN(string(raw), "\n", 2)[0]
	fields := strings.Fields(first)
	if len(fields) < 5 {
		return 0
	}
	var total, idle uint64
	for i := 1; i < len(fields); i++ {
		v, _ := strconv.ParseUint(fields[i], 10, 64)
		total += v
		if i == 4 || i == 5 {
			idle += v
		}
	}
	linuxStatMu.Lock()
	defer linuxStatMu.Unlock()
	if prevCPUTotal == 0 {
		prevCPUTotal, prevCPUIdle = total, idle
		return 0
	}
	dTotal := total - prevCPUTotal
	dIdle := idle - prevCPUIdle
	prevCPUTotal, prevCPUIdle = total, idle
	if dTotal == 0 {
		return 0
	}
	return float64(dTotal-dIdle) * 100.0 / float64(dTotal)
}

func readLinuxMeminfo() (ramTot, ramUsed, swapTot, swapUsed uint64) {
	f, err := os.Open("/proc/meminfo")
	if err != nil {
		return
	}
	defer f.Close()
	vals := map[string]uint64{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		parts := strings.Fields(sc.Text())
		if len(parts) >= 2 {
			k := strings.TrimSuffix(parts[0], ":")
			v, _ := strconv.ParseUint(parts[1], 10, 64)
			vals[k] = v / 1024 // kB -> MB
		}
	}
	ramTot = vals["MemTotal"]
	if ramTot > vals["MemAvailable"] {
		ramUsed = ramTot - vals["MemAvailable"]
	}
	swapTot = vals["SwapTotal"]
	if swapTot > vals["SwapFree"] {
		swapUsed = swapTot - vals["SwapFree"]
	}
	return
}

func readLinuxLoadAvg() (l1, l5, l15 float64) {
	raw, err := os.ReadFile("/proc/loadavg")
	if err != nil {
		return
	}
	f := strings.Fields(string(raw))
	if len(f) >= 3 {
		l1, _ = strconv.ParseFloat(f[0], 64)
		l5, _ = strconv.ParseFloat(f[1], 64)
		l15, _ = strconv.ParseFloat(f[2], 64)
	}
	return
}

func readLinuxUptime() int64 {
	raw, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return 0
	}
	f := strings.Fields(string(raw))
	if len(f) >= 1 {
		v, _ := strconv.ParseFloat(f[0], 64)
		return int64(v)
	}
	return 0
}

func readLinuxDisk(path string) (totGB, usedGB float64) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return
	}
	tot := float64(st.Blocks) * float64(st.Bsize) / (1024 * 1024 * 1024)
	free := float64(st.Bavail) * float64(st.Bsize) / (1024 * 1024 * 1024)
	return tot, tot - free
}

func readLinuxNetRates() (rxBps, txBps uint64) {
	f, err := os.Open("/proc/net/dev")
	if err != nil {
		return
	}
	defer f.Close()
	var sumRX, sumTX uint64
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		colon := strings.IndexByte(line, ':')
		if colon < 0 {
			continue
		}
		iface := strings.TrimSpace(line[:colon])
		if iface == "lo" {
			continue
		}
		fields := strings.Fields(line[colon+1:])
		if len(fields) >= 9 {
			rx, _ := strconv.ParseUint(fields[0], 10, 64)
			tx, _ := strconv.ParseUint(fields[8], 10, 64)
			sumRX += rx
			sumTX += tx
		}
	}
	now := time.Now()
	linuxStatMu.Lock()
	defer linuxStatMu.Unlock()
	if !prevNetTime.IsZero() {
		dt := now.Sub(prevNetTime).Seconds()
		if dt > 0.1 && sumRX >= prevNetRX && sumTX >= prevNetTX {
			rxBps = uint64(float64((sumRX-prevNetRX)*8) / dt)
			txBps = uint64(float64((sumTX-prevNetTX)*8) / dt)
		}
	}
	prevNetTime = now
	prevNetRX = sumRX
	prevNetTX = sumTX
	return
}

func collectEphemeralFlows(ctx context.Context, filterIP string, limit int) []agentpb.TorchFlow {
	out, err := exec.CommandContext(ctx, "ss", "-tun", "-H").Output()
	if err != nil {
		return nil
	}
	flows := make([]agentpb.TorchFlow, 0, limit)
	for _, line := range strings.Split(string(out), "\n") {
		f := strings.Fields(line)
		if len(f) < 6 {
			continue
		}
		proto := strings.ToUpper(f[0])
		srcIP, _ := splitHostPortSafe(f[4])
		dstIP, dstPort := splitHostPortSafe(f[5])
		if filterIP != "" && srcIP != filterIP && dstIP != filterIP {
			continue
		}
		flows = append(flows, agentpb.TorchFlow{
			Protocol: proto,
			SrcIP:    srcIP,
			DstIP:    dstIP,
			DstPort:  dstPort,
		})
		if len(flows) >= limit {
			break
		}
	}
	return flows
}

func splitHostPortSafe(s string) (string, int) {
	idx := strings.LastIndexByte(s, ':')
	if idx < 0 {
		return s, 0
	}
	port, _ := strconv.Atoi(s[idx+1:])
	return strings.Trim(s[:idx], "[]"), port
}

func collectServiceLogs(ctx context.Context, unit, level string, limit int) []agentpb.ServiceLogLine {
	out, err := exec.CommandContext(ctx, "journalctl", "-u", unit, "-n", strconv.Itoa(limit), "--no-pager", "-o", "short-iso").Output()
	if err != nil {
		return []agentpb.ServiceLogLine{{
			Timestamp: time.Now().UTC().Format(time.RFC3339),
			Level:     "INFO",
			Service:   unit,
			Message:   "journalctl unavailable or unit inactive",
		}}
	}
	var lines []agentpb.ServiceLogLine
	for _, raw := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if raw == "" {
			continue
		}
		lvl := "INFO"
		upper := strings.ToUpper(raw)
		if strings.Contains(upper, "ERROR") || strings.Contains(upper, "FATAL") || strings.Contains(upper, "FAIL") {
			lvl = "ERROR"
		} else if strings.Contains(upper, "WARN") {
			lvl = "WARN"
		}
		if level != "" && level != "ALL" && lvl != level {
			continue
		}
		parts := strings.SplitN(raw, " ", 2)
		ts, msg := parts[0], raw
		if len(parts) == 2 {
			msg = parts[1]
		}
		lines = append(lines, agentpb.ServiceLogLine{
			Timestamp: ts,
			Level:     lvl,
			Service:   unit,
			Message:   msg,
		})
	}
	return lines
}
