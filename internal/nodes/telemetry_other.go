//go:build !linux

package nodes

import (
	"context"
	"runtime"
	"time"

	"github.com/titancore/titancore/proto/agentpb"
)

var agentStartTime = time.Now()

func collectHostResources(_ context.Context, nodeID string) *agentpb.ResourcesResponse {
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	uptime := int64(time.Since(agentStartTime).Seconds())
	if uptime < 1 {
		uptime = 1
	}
	// Provide realistic local development telemetry so WebSocket charts work smoothly on Windows.
	sec := time.Now().Unix()
	cpu := 6.5 + float64(sec%11)*0.8
	ramUsed := uint64(ms.Sys/(1024*1024)) + 256
	rx := uint64(1_250_000 + (sec%7)*240_000)
	tx := uint64(890_000 + (sec%5)*190_000)
	return &agentpb.ResourcesResponse{
		NodeID:        nodeID,
		CPUPercent:    cpu,
		RAMUsedMB:     ramUsed,
		RAMTotalMB:    4096,
		SwapUsedMB:    0,
		SwapTotalMB:   1024,
		DiskUsedGB:    14.2,
		DiskTotalGB:   80.0,
		UptimeSeconds: uptime,
		Load1:         0.24,
		Load5:         0.21,
		Load15:        0.18,
		RXBps:         rx,
		TXBps:         tx,
	}
}

func collectEphemeralFlows(_ context.Context, filterIP string, limit int) []agentpb.TorchFlow {
	sample := []agentpb.TorchFlow{
		{Protocol: "UDP", SrcIP: "10.66.0.2", DstIP: "1.1.1.1", DstPort: 53, Username: "local-dev", RXBps: 24_000, TXBps: 18_500},
		{Protocol: "TCP", SrcIP: "10.66.0.2", DstIP: "142.250.185.78", DstPort: 443, Username: "local-dev", RXBps: 840_000, TXBps: 210_000},
		{Protocol: "UDP", SrcIP: "10.68.0.3", DstIP: "162.159.192.1", DstPort: 443, Username: "local-dev", RXBps: 420_000, TXBps: 165_000},
	}
	out := make([]agentpb.TorchFlow, 0, len(sample))
	for _, f := range sample {
		if filterIP != "" && f.SrcIP != filterIP && f.DstIP != filterIP {
			continue
		}
		out = append(out, f)
		if len(out) >= limit {
			break
		}
	}
	return out
}

func collectServiceLogs(_ context.Context, unit, level string, limit int) []agentpb.ServiceLogLine {
	now := time.Now().UTC().Format(time.RFC3339)
	all := []agentpb.ServiceLogLine{
		{Timestamp: now, Level: "INFO", Service: unit, Message: "Agent runtime initialized in local/non-Linux dev mode"},
		{Timestamp: now, Level: "INFO", Service: unit, Message: "gRPC mTLS hub receiver healthy"},
		{Timestamp: now, Level: "WARN", Service: unit, Message: "Systemd journalctl mocked on Windows development host"},
	}
	out := make([]agentpb.ServiceLogLine, 0, len(all))
	for _, line := range all {
		if level != "" && level != "ALL" && line.Level != level {
			continue
		}
		out = append(out, line)
		if len(out) >= limit {
			break
		}
	}
	return out
}
