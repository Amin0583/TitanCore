package nodes

import (
	"context"
	"strings"
	"time"

	"github.com/titancore/titancore/proto/agentpb"
)

var allowedServiceUnits = map[string]string{
	"":                "titancore-agent",
	"titancore-agent": "titancore-agent",
	"wg":              "wg-quick@wg0",
	"awg":             "awg-quick@awg0",
	"openvpn":         "openvpn-server@titancore",
	"sing-box":        "sing-box",
}

func (a *AgentServer) GetResources(ctx context.Context, req *agentpb.ResourcesRequest) (*agentpb.ResourcesResponse, error) {
	res := collectHostResources(ctx, a.nodeID)
	if req != nil && req.NodeID != "" {
		res.NodeID = req.NodeID
	}
	return res, nil
}

// SampleTorch collects strictly ephemeral in-memory flow tuples and never writes to disk.
func (a *AgentServer) SampleTorch(ctx context.Context, req *agentpb.TorchRequest) (*agentpb.TorchResponse, error) {
	filterIP := ""
	limit := 50
	if req != nil {
		filterIP = strings.TrimSpace(req.FilterIP)
		if req.Limit > 0 {
			limit = req.Limit
		}
	}
	flows := collectEphemeralFlows(ctx, filterIP, limit)
	return &agentpb.TorchResponse{
		UnixMS: time.Now().UTC().UnixMilli(),
		Flows:  flows,
	}, nil
}

func (a *AgentServer) GetServiceLogs(ctx context.Context, req *agentpb.ServiceLogsRequest) (*agentpb.ServiceLogsResponse, error) {
	svc := ""
	level := ""
	limit := 100
	if req != nil {
		svc = strings.ToLower(strings.TrimSpace(req.Service))
		level = strings.ToUpper(strings.TrimSpace(req.Level))
		if req.Limit > 0 && req.Limit <= 500 {
			limit = req.Limit
		}
	}
	unit, ok := allowedServiceUnits[svc]
	if !ok {
		unit = "titancore-agent"
	}
	lines := collectServiceLogs(ctx, unit, level, limit)
	return &agentpb.ServiceLogsResponse{Lines: lines}, nil
}
