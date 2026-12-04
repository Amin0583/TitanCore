package nodes

import (
	"context"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/titancore/titancore/internal/db"
	"github.com/titancore/titancore/proto/agentpb"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

// Hub runs the Master mTLS gRPC server on :9443 for incoming Agent heartbeats and dials remote Agents over mTLS.
type Hub struct {
	store          db.Store
	ca             *InternalCA
	masterCertPEM  []byte
	masterKeyPEM   []byte
	grpcServer     *grpc.Server
	localAgent     agentpb.TitanAgentServer
	mu             sync.RWMutex
	conns          map[uuid.UUID]*grpc.ClientConn
}

// NewHub initializes the mTLS gRPC hub and issues Master's server/client certificate.
func NewHub(store db.Store, ca *InternalCA, localAgent agentpb.TitanAgentServer) (*Hub, error) {
	certPEM, keyPEM, err := ca.IssueCert("titancore-master", []string{"localhost", "127.0.0.1", "titancore-master"})
	if err != nil {
		return nil, err
	}
	return &Hub{
		store:         store,
		ca:            ca,
		masterCertPEM: certPEM,
		masterKeyPEM:  keyPEM,
		localAgent:    localAgent,
		conns:         make(map[uuid.UUID]*grpc.ClientConn),
	}, nil
}

// Start listens on addr (default ":9443") with strict mTLS client-cert verification.
func (h *Hub) Start(addr string) error {
	if addr == "" {
		addr = ":9443"
	}
	tlsCfg, err := h.ca.ServerTLSConfig(h.masterCertPEM, h.masterKeyPEM)
	if err != nil {
		return err
	}
	lis, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	srv := grpc.NewServer(grpc.Creds(credentials.NewTLS(tlsCfg)))
	agentpb.RegisterTitanAgentServer(srv, &hubReceiver{store: h.store, local: h.localAgent})
	h.grpcServer = srv
	go func() {
		_ = srv.Serve(lis)
	}()
	return nil
}

// Stop gracefully shuts down the gRPC hub and closes cached client connections.
func (h *Hub) Stop() {
	if h.grpcServer != nil {
		h.grpcServer.GracefulStop()
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	for id, cc := range h.conns {
		_ = cc.Close()
		delete(h.conns, id)
	}
}

// ClientForNode returns either an in-process LocalAgent adapter (for 127.0.0.1 local nodes) or an mTLS gRPC client.
func (h *Hub) ClientForNode(node *db.Node) (agentpb.TitanAgentClient, error) {
	if node.IsLocal && h.localAgent != nil {
		return &inProcessClient{srv: h.localAgent}, nil
	}
	h.mu.RLock()
	cc, ok := h.conns[node.ID]
	h.mu.RUnlock()
	if ok {
		return agentpb.NewTitanAgentClient(cc), nil
	}

	tlsCfg, err := h.ca.ClientTLSConfig(h.masterCertPEM, h.masterKeyPEM, "")
	if err != nil {
		return nil, err
	}
	port := node.AgentPort
	if port <= 0 {
		port = 9443
	}
	target := net.JoinHostPort(node.Host, fmt.Sprintf("%d", port))
	cc, err = grpc.NewClient(target, grpc.WithTransportCredentials(credentials.NewTLS(tlsCfg)))
	if err != nil {
		return nil, err
	}
	h.mu.Lock()
	h.conns[node.ID] = cc
	h.mu.Unlock()
	return agentpb.NewTitanAgentClient(cc), nil
}

// CloseNodeConn drops a cached gRPC connection (e.g. before node rebuild or deletion).
func (h *Hub) CloseNodeConn(nodeID uuid.UUID) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if cc, ok := h.conns[nodeID]; ok {
		_ = cc.Close()
		delete(h.conns, nodeID)
	}
}

// hubReceiver handles incoming Agent -> Master heartbeats and delegates local RPCs when needed.
type hubReceiver struct {
	store db.Store
	local agentpb.TitanAgentServer
}

func (r *hubReceiver) Heartbeat(ctx context.Context, req *agentpb.HeartbeatRequest) (*agentpb.HeartbeatResponse, error) {
	if id, err := uuid.Parse(req.NodeID); err == nil {
		if n, err := r.store.GetNodeByID(ctx, id); err == nil {
			now := time.Now().UTC()
			n.Status = "online"
			n.AgentVersion = req.AgentVersion
			if req.IPv6 != "" {
				n.IPv6 = req.IPv6
			}
			n.LastSeenAt = &now
			_ = r.store.UpdateNode(ctx, n)
		}
	}
	return &agentpb.HeartbeatResponse{OK: true, ServerUnix: time.Now().UTC().Unix()}, nil
}

func (r *hubReceiver) RunDoctor(ctx context.Context, req *agentpb.DoctorRequest) (*agentpb.DoctorResponse, error) {
	if r.local != nil {
		return r.local.RunDoctor(ctx, req)
	}
	return &agentpb.DoctorResponse{Healthy: false}, nil
}

func (r *hubReceiver) ConfigureProtocol(ctx context.Context, req *agentpb.ProtocolActionRequest) (*agentpb.ProtocolActionResponse, error) {
	if r.local != nil {
		return r.local.ConfigureProtocol(ctx, req)
	}
	return &agentpb.ProtocolActionResponse{OK: false, Message: "no local agent"}, nil
}

func (r *hubReceiver) DetectMTU(ctx context.Context, req *agentpb.DetectMTURequest) (*agentpb.DetectMTUResponse, error) {
	if r.local != nil {
		return r.local.DetectMTU(ctx, req)
	}
	return &agentpb.DetectMTUResponse{RecommendedMTU: 1420, PathMTU: 1500}, nil
}

func (r *hubReceiver) ApplyKernelProfile(ctx context.Context, req *agentpb.KernelProfileRequest) (*agentpb.KernelProfileResponse, error) {
	if r.local != nil {
		return r.local.ApplyKernelProfile(ctx, req)
	}
	return &agentpb.KernelProfileResponse{OK: false}, nil
}

func (r *hubReceiver) BackupKeys(ctx context.Context, req *agentpb.BackupKeysRequest) (*agentpb.BackupKeysResponse, error) {
	if r.local != nil {
		return r.local.BackupKeys(ctx, req)
	}
	return &agentpb.BackupKeysResponse{OK: false}, nil
}

func (r *hubReceiver) RestoreKeys(ctx context.Context, req *agentpb.RestoreKeysRequest) (*agentpb.RestoreKeysResponse, error) {
	if r.local != nil {
		return r.local.RestoreKeys(ctx, req)
	}
	return &agentpb.RestoreKeysResponse{OK: false}, nil
}

func (r *hubReceiver) ApplyRouting(ctx context.Context, req *agentpb.ApplyRoutingRequest) (*agentpb.ApplyRoutingResponse, error) {
	if r.local != nil {
		return r.local.ApplyRouting(ctx, req)
	}
	return &agentpb.ApplyRoutingResponse{OK: false}, nil
}

func (r *hubReceiver) SyncUserPeers(ctx context.Context, req *agentpb.SyncUserPeersRequest) (*agentpb.SyncUserPeersResponse, error) {
	if r.local != nil {
		return r.local.SyncUserPeers(ctx, req)
	}
	return &agentpb.SyncUserPeersResponse{OK: false}, nil
}

func (r *hubReceiver) DisconnectUser(ctx context.Context, req *agentpb.DisconnectUserRequest) (*agentpb.DisconnectUserResponse, error) {
	if r.local != nil {
		return r.local.DisconnectUser(ctx, req)
	}
	return &agentpb.DisconnectUserResponse{OK: false}, nil
}

func (r *hubReceiver) ApplyTunnelSide(ctx context.Context, req *agentpb.TunnelSideRequest) (*agentpb.TunnelSideResponse, error) {
	if r.local != nil {
		return r.local.ApplyTunnelSide(ctx, req)
	}
	return &agentpb.TunnelSideResponse{OK: false}, nil
}

func (r *hubReceiver) GetResources(ctx context.Context, req *agentpb.ResourcesRequest) (*agentpb.ResourcesResponse, error) {
	if r.local != nil {
		return r.local.GetResources(ctx, req)
	}
	return &agentpb.ResourcesResponse{}, nil
}

func (r *hubReceiver) SampleTorch(ctx context.Context, req *agentpb.TorchRequest) (*agentpb.TorchResponse, error) {
	if r.local != nil {
		return r.local.SampleTorch(ctx, req)
	}
	return &agentpb.TorchResponse{}, nil
}

func (r *hubReceiver) GetServiceLogs(ctx context.Context, req *agentpb.ServiceLogsRequest) (*agentpb.ServiceLogsResponse, error) {
	if r.local != nil {
		return r.local.GetServiceLogs(ctx, req)
	}
	return &agentpb.ServiceLogsResponse{}, nil
}

// inProcessClient routes local node RPCs directly to the embedded agent service.
type inProcessClient struct {
	srv agentpb.TitanAgentServer
}

func (c *inProcessClient) Heartbeat(ctx context.Context, in *agentpb.HeartbeatRequest, _ ...grpc.CallOption) (*agentpb.HeartbeatResponse, error) {
	return c.srv.Heartbeat(ctx, in)
}
func (c *inProcessClient) RunDoctor(ctx context.Context, in *agentpb.DoctorRequest, _ ...grpc.CallOption) (*agentpb.DoctorResponse, error) {
	return c.srv.RunDoctor(ctx, in)
}
func (c *inProcessClient) ConfigureProtocol(ctx context.Context, in *agentpb.ProtocolActionRequest, _ ...grpc.CallOption) (*agentpb.ProtocolActionResponse, error) {
	return c.srv.ConfigureProtocol(ctx, in)
}
func (c *inProcessClient) DetectMTU(ctx context.Context, in *agentpb.DetectMTURequest, _ ...grpc.CallOption) (*agentpb.DetectMTUResponse, error) {
	return c.srv.DetectMTU(ctx, in)
}
func (c *inProcessClient) ApplyKernelProfile(ctx context.Context, in *agentpb.KernelProfileRequest, _ ...grpc.CallOption) (*agentpb.KernelProfileResponse, error) {
	return c.srv.ApplyKernelProfile(ctx, in)
}
func (c *inProcessClient) BackupKeys(ctx context.Context, in *agentpb.BackupKeysRequest, _ ...grpc.CallOption) (*agentpb.BackupKeysResponse, error) {
	return c.srv.BackupKeys(ctx, in)
}
func (c *inProcessClient) RestoreKeys(ctx context.Context, in *agentpb.RestoreKeysRequest, _ ...grpc.CallOption) (*agentpb.RestoreKeysResponse, error) {
	return c.srv.RestoreKeys(ctx, in)
}
func (c *inProcessClient) ApplyRouting(ctx context.Context, in *agentpb.ApplyRoutingRequest, _ ...grpc.CallOption) (*agentpb.ApplyRoutingResponse, error) {
	return c.srv.ApplyRouting(ctx, in)
}
func (c *inProcessClient) SyncUserPeers(ctx context.Context, in *agentpb.SyncUserPeersRequest, _ ...grpc.CallOption) (*agentpb.SyncUserPeersResponse, error) {
	return c.srv.SyncUserPeers(ctx, in)
}
func (c *inProcessClient) DisconnectUser(ctx context.Context, in *agentpb.DisconnectUserRequest, _ ...grpc.CallOption) (*agentpb.DisconnectUserResponse, error) {
	return c.srv.DisconnectUser(ctx, in)
}
func (c *inProcessClient) ApplyTunnelSide(ctx context.Context, in *agentpb.TunnelSideRequest, _ ...grpc.CallOption) (*agentpb.TunnelSideResponse, error) {
	return c.srv.ApplyTunnelSide(ctx, in)
}
func (c *inProcessClient) GetResources(ctx context.Context, in *agentpb.ResourcesRequest, _ ...grpc.CallOption) (*agentpb.ResourcesResponse, error) {
	return c.srv.GetResources(ctx, in)
}
func (c *inProcessClient) SampleTorch(ctx context.Context, in *agentpb.TorchRequest, _ ...grpc.CallOption) (*agentpb.TorchResponse, error) {
	return c.srv.SampleTorch(ctx, in)
}
func (c *inProcessClient) GetServiceLogs(ctx context.Context, in *agentpb.ServiceLogsRequest, _ ...grpc.CallOption) (*agentpb.ServiceLogsResponse, error) {
	return c.srv.GetServiceLogs(ctx, in)
}
