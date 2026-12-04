package agentpb

import (
	"context"
	"encoding/json"

	"google.golang.org/grpc"
	"google.golang.org/grpc/encoding"
)

const ContentSubtype = "json"

type jsonCodec struct{}

func (jsonCodec) Marshal(v any) ([]byte, error)      { return json.Marshal(v) }
func (jsonCodec) Unmarshal(data []byte, v any) error { return json.Unmarshal(data, v) }
func (jsonCodec) Name() string                       { return ContentSubtype }

func init() {
	encoding.RegisterCodec(jsonCodec{})
}

// CallOption returns the gRPC call option selecting TitanCore's JSON codec over protobuf-free builds.
func CallOption() grpc.CallOption {
	return grpc.CallContentSubtype(ContentSubtype)
}

type HeartbeatRequest struct {
	NodeID          string   `json:"node_id"`
	AgentVersion    string   `json:"agent_version"`
	UptimeSeconds   int64    `json:"uptime_seconds"`
	IPv6            string   `json:"ipv6"`
	ActiveProtocols []string `json:"active_protocols"`
}

type HeartbeatResponse struct {
	OK         bool  `json:"ok"`
	ServerUnix int64 `json:"server_unix"`
}

type DoctorRequest struct {
	NodeID string `json:"node_id"`
}

type DoctorCheck struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Passed  bool   `json:"passed"`
	Detail  string `json:"detail"`
	FixHint string `json:"fix_hint,omitempty"`
}

type DoctorResponse struct {
	Healthy bool          `json:"healthy"`
	Checks  []DoctorCheck `json:"checks"`
}

type ProtocolActionRequest struct {
	Protocol   string          `json:"protocol"` // wg, awg, openvpn
	Action     string          `json:"action"`   // install, start, stop, restart, uninstall, configure
	ConfigJSON json.RawMessage `json:"config_json"`
}

type ProtocolActionResponse struct {
	OK      bool     `json:"ok"`
	Status  string   `json:"status"`
	Message string   `json:"message"`
	Steps   []string `json:"steps"`
}

type DetectMTURequest struct {
	TargetHost    string `json:"target_host"`
	InterfaceName string `json:"interface_name"`
}

type DetectMTUResponse struct {
	RecommendedMTU int    `json:"recommended_mtu"`
	PathMTU        int    `json:"path_mtu"`
	Detail         string `json:"detail"`
}

type KernelProfileRequest struct {
	BBRProfile    string `json:"bbr_profile"` // turbo, balanced, default
	QoSMode       string `json:"qos_mode"`    // cake, htb, off
	InterfaceName string `json:"interface_name"`
}

type KernelProfileResponse struct {
	OK            bool   `json:"ok"`
	AppliedSysctl string `json:"applied_sysctl"`
	Message       string `json:"message"`
}

type BackupKeysRequest struct {
	NodeID string `json:"node_id"`
}

type BackupKeysResponse struct {
	OK             bool            `json:"ok"`
	KeysBundleJSON json.RawMessage `json:"keys_bundle_json"`
}

type RestoreKeysRequest struct {
	NodeID         string          `json:"node_id"`
	KeysBundleJSON json.RawMessage `json:"keys_bundle_json"`
	WGConfigJSON   json.RawMessage `json:"wg_config_json"`
	AWGConfigJSON  json.RawMessage `json:"awg_config_json"`
	OVPNConfigJSON json.RawMessage `json:"ovpn_config_json"`
}

type RestoreKeysResponse struct {
	OK      bool     `json:"ok"`
	Message string   `json:"message"`
	Steps   []string `json:"steps"`
}

type TunnelOutboundSpec struct {
	OutboundID string          `json:"outbound_id"`
	Type       string          `json:"type"`
	IfaceName  string          `json:"iface_name"`
	TableID    int             `json:"table_id"`
	FWMark     int             `json:"fwmark"`
	ConfigJSON json.RawMessage `json:"config_json"`
	AuthPlain  string          `json:"auth_plain,omitempty"`
}

type ApplyRoutingRequest struct {
	NodeID          string               `json:"node_id"`
	SingBoxJSON     json.RawMessage      `json:"sing_box_json"`
	TunnelOutbounds []TunnelOutboundSpec `json:"tunnel_outbounds"`
}

type ApplyRoutingResponse struct {
	OK      bool     `json:"ok"`
	Message string   `json:"message"`
	Steps   []string `json:"steps"`
}

type UserPeerSpec struct {
	UserID       string   `json:"user_id"`
	Username     string   `json:"username"`
	Enabled      bool     `json:"enabled"`
	Protocols    []string `json:"protocols"`
	WGPublicKey  string   `json:"wg_public_key,omitempty"`
	WGIP         string   `json:"wg_ip,omitempty"`
	AWGPublicKey string   `json:"awg_public_key,omitempty"`
	AWGIP        string   `json:"awg_ip,omitempty"`
	OVPNUsername string   `json:"ovpn_username,omitempty"`
	OVPNPassword string   `json:"ovpn_password,omitempty"`
	RejectReason string   `json:"reject_reason,omitempty"`
	RateMbps     int      `json:"rate_mbps"`
	BurstMbps    int      `json:"burst_mbps"`
	BurstTimeSec int      `json:"burst_time_sec"`
}

type SyncUserPeersRequest struct {
	NodeID string         `json:"node_id"`
	Peers  []UserPeerSpec `json:"peers"`
}

type SyncUserPeersResponse struct {
	OK          bool   `json:"ok"`
	Message     string `json:"message"`
	SyncedCount int    `json:"synced_count"`
}

type DisconnectUserRequest struct {
	NodeID       string `json:"node_id"`
	Username     string `json:"username"`
	OVPNUsername string `json:"ovpn_username"`
	WGPublicKey  string `json:"wg_public_key"`
	AWGPublicKey string `json:"awg_public_key"`
}

type DisconnectUserResponse struct {
	OK      bool   `json:"ok"`
	Message string `json:"message"`
}

type TunnelSideRequest struct {
	TunnelID   string          `json:"tunnel_id"`
	Role       string          `json:"role"` // entry, exit
	Method     string          `json:"method"`
	Mode       string          `json:"mode"` // normal, reverse
	IfaceName  string          `json:"iface_name"`
	Action     string          `json:"action"` // apply, remove
	ConfigJSON json.RawMessage `json:"config_json"`
	Commands   [][]string      `json:"commands"`
}

type TunnelSideResponse struct {
	OK      bool     `json:"ok"`
	Message string   `json:"message"`
	Steps   []string `json:"steps"`
}

type ResourcesRequest struct {
	NodeID string `json:"node_id"`
}

type ResourcesResponse struct {
	NodeID        string  `json:"node_id"`
	CPUPercent    float64 `json:"cpu_percent"`
	RAMUsedMB     uint64  `json:"ram_used_mb"`
	RAMTotalMB    uint64  `json:"ram_total_mb"`
	SwapUsedMB    uint64  `json:"swap_used_mb"`
	SwapTotalMB   uint64  `json:"swap_total_mb"`
	DiskUsedGB    float64 `json:"disk_used_gb"`
	DiskTotalGB   float64 `json:"disk_total_gb"`
	UptimeSeconds int64   `json:"uptime_seconds"`
	Load1         float64 `json:"load1"`
	Load5         float64 `json:"load5"`
	Load15        float64 `json:"load15"`
	RXBps         uint64  `json:"rx_bps"`
	TXBps         uint64  `json:"tx_bps"`
}

type TorchRequest struct {
	NodeID   string `json:"node_id"`
	FilterIP string `json:"filter_ip"`
	Limit    int    `json:"limit"`
}

type TorchFlow struct {
	Protocol string `json:"protocol"`
	SrcIP    string `json:"src_ip"`
	DstIP    string `json:"dst_ip"`
	DstPort  int    `json:"dst_port"`
	Username string `json:"username"`
	RXBps    uint64 `json:"rx_bps"`
	TXBps    uint64 `json:"tx_bps"`
}

type TorchResponse struct {
	UnixMS int64       `json:"unix_ms"`
	Flows  []TorchFlow `json:"flows"`
}

type ServiceLogsRequest struct {
	NodeID  string `json:"node_id"`
	Service string `json:"service"`
	Level   string `json:"level"`
	Limit   int    `json:"limit"`
}

type ServiceLogLine struct {
	Timestamp string `json:"timestamp"`
	Level     string `json:"level"`
	Service   string `json:"service"`
	Message   string `json:"message"`
}

type ServiceLogsResponse struct {
	Lines []ServiceLogLine `json:"lines"`
}

// TitanAgentServer defines the gRPC server contract implemented by titancore-agent.
type TitanAgentServer interface {
	Heartbeat(context.Context, *HeartbeatRequest) (*HeartbeatResponse, error)
	RunDoctor(context.Context, *DoctorRequest) (*DoctorResponse, error)
	ConfigureProtocol(context.Context, *ProtocolActionRequest) (*ProtocolActionResponse, error)
	DetectMTU(context.Context, *DetectMTURequest) (*DetectMTUResponse, error)
	ApplyKernelProfile(context.Context, *KernelProfileRequest) (*KernelProfileResponse, error)
	BackupKeys(context.Context, *BackupKeysRequest) (*BackupKeysResponse, error)
	RestoreKeys(context.Context, *RestoreKeysRequest) (*RestoreKeysResponse, error)
	ApplyRouting(context.Context, *ApplyRoutingRequest) (*ApplyRoutingResponse, error)
	SyncUserPeers(context.Context, *SyncUserPeersRequest) (*SyncUserPeersResponse, error)
	DisconnectUser(context.Context, *DisconnectUserRequest) (*DisconnectUserResponse, error)
	ApplyTunnelSide(context.Context, *TunnelSideRequest) (*TunnelSideResponse, error)
	GetResources(context.Context, *ResourcesRequest) (*ResourcesResponse, error)
	SampleTorch(context.Context, *TorchRequest) (*TorchResponse, error)
	GetServiceLogs(context.Context, *ServiceLogsRequest) (*ServiceLogsResponse, error)
}

// TitanAgentClient defines the gRPC client contract used by Master (:9443 hub / client).
type TitanAgentClient interface {
	Heartbeat(ctx context.Context, in *HeartbeatRequest, opts ...grpc.CallOption) (*HeartbeatResponse, error)
	RunDoctor(ctx context.Context, in *DoctorRequest, opts ...grpc.CallOption) (*DoctorResponse, error)
	ConfigureProtocol(ctx context.Context, in *ProtocolActionRequest, opts ...grpc.CallOption) (*ProtocolActionResponse, error)
	DetectMTU(ctx context.Context, in *DetectMTURequest, opts ...grpc.CallOption) (*DetectMTUResponse, error)
	ApplyKernelProfile(ctx context.Context, in *KernelProfileRequest, opts ...grpc.CallOption) (*KernelProfileResponse, error)
	BackupKeys(ctx context.Context, in *BackupKeysRequest, opts ...grpc.CallOption) (*BackupKeysResponse, error)
	RestoreKeys(ctx context.Context, in *RestoreKeysRequest, opts ...grpc.CallOption) (*RestoreKeysResponse, error)
	ApplyRouting(ctx context.Context, in *ApplyRoutingRequest, opts ...grpc.CallOption) (*ApplyRoutingResponse, error)
	SyncUserPeers(ctx context.Context, in *SyncUserPeersRequest, opts ...grpc.CallOption) (*SyncUserPeersResponse, error)
	DisconnectUser(ctx context.Context, in *DisconnectUserRequest, opts ...grpc.CallOption) (*DisconnectUserResponse, error)
	ApplyTunnelSide(ctx context.Context, in *TunnelSideRequest, opts ...grpc.CallOption) (*TunnelSideResponse, error)
	GetResources(ctx context.Context, in *ResourcesRequest, opts ...grpc.CallOption) (*ResourcesResponse, error)
	SampleTorch(ctx context.Context, in *TorchRequest, opts ...grpc.CallOption) (*TorchResponse, error)
	GetServiceLogs(ctx context.Context, in *ServiceLogsRequest, opts ...grpc.CallOption) (*ServiceLogsResponse, error)
}

type titanAgentClient struct {
	cc grpc.ClientConnInterface
}

func NewTitanAgentClient(cc grpc.ClientConnInterface) TitanAgentClient {
	return &titanAgentClient{cc: cc}
}

func (c *titanAgentClient) invoke(ctx context.Context, method string, in, out any, opts ...grpc.CallOption) error {
	allOpts := append([]grpc.CallOption{CallOption()}, opts...)
	return c.cc.Invoke(ctx, "/titancore.agent.v1.TitanAgent/"+method, in, out, allOpts...)
}

func (c *titanAgentClient) Heartbeat(ctx context.Context, in *HeartbeatRequest, opts ...grpc.CallOption) (*HeartbeatResponse, error) {
	out := new(HeartbeatResponse)
	return out, c.invoke(ctx, "Heartbeat", in, out, opts...)
}

func (c *titanAgentClient) RunDoctor(ctx context.Context, in *DoctorRequest, opts ...grpc.CallOption) (*DoctorResponse, error) {
	out := new(DoctorResponse)
	return out, c.invoke(ctx, "RunDoctor", in, out, opts...)
}

func (c *titanAgentClient) ConfigureProtocol(ctx context.Context, in *ProtocolActionRequest, opts ...grpc.CallOption) (*ProtocolActionResponse, error) {
	out := new(ProtocolActionResponse)
	return out, c.invoke(ctx, "ConfigureProtocol", in, out, opts...)
}

func (c *titanAgentClient) DetectMTU(ctx context.Context, in *DetectMTURequest, opts ...grpc.CallOption) (*DetectMTUResponse, error) {
	out := new(DetectMTUResponse)
	return out, c.invoke(ctx, "DetectMTU", in, out, opts...)
}

func (c *titanAgentClient) ApplyKernelProfile(ctx context.Context, in *KernelProfileRequest, opts ...grpc.CallOption) (*KernelProfileResponse, error) {
	out := new(KernelProfileResponse)
	return out, c.invoke(ctx, "ApplyKernelProfile", in, out, opts...)
}

func (c *titanAgentClient) BackupKeys(ctx context.Context, in *BackupKeysRequest, opts ...grpc.CallOption) (*BackupKeysResponse, error) {
	out := new(BackupKeysResponse)
	return out, c.invoke(ctx, "BackupKeys", in, out, opts...)
}

func (c *titanAgentClient) RestoreKeys(ctx context.Context, in *RestoreKeysRequest, opts ...grpc.CallOption) (*RestoreKeysResponse, error) {
	out := new(RestoreKeysResponse)
	return out, c.invoke(ctx, "RestoreKeys", in, out, opts...)
}

func (c *titanAgentClient) ApplyRouting(ctx context.Context, in *ApplyRoutingRequest, opts ...grpc.CallOption) (*ApplyRoutingResponse, error) {
	out := new(ApplyRoutingResponse)
	return out, c.invoke(ctx, "ApplyRouting", in, out, opts...)
}

func (c *titanAgentClient) SyncUserPeers(ctx context.Context, in *SyncUserPeersRequest, opts ...grpc.CallOption) (*SyncUserPeersResponse, error) {
	out := new(SyncUserPeersResponse)
	return out, c.invoke(ctx, "SyncUserPeers", in, out, opts...)
}

func (c *titanAgentClient) DisconnectUser(ctx context.Context, in *DisconnectUserRequest, opts ...grpc.CallOption) (*DisconnectUserResponse, error) {
	out := new(DisconnectUserResponse)
	return out, c.invoke(ctx, "DisconnectUser", in, out, opts...)
}

func (c *titanAgentClient) ApplyTunnelSide(ctx context.Context, in *TunnelSideRequest, opts ...grpc.CallOption) (*TunnelSideResponse, error) {
	out := new(TunnelSideResponse)
	return out, c.invoke(ctx, "ApplyTunnelSide", in, out, opts...)
}

func (c *titanAgentClient) GetResources(ctx context.Context, in *ResourcesRequest, opts ...grpc.CallOption) (*ResourcesResponse, error) {
	out := new(ResourcesResponse)
	return out, c.invoke(ctx, "GetResources", in, out, opts...)
}

func (c *titanAgentClient) SampleTorch(ctx context.Context, in *TorchRequest, opts ...grpc.CallOption) (*TorchResponse, error) {
	out := new(TorchResponse)
	return out, c.invoke(ctx, "SampleTorch", in, out, opts...)
}

func (c *titanAgentClient) GetServiceLogs(ctx context.Context, in *ServiceLogsRequest, opts ...grpc.CallOption) (*ServiceLogsResponse, error) {
	out := new(ServiceLogsResponse)
	return out, c.invoke(ctx, "GetServiceLogs", in, out, opts...)
}

func RegisterTitanAgentServer(s grpc.ServiceRegistrar, srv TitanAgentServer) {
	s.RegisterService(&TitanAgentServiceDesc, srv)
}

func unaryHandler[Req any, Resp any](
	srv any,
	ctx context.Context,
	dec func(any) error,
	interceptor grpc.UnaryServerInterceptor,
	methodName string,
	fn func(TitanAgentServer, context.Context, *Req) (*Resp, error),
) (any, error) {
	in := new(Req)
	if err := dec(in); err != nil {
		return nil, err
	}
	if interceptor == nil {
		return fn(srv.(TitanAgentServer), ctx, in)
	}
	info := &grpc.UnaryServerInfo{Server: srv, FullMethod: "/titancore.agent.v1.TitanAgent/" + methodName}
	return interceptor(ctx, in, info, func(ctx context.Context, req any) (any, error) {
		return fn(srv.(TitanAgentServer), ctx, req.(*Req))
	})
}

var TitanAgentServiceDesc = grpc.ServiceDesc{
	ServiceName: "titancore.agent.v1.TitanAgent",
	HandlerType: (*TitanAgentServer)(nil),
	Methods: []grpc.MethodDesc{
		{
			MethodName: "Heartbeat",
			Handler: func(srv any, ctx context.Context, dec func(any) error, interceptor grpc.UnaryServerInterceptor) (any, error) {
				return unaryHandler(srv, ctx, dec, interceptor, "Heartbeat", TitanAgentServer.Heartbeat)
			},
		},
		{
			MethodName: "RunDoctor",
			Handler: func(srv any, ctx context.Context, dec func(any) error, interceptor grpc.UnaryServerInterceptor) (any, error) {
				return unaryHandler(srv, ctx, dec, interceptor, "RunDoctor", TitanAgentServer.RunDoctor)
			},
		},
		{
			MethodName: "ConfigureProtocol",
			Handler: func(srv any, ctx context.Context, dec func(any) error, interceptor grpc.UnaryServerInterceptor) (any, error) {
				return unaryHandler(srv, ctx, dec, interceptor, "ConfigureProtocol", TitanAgentServer.ConfigureProtocol)
			},
		},
		{
			MethodName: "DetectMTU",
			Handler: func(srv any, ctx context.Context, dec func(any) error, interceptor grpc.UnaryServerInterceptor) (any, error) {
				return unaryHandler(srv, ctx, dec, interceptor, "DetectMTU", TitanAgentServer.DetectMTU)
			},
		},
		{
			MethodName: "ApplyKernelProfile",
			Handler: func(srv any, ctx context.Context, dec func(any) error, interceptor grpc.UnaryServerInterceptor) (any, error) {
				return unaryHandler(srv, ctx, dec, interceptor, "ApplyKernelProfile", TitanAgentServer.ApplyKernelProfile)
			},
		},
		{
			MethodName: "BackupKeys",
			Handler: func(srv any, ctx context.Context, dec func(any) error, interceptor grpc.UnaryServerInterceptor) (any, error) {
				return unaryHandler(srv, ctx, dec, interceptor, "BackupKeys", TitanAgentServer.BackupKeys)
			},
		},
		{
			MethodName: "RestoreKeys",
			Handler: func(srv any, ctx context.Context, dec func(any) error, interceptor grpc.UnaryServerInterceptor) (any, error) {
				return unaryHandler(srv, ctx, dec, interceptor, "RestoreKeys", TitanAgentServer.RestoreKeys)
			},
		},
		{
			MethodName: "ApplyRouting",
			Handler: func(srv any, ctx context.Context, dec func(any) error, interceptor grpc.UnaryServerInterceptor) (any, error) {
				return unaryHandler(srv, ctx, dec, interceptor, "ApplyRouting", TitanAgentServer.ApplyRouting)
			},
		},
		{
			MethodName: "SyncUserPeers",
			Handler: func(srv any, ctx context.Context, dec func(any) error, interceptor grpc.UnaryServerInterceptor) (any, error) {
				return unaryHandler(srv, ctx, dec, interceptor, "SyncUserPeers", TitanAgentServer.SyncUserPeers)
			},
		},
		{
			MethodName: "DisconnectUser",
			Handler: func(srv any, ctx context.Context, dec func(any) error, interceptor grpc.UnaryServerInterceptor) (any, error) {
				return unaryHandler(srv, ctx, dec, interceptor, "DisconnectUser", TitanAgentServer.DisconnectUser)
			},
		},
		{
			MethodName: "ApplyTunnelSide",
			Handler: func(srv any, ctx context.Context, dec func(any) error, interceptor grpc.UnaryServerInterceptor) (any, error) {
				return unaryHandler(srv, ctx, dec, interceptor, "ApplyTunnelSide", TitanAgentServer.ApplyTunnelSide)
			},
		},
		{
			MethodName: "GetResources",
			Handler: func(srv any, ctx context.Context, dec func(any) error, interceptor grpc.UnaryServerInterceptor) (any, error) {
				return unaryHandler(srv, ctx, dec, interceptor, "GetResources", TitanAgentServer.GetResources)
			},
		},
		{
			MethodName: "SampleTorch",
			Handler: func(srv any, ctx context.Context, dec func(any) error, interceptor grpc.UnaryServerInterceptor) (any, error) {
				return unaryHandler(srv, ctx, dec, interceptor, "SampleTorch", TitanAgentServer.SampleTorch)
			},
		},
		{
			MethodName: "GetServiceLogs",
			Handler: func(srv any, ctx context.Context, dec func(any) error, interceptor grpc.UnaryServerInterceptor) (any, error) {
				return unaryHandler(srv, ctx, dec, interceptor, "GetServiceLogs", TitanAgentServer.GetServiceLogs)
			},
		},
	},
	Streams:  []grpc.StreamDesc{},
	Metadata: "proto/agent.proto",
}
