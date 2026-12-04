package nodes

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"testing"

	"github.com/titancore/titancore/internal/crypto"
	"github.com/titancore/titancore/internal/db"
	"github.com/titancore/titancore/internal/protocols"
	"github.com/titancore/titancore/proto/agentpb"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

func TestInternalCAMTLSHandshakeOverGRPC(t *testing.T) {
	ctx := context.Background()
	ds := db.NewMemoryStore()
	masterKey, _, _ := crypto.ResolveKey("")

	ca, err := LoadOrCreateCA(ctx, ds, masterKey)
	if err != nil {
		t.Fatalf("LoadOrCreateCA failed: %v", err)
	}

	srvCert, srvKey, err := ca.IssueCert("agent-test", []string{"127.0.0.1", "localhost"})
	if err != nil {
		t.Fatalf("IssueCert server failed: %v", err)
	}
	cliCert, cliKey, err := ca.IssueCert("master-test", []string{"127.0.0.1", "localhost"})
	if err != nil {
		t.Fatalf("IssueCert client failed: %v", err)
	}

	srvTLS, err := ca.ServerTLSConfig(srvCert, srvKey)
	if err != nil {
		t.Fatalf("ServerTLSConfig: %v", err)
	}
	cliTLS, err := ca.ClientTLSConfig(cliCert, cliKey, "localhost")
	if err != nil {
		t.Fatalf("ClientTLSConfig: %v", err)
	}

	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer lis.Close()

	grpcSrv := grpc.NewServer(grpc.Creds(credentials.NewTLS(srvTLS)))
	agentpb.RegisterTitanAgentServer(grpcSrv, NewAgentServer("test-node", t.TempDir(), nil))
	go func() { _ = grpcSrv.Serve(lis) }()
	defer grpcSrv.Stop()

	cc, err := grpc.NewClient(lis.Addr().String(), grpc.WithTransportCredentials(credentials.NewTLS(cliTLS)))
	if err != nil {
		t.Fatalf("grpc.NewClient: %v", err)
	}
	defer cc.Close()

	client := agentpb.NewTitanAgentClient(cc)
	hb, err := client.Heartbeat(ctx, &agentpb.HeartbeatRequest{NodeID: "test-node", AgentVersion: "0.2.0"})
	if err != nil || !hb.OK {
		t.Fatalf("mTLS Heartbeat failed: hb=%+v err=%v", hb, err)
	}
}

func TestNodeLifecycleBackupRebuildAndSafeDelete(t *testing.T) {
	ctx := context.Background()
	ds := db.NewMemoryStore()
	masterKey, _, _ := crypto.ResolveKey("")
	ca, err := LoadOrCreateCA(ctx, ds, masterKey)
	if err != nil {
		t.Fatalf("LoadOrCreateCA: %v", err)
	}
	localAgent := NewAgentServer("local", t.TempDir(), nil)
	hub, err := NewHub(ds, ca, localAgent)
	if err != nil {
		t.Fatalf("NewHub: %v", err)
	}
	svc := NewService(ds, hub, ca, masterKey)

	n1, err := svc.CreateNode(ctx, CreateNodeInput{Name: "Local-Node", Host: "127.0.0.1", IsLocal: true})
	if err != nil {
		t.Fatalf("CreateNode n1: %v", err)
	}
	n2, err := svc.CreateNode(ctx, CreateNodeInput{Name: "Backup-Node", Host: "127.0.0.2", IsLocal: true})
	if err != nil {
		t.Fatalf("CreateNode n2: %v", err)
	}

	// Bootstrap local node
	n1, steps, err := svc.BootstrapNode(ctx, n1.ID)
	if err != nil || len(steps) == 0 || n1.Status != "online" {
		t.Fatalf("BootstrapNode failed: err=%v status=%s", err, n1.Status)
	}

	// Enable WireGuard and verify encrypted key backup is saved on Master
	wgCfg := protocols.DefaultWGConfig()
	wgCfg.Enabled = true
	rawWG, _ := json.Marshal(wgCfg)
	n1, _, err = svc.ConfigureProtocol(ctx, n1.ID, "wg", "install", rawWG)
	if err != nil || !n1.HasKeyBackup {
		t.Fatalf("ConfigureProtocol wg failed: err=%v hasBackup=%v", err, n1.HasKeyBackup)
	}

	// Zero-Config-Change Node Rebuild restores backup
	n1, rSteps, err := svc.RebuildNode(ctx, n1.ID, "", "")
	if err != nil || len(rSteps) < 2 {
		t.Fatalf("RebuildNode failed: err=%v steps=%v", err, rSteps)
	}

	// Assign user slot to n1 -> SafeDelete without migrate_to must fail
	if err := ds.AssignUserSlot(ctx, n1.ID, "user_alpha"); err != nil {
		t.Fatalf("AssignUserSlot: %v", err)
	}
	if _, err := svc.SafeDeleteNode(ctx, n1.ID, nil); !errors.Is(err, ErrMigrationRequired) {
		t.Fatalf("expected ErrMigrationRequired, got %v", err)
	}

	// SafeDelete with migration target moves user_alpha to n2
	moved, err := svc.SafeDeleteNode(ctx, n1.ID, &n2.ID)
	if err != nil || moved != 1 {
		t.Fatalf("SafeDeleteNode with migration failed: moved=%d err=%v", moved, err)
	}
	updatedN2, err := ds.GetNodeByID(ctx, n2.ID)
	if err != nil || updatedN2.AssignedUsers != 1 {
		t.Fatalf("expected n2 AssignedUsers=1 after migration, got %+v err=%v", updatedN2, err)
	}
}
